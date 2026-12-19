from __future__ import annotations

import json, os, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.common import read_json, resolve_worktree_anchor, run_git
from onegov.integrity import verify_runtime_integrity
from onegov.integrity_rules import (
    _SHELL_INTERPS, _WRAPPER_VAL_FLAGS, _extract_shell_c_payload, _safe_shlex_split,
    _split_unquoted_and_substs, _strip_wrappers, check_interactive_redline_cmd,
)
from onegov.platform_compat import safe_home_dir, strip_exe_suffix
from onegov.receipt_auth import verify_record_hmac
from onegov.state import has_active_fraud_locks, load_stage1_spec_approval
from onegov.targets import path_is_within

_GIT_GLOBAL_VAL_FLAGS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
_SUBCMD_VAL_FLAGS: Dict[str, frozenset] = {
    "merge": frozenset({"-s", "--strategy", "-X", "--strategy-option", "-m", "-F", "--file", "--cleanup", "--into-name"}),
    "cherry-pick": frozenset({"--strategy", "-X", "--strategy-option", "-m", "--mainline", "--cleanup"}),
    "rebase": frozenset({"-s", "--strategy", "-X", "--strategy-option", "-x", "--exec", "-C", "--whitespace", "--empty"}),
}
_SPECIAL_HEAD_REFS = frozenset({"HEAD", "FETCH_HEAD", "ORIG_HEAD", "MERGE_HEAD"})


def _strip_refs_heads(ref: str) -> str:
    s = str(ref or "").strip()
    return s[11:] if s.startswith("refs/heads/") else s

def _rev_commit(repo: Path, ref: str) -> str:
    p = run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    return (p.stdout or "").strip() if p.returncode == 0 else ""

def _parse_git_subcmd(args: Sequence[str], base_repo: Path) -> Tuple[str, List[str], Path, Optional[str]]:
    eff_repo, i = base_repo, 0
    while i < len(args):
        a = args[i]
        if (a == "-C" and i + 1 < len(args)) or (a.startswith("-C") and len(a) > 2):
            raw_c, step = (args[i + 1], 2) if a == "-C" else (a[2:], 1)
            cand = Path(raw_c).expanduser() if (raw_c.startswith("~") or Path(raw_c).is_absolute()) else (eff_repo / raw_c)
            if cand.is_dir():
                eff_repo = cand.resolve()
            i += step
            continue
        if (a in ("-c", "--config-env") and i + 1 < len(args)) or (a.startswith("-c") and len(a) > 2) or a.startswith("--config-env="):
            raw_cfg, step = (args[i + 1], 2) if a in ("-c", "--config-env") else ((a[2:] if a.startswith("-c") else a.split("=", 1)[1]), 1)
            ckey = raw_cfg.split("=", 1)[0].strip().lower()
            if ckey.startswith(("alias.", "include.", "includeif.")) or ckey == "core.hookspath":
                return "", [], eff_repo, f"FORBIDDEN_GIT_ALIAS_BYPASS (LAW-13.1/14.1): git inline config '{ckey}' blocked"
            i += step
            continue
        if a in _GIT_GLOBAL_VAL_FLAGS:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a.lower(), list(args[i + 1 :]), eff_repo, None
    return "", [], eff_repo, None


def _parse_worktree_add(rest: Sequence[str]) -> Tuple[bool, List[str], List[str]]:
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 1
    if i >= len(rest) or rest[i].lower() != "add":
        return False, [], []
    j, branches, pos = i + 1, [], []
    while j < len(rest):
        a = rest[j]
        if a == "--":
            pos.extend(rest[j + 1 :])
            break
        if a == "--reason" and j + 1 < len(rest):
            j += 2
            continue
        if a.startswith("-") and not a.startswith("--") and len(a) >= 2:
            k = next((idx for idx, ch in enumerate(a[1:]) if ch in ("b", "B")), None)
            if k is not None:
                if rem := a[k + 2 :]:
                    branches.append(rem)
                    j += 1
                elif j + 1 < len(rest):
                    branches.append(rest[j + 1])
                    j += 2
                else:
                    j += 1
                continue
        if a.startswith("-"):
            j += 1
            continue
        pos.append(a)
        j += 1
    if len(pos) >= 2:
        branches.append(pos[1])
    return True, branches, pos


def _check_git_worktree_add(rest: Sequence[str], eff_repo: Path, state_dir: Path) -> Optional[str]:
    is_add, branches, pos = _parse_worktree_add(rest)
    if not is_add:
        return None
    if any(_strip_refs_heads(b).startswith("1gov/") for b in branches):
        return "USE_1GOV_WORKTREE_PREPARE (LAW-13.1/14.1): raw 'git worktree add' on 1gov/* branch blocked"
    if pos:
        raw_p = pos[0]
        cand = Path(raw_p).expanduser() if (raw_p.startswith("~") or Path(raw_p).is_absolute()) else (eff_repo / raw_p)
        phys = Path(os.path.realpath(str(cand)))
        sd_real = Path(os.path.realpath(str(state_dir)))
        home_sd = Path(os.path.realpath(str(safe_home_dir() / ".local" / "state" / "1gov")))
        if path_is_within(phys, sd_real, strict_allow=True)[0] or path_is_within(phys, home_sd, strict_allow=True)[0]:
            return "USE_1GOV_WORKTREE_PREPARE (LAW-13.1/14.1): raw 'git worktree add' inside external 1gov state_dir blocked"
    app_st = (load_stage1_spec_approval(state_dir) or {}).get("status")
    if app_st in ("pending_review", "tampered"):
        return f"USE_1GOV_WORKTREE_PREPARE (LAW-13.1/14.1): Stage 1 spec is {app_st}; raw 'git worktree add' blocked"
    return None


def _collect_protected_tips(repo: Path, state_dir: Path) -> Dict[str, str]:
    tips: Dict[str, str] = {}
    p = run_git(repo, ["for-each-ref", "--format=%(refname:short)\t%(objectname)", "refs/heads/1gov/"])
    if p.returncode == 0:
        for ln in (p.stdout or "").splitlines():
            if "\t" in ln:
                br, sha = ln.split("\t", 1)
                if clean := _strip_refs_heads(br):
                    tips[clean] = sha.strip()
    tdir = Path(state_dir) / "tasks"
    if tdir.is_dir():
        for fp in sorted(tdir.glob("*.json")):
            d = read_json(fp, default=None)
            if isinstance(d, dict) and (br := _strip_refs_heads(str(d.get("branch") or ""))):
                if br not in tips:
                    tips[br] = _rev_commit(repo, f"refs/heads/{br}")
    return tips


def _is_named_non_protected_ref(repo: Path, clean_ref: str) -> bool:
    if clean_ref in _SPECIAL_HEAD_REFS:
        return True
    for pref in ("refs/heads/", "refs/remotes/"):
        if run_git(repo, ["show-ref", "--verify", "--quiet", f"{pref}{clean_ref}"]).returncode == 0:
            return True
    return False


def _extract_git_pos_args(sub: str, rest: Sequence[str]) -> Tuple[bool, List[str]]:
    vflags, pos, has_abort, i = _SUBCMD_VAL_FLAGS.get(sub, frozenset()), [], False, 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            pos.extend(rest[i + 1 :])
            break
        if sub == "rebase" and a == "--onto" and i + 1 < len(rest):
            pos.append(rest[i + 1])
            i += 2
            continue
        if sub == "rebase" and a.startswith("--onto="):
            if onto_ref := a.split("=", 1)[1]:
                pos.append(onto_ref)
            i += 1
            continue
        if a in vflags and i + 1 < len(rest):
            i += 2
            continue
        if a in ("--abort", "--quit"):
            has_abort = True
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos.append(a)
        i += 1
    return (has_abort and not pos), pos


def _check_clearance(state_dir: Path, sub: str, matched: Dict[str, str]) -> Optional[str]:
    if has_active_fraud_locks(state_dir):
        return f"USE_1GOV_MERGE_COMPLETE (LAW-10.1/14.1): active fraud lock blocks raw 'git {sub}' on {', '.join(sorted(matched))}"
    mc_p = Path(state_dir) / "telemetry" / "merge_clearances.json"
    if mc_p.is_symlink():
        return "USE_1GOV_MERGE_COMPLETE (LAW-10.1/14.1): merge_clearances.json cannot be a symlink"
    doc: Any = {}
    if mc_p.is_file():
        try:
            doc = read_json(mc_p, default=None)
        except (OSError, ValueError, json.JSONDecodeError):
            return "USE_1GOV_MERGE_COMPLETE (LAW-10.1/14.1): corrupt merge_clearances.json"
        if not isinstance(doc, dict) or not verify_record_hmac(doc, state_dir, sig_field="receipt_hmac")[0]:
            return "USE_1GOV_MERGE_COMPLETE (LAW-10.1/14.1): merge_clearances.json HMAC invalid"
    raw_c = doc.get("clearances") if isinstance(doc, dict) and isinstance(doc.get("clearances"), list) else []
    cleared = {(_strip_refs_heads(str(c.get("branch") or "")), str(c.get("tip_sha") or "").strip().lower()) for c in raw_c if isinstance(c, dict)}
    for br, tip in sorted(matched.items()):
        if not tip or (br, tip.lower()) not in cleared:
            return f"USE_1GOV_MERGE_COMPLETE (LAW-10.1/14.1): branch '{br}' tip {(tip[:12] or 'unknown')} has no matching clearance from '1gov merge complete'"
    return None


def _check_git_merge_rebase(sub: str, rest: Sequence[str], eff_repo: Path, state_dir: Path, cwd_repos: Sequence[Path]) -> Optional[str]:
    is_abort, pos = _extract_git_pos_args(sub, rest)
    if is_abort:
        return None
    prot_tips = _collect_protected_tips(eff_repo, state_dir)
    matched: Dict[str, str] = {}
    for arg in pos:
        for part in [p for p in re.split(r"\.\.\.|\.\.", arg) if p]:
            clean = _strip_refs_heads(part)
            base_ref = re.split(r"[~^@:]", clean, 1)[0]
            if base_ref.startswith("1gov/") or base_ref in prot_tips:
                matched[base_ref] = prot_tips.get(base_ref) or _rev_commit(eff_repo, f"refs/heads/{base_ref}") or _rev_commit(eff_repo, part)
            elif sub in ("merge", "cherry-pick", "rebase") and not _is_named_non_protected_ref(eff_repo, clean):
                if rsha := _rev_commit(eff_repo, part):
                    for pb, psha in prot_tips.items():
                        if psha and psha == rsha:
                            matched[pb] = psha
    if sub == "rebase":
        for rp_dir in dict.fromkeys([eff_repo, *cwd_repos]):
            bp = run_git(rp_dir, ["symbolic-ref", "--quiet", "--short", "HEAD"])
            if bp.returncode == 0 and (cur_br := _strip_refs_heads((bp.stdout or "").strip())):
                if cur_br.startswith("1gov/") or cur_br in prot_tips:
                    matched[cur_br] = prot_tips.get(cur_br) or _rev_commit(rp_dir, f"refs/heads/{cur_br}")
    return _check_clearance(state_dir, sub, matched) if matched else None


def _resolve_cwd_repos(repo: Path, cwd_hints: Sequence[str]) -> List[Path]:
    anchor = resolve_worktree_anchor(repo)[0]
    out: List[Path] = []
    for raw in cwd_hints:
        p = Path(raw).expanduser() if (raw.startswith("~") or Path(raw).is_absolute()) else (repo / raw)
        if p.is_dir() and resolve_worktree_anchor(p)[0] == anchor and p.resolve() not in out:
            out.append(p.resolve())
    return out


def _is_git_cfg_env_key(tok: str) -> Optional[str]:
    if "=" in tok and not tok.startswith("-"):
        k = tok.split("=", 1)[0].strip().upper()
        if k == "GIT_CONFIG" or k.startswith("GIT_CONFIG_"):
            return k
    return None


def _find_git_config_env(raw_toks: Sequence[str]) -> Optional[str]:
    toks = list(raw_toks)
    while toks:
        if hit := _is_git_cfg_env_key(toks[0]):
            return hit
        if "=" in toks[0] and not toks[0].startswith("-"):
            toks = toks[1:]
            continue
        t0 = strip_exe_suffix(Path(toks[0]).name.lower())
        if t0 not in ("sudo", "env", "command", "nohup", "nice", "time", "timeout", "doas"):
            break
        vflags, toks = _WRAPPER_VAL_FLAGS.get(t0, frozenset()), toks[1:]
        while toks and toks[0].startswith("-"):
            fl, toks = toks[0], toks[1:]
            if fl == "--":
                break
            if t0 == "env":
                s_val = toks.pop(0) if (fl in ("-S", "--split-string") and toks) else (fl[2:] if (fl.startswith("-S") and len(fl) > 2) else (fl.split("=", 1)[1] if fl.startswith("--split-string=") else None))
                if s_val is not None:
                    toks = _safe_shlex_split(s_val) + toks
                    break
            if fl in vflags and toks:
                toks = toks[1:]
        if t0 == "timeout" and toks and re.match(r"^\d+(?:\.\d+)?[smhd]?$", toks[0]):
            toks = toks[1:]
    return None


def check_interactive_git_bypass(
    cmd: str, repo: Path, state_dir: Path, _depth: int = 0, *, cwd_hints: Sequence[str] = (),
    _inherited_git_cfg: Optional[str] = None,
) -> Optional[str]:
    raw_segs, substs = _split_unquoted_and_substs(cmd)
    cur_dir, cwd_repos, exp_git_cfg = Path(repo), _resolve_cwd_repos(repo, cwd_hints), _inherited_git_cfg
    for raw in raw_segs:
        raw_toks = _safe_shlex_split(raw)
        seg_git_cfg = _find_git_config_env(raw_toks)
        toks = _strip_wrappers(raw_toks)
        if not toks:
            if seg_git_cfg:
                exp_git_cfg = seg_git_cfg
            continue
        exe, args = strip_exe_suffix(Path(toks[0]).name.lower()), toks[1:]
        if exe in ("export", "declare", "typeset"):
            for a in args:
                if a.startswith("-"):
                    continue
                k = a.split("=", 1)[0].strip().upper()
                if k == "GIT_CONFIG" or k.startswith("GIT_CONFIG_"):
                    exp_git_cfg = k
            continue
        if exe == "cd" and args:
            tgt = Path(args[0]).expanduser() if (args[0].startswith("~") or Path(args[0]).is_absolute()) else (cur_dir / args[0])
            if tgt.is_dir():
                cur_dir = tgt.resolve()
            continue
        eff_git_cfg = seg_git_cfg or exp_git_cfg
        if _depth < 3 and exe == "eval" and args:
            if sub_err := check_interactive_git_bypass(" ".join(args), cur_dir, state_dir, _depth + 1, cwd_hints=cwd_hints, _inherited_git_cfg=eff_git_cfg):
                return sub_err
        if _depth < 3 and exe in _SHELL_INTERPS and (payload := _extract_shell_c_payload(args, exe=exe)):
            if sub_err := check_interactive_git_bypass(payload, cur_dir, state_dir, _depth + 1, cwd_hints=cwd_hints, _inherited_git_cfg=eff_git_cfg):
                return sub_err
        if exe != "git":
            continue
        if eff_git_cfg:
            return f"FORBIDDEN_GIT_CONFIG_ENV_BYPASS (LAW-13.1/14.1): git config environment override '{eff_git_cfg}' blocked"
        sub, rest, eff_repo, perr = _parse_git_subcmd(args, cur_dir)
        if perr:
            return perr
        if sub == "worktree" and (werr := _check_git_worktree_add(rest, eff_repo, state_dir)):
            return werr
        if sub in ("merge", "cherry-pick", "rebase") and (merr := _check_git_merge_rebase(sub, rest, eff_repo, state_dir, cwd_repos)):
            return merr
    if _depth < 3:
        for sub in substs:
            if sub_err := check_interactive_git_bypass(sub, cur_dir, state_dir, _depth + 1, cwd_hints=cwd_hints, _inherited_git_cfg=exp_git_cfg):
                return sub_err
    return None


def check_interactive_owner(
    cmds: Sequence[str], tool_name: str, repo: Path, state_dir: Path, *, cwd_hints: Sequence[str] = (),
) -> Tuple[int, Dict[str, Any]]:
    for c_txt in cmds:
        if rerr := check_interactive_redline_cmd(c_txt):
            return 1, {"command": "guard-tool", "passed": False, "role": "owner", "tool": tool_name, "error": rerr}
        if gerr := check_interactive_git_bypass(c_txt, repo, state_dir, cwd_hints=cwd_hints):
            return 1, {"command": "guard-tool", "passed": False, "role": "owner", "tool": tool_name, "error": gerr}
    ri = verify_runtime_integrity(repo, state_dir)
    if not ri["passed"]:
        return 1, {"command": "guard-tool", "passed": False, "role": "owner", "error": ri.get("error", "RUNTIME_INTEGRITY_TAMPER_DETECTED"), "runtime_integrity": ri}
    return 0, {"command": "guard-tool", "passed": True, "role": "owner", "mode": "interactive_owner", "tool": tool_name}
