"""1GOV Layer 5 Unified RoleCapability Shell Guard & Hybrid shell=False Executor."""
from __future__ import annotations

import glob, os, re, shutil, subprocess
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.common import is_agent_session
from onegov.guard_flags import _WRITE_VERB_SPECS, check_dev_runner_safe, check_file_cmd_safe, check_rg_safe, inspect_git_cmd, validate_positive_flags
from onegov.guard_lex import ParsedSegment, check_inline_env_key, check_python_node_safe, check_raw_env_tamper, extract_python_1gov_args, lex_and_split_segments, strip_posix_comments
from onegov.guard_role import MUTATE_VERBS, _is_within_spike, _validate_extra_cwd, advance_cwd_op, check_segment_write_targets, load_cap_safe, step_cwd_state
from onegov.roles_data import RoleCapability, check_1gov_role_rbac, check_read_path_policy, extract_1gov_sub_pos, is_authentic_1gov_invocation, is_verifier_pre_seal_active
from onegov.targets import decode_target_uri, has_git_dir_part, is_glob_pattern, is_trusted_exe_path, is_verified_linked_worktree, path_is_within, resolve_canonical_target, validate_repo_cwd

_CONTROL_PREFIXES = frozenset({"!", "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "case", "esac", "for", "select", "in", "function", "time", "coproc"})
_RO_PURE_VERBS = frozenset({"cat", "head", "tail", "wc", "ls", "pwd", "echo", "grep", "egrep", "fgrep", "cut", "tr", "diff", "stat", "basename", "dirname", "realpath", "readlink", "which", "true", "false", "shasum", "sha256sum", "nl"})
_PROBE_GUARDED_EXES = frozenset({"cd", "file", "rg", "git", "1gov", "pytest", "mypy", "ruff", "flake8", "npm"})
_RUNTIME_PROBE_EXES, _ONEGOV_CMD_FLAGS = _RO_PURE_VERBS | _PROBE_GUARDED_EXES, frozenset({"--test-cmd", "--formal-cmd", "--before-cmd", "--after-cmd", "--counter-metric-cmd"})
_DEV_RUNNER_EXES = frozenset({"npm", "pytest", "mypy", "ruff", "flake8", "sort", "printf", "tlc", "quint", "z3", "alloy", "lake", "lean", "coqchk", "kani", "cargo-kani", "spin", "cbmc", "dafny"})
_ALLOWED_WRITE_EXES = frozenset({"rm", "mv", "cp", "mkdir", "rmdir", "touch", "tee", "truncate", "unlink", "chmod", "chown"})
_PY_EXE_RE, _PY_NODE_RE = re.compile(r"\Apython\d*(?:\.\d+)*\Z"), re.compile(r"^(?:python|node|nodejs)\d*(?:\.\d+)*$")
_GUARDED_ARG_EXES = _ALLOWED_WRITE_EXES | _DEV_RUNNER_EXES | frozenset({"git", "1gov", "sed", "rg", "cd", "file"})
_ALLOWED_EXES, _READ_FILE_VERBS = _RO_PURE_VERBS | frozenset({"test", "["}) | _GUARDED_ARG_EXES, frozenset({"cat", "head", "tail", "wc", "cut", "diff", "stat", "realpath", "readlink", "shasum", "sha256sum", "nl", "sort", "file"})
_SEARCH_VERBS, _GIT_READ_SUBS, _PAT_FILE_VERBS = frozenset({"grep", "egrep", "fgrep", "rg"}), frozenset({"show", "diff", "log", "cat-file", "blame"}), frozenset({"grep", "egrep", "fgrep", "rg", "sed"})
_GREP_VFL, _HT_VFL = frozenset({"-e", "-A", "-B", "-C", "-m", "--regexp", "--max-count", "--context", "--before-context", "--after-context"}), frozenset({"-n", "-c", "--lines", "--bytes"})
_READ_VAL_MAP: Dict[str, FrozenSet[str]] = {
    "head": _HT_VFL, "tail": _HT_VFL, "cut": frozenset({"-d", "-f", "-b", "-c", "--delimiter", "--fields", "--bytes", "--characters"}),
    "sort": frozenset({"-k", "-t", "--key", "--field-separator"}), "sed": frozenset({"-e", "--expression"}),
    "grep": _GREP_VFL | frozenset({"-d", "--directories"}), "egrep": _GREP_VFL | frozenset({"-d", "--directories"}), "fgrep": _GREP_VFL | frozenset({"-d", "--directories"}),
    "rg": _GREP_VFL | frozenset({"-d", "-g", "-t", "-T", "--glob", "--iglob", "--type", "--type-not", "--max-depth"}),
}
_CATASTROPHIC_RES = (("FORK_BOMB", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")), ("DISK_WIPE", re.compile(r"\b(?:mkfs\.[a-z0-9]+|dd\s+[^\n]*\bof=/dev/)")), ("SYSTEM_HALT", re.compile(r"(?:^|[;&|\n]\s*)(?:sudo\s+)?(?:shutdown|reboot|halt|poweroff)\b")), ("ROOT_CHMOD", re.compile(r"\bchmod\s+-R\s+777\s+/(?:\s|$)")))

def _ro_validate_git(toks: List[str], cwds: Set[Path], repo_real: Path, violations: List[str]) -> None:
    i, n, g_cwds = 1, len(toks), set(cwds)
    while i < n and toks[i].startswith("-"):
        t = toks[i]
        if t == "--no-pager":
            i += 1
            continue
        cd_arg, step = (toks[i + 1], 2) if (t == "-C" and i + 1 < n) else ((t[2:], 1) if (t.startswith("-C") and len(t) > 2) else ("", 0))
        if not step:
            return violations.append(f"READ_ONLY_GIT_FLAG_FORBIDDEN: git global flag '{t}' blocked (LAW-02.4)")
        i, nxt_set = i + step, set()
        for c in g_cwds:
            nxt, cerr = validate_repo_cwd(cd_arg if (cd_arg.startswith("~") or Path(cd_arg).is_absolute()) else str(c / cd_arg), repo_real, require_exists=False)
            if cerr or nxt is None:
                return violations.append(f"READ_ONLY_GIT_FLAG_FORBIDDEN: git -C '{cd_arg}' ({cerr}) (LAW-02.4)")
            nxt_set.add(nxt)
        g_cwds = nxt_set
    violations.append("READ_ONLY_GIT_SUBCMD_FORBIDDEN: bare git invocation blocked (LAW-02.4)") if i >= n else inspect_git_cmd(toks, violations, ro_only=True)

def _scan_dir_read(root_dir: Path, base: Path, repo_real: Path, state_real: Path, cap: RoleCapability, policy: Optional[Dict[str, Any]], pre_seal: bool) -> Optional[str]:
    seen = 0
    for dp, dnames, fnames in os.walk(str(root_dir), followlinks=False):
        dnames[:] = sorted(d for d in dnames if d not in (".git", "__pycache__"))
        for name in (*dnames, *sorted(fnames)):
            seen += 1
            if seen > 500:
                return f"READ_DIR_SCAN_LIMIT_EXCEEDED: directory '{root_dir}' exceeds 500 entries"
            ct, cerr = resolve_canonical_target(os.path.join(dp, name), base, repo_real, state_real)
            if cerr or ct is None or (rerr := check_read_path_policy(ct, cap, repo_real, state_real, policy, pre_seal_active=pre_seal)):
                return f"FORBIDDEN_READ_TARGET: {cerr or 'unresolved'} ({name})" if (cerr or ct is None) else rerr
    return None

def check_read_target_policy(raw_arg: str, base: Path, repo_real: Path, state_real: Path, cap: RoleCapability, policy: Optional[Dict[str, Any]], pre_seal: bool, *, force_uri: bool = False, is_search: bool = False, scan_dir: bool = False) -> Optional[str]:
    if not raw_arg or raw_arg in ("-", "/dev/null"):
        return None
    dec, derr = decode_target_uri(raw_arg, force_uri=force_uri)
    if derr or not dec or dec.startswith("~"):
        return f"FORBIDDEN_TILDE_READ_PATH: tilde read target '{raw_arg}' blocked (LAW-03.1)" if (dec and dec.startswith("~")) else f"FORBIDDEN_READ_TARGET: {derr or 'unresolved'} ({raw_arg})"
    is_blind = cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal)
    def _chk_ct(p_str: str) -> Optional[str]:
        ct, cerr = resolve_canonical_target(p_str, base, repo_real, state_real)
        if cerr or ct is None:
            return f"FORBIDDEN_READ_TARGET: {cerr or 'unresolved'} ({p_str})"
        if is_blind and is_search and (ct.rel_path == "" or (not ct.in_repo and not path_is_within(ct.physical_path, state_real, strict_allow=True)[0])):
            return f"FORBIDDEN_BLIND_BROAD_SEARCH: broad target '{raw_arg}' blocked for blind role '{cap.role_id}'"
        if rerr := check_read_path_policy(ct, cap, repo_real, state_real, policy, pre_seal_active=pre_seal):
            return rerr
        return _scan_dir_read(ct.physical_path, base, repo_real, state_real, cap, policy, pre_seal) if (scan_dir and ct.physical_path.is_dir()) else None
    if is_glob_pattern(dec):
        low = dec.lower()
        if is_blind and dec.strip("./") in ("*", "**", "*.*", ".*"):
            return f"FORBIDDEN_BLIND_BROAD_SEARCH: broad glob '{raw_arg}' blocked for blind role '{cap.role_id}'"
        if ".env" in low or "id_rsa" in low or low.endswith((".pem", ".key")) or "secrets" in low.split("/"):
            return f"FORBIDDEN_SECRET_READ: glob '{raw_arg}' matches secret pattern (LAW-03.1)"
        for idx, hit in enumerate(glob.iglob(dec if Path(dec).is_absolute() else str(base / dec), recursive=True)):
            if idx >= 500:
                return f"READ_GLOB_EXPANSION_LIMIT_EXCEEDED: read glob '{raw_arg}' exceeds 500 matches"
            if err := _chk_ct(hit):
                return err
        return None
    return _chk_ct(dec)

def _check_shell_read_targets(toks: List[str], seg: ParsedSegment, cur: Set[Path], repo_real: Path, state_real: Path, cap: RoleCapability, policy: Optional[Dict[str, Any]], pre_seal: bool, violations: List[str]) -> None:
    def _chk(arg: str, *, is_search: bool = False, scan_dir: bool = False) -> None:
        for c in cur:
            if rerr := check_read_target_policy(arg, c, repo_real, state_real, cap, policy, pre_seal, is_search=is_search, scan_dir=scan_dir):
                return violations.append(rerr)
    for ir in seg.in_redirs:
        _chk(ir.text)
    if not toks:
        return
    exe, is_blind = Path(toks[0]).name.lower(), (cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal))
    if exe in ("cp", "mv"):
        is_rec = exe == "mv" or any(f == "--recursive" or (f.startswith("-") and not f.startswith("--") and any(c in f[1:] for c in "rRa")) for f in toks[1:] if f != "--")
        for src in validate_positive_flags(exe, toks[1:], _WRITE_VERB_SPECS[exe], [], "IGNORED")[:-1]:
            _chk(src, scan_dir=is_rec)
        return
    if exe == "git":
        i = 1
        while i < len(toks) and toks[i].startswith("-"):
            i += 2 if toks[i] in ("-C", "-c", "--git-dir", "--work-tree") else 1
        if i < len(toks) and toks[i].lower() in _GIT_READ_SUBS:
            for a in (x for x in toks[i + 1 :] if x != "--" and not x.startswith("-")):
                if cand := (a.split(":", 1)[1] if (":" in a and toks[i].lower() in ("show", "cat-file")) else a):
                    _chk(cand)
        return
    if exe not in (_READ_FILE_VERBS | _SEARCH_VERBS | {"sed", "ls"}):
        return
    vfl, pos, has_e, broad_flag, i = _READ_VAL_MAP.get(exe, frozenset()), [], False, False, 1
    while i < len(toks):
        a = toks[i]
        if a == "--":
            pos.extend(toks[i + 1 :])
            break
        if a.startswith("--"):
            fl = a.split("=", 1)[0]
            if (exe in _PAT_FILE_VERBS and fl == "--file") or fl in ("--from-file", "--to-file", "--files0-from"):
                has_e |= exe in _PAT_FILE_VERBS and fl == "--file"
                fv = a.split("=", 1)[1] if "=" in a else (toks[i + 1] if i + 1 < len(toks) else "")
                if fv:
                    _chk(fv)
                i += 2 if ("=" not in a and i + 1 < len(toks)) else 1
            else:
                has_e |= exe in _PAT_FILE_VERBS and fl in ("--regexp", "--expression")
                broad_flag |= fl in ("--recursive", "--dereference-recursive", "--hidden", "--no-ignore", "--unrestricted") or (exe in ("grep", "egrep", "fgrep") and fl == "--directories")
                i += 2 if ("=" not in a and i + 1 < len(toks) and fl in vfl) else 1
        elif a.startswith("-") and len(a) > 1:
            step = 1
            for j, ch in enumerate(a[1:], 1):
                if exe in _PAT_FILE_VERBS and ch == "f":
                    has_e, fv = True, (a[j + 1 :] if j + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else ""))
                    if fv:
                        _chk(fv)
                    step = 2 if (j + 1 == len(a) and i + 1 < len(toks)) else 1
                    break
                if f"-{ch}" in vfl:
                    has_e |= exe in _PAT_FILE_VERBS and ch == "e"
                    broad_flag |= exe in ("grep", "egrep", "fgrep") and ch == "d"
                    step = 2 if (j + 1 == len(a) and i + 1 < len(toks)) else 1
                    break
                broad_flag |= ch in ("rRu" if exe == "rg" else "rR")
            i += step
        else:
            pos.append(a)
            i += 1
    fargs = pos if (exe in (_READ_FILE_VERBS | {"ls"}) or has_e) else pos[1:]
    if is_blind and (exe in (_SEARCH_VERBS | {"ls"}) or (exe == "diff" and broad_flag)) and (broad_flag or not fargs):
        return violations.append(f"FORBIDDEN_BLIND_BROAD_SEARCH: broad '{exe}' search blocked for blind role '{cap.role_id}'")
    scan_d = exe == "rg" or (exe in (_SEARCH_VERBS | {"ls", "diff"}) and broad_flag)
    for fa in (fargs if fargs else (["."] if (scan_d and exe != "diff" and (pos or has_e or exe == "ls")) else [])):
        _chk(fa, is_search=(exe in (_SEARCH_VERBS | {"ls"}) or (exe == "diff" and broad_flag)), scan_dir=scan_d)

def _inspect_owner_cmd(toks: List[str], repo_root: Path, state_dir: Path, role: Optional[str], task_scope: Optional[List[str]], task_forbidden: Optional[List[str]], violations: List[str], cur_cwds: Sequence[Path], *, sub_pos: Sequence[str] = (), cap_override: Optional[RoleCapability] = None, policy: Optional[Dict[str, Any]] = None, stage_id: str = "", spike_work_dir: Optional[Path] = None) -> None:
    if not (args := extract_python_1gov_args(toks, include_scripts=True)):
        return
    violations.extend(msg for pfx, msg in (("--owner-app", "FORBIDDEN_OWNER_ONLY_COMMAND: '--owner-approved' is restricted to Owner (LAW-17.3)"), ("--confirm-unsigned", "FORBIDDEN_OWNER_ONLY_COMMAND: '--confirm-unsigned-waivers' is restricted to Owner (LAW-05)")) if any(a.startswith(pfx) for a in args))
    pos = [a for a in args if not a.startswith("-")]
    if pos and pos[0] in ("init", "bind", "install", "uninstall", "unlock-fraud", "set-owner-unlock-token"):
        violations.append(f"FORBIDDEN_GOVERNANCE_MUTATION: '{pos[0]}' is restricted to Owner (LAW-13.1/LAW-15)")
    violations.extend(f"FORBIDDEN_OWNER_ONLY_COMMAND: '1gov {p0} {p1}' is restricted to Owner (LAW-05/15)" for p0, p1 in (("breaker", "unlock-fraud"), ("waiver", "add"), ("inbox", "resolve"), ("roles", "trust"), ("profile", "set")) if p0 in pos and p1 in pos[pos.index(p0) + 1 :])
    repo_real, eff_cwds = Path(os.path.realpath(str(repo_root))), (list(cur_cwds) or [Path(os.path.realpath(str(repo_root)))])
    for i, a in enumerate(args):
        fl = a.split("=", 1)[0]
        val = (a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")) if fl in ("--cwd", "--repo", "--state-dir") else ""
        if not val:
            continue
        if is_glob_pattern(val):
            violations.append(f"FORBIDDEN_GLOB_IN_TARGET: globbed '{fl} {val}' blocked")
        elif fl == "--state-dir":
            violations.extend(f"FORBIDDEN_STATE_DIR_INSIDE_REPO: '--state-dir {val}' inside repo is blocked (LAW-13.2)" for b in eff_cwds if path_is_within(Path(os.path.realpath(str(Path(val).expanduser() if (Path(val).is_absolute() or val.startswith("~")) else (b / val)))), repo_real)[0])
        else:
            new_cwds = []
            for b in eff_cwds:
                rp, cerr = validate_repo_cwd(val if (val.startswith("~") or Path(val).is_absolute()) else str(b / val), repo_real, require_exists=False)
                if cerr or rp is None:
                    violations.append(f"{'FORBIDDEN_PROTECTED_CWD' if (cerr and 'PROTECTED' in cerr) else 'FORBIDDEN_OUTSIDE_REPO_CWD'}: '{fl} {val}' ({cerr}) (LAW-03.2)")
                elif fl == "--cwd":
                    new_cwds.append(rp)
            eff_cwds = list(dict.fromkeys(new_cwds)) if (fl == "--cwd" and new_cwds) else eff_cwds
    cmd_fls = _ONEGOV_CMD_FLAGS | ({"--cmd"} if list(sub_pos[:2]) == ["verify", "capture"] else set())
    for i, a in enumerate(args):
        if a.split("=", 1)[0] in cmd_fls and (val := a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")):
            for ec in eff_cwds:
                sub = check_destructive_command(val, repo_root, state_dir, role=role, task_scope=task_scope, task_forbidden=task_forbidden, init_cwd=ec, cap_override=cap_override, policy=policy, stage_id=stage_id, spike_work_dir=spike_work_dir)
                violations.extend([] if sub["passed"] else sub["violations"])

def _inspect_rm_basics(toks: List[str], cur: Set[Path], repo_real: Path, state_real: Path, markers: Set[str], violations: List[str], *, spike_work_dir: Optional[Path] = None) -> None:
    is_rec, is_wt = any("r" in f.lower() or f == "--recursive" for f in toks[1:] if f.startswith("-") and f != "--"), is_verified_linked_worktree(repo_real)
    for tgt in validate_positive_flags("rm", toks[1:], _WRITE_VERB_SPECS["rm"], [], "IGNORED"):
        if spike_work_dir is not None and ".." not in Path(tgt).parts and all(_is_within_spike(tgt, c, spike_work_dir) for c in cur):
            continue
        if tgt in ("/", "/*", "~", "~/", "$HOME", "${HOME}", "..", "../"):
            violations.append(f"FORBIDDEN_RM_TARGET: destructive rm target '{tgt}' (LAW-03.2)")
        elif ("$" in tgt or tgt.startswith("~")) and is_rec:
            violations.append(f"FORBIDDEN_RM_OUTSIDE_REPO: recursive rm '{tgt}' outside repo (LAW-03.2)")
        elif is_glob_pattern(tgt) or "$" in tgt or tgt.startswith("~"):
            if any(m and m in tgt for m in markers):
                violations.append("FORBIDDEN_STATE_DIR_WRITE: deleting external 1gov state_dir is blocked (LAW-13.2)")
        else:
            for cwd in cur:
                raw_p = Path(tgt) if Path(tgt).is_absolute() else (cwd / tgt)
                res, log_p = Path(os.path.realpath(str(raw_p))), Path(os.path.normpath(str(raw_p)))
                in_wt = is_wt and path_is_within(res, repo_real, strict_allow=True)[0] and not has_git_dir_part(res) and not has_git_dir_part(log_p)
                if not in_wt and (path_is_within(res, state_real)[0] or any(m and m in tgt for m in markers)):
                    violations.append("FORBIDDEN_STATE_DIR_WRITE: deleting external 1gov state_dir is blocked (LAW-13.2)")
                elif is_rec and not path_is_within(res, repo_real, strict_allow=True)[0]:
                    violations.append(f"FORBIDDEN_RM_OUTSIDE_REPO: recursive rm '{tgt}' escapes repo root")

def _eval_1gov_or_py(exe: str, is_py: bool, wlist: List[Any], toks: List[str], seg: ParsedSegment, cur: Set[Path], cur_sorted: List[Path], repo_root: Path, repo_real: Path, state_dir: Path, state_real: Path, shell_policy: str, cap: Optional[RoleCapability], eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], policy: Optional[Dict[str, Any]], stage_id: str, spike_work_dir: Optional[Path], extra_roots: Sequence[Path], violations: List[str]) -> None:
    if any(wt.has_exp or wt.has_brace for wt in wlist[1:]):
        violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'")
    check_python_node_safe(exe, toks, seg.piped_in or seg.has_in_redir, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots) if is_py else None
    is_auth, gargs, aerr = is_authentic_1gov_invocation(toks, cur_sorted, repo_real)
    if aerr:
        return violations.append(aerr)
    if is_auth and gargs is not None:
        sub_pos, serr = extract_1gov_sub_pos(gargs)
        if serr:
            return violations.append(serr)
        if cap is not None and (rerr := check_1gov_role_rbac(cap.base_role_id, sub_pos, gargs)):
            violations.append(rerr)
        _inspect_owner_cmd(toks, repo_root, state_dir, eff_role or None, list(task_ws) or None, list(task_forb) or None, violations, cur_sorted, sub_pos=sub_pos, cap_override=cap, policy=policy, stage_id=stage_id, spike_work_dir=spike_work_dir)
        return check_segment_write_targets(seg, toks, cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dir=spike_work_dir, policy=policy, onegov_sub=sub_pos)
    if shell_policy == "gov_cli_only":
        violations.append(f"FORBIDDEN_GOV_CLI_ONLY_CMD: role '{eff_role}' allows only authentic 1gov CLI (LAW-02.4)")
    elif cap is not None and is_py and extract_python_1gov_args(toks, include_scripts=True) is not None:
        violations.append(f"FORBIDDEN_DIRECT_BUNDLED_SCRIPT: role '{eff_role}' must invoke 1gov CLI, not bundled scripts directly (LAW-02.4)")
    elif shell_policy == "runtime_probe":
        check_python_node_safe(exe, toks, seg.piped_in or seg.has_in_redir, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, probe_only=True)
    else:
        _inspect_owner_cmd(toks, repo_root, state_dir, eff_role or None, list(task_ws) or None, list(task_forb) or None, violations, cur_sorted, cap_override=cap, policy=policy, stage_id=stage_id, spike_work_dir=spike_work_dir)
        check_segment_write_targets(seg, toks, cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dir=spike_work_dir, policy=policy)

def _eval_probe_segment(exe: str, wlist: List[Any], toks: List[str], seg: ParsedSegment, cur: Set[Path], alt: Set[Path], cur_sorted: List[Path], repo_real: Path, eff_role: str, violations: List[str]) -> Tuple[Set[Path], Set[Path]]:
    if exe not in _RUNTIME_PROBE_EXES:
        return violations.append(f"READ_ONLY_CMD_NOT_ALLOWLISTED: role '{eff_role}' cannot execute '{wlist[0].text}' (LAW-02.4)") or advance_cwd_op(cur, alt, seg.op_after, False)
    if exe in _PROBE_GUARDED_EXES and any(wt.has_exp or wt.has_brace for wt in wlist[1:]):
        violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'")
    if exe == "cd":
        cur, alt, is_cd = step_cwd_state(toks, cur, alt, repo_real, violations, piped_in=seg.piped_in, op_after=seg.op_after, ro_mode=True)
        return advance_cwd_op(cur, alt, seg.op_after, is_cd)
    {"file": check_file_cmd_safe, "rg": check_rg_safe, "git": lambda t, v: _ro_validate_git(t, cur, repo_real, v)}[exe](toks, violations) if exe in ("file", "rg", "git") else (check_dev_runner_safe(exe, toks, violations, repo_root=repo_real, cur_cwds=cur_sorted) if exe in ("pytest", "mypy", "ruff", "flake8", "npm") else None)
    return advance_cwd_op(cur, alt, seg.op_after, False)

def _eval_segment(seg: ParsedSegment, cur: Set[Path], alt: Set[Path], repo_root: Path, repo_real: Path, state_dir: Path, state_real: Path, markers: Set[str], *, ro_mode: bool, shell_policy: str, cap: Optional[RoleCapability], eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], policy: Optional[Dict[str, Any]], stage_id: str, pre_seal: bool, spike_work_dir: Optional[Path], extra_roots: Sequence[Path], violations: List[str]) -> Tuple[Set[Path], Set[Path]]:
    def _fail(msg: str) -> Tuple[Set[Path], Set[Path]]:
        violations.append(msg)
        return advance_cwd_op(cur, alt, seg.op_after, False)
    if ro_mode and (seg.redirs or seg.has_in_redir):
        return _fail("READ_ONLY_FORBIDDEN_SYNTAX: redirection blocked for read-only role (LAW-02.4)")
    wlist = list(seg.words)
    if wlist and wlist[0].text in _CONTROL_PREFIXES:
        return _fail(f"FORBIDDEN_CONTROL_KEYWORD: shell control keyword '{wlist[0].text}' is blocked (LAW-03.2)")
    if not ro_mode:
        idx = 0
        while idx < len(wlist) and wlist[idx].raw_assign_key is not None:
            check_inline_env_key(wlist[idx].raw_assign_key or "", wlist[idx].raw_assign_val_unsafe, violations)
            idx += 1
        wlist = wlist[idx:]
    if cap is not None:
        _check_shell_read_targets([w.text for w in wlist], seg, cur, repo_real, state_real, cap, policy, pre_seal, violations)
    if not wlist:
        if not ro_mode and seg.redirs:
            check_segment_write_targets(seg, [], cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dir=spike_work_dir, policy=policy)
        return advance_cwd_op(cur, alt, seg.op_after, False)
    w0, toks, cur_sorted = wlist[0], [w.text for w in wlist], sorted(cur)
    if "=" in w0.text:
        return _fail(f"{'READ_ONLY_CMD_NOT_ALLOWLISTED' if ro_mode else 'FORBIDDEN_AGENT_SESSION_TAMPER'}: invalid assignment command '{w0.text}' blocked")
    if w0.has_exp or w0.has_brace or w0.has_glob or any(c in w0.text for c in ("$", "`", "*", "?", "[")):
        return _fail(f"FORBIDDEN_OBFUSCATED_CMD: dynamic/globbed command '{w0.text}' is blocked (LAW-03.2)")
    if ("/" in w0.text or "\\" in w0.text or w0.text.startswith("~")) and not all(is_trusted_exe_path(w0.text, c, repo_real) for c in cur):
        return _fail(f"{'READ_ONLY_CMD_NOT_ALLOWLISTED' if ro_mode else 'FORBIDDEN_PATH_QUALIFIED_CMD'}: untrusted executable path '{w0.text}' blocked (LAW-03.2)")
    exe = Path(w0.text).name.lower()
    is_py, is_py_node = bool(_PY_EXE_RE.match(exe)), bool(_PY_NODE_RE.match(exe))
    if exe == "1gov" or is_py:
        _eval_1gov_or_py(exe, is_py, wlist, toks, seg, cur, cur_sorted, repo_root, repo_real, state_dir, state_real, shell_policy, cap, eff_role, role_ws, task_ws, task_forb, policy, stage_id, spike_work_dir, extra_roots, violations)
        return advance_cwd_op(cur, alt, seg.op_after, False)
    if shell_policy == "gov_cli_only":
        return _fail(f"FORBIDDEN_GOV_CLI_ONLY_CMD: role '{eff_role}' shell_policy='gov_cli_only' blocks '{exe}' (LAW-02.4)")
    if shell_policy == "runtime_probe":
        return _eval_probe_segment(exe, wlist, toks, seg, cur, alt, cur_sorted, repo_real, eff_role, violations)
    if exe not in _ALLOWED_EXES and not is_py_node:
        return _fail(f"FORBIDDEN_CMD_NOT_ALLOWLISTED: command '{exe}' is not in Layer 5 allowlist (LAW-03.2)")
    if (exe in _GUARDED_ARG_EXES or is_py_node) and any(wt.has_exp or wt.has_brace for wt in wlist[1:]):
        violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'")
    cur, alt, is_cd = step_cwd_state(toks, cur, alt, repo_real, violations, piped_in=seg.piped_in, op_after=seg.op_after, ro_mode=False, extra_roots=extra_roots)
    if not is_cd:
        if exe in ("rg", "file", "git"):
            {"rg": check_rg_safe, "file": check_file_cmd_safe, "git": inspect_git_cmd}[exe](toks, violations)
        elif exe in _DEV_RUNNER_EXES:
            check_dev_runner_safe(exe, toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots)
        elif is_py_node:
            check_python_node_safe(exe, toks, seg.piped_in or seg.has_in_redir, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots)
        _inspect_owner_cmd(toks, repo_root, state_dir, eff_role or None, list(task_ws) or None, list(task_forb) or None, violations, cur_sorted, cap_override=cap, policy=policy, stage_id=stage_id, spike_work_dir=spike_work_dir)
        if exe == "rm":
            _inspect_rm_basics(toks, cur, repo_real, state_real, markers, violations, spike_work_dir=spike_work_dir)
        check_segment_write_targets(seg, toks, cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dir=spike_work_dir, policy=policy)
    return advance_cwd_op(cur, alt, seg.op_after, is_cd)

def _parse_segment_commands(text: str, violations: List[str], depth: int = 0, repo_root: Optional[Path] = None) -> List[ParsedSegment]:
    return (violations.append("SHELL_NESTING_LIMIT_FAIL_CLOSED: command nesting exceeded safe limit (LAW-03.2)") or []) if depth > 4 else lex_and_split_segments(text, ro_mode=False, violations=violations)

def exec_guarded_command(cmd: str, cwd: Path, *, timeout: int = 180, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    lex_v: List[str] = []
    segs = lex_and_split_segments(cmd, ro_mode=False, violations=lex_v)
    if lex_v:
        raise ValueError(f"GUARDED_EXEC_SYNTAX_BLOCKED: {'; '.join(lex_v)}")
    base_env = dict(os.environ if env is None else env)
    if len(segs) == 1 and not segs[0].redirs and not segs[0].has_in_redir and segs[0].words and all(not (w.has_exp or w.has_brace or w.has_glob or w.text.startswith("~")) for w in segs[0].words):
        inline_env, idx = {}, 0
        while idx < len(segs[0].words) and segs[0].words[idx].raw_assign_key is not None:
            k, v = segs[0].words[idx].text.split("=", 1)
            inline_env[k], idx = v, idx + 1
        argv, merged_env = [w.text for w in segs[0].words[idx:]], {**base_env, **inline_env}
        if argv and Path(argv[0]).name.lower() != "cd" and (exe_p := (argv[0] if Path(argv[0]).is_file() else shutil.which(argv[0], path=merged_env.get("PATH")))):
            return subprocess.run([exe_p, *argv[1:]], cwd=str(cwd), env=merged_env, shell=False, capture_output=True, text=True, timeout=timeout, check=False)
    return subprocess.run(["/bin/sh", "-c", cmd], cwd=str(cwd), env=base_env, shell=False, capture_output=True, text=True, timeout=timeout, check=False)

def _strip_allowed_prefixes(text: str, state_dir: Path, allowed_dirs: Sequence[Path]) -> str:
    sd_real, out, pfxs = Path(os.path.realpath(str(state_dir))), text, set()
    for ad in allowed_dirs:
        ar = Path(os.path.realpath(str(ad)))
        in_s, srel = path_is_within(ar, sd_real, strict_allow=True)
        pfxs.update({str(ar), str(ad), *([str(state_dir / srel)] if in_s and srel else [])})
    for pfx in sorted((p for p in pfxs if p), key=len, reverse=True):
        out = re.sub(rf"(?:(?<=^)|(?<=[\s'\"=])){re.escape(pfx)}(?=/|[\s'\"&|;]|$)", lambda m: m.group(0) if (".." in (tok := re.split(r"[\s'\"&|;]", out[m.start() :], maxsplit=1)[0]) or "/.git" in tok.lower()) else "<ALLOWED_WORK>", out)
    return out

def check_destructive_command(cmd: str, repo_root: Path, state_dir: Path, *, role: Optional[str] = None, task_scope: Optional[List[str]] = None, task_forbidden: Optional[List[str]] = None, init_cwd: Optional[Path] = None, cap_override: Optional[RoleCapability] = None, policy: Optional[Dict[str, Any]] = None, standalone: bool = False, stage_id: str = "", pre_seal_active: Optional[bool] = None, spike_work_dir: Optional[Path] = None) -> Dict[str, Any]:
    text = (cmd or "").strip(" \t")
    if not text:
        return {"gate_id": "v1-destructive-cmd-guard", "passed": True, "blocked": False, "cmd": text, "violations": []}
    repo_real, state_real, eff_role, cap, ro_mode, role_ws, sp = Path(os.path.realpath(str(repo_root))), Path(os.path.realpath(str(state_dir))), (role or "").strip(), cap_override, False, (), "workspace_exec"
    if cap is None and eff_role:
        cap, rerr = load_cap_safe(eff_role, repo_root=repo_root, state_dir=state_dir, policy=policy)
        if rerr or cap is None:
            return {"gate_id": "v1-destructive-cmd-guard", "passed": False, "blocked": True, "cmd": text, "violations": [f"{rerr} (LAW-02.4)"]}
    arch_spike = spike_work_dir if (cap is not None and cap.base_role_id == "architect" and spike_work_dir is not None) else None
    if cap is not None:
        ro_mode, role_ws, sp = cap.read_only, cap.write_scope, ("workspace_exec" if arch_spike is not None else ("gov_cli_only" if (cap.base_role_id == "reviewer" and cap.shell_policy == "none" and standalone and not is_agent_session()) else cap.shell_policy))
    extra_roots, start_real = ((arch_spike,) if arch_spike is not None else ()), repo_real
    if init_cwd is not None:
        ic, cerr = validate_repo_cwd(str(init_cwd), repo_real, require_exists=False)
        if (cerr or ic is None) and extra_roots and (ic := _validate_extra_cwd(str(init_cwd), extra_roots)) is not None:
            cerr = None
        if cerr or ic is None:
            return {"gate_id": "v1-destructive-cmd-guard", "passed": False, "blocked": True, "cmd": text, "violations": [f"READ_ONLY_CD_FORBIDDEN: {cerr} (LAW-02.4)" if ro_mode else f"{'FORBIDDEN_PROTECTED_CWD' if (cerr and 'PROTECTED' in cerr) else 'FORBIDDEN_OUTSIDE_REPO_CWD'}: working dir '{init_cwd}' ({cerr}) (LAW-03.2)"]}
        start_real = ic
    violations: List[str] = []
    check_raw_env_tamper(strip_posix_comments(text), violations) if not ro_mode else None
    segs = lex_and_split_segments(text, ro_mode=ro_mode, violations=violations)
    if sp == "none":
        violations.append(f"FORBIDDEN_SHELL_POLICY_NONE: role '{eff_role}' has shell_policy='none' (LAW-02.4)")
    else:
        eff_pre_seal = (is_verifier_pre_seal_active(state_dir, stage_id) if pre_seal_active is None else pre_seal_active) if (cap is not None and cap.base_role_id == "verifier") else False
        markers, cur, alt = {str(state_dir), str(state_real), ".local/state/1gov", "ONEGOV_STATE_DIR", "XDG_STATE_HOME"}, {start_real}, set()
        task_ws, task_forb = [str(x).strip() for x in (task_scope or []) if str(x).strip()], [str(x).strip() for x in (task_forbidden or []) if str(x).strip()]
        for seg in segs:
            cur, alt = _eval_segment(seg, cur, alt, repo_root, repo_real, state_dir, state_real, markers, ro_mode=ro_mode, shell_policy=sp, cap=cap, eff_role=eff_role, role_ws=role_ws, task_ws=task_ws, task_forb=task_forb, policy=policy, stage_id=stage_id, pre_seal=eff_pre_seal, spike_work_dir=arch_spike, extra_roots=extra_roots, violations=violations)
        allow_dirs = ([arch_spike] if arch_spike is not None else []) + ([repo_root, repo_real] if is_verified_linked_worktree(repo_real) else [])
        scan_txt = _strip_allowed_prefixes(text, state_dir, allow_dirs) if allow_dirs else text
        if not ro_mode and any(m and m in scan_txt for m in markers) and (bool(re.search(r"(?:^|[^>])>>?\|?\s*\S", scan_txt)) or any(re.search(rf"\b{v}\b", scan_txt) for v in MUTATE_VERBS)):
            violations.append("FORBIDDEN_STATE_DIR_WRITE: direct agent mutation of external 1gov state_dir is blocked (LAW-13.2)")
    dedup = list(dict.fromkeys([*violations, *(f"{code}: catastrophic system command blocked (LAW-03.2)" for code, pat in _CATASTROPHIC_RES if pat.search(text))]))
    return {"gate_id": "v1-destructive-cmd-guard", "passed": not dedup, "blocked": bool(dedup), "cmd": text, "violations": dedup}
