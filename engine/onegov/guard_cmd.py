from __future__ import annotations

import glob, os, re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.common import is_agent_session
from onegov.guard_flags import _WRITE_VERB_SPECS, check_arch_git_mutation, check_file_cmd_safe, check_rg_safe, inspect_git_cmd, ro_validate_git, validate_positive_flags
from onegov.guard_lex import ParsedSegment, check_inline_env_key, check_python_node_safe, check_raw_env_tamper, exec_guarded_command, extract_python_1gov_args, lex_and_split_segments, strip_posix_comments
from onegov.guard_role import MUTATE_VERBS, _STAGING_HANDOFF_ROLES, _extract_git_parts, _inspect_rm_basics, _normalize_spike_dirs, _tok_hits_forbidden_state, _validate_extra_cwd, advance_cwd_op, check_sed_safe, check_segment_write_targets, check_write_target_path, load_cap_safe, step_cwd_state
from onegov.guard_runners import V2_RUNNER_SPECS, check_v2_runner_safe, resolve_runner_extra_roots, validate_reporter_flags
from onegov.guard_shell_tools import check_browser_cmd_safe, check_dev_runner_safe, check_find_safe, check_npm_safe, check_npx_dev_safe, extract_find_roots, extract_python_json_tool_args, require_architect_spike_cwd
from onegov.platform_compat import has_windows_drive_prefix, safe_home_dir, strip_exe_suffix
from onegov.roles_data import RoleCapability, check_1gov_role_rbac, check_read_path_policy, extract_1gov_sub_pos, is_authentic_1gov_invocation, is_verifier_pre_seal_active
from onegov.targets import decode_target_uri, is_glob_pattern, is_node_modules_bin_exe, is_trusted_browser_exe, is_trusted_exe_path, is_verified_linked_worktree, path_is_within, resolve_canonical_target, validate_repo_cwd

_CONTROL_PREFIXES = frozenset({"!", "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "case", "esac", "for", "select", "in", "function", "time", "coproc"})
_RO_PURE_VERBS = frozenset({"cat", "head", "tail", "wc", "ls", "pwd", "echo", "grep", "egrep", "fgrep", "cut", "tr", "diff", "stat", "basename", "dirname", "realpath", "readlink", "which", "true", "false", "shasum", "sha256sum", "nl", "uniq"})
_RO_NPX_BINS, _DEV_NPX_BINS, _V2_EXES = frozenset({"tsc", "eslint", "biome", "prettier"}), frozenset({"tsc", "eslint", "biome", "prettier", "tsx", "expo"}), frozenset(V2_RUNNER_SPECS)
_PROBE_GUARDED_EXES = frozenset({"cd", "file", "rg", "git", "1gov", "find", "mypy", "ruff", "flake8", "sort", "sed", "printf"}) | _V2_EXES | _RO_NPX_BINS
_RUNTIME_PROBE_EXES, _ONEGOV_CMD_FLAGS = _RO_PURE_VERBS | _PROBE_GUARDED_EXES | frozenset({"test", "["}), frozenset({"--test-cmd", "--formal-cmd", "--before-cmd", "--after-cmd", "--counter-metric-cmd"})
_DEV_RUNNER_EXES, _ALLOWED_WRITE_EXES = (frozenset({"mypy", "ruff", "flake8", "sort", "printf", "tlc", "quint", "z3", "alloy", "lake", "lean", "coqchk", "kani", "cargo-kani", "spin", "cbmc", "dafny"}) | _V2_EXES), frozenset({"rm", "mv", "cp", "mkdir", "rmdir", "touch", "tee", "truncate", "unlink", "chmod", "chown"})
_PY_EXE_RE, _PY_NODE_RE = re.compile(r"\Apython\d*(?:\.\d+)*\Z"), re.compile(r"^(?:python|node|nodejs)\d*(?:\.\d+)*$")
_GUARDED_ARG_EXES = _ALLOWED_WRITE_EXES | _DEV_RUNNER_EXES | _DEV_NPX_BINS | frozenset({"git", "1gov", "sed", "rg", "cd", "file", "find"})
_ALLOWED_EXES, _READ_FILE_VERBS = _RO_PURE_VERBS | frozenset({"test", "["}) | _GUARDED_ARG_EXES, frozenset({"cat", "head", "tail", "wc", "cut", "diff", "stat", "realpath", "readlink", "shasum", "sha256sum", "nl", "sort", "file", "uniq"})
_SEARCH_VERBS, _GIT_READ_SUBS, _PAT_FILE_VERBS = frozenset({"grep", "egrep", "fgrep", "rg"}), frozenset({"show", "diff", "log", "cat-file", "blame", "grep", "ls-files"}), frozenset({"grep", "egrep", "fgrep", "rg", "sed"})
_GREP_VFL, _HT_VFL = frozenset({"-e", "-A", "-B", "-C", "-m", "--regexp", "--max-count", "--context", "--before-context", "--after-context"}), frozenset({"-n", "-c", "--lines", "--bytes"})
_READ_VAL_MAP: Dict[str, FrozenSet[str]] = {"head": _HT_VFL, "tail": _HT_VFL, "cut": frozenset({"-d", "-f", "-b", "-c", "--delimiter", "--fields", "--bytes", "--characters"}), "sort": frozenset({"-k", "-t", "--key", "--field-separator"}), "uniq": frozenset({"-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"}), "sed": frozenset({"-e", "--expression"}), "grep": _GREP_VFL | frozenset({"-d", "--directories"}), "egrep": _GREP_VFL | frozenset({"-d", "--directories"}), "fgrep": _GREP_VFL | frozenset({"-d", "--directories"}), "rg": _GREP_VFL | frozenset({"-d", "-g", "-t", "-T", "-M", "--glob", "--iglob", "--type", "--type-not", "--max-depth", "--sort", "--max-columns"})}
_STATE_RO_EXES, _SCAN_SKIP_DIRS = (_RO_PURE_VERBS | frozenset({"find", "rg", "file", "sed", "sort", "git", "cd", "test", "[", "printf"})), frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", "target", ".next", ".nuxt", ".tox", ".mypy_cache", ".pytest_cache"})
_GIT_SKIP_VFL, _GIT_GREP_VFL = frozenset({"--grep", "--format", "--pretty", "--author", "--committer", "--since", "--until", "--after", "--before", "-S", "-G", "-n", "--max-count", "--abbrev", "-L", "--diff-filter"}), frozenset({"-e", "-m", "-A", "-B", "-C", "--max-count", "--max-depth", "--context", "--before-context", "--after-context"})
_CATASTROPHIC_RES = (("FORK_BOMB", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")), ("DISK_WIPE", re.compile(r"\b(?:mkfs\.[a-z0-9]+|dd\s+[^\n]*\bof=/dev/)")), ("SYSTEM_HALT", re.compile(r"(?:^|[;&|\n]\s*)(?:sudo\s+)?(?:shutdown|reboot|halt|poweroff)\b")), ("ROOT_CHMOD", re.compile(r"\bchmod\s+-R\s+777\s+/(?:\s|$)")))

def _scan_dir_read(root_dir: Path, base: Path, repo_real: Path, state_real: Path, cap: RoleCapability, policy: Optional[Dict[str, Any]], pre_seal: bool) -> Optional[str]:
    seen = 0
    for dp, dnames, fnames in os.walk(str(root_dir), followlinks=False):
        dnames[:] = sorted(d for d in dnames if d not in _SCAN_SKIP_DIRS)
        for name in (*dnames, *sorted(fnames)):
            if (seen := seen + 1) > 500:
                return f"READ_DIR_SCAN_LIMIT_EXCEEDED: directory '{root_dir}' exceeds 500 entries"
            ct, cerr = resolve_canonical_target(os.path.join(dp, name), base, repo_real, state_real)
            if cerr or ct is None or (rerr := check_read_path_policy(ct, cap, repo_real, state_real, policy, pre_seal_active=pre_seal)):
                return f"FORBIDDEN_READ_TARGET: {cerr or 'unresolved'} ({name})" if (cerr or ct is None) else rerr
    return None
def check_read_target_policy(raw_arg: str, base: Path, repo_real: Path, state_real: Path, cap: RoleCapability, policy: Optional[Dict[str, Any]], pre_seal: bool, *, force_uri: bool = False, is_search: bool = False, scan_dir: bool = False, is_dir_list: bool = False) -> Optional[str]:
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
        return rerr if (rerr := check_read_path_policy(ct, cap, repo_real, state_real, policy, pre_seal_active=pre_seal, is_dir_list=is_dir_list)) else (_scan_dir_read(ct.physical_path, base, repo_real, state_real, cap, policy, pre_seal) if (scan_dir and ct.physical_path.is_dir()) else None)
    if is_glob_pattern(dec):
        low = dec.lower()
        if (is_blind and dec.strip("./") in ("*", "**", "*.*", ".*")) or ".env" in low or "id_rsa" in low or low.endswith((".pem", ".key")) or "secrets" in low.split("/"):
            return f"FORBIDDEN_BLIND_BROAD_SEARCH: broad glob '{raw_arg}' blocked for blind role '{cap.role_id}'" if (is_blind and dec.strip("./") in ("*", "**", "*.*", ".*")) else f"FORBIDDEN_SECRET_READ: glob '{raw_arg}' matches secret pattern (LAW-03.1)"
        return next((f"READ_GLOB_EXPANSION_LIMIT_EXCEEDED: read glob '{raw_arg}' exceeds 500 matches" if idx >= 500 else err for idx, hit in enumerate(glob.iglob(dec if Path(dec).is_absolute() else str(base / dec), recursive=True)) if idx >= 500 or (err := _chk_ct(hit))), None)
    return _chk_ct(dec)
def _strip_git_rev(a: str) -> str:
    return a if (":" not in a or "://" in a or a.lower().startswith("file:") or has_windows_drive_prefix(a)) else ((a[3:] if (len(a) >= 3 and a[1] in "0123" and a[2] == ":") else a[1:]) if a.startswith(":") else a.split(":", 1)[1])
def _check_git_read_targets(toks: List[str], cur: Set[Path], is_blind: bool, cap: RoleCapability, chk_fn: Any, violations: List[str]) -> None:
    sub, sargs, c_dirs = _extract_git_parts(toks)
    if bad_cd := next((cd for cd in c_dirs if not cd or "\x00" in cd or cd.startswith("~")), ""):
        return violations.append(f"FORBIDDEN_READ_TARGET: invalid git -C '{bad_cd}'")
    git_cur: Set[Path] = set()
    for c in cur:
        b = c
        for cd in c_dirs:
            chk_fn(cd, bases=(b,))
            b = Path(cd) if Path(cd).is_absolute() else (b / cd)
        git_cur.add(b)
    if sub not in _GIT_READ_SUBS:
        return
    i, n = 0, len(sargs)
    if sub != "grep":
        while i < n:
            if (a := sargs[i]) == "--":
                return [chk_fn(p, bases=git_cur) for p in sargs[i + 1 :] if p] and None
            if a.startswith("-"):
                i += 2 if (i + 1 < n and (a in _GIT_SKIP_VFL or (not a.startswith("--") and len(a) > 2 and a[-1] in "nSGL" and not any(c in "nSGL" for c in a[1:-1])))) else 1
            else:
                chk_fn(p, bases=git_cur) if (p := _strip_git_rev(a)) else None
                i += 1
        return
    pos, dd, has_e = [], [], False
    while i < n:
        if (a := sargs[i]) == "--":
            dd = sargs[i + 1 :]
            break
        if a.startswith("--"):
            fl = a.split("=", 1)[0]
            if fl == "--file":
                has_e, fv = True, (a.split("=", 1)[1] if "=" in a else (sargs[i + 1] if i + 1 < n else ""))
                chk_fn(fv, bases=git_cur) if fv else None
            i += 2 if ("=" not in a and i + 1 < n and (fl == "--file" or fl in _GIT_GREP_VFL)) else 1
        elif a.startswith("-") and len(a) > 1:
            step = 1
            for j, ch in enumerate(a[1:], 1):
                if ch == "f" or f"-{ch}" in _GIT_GREP_VFL:
                    has_e |= ch in ("e", "f")
                    chk_fn(fv, bases=git_cur) if (ch == "f" and (fv := a[j + 1 :] if j + 1 < len(a) else (sargs[i + 1] if i + 1 < n else ""))) else None
                    step = 2 if (j + 1 == len(a) and i + 1 < n) else 1
                    break
            i += step
        else:
            pos.append(a)
            i += 1
    cands = [p for a in (pos if has_e else pos[1:]) if (p := _strip_git_rev(a))] + [a for a in dd if a]
    return ([chk_fn(p, is_search=True, scan_dir=True, bases=git_cur) for p in cands] and None) if cands else (violations.append(f"FORBIDDEN_BLIND_BROAD_SEARCH: broad 'git grep' search blocked for blind role '{cap.role_id}'") if is_blind else chk_fn(".", is_search=True, scan_dir=False, bases=git_cur))
def _check_special_read_exes(exe: str, toks: List[str], cur: Set[Path], is_blind: bool, cap: RoleCapability, chk_fn: Any, violations: List[str]) -> bool:
    if exe in ("cp", "mv"):
        is_rec = exe == "mv" or any(f == "--recursive" or (f.startswith("-") and not f.startswith("--") and any(c in f[1:] for c in "rRa")) for f in toks[1:] if f != "--")
        return bool([chk_fn(src, scan_dir=is_rec) for src in validate_positive_flags(exe, toks[1:], _WRITE_VERB_SPECS[exe], [], "IGNORED")[:-1]] or True)
    if exe == "git":
        return bool(_check_git_read_targets(toks, cur, is_blind, cap, chk_fn, violations) or True)
    if exe == "find":
        roots = extract_find_roots(toks)
        return bool((violations.append(f"FORBIDDEN_BLIND_BROAD_SEARCH: broad 'find' search blocked for blind role '{cap.role_id}'") if (is_blind and (not roots or any(r in (".", "./") for r in roots))) else [chk_fn(r, is_search=True, scan_dir=True) for r in (roots or ["."])]) or True)
    return bool([chk_fn(p) for p in jpos[:1]] or True) if (_PY_EXE_RE.match(exe) and (jpos := extract_python_json_tool_args(toks)) is not None) else False
def _check_shell_read_targets(toks: List[str], seg: ParsedSegment, cur: Set[Path], repo_real: Path, state_real: Path, cap: RoleCapability, policy: Optional[Dict[str, Any]], pre_seal: bool, violations: List[str]) -> None:
    def _chk(arg: str, *, is_search: bool = False, scan_dir: bool = False, is_dir_list: bool = False, bases: Optional[Sequence[Path]] = None) -> None:
        for c in (bases if bases is not None else cur):
            if rerr := check_read_target_policy(arg, c, repo_real, state_real, cap, policy, pre_seal, is_search=is_search, scan_dir=scan_dir, is_dir_list=is_dir_list):
                return violations.append(rerr)
    [_chk(ir.text) for ir in seg.in_redirs]
    if not toks:
        return
    exe, is_blind = Path(toks[0]).name.lower(), (cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal))
    if _check_special_read_exes(exe, toks, cur, is_blind, cap, _chk, violations) or exe not in (_READ_FILE_VERBS | _SEARCH_VERBS | {"sed", "ls"}):
        return
    vfl, pos, has_e, broad_flag, rg_files, i = _READ_VAL_MAP.get(exe, frozenset()), [], False, False, False, 1
    while i < len(toks):
        if (a := toks[i]) == "--":
            pos.extend(toks[i + 1 :])
            break
        if a.startswith("--"):
            fl = a.split("=", 1)[0]
            if (exe in (_PAT_FILE_VERBS | {"diff"}) and fl == "--file") or fl in ("--exclude-from", "--from-file", "--to-file", "--files0-from"):
                has_e |= exe in _PAT_FILE_VERBS and fl == "--file"
                _chk(fv) if (fv := a.split("=", 1)[1] if "=" in a else (toks[i + 1] if i + 1 < len(toks) else "")) else None
                i += 2 if ("=" not in a and i + 1 < len(toks)) else 1
            else:
                rg_files |= exe == "rg" and fl == "--files"
                has_e |= (exe in _PAT_FILE_VERBS and fl in ("--regexp", "--expression")) or (exe == "rg" and fl == "--files")
                broad_flag |= fl in ("--recursive", "--dereference-recursive", "--hidden", "--no-ignore", "--unrestricted") or (exe in ("grep", "egrep", "fgrep") and fl == "--directories")
                i += 2 if ("=" not in a and i + 1 < len(toks) and fl in vfl) else 1
        elif a.startswith("-") and len(a) > 1:
            step = 1
            for j, ch in enumerate(a[1:], 1):
                if (exe in _PAT_FILE_VERBS and ch == "f") or (exe in ("diff", "grep", "egrep", "fgrep") and ch == "X"):
                    has_e |= exe in _PAT_FILE_VERBS and ch == "f"
                    _chk(fv) if (fv := a[j + 1 :] if j + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else "")) else None
                    step = 2 if (j + 1 == len(a) and i + 1 < len(toks)) else 1
                    break
                if f"-{ch}" in vfl:
                    has_e, broad_flag = (has_e or (exe in _PAT_FILE_VERBS and ch == "e")), (broad_flag or (exe in ("grep", "egrep", "fgrep") and ch == "d"))
                    step = 2 if (j + 1 == len(a) and i + 1 < len(toks)) else 1
                    break
                broad_flag |= ch in ("rRu" if exe == "rg" else "rR")
            i += step
        else:
            pos.append(a)
            i += 1
    violations.append("FORBIDDEN_UNIQ_OUTPUT_FILE: 'uniq' output file argument is blocked (LAW-03.2)") if (exe == "uniq" and len(pos) > 1) else None
    fargs, pipe_stdin = (pos if (exe in (_READ_FILE_VERBS | {"ls"}) or has_e) else pos[1:]), (seg.piped_in and exe in _SEARCH_VERBS and not rg_files)
    if is_blind and (exe in (_SEARCH_VERBS | {"ls"}) or (exe == "diff" and broad_flag)) and (broad_flag or (not fargs and not pipe_stdin)):
        return violations.append(f"FORBIDDEN_BLIND_BROAD_SEARCH: broad '{exe}' search blocked for blind role '{cap.role_id}'")
    scan_d = exe == "rg" or (exe in (_SEARCH_VERBS | {"ls", "diff"}) and broad_flag)
    for fa in (fargs if fargs else (["."] if (scan_d and exe != "diff" and not pipe_stdin and (pos or has_e or exe == "ls")) else [])):
        _chk(fa, is_search=(exe in (_SEARCH_VERBS | {"ls"}) or (exe == "diff" and broad_flag)), scan_dir=scan_d, is_dir_list=(exe == "ls" and not broad_flag and not scan_d))
def _inspect_owner_cmd(toks: List[str], repo_root: Path, state_dir: Path, role: Optional[str], task_scope: Optional[List[str]], task_forbidden: Optional[List[str]], violations: List[str], cur_cwds: Sequence[Path], *, sub_pos: Sequence[str] = (), cap_override: Optional[RoleCapability] = None, policy: Optional[Dict[str, Any]] = None, stage_id: str = "", spike_work_dirs: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), top_level_native: bool = False, _depth: int = 0) -> None:
    if not (args := extract_python_1gov_args(toks, include_scripts=True)):
        return
    violations.extend(msg for pfx, msg in (("--owner-app", "FORBIDDEN_OWNER_ONLY_COMMAND: '--owner-approved' is restricted to Owner (LAW-17.3)"), ("--confirm-unsigned", "FORBIDDEN_OWNER_ONLY_COMMAND: '--confirm-unsigned-waivers' is restricted to Owner (LAW-05)")) if any(a.startswith(pfx) for a in args))
    pos = [a for a in args if not a.startswith("-")]
    violations.append(f"FORBIDDEN_GOVERNANCE_MUTATION: '{pos[0]}' is restricted to Owner (LAW-13.1/LAW-15)") if (pos and pos[0] in ("init", "bind", "install", "uninstall", "unlock-fraud", "set-owner-unlock-token")) else None
    violations.extend(f"FORBIDDEN_OWNER_ONLY_COMMAND: '1gov {p0} {p1}' is restricted to Owner (LAW-05/15)" for p0, p1 in (("breaker", "unlock-fraud"), ("breaker", "reset"), ("breaker", "reset-tech"), ("waiver", "add"), ("waiver", "archive-revoked"), ("inbox", "resolve"), ("roles", "trust"), ("profile", "set"), ("budget", "pause"), ("budget", "resume")) if p0 in pos and p1 in pos[pos.index(p0) + 1 :])
    repo_real, eff_cwds = Path(os.path.realpath(str(repo_root))), (list(cur_cwds) or [Path(os.path.realpath(str(repo_root)))])
    for i, a in enumerate(args):
        fl = a.split("=", 1)[0]
        if not (val := (a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")) if fl in ("--cwd", "--repo", "--state-dir") else ""):
            continue
        if is_glob_pattern(val):
            violations.append(f"FORBIDDEN_GLOB_IN_TARGET: globbed '{fl} {val}' blocked")
        elif fl == "--state-dir":
            violations.extend(f"FORBIDDEN_STATE_DIR_INSIDE_REPO: '--state-dir {val}' inside repo is blocked (LAW-13.2)" for b in eff_cwds if path_is_within(Path(os.path.realpath(str(Path(val).expanduser() if (Path(val).is_absolute() or val.startswith("~")) else (b / val)))), repo_real)[0])
        else:
            new_cwds = []
            for b in eff_cwds:
                rp, cerr = validate_repo_cwd(val if (val.startswith("~") or Path(val).is_absolute()) else str(b / val), repo_real, require_exists=False)
                violations.append(f"{'FORBIDDEN_PROTECTED_CWD' if (cerr and 'PROTECTED' in cerr) else 'FORBIDDEN_OUTSIDE_REPO_CWD'}: '{fl} {val}' ({cerr}) (LAW-03.2)") if (cerr or rp is None) else (new_cwds.append(rp) if fl == "--cwd" else None)
            eff_cwds = list(dict.fromkeys(new_cwds)) if (fl == "--cwd" and new_cwds) else eff_cwds
    cmd_fls = _ONEGOV_CMD_FLAGS | ({"--cmd"} if list(sub_pos[:2]) == ["verify", "capture"] else set())
    for i, a in enumerate(args):
        fl = a.split("=", 1)[0]
        if fl in cmd_fls and (val := a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")):
            v2_carve = ((list(sub_pos[:2]) == ["gate", "run"] and fl == "--test-cmd") or (top_level_native and list(sub_pos[:2]) == ["ratchet", "verify"] and fl in ("--test-cmd", "--before-cmd", "--after-cmd"))) and cap_override is not None and cap_override.base_role_id == "orchestrator" and cap_override.shell_policy == "gov_cli_only"
            s_role, s_cap = ("verifier", None) if (list(sub_pos[:2]) == ["verify", "capture"] and fl == "--cmd") else (("builder", None) if v2_carve else (role, cap_override))
            for ec in eff_cwds:
                sub = check_destructive_command(val, repo_root, state_dir, role=s_role, task_scope=task_scope, task_forbidden=task_forbidden, init_cwd=ec, cap_override=s_cap, policy=policy, stage_id=stage_id, spike_work_dirs=spike_work_dirs, runner_extra_roots=runner_extra_roots, _depth=_depth + 1)
                violations.extend([] if sub["passed"] else sub["violations"])
def _is_safe_gov_cli_stdin_pipe(segs: Sequence[ParsedSegment], cur_cwds: Sequence[Path], repo_real: Path) -> bool:
    if len(segs) != 2 or segs[0].op_after != "|" or segs[0].piped_in or segs[0].redirs or segs[0].has_in_redir or not segs[1].piped_in or segs[1].op_after or segs[1].redirs or segs[1].has_in_redir or not segs[0].words or not segs[1].words or any(w.raw_assign_key is not None or w.has_exp or w.has_brace or w.has_glob for w in segs[0].words) or any(w.raw_assign_key is not None or w.has_exp or w.has_brace for w in segs[1].words):
        return False
    p0 = segs[0].words[0].text
    if "/" in p0 or "\\" in p0 or p0.startswith("~") or p0.lower() not in ("printf", "echo") or (p0.lower() == "printf" and any(w.text.startswith("-") and w.text != "--" for w in segs[0].words[1:])):
        return False
    is_auth, gargs, aerr = is_authentic_1gov_invocation([w.text for w in segs[1].words], cur_cwds, repo_real)
    return bool(is_auth and not aerr and gargs is not None and any(a == "--stdin" or a == "-" or a.endswith("=-") for a in gargs))
def _run_browser_guard(exe: str, wlist: List[Any], toks: List[str], cur_sorted: List[Path], repo_root: Path, repo_real: Path, state_dir: Path, state_real: Path, cap: Optional[RoleCapability], eff_role: str, task_ws: Sequence[str], task_forb: Sequence[str], policy: Optional[Dict[str, Any]], pre_seal: bool, eff_spikes: Sequence[Path], extra_roots: Sequence[Path], violations: List[str], *, probe_only: bool, arch_spike_only: bool) -> None:
    violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'") if any(wt.has_exp or wt.has_brace for wt in wlist[1:]) else None
    r_fn = (lambda raw_t, base: check_read_target_policy(raw_t, base, repo_real, state_real, cap, policy, pre_seal, force_uri=raw_t.lower().startswith("file:"))) if cap is not None else None
    _w_fn = lambda raw_t, base: (None if (res := check_write_target_path(raw_t, eff_role or (cap.role_id if cap else "scout"), repo_root, state_dir, list(task_ws), task_forbidden=task_forb, base_cwd=base, cap_override=cap, policy=policy, spike_work_dirs=eff_spikes)).get("passed") else str(res.get("error") or "FORBIDDEN_BROWSER_FLAG"))
    check_browser_cmd_safe(toks, violations, repo_root=repo_real, state_dir=state_dir, cur_cwds=cur_sorted, extra_roots=extra_roots, probe_only=probe_only, arch_spike_only=arch_spike_only, read_check_fn=r_fn, write_check_fn=(_w_fn if (eff_role or cap is not None) else None))
def _eval_1gov_or_py(exe: str, is_py: bool, wlist: List[Any], toks: List[str], seg: ParsedSegment, cur: Set[Path], cur_sorted: List[Path], repo_root: Path, repo_real: Path, state_dir: Path, state_real: Path, shell_policy: str, cap: Optional[RoleCapability], eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], policy: Optional[Dict[str, Any]], stage_id: str, eff_spikes: Sequence[Path], extra_roots: Sequence[Path], runner_extra_roots: Sequence[Path], violations: List[str], *, top_level_native: bool = False, arch_spike_only: bool = False, safe_pipe_1gov: bool = False, _depth: int = 0) -> None:
    violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'") if any(wt.has_exp or wt.has_brace for wt in wlist[1:]) else None
    is_auth, gargs, aerr = is_authentic_1gov_invocation(toks, cur_sorted, repo_real)
    jpos = extract_python_json_tool_args(toks) if is_py else None
    check_python_node_safe(exe, toks, (False if ((safe_pipe_1gov and is_auth) or jpos is not None) else (seg.piped_in or seg.has_in_redir)), violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, probe_only=(shell_policy == "runtime_probe" and not is_auth), arch_spike_only=(arch_spike_only and not is_auth), allow_1gov_stdin=(safe_pipe_1gov and is_auth)) if is_py else None
    if aerr:
        return violations.append(aerr)
    if is_auth and gargs is not None:
        sub_pos, serr = extract_1gov_sub_pos(gargs)
        if serr:
            return violations.append(serr)
        violations.append(rerr) if (cap is not None and not (top_level_native and cap.base_role_id == "orchestrator" and tuple(sub_pos[:2]) in (("ratchet", "verify"), ("verify", "capture"))) and (rerr := check_1gov_role_rbac(cap.base_role_id, sub_pos, gargs))) else None
        _inspect_owner_cmd(toks, repo_root, state_dir, eff_role or None, list(task_ws) or None, list(task_forb) or None, violations, cur_sorted, sub_pos=sub_pos, cap_override=cap, policy=policy, stage_id=stage_id, spike_work_dirs=eff_spikes, runner_extra_roots=runner_extra_roots, top_level_native=top_level_native, _depth=_depth)
        return check_segment_write_targets(seg, toks, cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dirs=eff_spikes, policy=policy, onegov_sub=sub_pos)
    if shell_policy == "gov_cli_only":
        violations.append(f"FORBIDDEN_GOV_CLI_ONLY_CMD: role '{eff_role}' allows only authentic 1gov CLI (LAW-02.4)") if not (jpos == [] and seg.piped_in and not seg.redirs and not seg.has_in_redir) else None
    elif cap is not None and is_py and extract_python_1gov_args(toks, include_scripts=True) is not None:
        violations.append(f"FORBIDDEN_DIRECT_BUNDLED_SCRIPT: role '{eff_role}' must invoke 1gov CLI, not bundled scripts directly (LAW-02.4)")
    elif shell_policy != "runtime_probe":
        _inspect_owner_cmd(toks, repo_root, state_dir, eff_role or None, list(task_ws) or None, list(task_forb) or None, violations, cur_sorted, cap_override=cap, policy=policy, stage_id=stage_id, spike_work_dirs=eff_spikes, runner_extra_roots=runner_extra_roots, _depth=_depth)
        check_segment_write_targets(seg, toks, cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dirs=eff_spikes, policy=policy)
def _eval_probe_segment(exe: str, w0: Any, wlist: List[Any], toks: List[str], seg: ParsedSegment, cur: Set[Path], alt: Set[Path], cur_sorted: List[Path], repo_root: Path, repo_real: Path, state_dir: Path, state_real: Path, cap: Optional[RoleCapability], eff_role: str, task_ws: Sequence[str], task_forb: Sequence[str], policy: Optional[Dict[str, Any]], pre_seal: bool, runner_extra_roots: Sequence[Path], violations: List[str]) -> Tuple[Set[Path], Set[Path]]:
    if is_trusted_browser_exe(w0.text):
        return _run_browser_guard(exe, wlist, toks, cur_sorted, repo_root, repo_real, state_dir, state_real, cap, eff_role, task_ws, task_forb, policy, pre_seal, (), (), violations, probe_only=True, arch_spike_only=False) or advance_cwd_op(cur, alt, seg.op_after, False)
    if exe in ("tsx", "expo") or exe not in _RUNTIME_PROBE_EXES:
        return violations.append(f"FORBIDDEN_RUNTIME_PROBE_CMD: '{exe}' is blocked in runtime_probe (LAW-02.4)" if exe in ("tsx", "expo") else f"READ_ONLY_CMD_NOT_ALLOWLISTED: role '{eff_role}' cannot execute '{w0.text}' (LAW-02.4)") or advance_cwd_op(cur, alt, seg.op_after, False)
    violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'") if (exe in _PROBE_GUARDED_EXES and any(wt.has_exp or wt.has_brace for wt in wlist[1:])) else None
    if exe == "cd":
        cur, alt, is_cd = step_cwd_state(toks, cur, alt, repo_real, violations, piped_in=seg.piped_in, op_after=seg.op_after, ro_mode=True)
        return advance_cwd_op(cur, alt, seg.op_after, is_cd)
    if exe == "find":
        check_find_safe(toks, violations, repo_root=repo_real, cur_cwds=cur_sorted)
    elif exe in ("file", "rg", "git", "sed"):
        {"file": check_file_cmd_safe, "rg": check_rg_safe, "sed": check_sed_safe, "git": lambda t, v: ro_validate_git(t, cur, repo_real, v)}[exe](toks, violations)
    elif exe == "npm":
        check_npm_safe(toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, runner_extra_roots=runner_extra_roots, probe_only=True)
    elif exe == "npx" or exe in _RO_NPX_BINS or (exe == "playwright" and all(is_node_modules_bin_exe(w0.text, c, repo_real) for c in cur_sorted)):
        check_npx_dev_safe(toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, runner_extra_roots=runner_extra_roots, probe_only=True, direct_bin=(exe != "npx"), has_in=(seg.piped_in or seg.has_in_redir))
    elif exe in _V2_EXES:
        violations.append("FORBIDDEN_PIPED_INTERPRETER_EXEC: piped/stdin execution via 'node' is blocked (LAW-03.2)") if (exe == "node" and (seg.piped_in or seg.has_in_redir or "-" in toks[1:])) else check_v2_runner_safe(exe, toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, runner_extra_roots=runner_extra_roots)
    elif exe in ("mypy", "ruff", "flake8", "sort", "printf"):
        check_dev_runner_safe(exe, toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, runner_extra_roots=runner_extra_roots, probe_only=True)
    return advance_cwd_op(cur, alt, seg.op_after, False)
def _eval_segment(seg: ParsedSegment, cur: Set[Path], alt: Set[Path], repo_root: Path, repo_real: Path, state_dir: Path, state_real: Path, markers: Set[str], *, ro_mode: bool, shell_policy: str, cap: Optional[RoleCapability], eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], policy: Optional[Dict[str, Any]], stage_id: str, pre_seal: bool, eff_spikes: Sequence[Path], extra_roots: Sequence[Path], runner_extra_roots: Sequence[Path], violations: List[str], top_level_native: bool = False, arch_spike_only: bool = False, safe_pipe_idx: int = -1, _depth: int = 0) -> Tuple[Set[Path], Set[Path]]:
    _fail = lambda msg: (violations.append(msg) or advance_cwd_op(cur, alt, seg.op_after, False))
    if ro_mode and (seg.redirs or seg.has_in_redir):
        return _fail("READ_ONLY_FORBIDDEN_SYNTAX: redirection blocked for read-only role (LAW-02.4)")
    wlist = list(seg.words)
    if wlist and wlist[0].text in _CONTROL_PREFIXES:
        return _fail(f"FORBIDDEN_CONTROL_KEYWORD: shell control keyword '{wlist[0].text}' is blocked (LAW-03.2)")
    if not ro_mode:
        idx = next((k for k, w in enumerate(wlist) if w.raw_assign_key is None), len(wlist))
        [check_inline_env_key(w.raw_assign_key or "", w.raw_assign_val_unsafe, violations) for w in wlist[:idx]]
        wlist = wlist[idx:]
    _check_shell_read_targets([w.text for w in wlist], seg, cur, repo_real, state_real, cap, policy, pre_seal, violations) if cap is not None else None
    if not wlist:
        check_segment_write_targets(seg, [], cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dirs=eff_spikes, policy=policy) if (not ro_mode and seg.redirs) else None
        return advance_cwd_op(cur, alt, seg.op_after, False)
    w0, toks, cur_sorted = wlist[0], [w.text for w in wlist], sorted(cur)
    if "=" in w0.text:
        return _fail(f"{'READ_ONLY_CMD_NOT_ALLOWLISTED' if ro_mode else 'FORBIDDEN_AGENT_SESSION_TAMPER'}: invalid assignment command '{w0.text}' blocked")
    if w0.text != "[" and (w0.has_exp or w0.has_brace or w0.has_glob or any(c in w0.text for c in ("$", "`", "*", "?", "["))):
        return _fail(f"FORBIDDEN_OBFUSCATED_CMD: dynamic/globbed command '{w0.text}' is blocked (LAW-03.2)")
    if ("/" in w0.text or "\\" in w0.text or w0.text.startswith("~")) and not all(is_trusted_exe_path(w0.text, c, repo_real, extra_roots=extra_roots) for c in cur):
        return _fail(f"{'READ_ONLY_CMD_NOT_ALLOWLISTED' if ro_mode else 'FORBIDDEN_PATH_QUALIFIED_CMD'}: untrusted executable path '{w0.text}' blocked (LAW-03.2)")
    exe = strip_exe_suffix(Path(w0.text).name.lower())
    is_py, is_py_node = bool(_PY_EXE_RE.match(exe)), bool(_PY_NODE_RE.match(exe))
    if exe == "1gov" or is_py:
        return _eval_1gov_or_py(exe, is_py, wlist, toks, seg, cur, cur_sorted, repo_root, repo_real, state_dir, state_real, shell_policy, cap, eff_role, role_ws, task_ws, task_forb, policy, stage_id, eff_spikes, extra_roots, runner_extra_roots, violations, top_level_native=top_level_native, arch_spike_only=arch_spike_only, safe_pipe_1gov=(safe_pipe_idx == 1), _depth=_depth) or advance_cwd_op(cur, alt, seg.op_after, False)
    if shell_policy == "gov_cli_only":
        return advance_cwd_op(cur, alt, seg.op_after, False) if safe_pipe_idx == 0 else _fail(f"FORBIDDEN_GOV_CLI_ONLY_CMD: role '{eff_role}' shell_policy='gov_cli_only' blocks '{exe}' (LAW-02.4)")
    if shell_policy == "runtime_probe":
        return _eval_probe_segment(exe, w0, wlist, toks, seg, cur, alt, cur_sorted, repo_root, repo_real, state_dir, state_real, cap, eff_role, task_ws, task_forb, policy, pre_seal, runner_extra_roots, violations)
    if is_trusted_browser_exe(w0.text):
        return _run_browser_guard(exe, wlist, toks, cur_sorted, repo_root, repo_real, state_dir, state_real, cap, eff_role, task_ws, task_forb, policy, pre_seal, eff_spikes, extra_roots, violations, probe_only=False, arch_spike_only=arch_spike_only) or advance_cwd_op(cur, alt, seg.op_after, False)
    if exe not in _ALLOWED_EXES and not is_py_node:
        return _fail(f"FORBIDDEN_CMD_NOT_ALLOWLISTED: command '{exe}' is not in Layer 5 allowlist (LAW-03.2)")
    violations.append(f"FORBIDDEN_DYNAMIC_GUARDED_ARG: shell expansion/brace blocked on '{exe}'") if ((exe in _GUARDED_ARG_EXES or is_py_node) and any(wt.has_exp or wt.has_brace for wt in wlist[1:])) else None
    cur, alt, is_cd = step_cwd_state(toks, cur, alt, repo_real, violations, piped_in=seg.piped_in, op_after=seg.op_after, ro_mode=False, extra_roots=extra_roots)
    if not is_cd:
        if exe == "find":
            check_find_safe(toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots)
        elif exe in ("rg", "file", "git"):
            if exe == "git":
                net_iso = bool(isinstance(policy, dict) and isinstance(policy.get("autonomy"), dict) and policy["autonomy"].get("network_isolated") is True)
                inspect_git_cmd(toks, violations, network_isolated=net_iso)
                check_arch_git_mutation(toks, cur, eff_spikes, _extract_git_parts(toks)[2], violations) if arch_spike_only else None
            else:
                (check_rg_safe if exe == "rg" else check_file_cmd_safe)(toks, violations)
        elif exe == "npm":
            check_npm_safe(toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, arch_spike_only=arch_spike_only)
        elif exe == "npx" or exe in _DEV_NPX_BINS or exe == "playwright":
            check_npx_dev_safe(toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, arch_spike_only=arch_spike_only, direct_bin=(exe != "npx"), has_in=(seg.piped_in or seg.has_in_redir))
        elif is_py_node:
            check_python_node_safe(exe, toks, seg.piped_in or seg.has_in_redir, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, arch_spike_only=arch_spike_only)
            validate_reporter_flags(exe, toks[1:], violations) if exe.startswith("node") else None
        elif exe in _V2_EXES:
            check_v2_runner_safe(exe, toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, runner_extra_roots=() if arch_spike_only else runner_extra_roots, only_extra_roots=arch_spike_only, allow_dev_build=True) if (not arch_spike_only or require_architect_spike_cwd(exe, cur_sorted, extra_roots, violations)) else None
        elif exe in _DEV_RUNNER_EXES:
            check_dev_runner_safe(exe, toks, violations, repo_root=repo_real, cur_cwds=cur_sorted, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, arch_spike_only=arch_spike_only)
        _inspect_owner_cmd(toks, repo_root, state_dir, eff_role or None, list(task_ws) or None, list(task_forb) or None, violations, cur_sorted, cap_override=cap, policy=policy, stage_id=stage_id, spike_work_dirs=eff_spikes, runner_extra_roots=runner_extra_roots, _depth=_depth)
        _inspect_rm_basics(toks, cur, repo_real, state_real, markers, violations, spike_work_dirs=eff_spikes, allow_staging=(cap is not None and cap.base_role_id in _STAGING_HANDOFF_ROLES)) if exe == "rm" else None
        check_segment_write_targets(seg, toks, cur, repo_real, state_real, eff_role, role_ws, task_ws, task_forb, violations, cap=cap, spike_work_dirs=eff_spikes, policy=policy)
    return advance_cwd_op(cur, alt, seg.op_after, is_cd)
def _check_parsed_state_dir_writes(segs: Sequence[ParsedSegment], seg_cwds: Sequence[List[Path]], repo_real: Path, state_dir: Path, state_real: Path, markers: Set[str], allow_dirs: Sequence[Path], *, cap: Optional[RoleCapability], violations: List[str]) -> None:
    allow_st, raw_ev, ev_dir = (cap is not None and cap.base_role_id in _STAGING_HANDOFF_ROLES), (Path(state_dir) / "staging_evidence"), (state_real / "staging_evidence")
    sroots, msg = (state_real, Path(os.path.realpath(str(safe_home_dir() / ".local" / "state" / "1gov")))), "FORBIDDEN_STATE_DIR_WRITE: direct agent mutation of external 1gov state_dir is blocked (LAW-13.2)"
    for seg, cwds in zip(segs, seg_cwds):
        if any(_tok_hits_forbidden_state(rw.text, cwds, state_dir, sroots, markers, allow_dirs, allow_st) for rw in seg.redirs):
            return violations.append(msg)
        if not (wlist := [w for w in seg.words if w.raw_assign_key is None]):
            continue
        toks, exe = [w.text for w in wlist], strip_exe_suffix(Path(wlist[0].text).name.lower())
        if exe in (MUTATE_VERBS | {"mkdir"}):
            st_ok = allow_st and exe not in ("mkdir", "rmdir", "chmod", "chown", "ln") and not (exe == "rm" and any("r" in f.lower() or f == "--recursive" for f in toks[1:] if f.startswith("-") and f != "--"))
            if any(_tok_hits_forbidden_state(a, cwds, state_dir, sroots, markers, allow_dirs, st_ok) for a in toks[1:]):
                return violations.append(msg)
        elif exe not in _STATE_RO_EXES and not is_authentic_1gov_invocation(toks, cwds, repo_real)[0]:
            b_dirs = (*allow_dirs, raw_ev, ev_dir) if (is_trusted_browser_exe(toks[0]) and not raw_ev.is_symlink() and not ev_dir.is_symlink()) else allow_dirs
            if any(_tok_hits_forbidden_state(a, cwds, state_dir, sroots, markers, b_dirs, allow_st) for a in toks[1:]):
                return violations.append(msg)
def check_destructive_command(cmd: str, repo_root: Path, state_dir: Path, *, role: Optional[str] = None, task_scope: Optional[List[str]] = None, task_forbidden: Optional[List[str]] = None, init_cwd: Optional[Path] = None, cap_override: Optional[RoleCapability] = None, policy: Optional[Dict[str, Any]] = None, standalone: bool = False, stage_id: str = "", pre_seal_active: Optional[bool] = None, spike_work_dir: Optional[Path] = None, spike_work_dirs: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), top_level_native: bool = False, _depth: int = 0) -> Dict[str, Any]:
    text = (cmd or "").strip(" \t")
    ret = lambda viols: {"gate_id": "v1-destructive-cmd-guard", "passed": not viols, "blocked": bool(viols), "cmd": text, "violations": viols}
    if _depth > 4 or not text:
        return ret(["SHELL_NESTING_LIMIT_FAIL_CLOSED: command nesting exceeded safe limit (LAW-03.2)"] if _depth > 4 else [])
    eff_r_roots, herr = (tuple(runner_extra_roots), None) if (runner_extra_roots or policy is None) else resolve_runner_extra_roots(policy, repo_root)
    if herr:
        return ret([f"{herr} (LAW-09.3)"])
    repo_real, state_real, eff_role, cap, ro_mode, role_ws, sp = Path(os.path.realpath(str(repo_root))), Path(os.path.realpath(str(state_dir))), (role or "").strip(), cap_override, False, (), "workspace_exec"
    if cap is None and eff_role:
        cap, rerr = load_cap_safe(eff_role, repo_root=repo_root, state_dir=state_dir, policy=policy)
        if rerr or cap is None:
            return ret([f"{rerr} (LAW-02.4)"])
    eff_spikes = _normalize_spike_dirs(spike_work_dir, spike_work_dirs) if (cap is not None and cap.base_role_id in ("architect", "orchestrator")) else ()
    arch_spike_only = bool(eff_spikes and cap is not None and (cap.base_role_id == "architect" or (cap.base_role_id == "orchestrator" and top_level_native)))
    if cap is not None:
        ro_mode, role_ws, sp = (False if arch_spike_only else cap.read_only), cap.write_scope, ("workspace_exec" if arch_spike_only else ("gov_cli_only" if (cap.base_role_id == "reviewer" and cap.shell_policy == "none" and standalone and not is_agent_session()) else cap.shell_policy))
    extra_roots, start_real = eff_spikes, repo_real
    if init_cwd is not None:
        ic, cerr = validate_repo_cwd(str(init_cwd), repo_real, require_exists=False)
        ic, cerr = (ep, None) if ((cerr or ic is None) and extra_roots and (ep := _validate_extra_cwd(str(init_cwd), extra_roots)) is not None) else (ic, cerr)
        if cerr or ic is None:
            return ret([f"READ_ONLY_CD_FORBIDDEN: {cerr} (LAW-02.4)" if ro_mode else f"{'FORBIDDEN_PROTECTED_CWD' if (cerr and 'PROTECTED' in cerr) else 'FORBIDDEN_OUTSIDE_REPO_CWD'}: working dir '{init_cwd}' ({cerr}) (LAW-03.2)"])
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
        safe_pipe, seg_cwds = (sp in ("gov_cli_only", "runtime_probe", "workspace_exec") and _is_safe_gov_cli_stdin_pipe(segs, [start_real], repo_real)), []
        for idx, seg in enumerate(segs):
            seg_cwds.append(sorted(cur))
            cur, alt = _eval_segment(seg, cur, alt, repo_root, repo_real, state_dir, state_real, markers, ro_mode=ro_mode, shell_policy=sp, cap=cap, eff_role=eff_role, role_ws=role_ws, task_ws=task_ws, task_forb=task_forb, policy=policy, stage_id=stage_id, pre_seal=eff_pre_seal, eff_spikes=eff_spikes, extra_roots=extra_roots, runner_extra_roots=eff_r_roots, violations=violations, top_level_native=top_level_native, arch_spike_only=arch_spike_only, safe_pipe_idx=(idx if safe_pipe else -1), _depth=_depth)
        allow_dirs = [*eff_spikes, *([repo_real] if is_verified_linked_worktree(repo_real) else [])]
        _check_parsed_state_dir_writes(segs, seg_cwds, repo_real, state_dir, state_real, markers, allow_dirs, cap=cap, violations=violations) if not ro_mode else None
    return ret(list(dict.fromkeys([*violations, *(f"{code}: catastrophic system command blocked (LAW-03.2)" for code, pat in _CATASTROPHIC_RES if pat.search(text))])))
