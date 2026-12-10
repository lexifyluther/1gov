"""1GOV Layer 5 RoleCapability Scope, Sound (cur, alt) CWD & Write Target Guard (PEP 420)."""
from __future__ import annotations

import glob, os, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.common import glob_escape, glob_match, paths_overlap, run_git
from onegov.guard_flags import _GIT_WRITE_SPECS, check_write_verb_flags, validate_positive_flags
from onegov.guard_lex import ParsedSegment, extract_python_1gov_args
from onegov.roles_data import RoleCapability, check_1gov_out_target, load_effective_capability
from onegov.targets import (
    expand_and_check_glob_target, is_glob_pattern, is_protected_governance_ancestor,
    is_protected_governance_rel, path_is_within, resolve_canonical_target, validate_repo_cwd,
)

_SED_SAFE_SIMPLE_RE = re.compile(r"^\s*(?:[0-9$,]+)?\s*[pdq]\s*$")
_SED_SAFE_SUB_RE = re.compile(r"^\s*(?:[0-9$,]+)?\s*s([^\\\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gipI0-9]*\s*$")
MUTATE_VERBS: Set[str] = {"rm", "mv", "cp", "chmod", "chown", "touch", "truncate", "unlink", "rmdir", "tee", "dd", "ln", "install"}
SHELL_WRITE_VERBS: Set[str] = MUTATE_VERBS | {"mkdir"}
_DIR_MUTATE_VERBS: Set[str] = {"rm", "mv", "rmdir", "chmod", "chown"}
_SENSITIVE_SCRIPT_FLAGS: Tuple[str, ...] = ("--out", "--doc", "--target", "--worktree-root", "--state-dir", "--cwd", "--repo", "--before-cmd", "--after-cmd", "--test-cmd", "--formal-cmd", "--counter-metric-cmd", "--owner-approved", "--confirm-unsigned-waivers")
_EXACT_SCRIPT_FLAGS = frozenset(_SENSITIVE_SCRIPT_FLAGS) | frozenset({"--worktree", "--timeout", "--target-ref", "--target-commit-sha", "--tested-acc", "--telemetry", "--task-id", "--task-scope", "--tier", "--role", "--role-scope", "--cmd", "--repo-root", "--stage-id", "--subject", "--author-session", "--workflow", "--strict-quality", "--role-file", "--acc-id", "--out-name", "--repo-snapshot-sha", "--pythonpath", "--overview", "--markdown", "--require-five-whys", "--formal-spec", "--persona", "--language", "--scope", "--explain-terms"})


def load_cap_safe(
    role: str, *, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[RoleCapability], Optional[str]]:
    try:
        return load_effective_capability(role, repo_root=repo_root, state_dir=state_dir, policy=policy), None
    except (ValueError, FileNotFoundError) as exc:
        return None, f"UNKNOWN_ROLE_FORBIDDEN: {exc}"


def _is_within_spike(raw_path: str, base_cwd: Path, spike_work_dir: Optional[Path]) -> bool:
    if spike_work_dir is None or not raw_path or "\x00" in raw_path or raw_path.startswith("~"):
        return False
    sw = Path(os.path.realpath(str(spike_work_dir)))
    if not is_glob_pattern(raw_path):
        j = Path(raw_path) if Path(raw_path).is_absolute() else (base_cwd / raw_path)
        return path_is_within(Path(os.path.realpath(str(j))), sw, strict_allow=True)[0] and path_is_within(Path(os.path.normpath(str(j))), sw, strict_allow=True, follow_symlinks=False)[0]
    parts = [p for p in raw_path.replace("\\", "/").split("/") if p and p != "."]
    if ".." in parts:
        return False
    g_i = next((i for i, p in enumerate(parts) if is_glob_pattern(p)), len(parts))
    pref = ("/" + "/".join(parts[:g_i])) if raw_path.startswith("/") else ("/".join(parts[:g_i]) or ".")
    j = Path(pref) if Path(pref).is_absolute() else (base_cwd / pref)
    lp, pp = Path(os.path.normpath(str(j))), Path(os.path.realpath(str(j)))
    if not (path_is_within(pp, sw, strict_allow=True)[0] and path_is_within(lp, sw, strict_allow=True, follow_symlinks=False)[0]):
        return False
    return not pp.is_dir() or all(idx < 500 and path_is_within(Path(os.path.realpath(h)), sw, strict_allow=True)[0] for idx, h in enumerate(glob.iglob(os.path.join(glob.escape(str(pp)), *parts[g_i:]), recursive=True)))

def _validate_extra_cwd(raw_cwd: str, extra_roots: Sequence[Path]) -> Optional[Path]:
    s = (raw_cwd or "").strip("\r\n")
    if not s or "\x00" in s or s.lstrip().startswith("~") or any(c in s for c in ("$", "`", "*", "?", "[", "{", "}")):
        return None
    lp, pp = Path(os.path.normpath(s)), Path(os.path.realpath(s))
    if not pp.is_dir() or not os.access(str(pp), os.X_OK):
        return None
    for er in extra_roots:
        er_r = Path(os.path.realpath(str(er)))
        if path_is_within(pp, er_r, strict_allow=True)[0] and path_is_within(lp, er_r, strict_allow=True, follow_symlinks=False)[0]:
            return pp
    return None


def step_cwd_state(
    toks: List[str], cur: Set[Path], alt: Set[Path], repo_real: Path, violations: List[str], *,
    piped_in: bool, op_after: str, ro_mode: bool, extra_roots: Sequence[Path] = (),
) -> Tuple[Set[Path], Set[Path], bool]:
    """Sound logical+physical (cur, alt) CWD transfer rejecting pipeline/protected/missing/escape cd."""
    if not toks or Path(toks[0]).name.lower() != "cd":
        return cur, alt, False
    if piped_in or op_after == "|":
        violations.append("FORBIDDEN_PIPELINE_CD: 'cd' inside a pipeline is blocked (LAW-03.2)")
        return cur, alt, True
    args, idx, use_phys = toks[1:], 0, False
    while idx < len(args) and args[idx].startswith("-") and args[idx] != "-":
        if args[idx] == "--":
            idx += 1
            break
        if args[idx] in ("-P", "-L"):
            use_phys = args[idx] == "-P"
            idx += 1
        else:
            pfx = "READ_ONLY_CD_FORBIDDEN" if ro_mode else "FORBIDDEN_CD_TARGET"
            violations.append(f"{pfx}: unknown cd flag '{args[idx]}' is blocked (LAW-03.2)")
            return cur, alt, True
    tgt = args[idx] if (idx == len(args) - 1 and args[idx] != "-") else ""
    if not tgt:
        pfx = "READ_ONLY_CD_FORBIDDEN" if ro_mode else "FORBIDDEN_CD_TARGET"
        violations.append(f"{pfx}: bare/multi-arg/dash 'cd' is blocked (LAW-03.2)")
        return cur, alt, True
    nxt_set: Set[Path] = set()
    for c in cur:
        joined = tgt if (tgt.startswith("~") or Path(tgt).is_absolute()) else str(c / tgt)
        phys, cerr = validate_repo_cwd(joined, repo_real, require_exists=True, require_searchable=True)
        if (cerr or phys is None) and extra_roots:
            phys = _validate_extra_cwd(joined, extra_roots)
            cerr = None if phys is not None else cerr
        if cerr or phys is None:
            violations.append(f"READ_ONLY_CD_FORBIDDEN: {cerr}" if ro_mode else (cerr or "FORBIDDEN_CD_TARGET"))
            return cur, alt, True
        logp = Path(os.path.normpath(joined))
        nxt_set.add(phys)
        if not use_phys and logp != phys:
            nxt_set.add(logp)
    return (nxt_set, (alt | cur), True) if op_after == "&&" else ((cur | nxt_set), alt, True)


def advance_cwd_op(cur: Set[Path], alt: Set[Path], op_after: str, was_cd: bool) -> Tuple[Set[Path], Set[Path]]:
    if op_after == "&&" and not was_cd:
        return cur, (alt | cur)
    if op_after in (";", "\n", ""):
        return (cur | alt), set()
    return ((cur | alt), alt) if op_after == "||" else (cur, alt)

def _extract_git_parts(toks: List[str]) -> Tuple[str, List[str], List[str]]:
    i, n, c_dirs = 1, len(toks), []
    val_g = ("-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path")
    while i < n and toks[i].startswith("-"):
        t = toks[i]
        if t == "-C" and i + 1 < n:
            c_dirs.append(toks[i + 1])
            i += 2
        elif t.startswith("-C") and len(t) > 2:
            c_dirs.append(t[2:])
            i += 1
        else:
            i += 2 if (t in val_g and i + 1 < n) else 1
    return (toks[i].lower(), toks[i + 1 :], c_dirs) if i < n else ("", [], c_dirs)

def _git_checkout_targets(sargs: List[str], base: Path, repo_real: Path) -> List[str]:
    def _is_path_cand(p: str) -> bool:
        if not p or p.startswith(":"):
            return False
        if is_glob_pattern(p) or p in (".", "..") or p.startswith(("./", "../", "/")):
            return True
        tgt, _ = resolve_canonical_target(p, base, repo_real)
        if (tgt is not None and (tgt.is_protected or tgt.is_protected_ancestor)) or (base / p).exists() or ("/" in p and (base / p).parent.is_dir()):
            return True
        return (repo_real / ".git").exists() and run_git(base, ["ls-files", "--error-unmatch", "--", p]).returncode == 0
    if "--" in sargs:
        dd = sargs.index("--")
        pre_pos, tgts = validate_positive_flags("git checkout", sargs[:dd], _GIT_WRITE_SPECS["checkout"], [], "IGNORED"), [a for a in sargs[dd + 1 :] if a and not a.startswith(":")]
    else:
        pre_pos, tgts = validate_positive_flags("git checkout", sargs, _GIT_WRITE_SPECS["checkout"], [], "IGNORED"), []
    if len(pre_pos) >= 2:
        tgts.extend(([pre_pos[0]] if _is_path_cand(pre_pos[0]) else []) + [a for a in pre_pos[1:] if a and not a.startswith(":")])
    elif len(pre_pos) == 1 and not tgts and _is_path_cand(pre_pos[0]):
        tgts.append(pre_pos[0])
    return tgts

def _expand_copy_move_dir_targets(exe: str, pos: List[str], cur_cwd: Path, repo_real: Path, *, is_rec_cp: bool = False) -> List[str]:
    tgts = list(pos) if exe == "mv" else ([pos[-1]] if len(pos) >= 2 else list(pos))
    if len(pos) >= 2:
        dst = pos[-1]
        dst_p = Path(dst) if Path(dst).is_absolute() else (cur_cwd / dst)
        if dst.endswith("/") or dst_p.is_dir():
            base_d = dst.rstrip("/")
            expanded = [(f"{base_d}/*" if is_glob_pattern(src) else f"{base_d}/{Path(src).name}") for src in pos[:-1] if is_glob_pattern(src) or Path(src).name]
            if exe == "cp" and not is_rec_cp and expanded and dst_p.is_dir() and not dst_p.is_symlink():
                dt, derr = resolve_canonical_target(dst, cur_cwd, repo_real)
                if derr is None and dt is not None and dt.in_repo and not dt.in_state_dir and not dt.is_protected and not dt.is_protected_ancestor:
                    return list(dict.fromkeys(expanded))
            tgts.extend(expanded)
    return list(dict.fromkeys(tgts))

def check_sed_safe(toks: List[str], violations: List[str]) -> None:
    exprs, pos, i = [], [], 1
    while i < len(toks):
        a = toks[i]
        if a == "--":
            pos.extend(toks[i + 1 :])
            break
        if a.startswith("--"):
            if a in ("--quiet", "--silent", "--regexp-extended"):
                i += 1
            elif a == "--expression" and i + 1 < len(toks):
                exprs.append(toks[i + 1])
                i += 2
            elif a.startswith("--expression="):
                exprs.append(a.split("=", 1)[1])
                i += 1
            else:
                violations.append(f"FORBIDDEN_SED_WRITE_OR_EXEC: sed flag '{a}' is blocked (LAW-13.1)")
                return
        elif a.startswith("-") and len(a) > 1:
            j, ok = 1, True
            while j < len(a):
                if a[j] in "nEr":
                    j += 1
                elif a[j] == "e":
                    if j + 1 < len(a):
                        exprs.append(a[j + 1 :])
                    elif i + 1 < len(toks):
                        i += 1
                        exprs.append(toks[i])
                    else:
                        ok = False
                    break
                else:
                    ok = False
                    break
            if not ok:
                violations.append(f"FORBIDDEN_SED_WRITE_OR_EXEC: sed flag '{a}' is blocked (LAW-13.1)")
                return
            i += 1
        else:
            pos.append(a)
            i += 1
    exprs = exprs or ([pos[0]] if pos else [])
    if not exprs:
        violations.append("FORBIDDEN_SED_WRITE_OR_EXEC: sed invoked without safe expression (LAW-13.1)")
        return
    for sc in exprs:
        if any(c in sc for c in ("\n", "{", "}")) or any(p and not (_SED_SAFE_SIMPLE_RE.match(p) or _SED_SAFE_SUB_RE.match(p)) for p in (x.strip() for x in sc.split(";"))):
            violations.append("FORBIDDEN_SED_WRITE_OR_EXEC: sed expression outside read-only allowlist (LAW-13.1)")
            return


def cmd_mutation_targets(
    toks: List[str], cur_cwd: Path, repo_real: Path, violations: List[str], *,
    state_real: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None, onegov_sub: Sequence[str] = (),
) -> List[Tuple[str, Path, bool]]:
    """Return list of (raw_target, base_cwd, is_dir_or_rec_mutate) for write verbs, 1gov & git."""
    if not toks:
        return []
    exe = Path(toks[0]).name.lower()
    if exe in SHELL_WRITE_VERBS:
        pos = check_write_verb_flags(exe, toks, violations)
        pre_dd = toks[1 : toks.index("--", 1)] if "--" in toks[1:] else toks[1:]
        is_rec_cp = exe == "cp" and any(a in ("--recursive", "--archive") or (a.startswith("-") and not a.startswith("--") and any(c in a[1:] for c in "rRa")) for a in pre_dd)
        tgts = _expand_copy_move_dir_targets(exe, pos, cur_cwd, repo_real, is_rec_cp=is_rec_cp) if exe in ("cp", "mv") else pos
        return [(t, cur_cwd, exe in _DIR_MUTATE_VERBS or is_rec_cp) for t in tgts]
    if exe == "sed":
        check_sed_safe(toks, violations)
        return []
    if (gargs := extract_python_1gov_args(toks, include_scripts=True)) is not None:
        outs: List[Tuple[str, Path, bool]] = []
        for idx, a in enumerate(gargs):
            fl = a.split("=", 1)[0]
            if fl.startswith("--") and len(fl) >= 3 and fl not in _EXACT_SCRIPT_FLAGS and any(s.startswith(fl) for s in _SENSITIVE_SCRIPT_FLAGS):
                violations.append(f"FORBIDDEN_ABBREVIATED_SCRIPT_FLAG: abbreviated flag '{fl}' blocked (LAW-13.1)")
            if fl in ("--out", "--doc", "--target", "--worktree-root"):
                val = a.split("=", 1)[1] if "=" in a else (gargs[idx + 1] if idx + 1 < len(gargs) else "")
                if not val:
                    continue
                if onegov_sub and state_real is not None:
                    if is_glob_pattern(val) or val.startswith("~") or any(c in val for c in ("$", "`", "{", "}")):
                        violations.append(f"FORBIDDEN_DYNAMIC_WRITE_TARGET: '{val}' blocked on 1gov '{fl}'")
                    elif oerr := check_1gov_out_target(onegov_sub, Path(val) if Path(val).is_absolute() else (cur_cwd / val), repo_real, state_real, policy, is_doc_flag=(fl == "--doc")):
                        violations.append(oerr)
                else:
                    outs.append((val, cur_cwd, False))
        return outs
    if exe == "git":
        sub, sargs, c_dirs = _extract_git_parts(toks)
        base = cur_cwd
        for cd in c_dirs:
            nxt, cerr = validate_repo_cwd(cd if (cd.startswith("~") or Path(cd).is_absolute()) else str(base / cd), repo_real, require_exists=False)
            if cerr or nxt is None:
                violations.append(f"OUT_OF_REPO_GIT_C_FORBIDDEN: git -C '{cd}' ({cerr}) (LAW-03.2)")
            else:
                base = nxt
        if sub in ("mv", "rm", "restore"):
            pos = validate_positive_flags(f"git {sub}", sargs, _GIT_WRITE_SPECS[sub], [], "IGNORED")
            return [(a, base, sub in ("mv", "rm")) for a in pos if a and not a.startswith(":")]
        if sub == "checkout":
            return [(a, base, False) for a in _git_checkout_targets(sargs, base, repo_real)]
    return []


def _check_resolved_rel(rel: str, phys: Path, eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], violations: List[str], *, dir_mut: bool = False) -> None:
    if is_protected_governance_rel(rel) or is_protected_governance_ancestor(rel):
        return violations.append(f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: '{rel or '.'}' cannot be mutated (LAW-13.1)")
    rlow = rel.lower()
    if any(b == ".env" or b.startswith(".env.") or b.endswith((".pem", ".key")) or b.startswith("id_rsa") for b in (Path(rlow).name, phys.name.lower())) or "secrets" in rlow.split("/"):
        return violations.append(f"FORBIDDEN_SECRET_WRITE: mutating secret path '{rel}' is blocked (LAW-03.1)")
    if any(glob_match(rel, pat, dir_prefix=True) or glob_match(rlow, pat.lower(), dir_prefix=True) for pat in task_forb):
        return violations.append(f"FORBIDDEN_TASK_SCOPE_WRITE: '{rel}' matches task forbidden rule (LAW-13.1)")
    if (dir_mut or phys.is_dir()) and any(paths_overlap(f"{glob_escape(rlow)}/**", pat.lower()) for pat in task_forb):
        return violations.append(f"FORBIDDEN_TASK_SCOPE_WRITE: directory '{rel}' contains task forbidden target")
    if role_ws and not any(glob_match(rel, pat) for pat in role_ws):
        violations.append(f"OUT_OF_ROLE_WRITE_SCOPE: '{rel}' outside role '{eff_role}' write_scope (LAW-02.4/LAW-13.1)")
    if task_ws and not any(glob_match(rel, pat) for pat in task_ws):
        violations.append(f"OUT_OF_TASK_WRITE_SCOPE: '{rel}' outside task write_scope (LAW-13.1)")


def check_segment_write_targets(
    seg: ParsedSegment, toks: List[str], cur: Set[Path], repo_real: Path, state_real: Optional[Path],
    eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], violations: List[str], *,
    cap: Optional[RoleCapability] = None, spike_work_dir: Optional[Path] = None,
    policy: Optional[Dict[str, Any]] = None, onegov_sub: Sequence[str] = (),
) -> None:
    """Validate all redirection and write-verb targets in a single CWD pass."""
    r_tgts: List[str] = []
    for rw in seg.redirs:
        if rw.has_exp or rw.has_brace:
            violations.append(f"FORBIDDEN_DYNAMIC_WRITE_TARGET: '{rw.text}' contains shell expansion/brace (LAW-13.1)")
        elif rw.has_glob:
            violations.append(f"FORBIDDEN_GLOB_IN_TARGET: globbed redirection target '{rw.text}' blocked")
        else:
            r_tgts.append(rw.text)
    is_rec_rm = bool(toks) and Path(toks[0]).name.lower() == "rm" and any("r" in f.lower() or f == "--recursive" for f in toks[1:] if f.startswith("-") and f != "--")
    eff_forb = list(dict.fromkeys([*task_forb, *(cap.extra_forbidden if cap is not None else ())]))
    arch_spike = spike_work_dir if (cap is not None and cap.base_role_id == "architect" and spike_work_dir is not None) else None
    pairs: List[Tuple[str, Path, bool]] = [(t, cwd, False) for cwd in cur for t in r_tgts]
    if toks:
        for cwd in cur:
            pairs.extend(cmd_mutation_targets(toks, cwd, repo_real, violations, state_real=state_real, policy=policy, onegov_sub=onegov_sub))
    for tgt_raw, base_cwd, dir_mut in pairs:
        if not tgt_raw or tgt_raw == "/dev/null":
            continue
        if any(c in tgt_raw for c in ("$", "`", "{", "}")):
            violations.append(f"FORBIDDEN_DYNAMIC_WRITE_TARGET: '{tgt_raw}' contains shell expansion/brace (LAW-13.1)")
            continue
        if arch_spike is not None and _is_within_spike(tgt_raw, base_cwd, arch_spike):
            continue
        if is_glob_pattern(tgt_raw):
            violations.extend(expand_and_check_glob_target(tgt_raw, base_cwd, repo_real, state_real, role_ws=role_ws, task_ws=task_ws, task_forb=eff_forb, eff_role=eff_role, forbid_out_of_repo=is_rec_rm))
            continue
        ct, cerr = resolve_canonical_target(tgt_raw, base_cwd, repo_real, state_real)
        if cerr or ct is None:
            if eff_role or is_rec_rm:
                violations.append(cerr or f"OUT_OF_REPO_WRITE_FORBIDDEN: '{tgt_raw}' escapes repo root")
            continue
        if ct.in_state_dir:
            violations.append("FORBIDDEN_STATE_DIR_WRITE: direct agent mutation of external 1gov state_dir is blocked (LAW-13.2)")
            continue
        if not ct.in_repo or ct.rel_path is None:
            if eff_role or is_rec_rm:
                violations.append(f"OUT_OF_REPO_WRITE_FORBIDDEN: '{tgt_raw}' escapes repo root (LAW-13.1)")
            continue
        _check_resolved_rel(ct.rel_path, ct.physical_path, eff_role, role_ws, task_ws, eff_forb, violations, dir_mut=dir_mut)


def check_write_target_path(
    file_path: str, role: str, repo_root: Path, state_dir: Path, task_scope: List[str], *,
    task_forbidden: Sequence[str] = (), base_cwd: Optional[Path] = None, force_uri: bool = False,
    cap_override: Optional[RoleCapability] = None, policy: Optional[Dict[str, Any]] = None,
    spike_work_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    eff_role = (role or "").strip() or "scout"
    cap, rerr = (cap_override, None) if cap_override is not None else load_cap_safe(eff_role, repo_root=repo_root, state_dir=state_dir, policy=policy)
    if rerr or cap is None:
        return {"passed": False, "error": rerr}
    if cap.read_only:
        return {"passed": False, "error": f"READ_ONLY_ROLE_FORBIDDEN: role '{eff_role}' cannot write files"}
    if not file_path or not file_path.strip():
        return {"passed": False, "error": "MISSING_WRITE_TARGET_FAIL_CLOSED: write tool invoked without target path"}
    repo_real = Path(os.path.realpath(str(repo_root)))
    base_real = Path(os.path.realpath(str(base_cwd))) if base_cwd is not None else repo_real
    if cap.base_role_id == "architect" and spike_work_dir is not None and not force_uri and _is_within_spike(file_path, base_real, spike_work_dir):
        return {"passed": True, "rel_path": file_path, "spike_work_dir": str(spike_work_dir)}
    ct, cerr = resolve_canonical_target(file_path, base_real, repo_real, state_dir, force_uri=force_uri)
    if cerr or ct is None:
        return {"passed": False, "error": cerr or f"OUT_OF_REPO_WRITE_FORBIDDEN: '{file_path}'"}
    if ct.in_state_dir:
        return {"passed": False, "error": "FORBIDDEN_STATE_DIR_WRITE: writing external 1gov state_dir is forbidden"}
    if not ct.in_repo or ct.rel_path is None:
        return {"passed": False, "error": f"OUT_OF_REPO_WRITE_FORBIDDEN: '{file_path}' escapes repo root"}
    if ct.is_protected or ct.is_protected_ancestor:
        return {"passed": False, "error": f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: '{ct.rel_path or '.'}' cannot be mutated (LAW-13.1)"}
    eff_forb, violations = list(dict.fromkeys([*task_forbidden, *cap.extra_forbidden])), []
    if ct.has_brace:
        violations.append(f"FORBIDDEN_BRACE_EXPANSION_WRITE: brace expansion '{ct.rel_path}' blocked")
    elif ct.has_glob:
        violations.extend(expand_and_check_glob_target(ct.raw, base_real, repo_real, state_dir, role_ws=cap.write_scope, task_ws=task_scope, task_forb=eff_forb, eff_role=eff_role))
    else:
        _check_resolved_rel(ct.rel_path, ct.physical_path, eff_role, cap.write_scope, task_scope, eff_forb, violations)
    return {"passed": not violations, **({"error": "; ".join(violations), "violations": violations} if violations else {"rel_path": ct.rel_path})}


def guard_tool_invocation(*a: Any, **kw: Any) -> Tuple[int, Dict[str, Any]]:
    from onegov.guard_tool import guard_tool_invocation as _gti
    return _gti(*a, **kw)
