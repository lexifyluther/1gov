from __future__ import annotations

import glob, os, re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.common import glob_escape, glob_is_subset, glob_match, paths_overlap, run_git
from onegov.guard_flags import _GIT_WRITE_SPECS, _WRITE_VERB_SPECS, check_write_verb_flags, validate_positive_flags
from onegov.guard_lex import ParsedSegment, extract_python_1gov_args
from onegov.guard_shell_tools import _NPX_SPECS, _RUFF_CHECK_DEV
from onegov.platform_compat import strip_exe_suffix
from onegov.roles_data import RoleCapability, check_1gov_out_target, load_effective_capability
from onegov.targets import expand_and_check_glob_target, has_git_dir_part, is_glob_pattern, is_protected_governance_ancestor, is_protected_governance_rel, is_verified_linked_worktree, path_is_within, resolve_canonical_target, validate_repo_cwd

_SED_SAFE_SIMPLE_RE, _SED_SAFE_SUB_RE = re.compile(r"^\s*(?:[0-9$,]+)?\s*[pdq]\s*$"), re.compile(r"^\s*(?:[0-9$,]+)?\s*s([^\\\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gipI0-9]*\s*$")
MUTATE_VERBS: Set[str] = {"rm", "mv", "cp", "chmod", "chown", "touch", "truncate", "unlink", "rmdir", "tee", "dd", "ln", "install"}
SHELL_WRITE_VERBS, _DIR_MUTATE_VERBS = MUTATE_VERBS | {"mkdir"}, {"rm", "mv", "rmdir", "chmod", "chown"}
_STAGING_HANDOFF_ROLES, _STAGING_HANDOFF_NAME_RE = frozenset({"orchestrator", "architect", "builder"}), re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.json\Z")
_DEV_MUT_TOOLS, _PY_EXE_RE = frozenset({"prettier", "biome", "eslint", "tsc", "playwright", "expo", "ruff"}), re.compile(r"\Apython\d*(?:\.\d+)*\Z")
_SENSITIVE_SCRIPT_FLAGS: Tuple[str, ...] = ("--out", "--doc", "--target", "--worktree-root", "--state-dir", "--cwd", "--repo", "--before-cmd", "--after-cmd", "--test-cmd", "--formal-cmd", "--counter-metric-cmd", "--owner-approved", "--confirm-unsigned-waivers")
_EXACT_SCRIPT_FLAGS = frozenset(_SENSITIVE_SCRIPT_FLAGS) | frozenset({"--worktree", "--timeout", "--target-ref", "--target-commit-sha", "--tested-acc", "--telemetry", "--task-id", "--task-scope", "--tier", "--role", "--role-scope", "--cmd", "--repo-root", "--stage-id", "--subject", "--author-session", "--workflow", "--strict-quality", "--role-file", "--acc-id", "--out-name", "--repo-snapshot-sha", "--pythonpath", "--overview", "--markdown", "--require-five-whys", "--formal-spec", "--persona", "--language", "--scope", "--explain-terms"})

def load_cap_safe(role: str, *, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None) -> Tuple[Optional[RoleCapability], Optional[str]]:
    try:
        return load_effective_capability(role, repo_root=repo_root, state_dir=state_dir, policy=policy), None
    except FileNotFoundError as exc:
        return None, f"MISSING_ROLES_SOURCE: {exc}"
    except ValueError as exc:
        return None, f"UNKNOWN_ROLE_FORBIDDEN: {exc}"

def _normalize_spike_dirs(spike_work_dir: Optional[Path] = None, spike_work_dirs: Sequence[Path] = ()) -> Tuple[Path, ...]:
    return tuple(Path(k) for k in dict.fromkeys(os.path.realpath(str(p)) for p in ([spike_work_dir, *spike_work_dirs]) if p is not None))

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
    return path_is_within(pp, sw, strict_allow=True)[0] and path_is_within(lp, sw, strict_allow=True, follow_symlinks=False)[0] and (not pp.is_dir() or all(idx < 500 and path_is_within(Path(os.path.realpath(h)), sw, strict_allow=True)[0] for idx, h in enumerate(glob.iglob(os.path.join(glob.escape(str(pp)), *parts[g_i:]), recursive=True))))

def _is_within_any_spike(raw_path: str, base_cwd: Path, spike_dirs: Sequence[Path]) -> Optional[Path]:
    return next((sw for sw in spike_dirs if _is_within_spike(raw_path, base_cwd, sw)), None)

def _is_valid_staging_handoff_target(raw_path: str, base_cwd: Path, state_dir: Optional[Path]) -> Optional[Path]:
    if state_dir is None or not raw_path or "\x00" in raw_path or raw_path.startswith("~") or is_glob_pattern(raw_path) or "{" in raw_path or "}" in raw_path:
        return None
    joined, raw_st, real_st = (Path(raw_path) if Path(raw_path).is_absolute() else (base_cwd / raw_path)), (Path(state_dir) / "staging_handoffs"), (Path(os.path.realpath(str(state_dir))) / "staging_handoffs")
    if ".." in joined.parts or joined.is_symlink() or raw_st.is_symlink() or real_st.is_symlink() or (real_st.exists() and not real_st.is_dir()):
        return None
    lp, pp = Path(os.path.normpath(str(joined))), Path(os.path.realpath(str(joined)))
    in_p, rel_p = path_is_within(pp, real_st, strict_allow=True)
    if lp.is_symlink() or pp.is_symlink() or (pp.exists() and pp.is_dir()) or not in_p or not rel_p or "/" in rel_p or not _STAGING_HANDOFF_NAME_RE.match(rel_p) or pp.parent != real_st:
        return None
    return pp if any(in_l and rel_l == rel_p for in_l, rel_l in (path_is_within(lp, real_st, strict_allow=True, follow_symlinks=False), path_is_within(lp, raw_st, strict_allow=True, follow_symlinks=False))) else None

def _validate_extra_cwd(raw_cwd: str, extra_roots: Sequence[Path]) -> Optional[Path]:
    s = (raw_cwd or "").strip("\r\n")
    if not s or "\x00" in s or s.lstrip().startswith("~") or any(c in s for c in ("$", "`", "*", "?", "[", "{", "}")):
        return None
    lp, pp = Path(os.path.normpath(s)), Path(os.path.realpath(s))
    return pp if (pp.is_dir() and os.access(str(pp), os.X_OK) and any(path_is_within(pp, er_r, strict_allow=True)[0] and path_is_within(lp, er_r, strict_allow=True, follow_symlinks=False)[0] for er_r in (Path(os.path.realpath(str(er))) for er in extra_roots))) else None

def step_cwd_state(toks: List[str], cur: Set[Path], alt: Set[Path], repo_real: Path, violations: List[str], *, piped_in: bool, op_after: str, ro_mode: bool, extra_roots: Sequence[Path] = ()) -> Tuple[Set[Path], Set[Path], bool]:
    if not toks or Path(toks[0]).name.lower() != "cd":
        return cur, alt, False
    if piped_in or op_after == "|":
        violations.append("FORBIDDEN_PIPELINE_CD: 'cd' inside a pipeline is blocked (LAW-03.2)")
        return cur, alt, True
    args, idx, use_phys, pfx = toks[1:], 0, False, ("READ_ONLY_CD_FORBIDDEN" if ro_mode else "FORBIDDEN_CD_TARGET")
    while idx < len(args) and args[idx].startswith("-") and args[idx] != "-":
        if args[idx] == "--":
            idx += 1
            break
        if args[idx] not in ("-P", "-L"):
            return (violations.append(f"{pfx}: unknown cd flag '{args[idx]}' is blocked (LAW-03.2)") or cur), alt, True
        use_phys, idx = (args[idx] == "-P"), idx + 1
    if not (tgt := args[idx] if (idx == len(args) - 1 and args[idx] != "-") else ""):
        return (violations.append(f"{pfx}: bare/multi-arg/dash 'cd' is blocked (LAW-03.2)") or cur), alt, True
    nxt_set: Set[Path] = set()
    for c in cur:
        joined = tgt if (tgt.startswith("~") or Path(tgt).is_absolute()) else str(c / tgt)
        phys, cerr = validate_repo_cwd(joined, repo_real, require_exists=True, require_searchable=True)
        if (cerr or phys is None) and extra_roots and (ep := _validate_extra_cwd(joined, extra_roots)) is not None:
            phys, cerr = ep, None
        if cerr or phys is None:
            return (violations.append(f"READ_ONLY_CD_FORBIDDEN: {cerr}" if ro_mode else (cerr or "FORBIDDEN_CD_TARGET")) or cur), alt, True
        logp = Path(os.path.normpath(joined))
        nxt_set.update({phys, logp} if (not use_phys and logp != phys) else {phys})
    return (nxt_set, (alt | cur), True) if op_after == "&&" else ((cur | nxt_set), alt, True)

def advance_cwd_op(cur: Set[Path], alt: Set[Path], op_after: str, was_cd: bool) -> Tuple[Set[Path], Set[Path]]:
    return (cur, (alt | cur)) if (op_after == "&&" and not was_cd) else (((cur | alt), set()) if op_after in (";", "\n", "") else (((cur | alt), alt) if op_after == "||" else (cur, alt)))

def _extract_git_parts(toks: List[str]) -> Tuple[str, List[str], List[str]]:
    i, n, c_dirs, val_g = 1, len(toks), [], ("-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path")
    while i < n and toks[i].startswith("-"):
        t = toks[i]
        if (t == "-C" and i + 1 < n) or (t.startswith("-C") and len(t) > 2):
            c_dirs.append(toks[i + 1] if t == "-C" else t[2:])
            i += 2 if t == "-C" else 1
        else:
            i += 2 if (t in val_g and i + 1 < n) else 1
    return (toks[i].lower(), toks[i + 1 :], c_dirs) if i < n else ("", [], c_dirs)

def _git_checkout_targets(sargs: List[str], base: Path, repo_real: Path) -> List[str]:
    def _is_path_cand(p: str) -> bool:
        if not p or p.startswith(":"):
            return False
        if is_glob_pattern(p) or p in (".", "..") or p.startswith(("./", "../", "/")):
            return True
        tgt = resolve_canonical_target(p, base, repo_real)[0]
        return bool((tgt is not None and (tgt.is_protected or tgt.is_protected_ancestor)) or (base / p).exists() or ("/" in p and (base / p).parent.is_dir()) or ((repo_real / ".git").exists() and run_git(base, ["ls-files", "--error-unmatch", "--", p]).returncode == 0))
    dd = sargs.index("--") if "--" in sargs else len(sargs)
    pre_pos = validate_positive_flags("git checkout", sargs[:dd], _GIT_WRITE_SPECS["checkout"], [], "IGNORED")
    tgts = [a for a in sargs[dd + 1 :] if a and not a.startswith(":")]
    if len(pre_pos) >= 2:
        tgts.extend(([pre_pos[0]] if _is_path_cand(pre_pos[0]) else []) + [a for a in pre_pos[1:] if a and not a.startswith(":")])
    elif len(pre_pos) == 1 and not tgts and _is_path_cand(pre_pos[0]):
        tgts.append(pre_pos[0])
    return tgts

def _expand_copy_move_dir_targets(exe: str, pos: List[str], cur_cwd: Path, repo_real: Path, *, is_rec_cp: bool = False) -> List[str]:
    tgts = list(pos) if exe == "mv" else ([pos[-1]] if len(pos) >= 2 else list(pos))
    if len(pos) >= 2:
        dst, dst_p = pos[-1], (Path(pos[-1]) if Path(pos[-1]).is_absolute() else (cur_cwd / pos[-1]))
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
            elif (a == "--expression" and i + 1 < len(toks)) or a.startswith("--expression="):
                exprs.append(a.split("=", 1)[1] if "=" in a else toks[i + 1])
                i += 1 if "=" in a else 2
            else:
                return violations.append(f"FORBIDDEN_SED_WRITE_OR_EXEC: sed flag '{a}' is blocked (LAW-13.1)")
        elif a.startswith("-") and len(a) > 1:
            j, ok = 1, True
            while j < len(a):
                if a[j] in "nEr":
                    j += 1
                elif a[j] == "e" and (j + 1 < len(a) or i + 1 < len(toks)):
                    exprs.append(a[j + 1 :] if j + 1 < len(a) else toks[i + 1])
                    i += 0 if j + 1 < len(a) else 1
                    break
                else:
                    ok = False
                    break
            if not ok:
                return violations.append(f"FORBIDDEN_SED_WRITE_OR_EXEC: sed flag '{a}' is blocked (LAW-13.1)")
            i += 1
        else:
            pos.append(a)
            i += 1
    exprs = exprs or ([pos[0]] if pos else [])
    if not exprs or any(any(c in sc for c in ("\n", "{", "}")) or any(p and not (_SED_SAFE_SIMPLE_RE.match(p) or _SED_SAFE_SUB_RE.match(p)) for p in (x.strip() for x in sc.split(";"))) for sc in exprs):
        violations.append("FORBIDDEN_SED_WRITE_OR_EXEC: sed expression outside read-only allowlist (LAW-13.1)")

def _flag_vals(pre: Sequence[str], long_fls: FrozenSet[str], short_fls: str = "", *, ci: bool = False) -> List[str]:
    out, i, n = [], 0, len(pre)
    while i < n:
        a = pre[i]
        fl = a.split("=", 1)[0].lower() if ci else a.split("=", 1)[0]
        if fl in long_fls:
            out.append(a.split("=", 1)[1] if "=" in a else (pre[i + 1] if i + 1 < n else ""))
            i += 1 if "=" in a else 2
        elif short_fls and a.startswith("-") and not a.startswith("--") and (k := next((j for j, ch in enumerate(a[1:], 1) if ch in short_fls), None)) is not None:
            out.append(a[k + 1 :] if k + 1 < len(a) else (pre[i + 1] if i + 1 < n else ""))
            i += 1 if k + 1 < len(a) else 2
        else:
            i += 1
    return [v for v in out if v]

def _unwrap_dev_mut_tool(toks: Sequence[str]) -> Tuple[str, List[str]]:
    exe = strip_exe_suffix(Path(toks[0]).name.lower())
    if exe == "npx":
        i = next((k for k in range(1, len(toks)) if not toks[k].startswith("-")), len(toks))
        return (toks[i].lower(), list(toks[i + 1 :])) if i < len(toks) else ("", [])
    if exe in _DEV_MUT_TOOLS:
        return exe, list(toks[1:])
    if _PY_EXE_RE.match(exe):
        for i, a in enumerate(toks[1:], 1):
            if a == "--" or not a.startswith("-"):
                break
            if not a.startswith("--") and (m_j := next((j for j, ch in enumerate(a[1:], 1) if ch in "mcWX"), None)) is not None:
                mod = "" if a[m_j] != "m" else (a[m_j + 1 :] if m_j + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else ""))
                return ("ruff", list(toks[i + 1 :] if m_j + 1 < len(a) else toks[i + 2 :])) if mod == "ruff" else ("", [])
    return "", []

def extract_dev_tool_mutation_targets(toks: Sequence[str], cur_cwd: Path) -> List[Tuple[str, Path, bool]]:
    tool, targs = _unwrap_dev_mut_tool(toks) if toks else ("", [])
    if tool not in _DEV_MUT_TOOLS:
        return []
    pre, out = (targs[: targs.index("--")] if "--" in targs else targs), []
    if tool == "prettier" and any(a == "--write" or (a.startswith("-") and not a.startswith("--") and "w" in a[1:]) for a in pre):
        out.extend((p, cur_cwd, True) for p in validate_positive_flags("prettier", targs, _NPX_SPECS["prettier"][1], [], "IGNORED"))
    elif tool == "biome" and any(a in ("--write", "--apply", "--apply-unsafe") for a in pre):
        pos = validate_positive_flags("biome", targs, _NPX_SPECS["biome"][1], [], "IGNORED")
        out.extend((t, cur_cwd, True) for t in (pos[1:] if len(pos) > 1 else ["."]))
    elif tool == "eslint":
        out.extend([(v, cur_cwd, False) for v in _flag_vals(pre, frozenset({"--output-file"}), "o")] + [(v, cur_cwd, True) for v in _flag_vals(pre, frozenset({"--cache-location"}))])
        out.extend((t, cur_cwd, True) for t in (validate_positive_flags("eslint", targs, _NPX_SPECS["eslint"][1], [], "IGNORED") or ["."])) if any(a in ("--fix", "--fix-type") or a.startswith("--fix-type=") for a in pre) else None
    elif tool == "tsc":
        out.extend([(v, cur_cwd, False) for v in _flag_vals(pre, frozenset({"--tsbuildinfofile", "--outfile"}), ci=True)] + [(v, cur_cwd, True) for v in _flag_vals(pre, frozenset({"--outdir", "--declarationdir"}), ci=True)])
    elif tool == "playwright":
        out.extend((v, cur_cwd, True) for v in _flag_vals(pre, frozenset({"--output"})))
    elif tool == "expo":
        pos = validate_positive_flags("expo", targs, _NPX_SPECS["expo"][1], [], "IGNORED")
        out.extend([(v, cur_cwd, True) for v in _flag_vals(pre, frozenset({"--output-dir", "--output"}), "o")] + [(t, cur_cwd, True) for t in (pos[1:] if (pos and pos[0] in ("export", "prebuild")) else ())])
    elif tool == "ruff":
        pos = validate_positive_flags("ruff", targs, _RUFF_CHECK_DEV, [], "IGNORED")
        out.extend((v, cur_cwd, False) for v in _flag_vals(pre, frozenset({"--output-file"}), "o"))
        out.extend((t, cur_cwd, True) for t in (pos[1:] or ["."])) if (pos and ((pos[0] == "check" and any(a in ("--fix", "--fix-only") for a in pre)) or (pos[0] == "format" and "--check" not in pre))) else None
    return out

def cmd_mutation_targets(toks: List[str], cur_cwd: Path, repo_real: Path, violations: List[str], *, state_real: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None, onegov_sub: Sequence[str] = ()) -> List[Tuple[str, Path, bool]]:
    if not toks:
        return []
    exe = strip_exe_suffix(Path(toks[0]).name.lower())
    if exe in SHELL_WRITE_VERBS:
        pos, pre_dd = check_write_verb_flags(exe, toks, violations), (toks[1 : toks.index("--", 1)] if "--" in toks[1:] else toks[1:])
        is_rec_cp = exe == "cp" and any(a in ("--recursive", "--archive") or (a.startswith("-") and not a.startswith("--") and any(c in a[1:] for c in "rRa")) for a in pre_dd)
        return [(t, cur_cwd, exe in _DIR_MUTATE_VERBS or is_rec_cp) for t in (_expand_copy_move_dir_targets(exe, pos, cur_cwd, repo_real, is_rec_cp=is_rec_cp) if exe in ("cp", "mv") else pos)]
    if exe == "sed":
        return [] if check_sed_safe(toks, violations) is None else []
    if (gargs := extract_python_1gov_args(toks, include_scripts=True)) is not None:
        outs: List[Tuple[str, Path, bool]] = []
        for idx, a in enumerate(gargs):
            fl = a.split("=", 1)[0]
            violations.append(f"FORBIDDEN_ABBREVIATED_SCRIPT_FLAG: abbreviated flag '{fl}' blocked (LAW-13.1)") if (fl.startswith("--") and len(fl) >= 3 and fl not in _EXACT_SCRIPT_FLAGS and any(s.startswith(fl) for s in _SENSITIVE_SCRIPT_FLAGS)) else None
            if fl in ("--out", "--doc", "--target", "--worktree-root") and (val := a.split("=", 1)[1] if "=" in a else (gargs[idx + 1] if idx + 1 < len(gargs) else "")):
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
            violations.append(f"OUT_OF_REPO_GIT_C_FORBIDDEN: git -C '{cd}' ({cerr}) (LAW-03.2)") if (cerr or nxt is None) else None
            base = nxt if (not cerr and nxt is not None) else base
        if sub in ("mv", "rm", "restore"):
            return [(a, base, sub in ("mv", "rm")) for a in validate_positive_flags(f"git {sub}", sargs, _GIT_WRITE_SPECS[sub], [], "IGNORED") if a and not a.startswith(":")]
        return [(a, base, False) for a in _git_checkout_targets(sargs, base, repo_real)] if sub == "checkout" else []
    return extract_dev_tool_mutation_targets(toks, cur_cwd)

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
    dir_pat = f"{glob_escape(rel)}/**" if (dir_mut and rel) else ""
    violations.append(f"OUT_OF_ROLE_WRITE_SCOPE: '{rel}' outside role '{eff_role}' write_scope (LAW-02.4/LAW-13.1)") if (role_ws and not any(glob_match(rel, pat) or (dir_pat and glob_is_subset(dir_pat, pat)) for pat in role_ws)) else None
    violations.append(f"OUT_OF_TASK_WRITE_SCOPE: '{rel}' outside task write_scope (LAW-13.1)") if (task_ws and not any(glob_match(rel, pat) or (dir_pat and glob_is_subset(dir_pat, pat)) for pat in task_ws)) else None

def check_segment_write_targets(seg: ParsedSegment, toks: List[str], cur: Set[Path], repo_real: Path, state_real: Optional[Path], eff_role: str, role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str], violations: List[str], *, cap: Optional[RoleCapability] = None, spike_work_dir: Optional[Path] = None, spike_work_dirs: Sequence[Path] = (), policy: Optional[Dict[str, Any]] = None, onegov_sub: Sequence[str] = ()) -> None:
    r_tgts = [rw.text for rw in seg.redirs if not (rw.has_exp or rw.has_brace or rw.has_glob)]
    violations.extend((f"FORBIDDEN_DYNAMIC_WRITE_TARGET: '{rw.text}' contains shell expansion/brace (LAW-13.1)" if (rw.has_exp or rw.has_brace) else f"FORBIDDEN_GLOB_IN_TARGET: globbed redirection target '{rw.text}' blocked") for rw in seg.redirs if rw.has_exp or rw.has_brace or rw.has_glob)
    is_rec_rm = bool(toks) and strip_exe_suffix(Path(toks[0]).name.lower()) == "rm" and any("r" in f.lower() or f == "--recursive" for f in toks[1:] if f.startswith("-") and f != "--")
    eff_forb = list(dict.fromkeys([*task_forb, *(cap.extra_forbidden if cap is not None else ())]))
    eff_spikes = _normalize_spike_dirs(spike_work_dir, spike_work_dirs) if (cap is not None and cap.base_role_id in ("architect", "orchestrator")) else ()
    allow_staging = cap is not None and cap.base_role_id in _STAGING_HANDOFF_ROLES and (not toks or (strip_exe_suffix(Path(toks[0]).name.lower()) not in ("mkdir", "rmdir", "chmod", "chown", "ln") and not is_rec_rm))
    pairs: List[Tuple[str, Path, bool]] = [(t, cwd, False) for cwd in cur for t in r_tgts] + ([p for cwd in cur for p in cmd_mutation_targets(toks, cwd, repo_real, violations, state_real=state_real, policy=policy, onegov_sub=onegov_sub)] if toks else [])
    for tgt_raw, base_cwd, dir_mut in pairs:
        if not tgt_raw or tgt_raw == "/dev/null":
            continue
        if any(c in tgt_raw for c in ("$", "`", "{", "}")):
            violations.append(f"FORBIDDEN_DYNAMIC_WRITE_TARGET: '{tgt_raw}' contains shell expansion/brace (LAW-13.1)")
        elif (eff_spikes and _is_within_any_spike(tgt_raw, base_cwd, eff_spikes) is not None) or (allow_staging and _is_valid_staging_handoff_target(tgt_raw, base_cwd, state_real) is not None):
            continue
        elif cap is not None and cap.read_only:
            violations.append(f"READ_ONLY_ROLE_FORBIDDEN: role '{eff_role}' cannot write '{tgt_raw}' (LAW-02.4)")
        elif is_glob_pattern(tgt_raw):
            violations.extend(expand_and_check_glob_target(tgt_raw, base_cwd, repo_real, state_real, role_ws=role_ws, task_ws=task_ws, task_forb=eff_forb, eff_role=eff_role, forbid_out_of_repo=is_rec_rm))
        else:
            ct, cerr = resolve_canonical_target(tgt_raw, base_cwd, repo_real, state_real)
            if cerr or ct is None:
                violations.append(cerr or f"OUT_OF_REPO_WRITE_FORBIDDEN: '{tgt_raw}' escapes repo root") if (eff_role or is_rec_rm) else None
            elif ct.in_state_dir:
                violations.append("FORBIDDEN_STATE_DIR_WRITE: direct agent mutation of external 1gov state_dir is blocked (LAW-13.2)")
            elif not ct.in_repo or ct.rel_path is None:
                violations.append(f"OUT_OF_REPO_WRITE_FORBIDDEN: '{tgt_raw}' escapes repo root (LAW-13.1)") if (eff_role or is_rec_rm) else None
            else:
                _check_resolved_rel(ct.rel_path, ct.physical_path, eff_role, role_ws, task_ws, eff_forb, violations, dir_mut=dir_mut)

def check_write_target_path(file_path: str, role: str, repo_root: Path, state_dir: Path, task_scope: List[str], *, task_forbidden: Sequence[str] = (), base_cwd: Optional[Path] = None, force_uri: bool = False, cap_override: Optional[RoleCapability] = None, policy: Optional[Dict[str, Any]] = None, spike_work_dir: Optional[Path] = None, spike_work_dirs: Sequence[Path] = ()) -> Dict[str, Any]:
    eff_role = (role or "").strip() or "scout"
    cap, rerr = (cap_override, None) if cap_override is not None else load_cap_safe(eff_role, repo_root=repo_root, state_dir=state_dir, policy=policy)
    if rerr or cap is None or not file_path or not file_path.strip():
        return {"passed": False, "error": rerr or "MISSING_WRITE_TARGET_FAIL_CLOSED: write tool invoked without target path"}
    repo_real, base_real = Path(os.path.realpath(str(repo_root))), Path(os.path.realpath(str(base_cwd if base_cwd is not None else repo_root)))
    eff_spikes = _normalize_spike_dirs(spike_work_dir, spike_work_dirs) if cap.base_role_id in ("architect", "orchestrator") else ()
    if eff_spikes and not force_uri and (hit_sw := _is_within_any_spike(file_path, base_real, eff_spikes)) is not None:
        return {"passed": True, "rel_path": file_path, "spike_work_dir": str(hit_sw)}
    if cap.base_role_id in _STAGING_HANDOFF_ROLES and not force_uri and (st_p := _is_valid_staging_handoff_target(file_path, base_real, state_dir)) is not None:
        return {"passed": True, "rel_path": file_path, "staging_handoff": str(st_p)}
    if cap.read_only:
        return {"passed": False, "error": f"READ_ONLY_ROLE_FORBIDDEN: role '{eff_role}' cannot write files"}
    ct, cerr = resolve_canonical_target(file_path, base_real, repo_real, state_dir, force_uri=force_uri)
    if cerr or ct is None or ct.in_state_dir or not ct.in_repo or ct.rel_path is None:
        return {"passed": False, "error": cerr or ("FORBIDDEN_STATE_DIR_WRITE: writing external 1gov state_dir is forbidden" if (ct is not None and ct.in_state_dir) else f"OUT_OF_REPO_WRITE_FORBIDDEN: '{file_path}' escapes repo root")}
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

def _inspect_rm_basics(toks: List[str], cur: Set[Path], repo_real: Path, state_real: Path, markers: Set[str], violations: List[str], *, spike_work_dirs: Sequence[Path] = (), allow_staging: bool = False) -> None:
    is_rec, is_wt = any("r" in f.lower() or f == "--recursive" for f in toks[1:] if f.startswith("-") and f != "--"), is_verified_linked_worktree(repo_real)
    for tgt in validate_positive_flags("rm", toks[1:], _WRITE_VERB_SPECS["rm"], [], "IGNORED"):
        if (spike_work_dirs and ".." not in Path(tgt).parts and all(_is_within_any_spike(tgt, c, spike_work_dirs) is not None for c in cur)) or (allow_staging and not is_rec and all(_is_valid_staging_handoff_target(tgt, c, state_real) is not None for c in cur)):
            continue
        if tgt in ("/", "/*", "~", "~/", "$HOME", "${HOME}", "..", "../"):
            violations.append(f"FORBIDDEN_RM_TARGET: destructive rm target '{tgt}' (LAW-03.2)")
        elif ("$" in tgt or tgt.startswith("~")) and is_rec:
            violations.append(f"FORBIDDEN_RM_OUTSIDE_REPO: recursive rm '{tgt}' outside repo (LAW-03.2)")
        elif is_glob_pattern(tgt) or "$" in tgt or tgt.startswith("~"):
            violations.append("FORBIDDEN_STATE_DIR_WRITE: deleting external 1gov state_dir is blocked (LAW-13.2)") if any(m and m in tgt for m in markers) else None
        else:
            for cwd in cur:
                raw_p = Path(tgt) if Path(tgt).is_absolute() else (cwd / tgt)
                res, log_p = Path(os.path.realpath(str(raw_p))), Path(os.path.normpath(str(raw_p)))
                in_wt = is_wt and path_is_within(res, repo_real, strict_allow=True)[0] and not has_git_dir_part(res) and not has_git_dir_part(log_p)
                if not in_wt and (path_is_within(res, state_real)[0] or any(m and m in tgt for m in markers)):
                    violations.append("FORBIDDEN_STATE_DIR_WRITE: deleting external 1gov state_dir is blocked (LAW-13.2)")
                elif is_rec and not path_is_within(res, repo_real, strict_allow=True)[0]:
                    violations.append(f"FORBIDDEN_RM_OUTSIDE_REPO: recursive rm '{tgt}' escapes repo root")

def _tok_hits_forbidden_state(raw: str, cwds: Sequence[Path], state_dir: Path, sroots: Sequence[Path], markers: Set[str], adirs: Sequence[Path], st_ok: bool) -> bool:
    val = raw.split("=", 1)[1] if (raw.startswith("--") and "=" in raw) else raw
    if not val or val == "/dev/null" or (st_ok and all(_is_valid_staging_handoff_target(val, c, state_dir) is not None for c in cwds)):
        return False
    if any(ch in val for ch in ("$", "`", "{", "}")) or val.startswith("~"):
        return any(m and m in val for m in markers)
    for c in cwds:
        p = Path(val) if Path(val).is_absolute() else (c / val)
        lp, pp = Path(os.path.normpath(str(p))), Path(os.path.realpath(str(p)))
        if (any(path_is_within(pp, sr)[0] or path_is_within(lp, sr, follow_symlinks=False)[0] for sr in sroots) or any(m and m in val for m in markers)) and not (not has_git_dir_part(pp) and not has_git_dir_part(lp) and any(path_is_within(pp, Path(os.path.realpath(str(ad))), strict_allow=True)[0] and (path_is_within(lp, ad, strict_allow=True, follow_symlinks=False)[0] or path_is_within(lp, Path(os.path.realpath(str(ad))), strict_allow=True, follow_symlinks=False)[0]) for ad in adirs)):
            return True
    return False
