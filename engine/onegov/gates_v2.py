from __future__ import annotations

import os, re, shlex, shutil, subprocess, sys, time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.common import DEFAULT_FORBIDDEN_SCOPE, atomic_write_json, canonical_sha256, redact_secrets, resolve_effective_task_scope, run_git, utc_now_iso
from onegov.platform_compat import safe_home_dir, strip_exe_suffix
from onegov.receipt_auth import sign_record
from onegov.formal_engine import discover_builtin_proof_files, execute_formal_in_isolation, expand_formal_toolchains, resolve_formal_target_files, validate_v2_pythonpaths
from onegov.guard_cmd import check_destructive_command, exec_guarded_command
from onegov.guard_lex import lex_and_split_segments
from onegov.guard_runners import V2_RUNNER_SPECS, is_v2_test_invocation, load_anchored_policy_pep420, parse_runner_test_counts, resolve_runner_extra_roots
from onegov.roles_lease import resolve_session_role_lease
from onegov.roles_session import FORBIDDEN_SUBAGENT_ROLES, SessionKind, classify_session, extract_session_identity, normalize_role_id
from onegov.targets import has_git_dir_part, path_is_within

_V2_RAW_SCAN_MAX_CHARS = 2 * 1024 * 1024
_V2_DISPLAY_MAX_CHARS = 2000
_V2_TEST_RUNNERS = frozenset(V2_RUNNER_SPECS)
_PY_EXE_RE, _PY_TEST_MODS = re.compile(r"\Apython\d*(?:\.\d+)*\Z"), frozenset({"unittest", "pytest", "doctest", "nose", "nose2"})

def _bounded_scan_text(raw: str, limit: int = _V2_RAW_SCAN_MAX_CHARS) -> str:
    if not raw or len(raw) <= limit:
        return raw or ""
    half = max(1, limit // 2)
    return f"{raw[:half]}\n{raw[-half:]}"

def _redact_tail(raw: str, max_chars: int = _V2_DISPLAY_MAX_CHARS) -> str:
    if not raw:
        return ""
    buf = raw[-(max_chars + 256):] if len(raw) > max_chars + 256 else raw
    red = redact_secrets(buf)[0]
    return red[-max_chars:] if len(red) > max_chars else red

def _exec_shell_with_raw(cmd: str, cwd: Path, timeout: int, extra_env: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, Any], str, str]:
    t0, env = time.monotonic(), ({**os.environ, **extra_env} if extra_env else None)
    try:
        p = exec_guarded_command(cmd, cwd, timeout=timeout, env=env)
        raw_out, raw_err = (p.stdout or ""), (p.stderr or "")
        disp = {"cmd": cmd, "exit_code": p.returncode, "passed": p.returncode == 0, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": _redact_tail(raw_out), "stderr": _redact_tail(raw_err)}
        return disp, raw_out, raw_err
    except subprocess.TimeoutExpired:
        return {"cmd": cmd, "exit_code": 124, "passed": False, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": "", "stderr": f"TIMEOUT: exceeded {timeout}s"}, "", ""
    except ValueError as exc:
        return {"cmd": cmd, "exit_code": 1, "passed": False, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": "", "stderr": _redact_tail(str(exc))}, "", ""

def _exec_shell(cmd: str, cwd: Path, timeout: int, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    return _exec_shell_with_raw(cmd, cwd, timeout, extra_env=extra_env)[0]

def _resolve_v2_session_role(state_dir: Optional[Path]) -> Tuple[Optional[str], Optional[str]]:
    kind, eff_role, _ = classify_session()
    conv_id, root_id, is_sub = extract_session_identity()
    if kind == SessionKind.HUMAN_OWNER or not is_sub:
        return (None if kind == SessionKind.HUMAN_OWNER else eff_role), None
    env_role = normalize_role_id(os.environ.get("ONEGOV_ROLE"))
    if env_role in FORBIDDEN_SUBAGENT_ROLES:
        return "scout", f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent cannot assume role '{env_role}'"
    if state_dir is None:
        return eff_role, None
    lres = resolve_session_role_lease(state_dir, conv_id=conv_id, root_conv_id=root_id, is_subagent=True, l1_role=env_role or None)
    leased = normalize_role_id(lres.get("role_id")) if lres["passed"] else "scout"
    if not lres["passed"] or leased in FORBIDDEN_SUBAGENT_ROLES:
        return "scout", str(lres.get("error") or f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent cannot assume role '{leased}'")
    return (leased or "scout"), None

def _guard_command_for_gate(cmd: str, repo_root: Path, state_dir: Optional[Path], *, role_override: Optional[str] = None, runner_extra_roots: Sequence[Path] = (), policy: Optional[Dict[str, Any]] = None) -> Optional[List[str]]:
    gs = Path(state_dir) if state_dir is not None else (safe_home_dir() / ".local" / "state" / "1gov")
    erole, rerr = (role_override, None) if role_override is not None else _resolve_v2_session_role(state_dir)
    if rerr:
        return [rerr]
    err, t_sc, t_fb = resolve_effective_task_scope(gs, use_env=True)
    if err:
        return [err]
    forb = list(dict.fromkeys([*t_fb, *(x.strip() for x in DEFAULT_FORBIDDEN_SCOPE.split(",") if x.strip())]))
    g = check_destructive_command(cmd, repo_root, gs, role=erole, task_scope=t_sc or None, task_forbidden=forb or None, policy=policy, runner_extra_roots=runner_extra_roots)
    return None if g["passed"] else list(g["violations"])

def _py_invoked_mod(args: List[str]) -> Tuple[Optional[str], Optional[str]]:
    for idx, a in enumerate(args):
        if a == "--":
            return None, (args[idx + 1] if idx + 1 < len(args) else None)
        if a.startswith("-") and not a.startswith("--") and "m" in a[1:]:
            mi = a.index("m")
            return (a[mi + 1 :] if mi + 1 < len(a) else (args[idx + 1] if idx + 1 < len(args) else "")).lower(), None
        if not a.startswith("-"):
            return None, a
    return None, None

def _cmd_invocations(cmd: str) -> Optional[List[Tuple[str, List[str]]]]:
    viols: List[str] = []
    segs = lex_and_split_segments(cmd, ro_mode=False, violations=viols)
    if viols or not segs:
        return None
    out: List[Tuple[str, List[str]]] = []
    for seg in segs:
        if seg.piped_in or seg.op_after not in ("", "&&"):
            return None
        ws = [w for w in seg.words]
        while ws and ws[0].raw_assign_key is not None:
            ws.pop(0)
        if not ws:
            return None
        out.append((strip_exe_suffix(Path(ws[0].text).name.lower()), [w.text for w in ws[1:]]))
    return out

def _is_harness_py_script(script_arg: Optional[str], runner_extra_roots: Sequence[Path]) -> bool:
    if not script_arg or not runner_extra_roots or "\x00" in script_arg or script_arg.startswith("~"):
        return False
    p = Path(script_arg)
    if not p.is_absolute() or p.suffix.lower() != ".py" or p.is_symlink() or not p.is_file():
        return False
    phys = Path(os.path.realpath(str(p)))
    return not has_git_dir_part(phys) and any(path_is_within(phys, Path(os.path.realpath(str(rr))), strict_allow=True)[0] for rr in runner_extra_roots)

def _is_valid_v2_test_cmd(cmd: str, *, runner_extra_roots: Sequence[Path] = ()) -> bool:
    invs = _cmd_invocations(cmd)
    non_cd = [(e, a) for e, a in (invs or ()) if e != "cd"]
    return bool(invs and non_cd) and all(is_v2_test_invocation(e, a) or (_PY_EXE_RE.match(e) is not None and ((_py_invoked_mod(a)[0] or "") in _PY_TEST_MODS or _is_harness_py_script(_py_invoked_mod(a)[1], runner_extra_roots))) for e, a in non_cd)
def _cmd_invokes_toolchain(cmd: str, avail: Dict[str, Any]) -> bool:
    invs = _cmd_invocations(cmd)
    alow, non_cd = {k.lower() for k in avail}, [(e, a) for e, a in (invs or ()) if e != "cd"]
    return bool(invs and non_cd) and all(e in alow or (_PY_EXE_RE.match(e) is not None and (_py_invoked_mod(a)[0] or "") in alow) for e, a in non_cd)
def extract_test_counts(combined: str) -> Tuple[Optional[int], int]:
    return parse_runner_test_counts(combined)
def extract_test_count(combined: str) -> Optional[int]:
    return extract_test_counts(combined)[0]
_extract_test_counts, _extract_test_count = extract_test_counts, extract_test_count

def run_v2_tests(repo_root: Path, test_cmd: Optional[str], counter_metric_cmd: Optional[str], timeout: int = 300, state_dir: Optional[Path] = None, pythonpath: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    eff = (test_cmd or "").strip()
    if not eff:
        if (repo_root / "pytest.ini").is_file() and shutil.which("pytest"):
            eff = "pytest -q"
        elif (repo_root / "tests").is_dir():
            has_pf = shutil.which("pytest") and any(re.search(r"^def\s+test_", fp.read_text(encoding="utf-8", errors="replace"), re.M) for fp in (repo_root / "tests").rglob("test_*.py"))
            eff = "pytest -q" if has_pf else f"{shlex.quote(sys.executable)} -m unittest discover -s tests"
        elif (repo_root / "package.json").is_file():
            eff = "npm test"
    if not eff:
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": "NO_TEST_CMD_CONFIGURED: pass --test-cmd to run V2 verification", "test_result": None, "counter_metric_result": None}
    pol = load_anchored_policy_pep420(repo_root)
    r_roots, herr = resolve_runner_extra_roots(pol, repo_root)
    if herr:
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": herr, "test_result": None, "counter_metric_result": None}
    erole, rerr = _resolve_v2_session_role(state_dir)
    if rerr:
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": rerr, "test_result": None, "counter_metric_result": None}
    v2_role = "builder" if erole in (None, "orchestrator") else erole
    cm_c = (counter_metric_cmd or "").strip()
    for lbl, cmd in (("DESTRUCTIVE_TEST_CMD_BLOCKED", eff), ("DESTRUCTIVE_COUNTER_METRIC_CMD_BLOCKED", cm_c)):
        if cmd and (viols := _guard_command_for_gate(cmd, repo_root, state_dir, role_override=v2_role, runner_extra_roots=r_roots, policy=pol)):
            return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": lbl, "violations": viols, "test_result": None, "counter_metric_result": None}
    if not _is_valid_v2_test_cmd(eff, runner_extra_roots=r_roots):
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "executed_tests": 0, "skipped_tests": 0, "error": "FORGED_TEST_CMD_NOT_A_RUNNER (ZERO_TESTS_EXECUTED / LAW-12.3): --test-cmd must invoke an allowlisted test runner", "test_result": None, "counter_metric_result": None}
    if cm_c and not _is_valid_v2_test_cmd(cm_c, runner_extra_roots=r_roots):
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": "FORGED_COUNTER_METRIC_CMD_NOT_A_RUNNER (LAW-12.3): --counter-metric-cmd must invoke an allowlisted test runner", "test_result": None, "counter_metric_result": None}
    raw_pp = [x.strip() for x in pythonpath.split(",") if x.strip()] if isinstance(pythonpath, str) else [str(x) for x in (pythonpath or ())]
    invs = _cmd_invocations(eff) or ()
    is_py = any(e in ("pytest", "py.test", "unittest") or (_PY_EXE_RE.match(e) is not None and ((_py_invoked_mod(a)[0] or "") in _PY_TEST_MODS or _is_harness_py_script(_py_invoked_mod(a)[1], r_roots))) for e, a in invs)
    pp_dirs, pp_err = validate_v2_pythonpaths(repo_root, raw_pp, auto_src=bool(not raw_pp and is_py), runner_extra_roots=r_roots)
    if pp_err:
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": pp_err, "test_result": None, "counter_metric_result": None}
    pp_env = {"PYTHONPATH": os.pathsep.join(list(dict.fromkeys([os.path.realpath(str(repo_root)), *pp_dirs])))} if pp_dirs else None
    tres, raw_out, raw_err = _exec_shell_with_raw(eff, repo_root, timeout, extra_env=pp_env)
    ecnt, scnt = extract_test_counts(f"{_bounded_scan_text(raw_out)}\n{_bounded_scan_text(raw_err)}")
    zerr = None
    if tres["passed"] and (ecnt is None or ecnt <= 0):
        tres["passed"], zerr = False, "ZERO_TESTS_EXECUTED: behavioral runner produced no positive executed-test count (LAW-12.3)"
    cm_r = _exec_shell(cm_c, repo_root, timeout, extra_env=pp_env) if cm_c else None
    passed = bool(tres["passed"]) and (cm_r is None or bool(cm_r["passed"]))
    v2_path: Optional[str] = None
    if state_dir is not None and not (gp := Path(state_dir) / "gates" / "v2-test-summary.json").parent.is_symlink() and not gp.is_symlink():
        hp = run_git(repo_root, ["rev-parse", "HEAD"])
        sdoc = {"schema_version": "2.4", "passed": passed, "test_count_total": int(ecnt or 0), "skipped_tests": int(scnt or 0), "commit_sha": ((hp.stdout or "").rstrip("\r\n") if hp.returncode == 0 else ""), "log_sha256": canonical_sha256(f"{raw_out}\n{raw_err}"), "recorded_at_utc": utc_now_iso()}
        atomic_write_json(gp, {**sdoc, "hmac_signed": True, "receipt_hmac": sign_record(sdoc, Path(state_dir))}, secret_policy="redact")
        v2_path = str(gp)
    return {"gate_id": "v2-unit-integration-acc", "passed": passed, "executed_tests": ecnt, "skipped_tests": scnt, **({"error": zerr} if zerr else {}), **({"pythonpath": pp_dirs} if pp_dirs else {}), **({"v2_test_summary_path": v2_path} if v2_path else {}), "test_result": tres, "counter_metric_result": cm_r}

def resolve_formal_modules_union(rigor: str, policy: Dict[str, Any], handoff: Optional[Dict[str, Any]] = None, caller_modules: Optional[Sequence[str]] = None) -> List[str]:
    lvl = rigor.strip().upper()
    rt = policy.get("risk_tiers", {}) if isinstance(policy, dict) else {}
    pay = (handoff.get("payload") or {}) if isinstance(handoff, dict) else {}
    raw = list(rt.get("v3_model_check_paths" if lvl == "V3" else "v4_formal_proof_paths", []) or []) + list(pay.get("v3_modules" if lvl == "V3" else "v4_modules", []) or []) + list(caller_modules or [])
    return list(dict.fromkeys(str(m).strip() for m in raw if str(m or "").strip()))

def run_formal_gate(rigor: str, modules: List[str], policy: Dict[str, Any], repo_root: Path, formal_cmd: Optional[str] = None, state_dir: Optional[Path] = None, timeout: int = 600, phase: str = "impl", formal_spec: Optional[str] = None, precomputed_pre_sha: Optional[str] = None) -> Dict[str, Any]:
    lvl, eff_phase = rigor.strip().upper(), (phase or "impl").strip().lower()
    if lvl not in ("V3", "V4"):
        return {"gate_id": "formal-gate", "rigor": lvl, "passed": False, "skipped": False, "error": f"INVALID_FORMAL_RIGOR: {rigor}"}
    gid, mods = ("v3-model-check-gate" if lvl == "V3" else "v4-formal-proof-gate"), resolve_formal_modules_union(lvl, policy, caller_modules=modules)
    if not mods:
        return {"gate_id": gid, "rigor": lvl, "skipped": True, "passed": True, "modules": [], "reason": "no_labeled_modules"}
    fail = lambda err, **kw: {"gate_id": gid, "rigor": lvl, "phase": eff_phase, "skipped": False, "passed": False, "modules": mods, "error": err, **kw}
    if eff_phase not in ("spec", "impl"):
        return fail(f"INVALID_FORMAL_PHASE: {phase}")
    cands, avail = expand_formal_toolchains(lvl, policy)
    res_f, miss = resolve_formal_target_files(repo_root, mods)
    if cmd_c := (formal_cmd or "").strip():
        if not avail:
            return fail(f"FORMAL_TOOLCHAIN_MISSING_{lvl}: required for {len(mods)} labeled module(s)", available_toolchains={}, missing_toolchains=cands, install_hint=f"Install a {lvl} toolchain ({' / '.join(cands)}) or obtain an Owner-approved LAW-05 waiver.")
        if miss:
            return fail(f"FORMAL_MODULE_NOT_FOUND: {', '.join(miss)}", resolved_files=res_f, available_toolchains=avail)
        if viols := _guard_command_for_gate(cmd_c, repo_root, state_dir):
            return fail("DESTRUCTIVE_FORMAL_CMD_BLOCKED", resolved_files=res_f, violations=viols)
        if not _cmd_invokes_toolchain(cmd_c, avail):
            return fail(f"FORGED_FORMAL_CMD_NOT_A_TOOLCHAIN: --formal-cmd must invoke an available {lvl} toolchain ({', '.join(sorted(avail))})", resolved_files=res_f, available_toolchains=avail)
        ex = _exec_shell(cmd_c, repo_root, timeout, extra_env={"ONEGOV_FORMAL_MODULES": ",".join(res_f)})
        return {"gate_id": gid, "rigor": lvl, "phase": eff_phase, "backend": "external_toolchain", "skipped": False, "passed": bool(ex["passed"]), "modules": mods, "resolved_files": res_f, "available_toolchains": avail, "command_result": ex, "repo_root": str(repo_root)}
    proof_files = discover_builtin_proof_files(repo_root, lvl, res_f, formal_spec=formal_spec)
    if formal_spec and not proof_files:
        return fail(f"FORMAL_SPEC_NOT_FOUND: '{formal_spec}' not found inside repository", resolved_files=res_f)
    if proof_files:
        if eff_phase == "impl" and miss:
            return fail(f"FORMAL_MODULE_NOT_FOUND: {', '.join(miss)}", resolved_files=res_f)
        iso = execute_formal_in_isolation(lvl, proof_files, [repo_root / rf for rf in res_f if (repo_root / rf).is_file()], repo_root, phase=eff_phase, timeout=timeout, precomputed_pre_sha=precomputed_pre_sha)
        return {"gate_id": gid, "rigor": lvl, "skipped": False, "modules": mods, "resolved_files": res_f, "available_toolchains": avail, "repo_root": str(repo_root), **iso}
    if not avail:
        return fail(f"FORMAL_TOOLCHAIN_MISSING_{lvl}: required for {len(mods)} labeled module(s); add formal/{lvl.lower()}_*.py or install an external {lvl} toolchain", available_toolchains={}, missing_toolchains=cands, install_hint=f"Add formal/{lvl.lower()}_*.py for built-in {lvl}, install a {lvl} toolchain ({' / '.join(cands)}), or obtain an Owner-approved LAW-05 waiver.")
    if miss:
        return fail(f"FORMAL_MODULE_NOT_FOUND: {', '.join(miss)}", resolved_files=res_f, available_toolchains=avail)
    return fail(f"FORMAL_CMD_REQUIRED_{lvl}: pass --formal-cmd or add formal/{lvl.lower()}_*.py to execute real {lvl} verification", resolved_files=res_f, available_toolchains=avail)

__all__ = [
    "_V2_RAW_SCAN_MAX_CHARS", "_V2_TEST_RUNNERS", "_bounded_scan_text",
    "_exec_shell", "_exec_shell_with_raw", "_extract_test_count", "_extract_test_counts",
    "extract_test_count", "extract_test_counts", "resolve_formal_modules_union",
    "run_formal_gate", "run_v2_tests",
]
