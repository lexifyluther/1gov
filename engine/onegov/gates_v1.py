"""1GOV Layer 5 Verification Gates — V1 Secrets/SPDX/Risk, V2 Tests, V3/V4 Formal & Script Runner."""
from __future__ import annotations

import difflib, hashlib, json, os, re, shlex, shutil, subprocess, sys, time, uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import (
    DEFAULT_FORBIDDEN_SCOPE, decode_bytes_with_bom, effective_session_role, glob_match,
    is_protected_governance_rel, norm_rel, read_json, read_text_with_bom, redact_secrets,
    resolve_effective_task_scope, run_git,
)
from onegov.formal_engine import discover_builtin_proof_files, execute_formal_in_isolation, expand_formal_toolchains, resolve_formal_target_files, validate_v2_pythonpaths
from onegov.guard_cmd import check_destructive_command, exec_guarded_command
from onegov.guard_lex import lex_and_split_segments
from onegov.state import record_layer5_skill_receipt

_LICENSE_REF_RE = re.compile(r"licenses/[A-Za-z0-9._-]+\.txt")
_V2_TEST_RUNNERS = frozenset({"pytest", "py.test", "unittest", "npm", "npx", "pnpm", "yarn", "cargo", "go", "ctest", "mvn", "gradle", "gradlew", "dotnet", "rspec", "jest", "vitest", "mocha", "phpunit", "mix", "zig", "make", "tox", "nox", "node", "bun", "deno"})
_PY_EXE_RE, _PY_TEST_MODS = re.compile(r"\Apython\d*(?:\.\d+)*\Z"), frozenset({"unittest", "pytest", "doctest", "nose", "nose2"})
_ZERO_TEST_RES = (re.compile(r"\bRan\s+0\s+tests?\b", re.I), re.compile(r"\bcollected\s+0\s+items?\b", re.I), re.compile(r"\bno\s+tests?\s+ran\b", re.I), re.compile(r"\b0\s+passed\b", re.I))
_UNITTEST_RAN_RE = re.compile(r"\bRan\s+([1-9]\d*)\s+tests?\b")
_UNITTEST_SKIP_RE = re.compile(r"(?m)^(?:OK|FAILED)\s*\([^)\n]*\bskipped=(\d+)\b")
_PYTEST_SKIP_RE = re.compile(r"\b([1-9]\d*)\s+skipped\b")
_POS_TEST_RES = (re.compile(r"\b([1-9]\d*)\s+passed\b"), re.compile(r"\b([1-9]\d*)\s+passing\b"), re.compile(r"test result:\s*ok\.\s*([1-9]\d*)\s+passed", re.I), re.compile(r"\b([1-9]\d*)\s+tests?\s+passed\b", re.I))

def _check_spdx_notices(root: Path) -> Dict[str, Any]:
    notices, lic_dir, errs = root / "THIRD_PARTY_NOTICES.md", root / "licenses", []
    if not notices.is_file():
        return {"passed": False, "root": str(root), "checked_licenses": [], "errors": [f"MISSING_THIRD_PARTY_NOTICES: {notices}"]}
    txt = notices.read_text(encoding="utf-8", errors="replace")
    if not txt.strip():
        errs.append("EMPTY_THIRD_PARTY_NOTICES: file is empty")
    if not lic_dir.is_dir():
        errs.append(f"MISSING_LICENSES_DIR: {lic_dir}")
    refs = sorted(set(_LICENSE_REF_RE.findall(txt)))
    if not refs:
        errs.append("NO_LICENSE_FILES_REFERENCED: THIRD_PARTY_NOTICES.md lists no licenses/*.txt")
    errs.extend(f"MISSING_LICENSE_FILE: {rel}" for rel in refs if not (root / rel).is_file())
    return {"passed": not errs, "root": str(root), "checked_licenses": refs, "errors": errs}

def scan_secrets_in_blobs(blobs: List[Dict[str, Any]], repo_root: Optional[Path] = None, check_spdx: bool = True, scope_error: Optional[str] = None) -> Dict[str, Any]:
    spdx: Dict[str, Any] = {"passed": True, "skipped": True, "checked_licenses": [], "errors": []}
    if check_spdx:
        t_root = repo_root if repo_root is not None else PLUGIN_ROOT
        if repo_root is None or (t_root / "THIRD_PARTY_NOTICES.md").exists() or (t_root / "licenses").is_dir():
            spdx = _check_spdx_notices(t_root)
    if scope_error:
        return {"gate_id": "v1-secret-and-spdx-scan", "passed": False, "error": scope_error, "scanned_count": 0, "secret_findings": [], "read_errors": [scope_error], "spdx_check": spdx}
    findings, rerrs, scanned = [], [], []
    for item in blobs:
        lbl = str(item.get("path", ""))
        if item.get("error"):
            rerrs.append(f"{lbl}: {item['error']}")
            continue
        raw = item.get("bytes")
        if not isinstance(raw, (bytes, bytearray)):
            rerrs.append(f"{lbl}: INVALID_BLOB_PAYLOAD")
            continue
        txt = decode_bytes_with_bom(bytes(raw))
        if txt is None:
            continue
        scanned.append(lbl)
        _, hits = redact_secrets(txt)
        if hits:
            findings.append({"path": lbl, "secret_matches": len(hits)})
    return {"gate_id": "v1-secret-and-spdx-scan", "passed": not findings and not rerrs and bool(spdx.get("passed", True)), "scanned_count": len(scanned), "secret_findings": findings, "read_errors": rerrs, "spdx_check": spdx}

def scan_secrets_in_files(paths: List[Path], repo_root: Optional[Path] = None, check_spdx: bool = True) -> Dict[str, Any]:
    blobs = []
    for raw_p in paths:
        p = Path(raw_p)
        if p.exists() and p.is_file():
            try:
                blobs.append({"path": str(p), "bytes": p.read_bytes()})
            except OSError as exc:
                blobs.append({"path": str(p), "error": f"READ_ERROR: {exc}"})
    return scan_secrets_in_blobs(blobs, repo_root=repo_root, check_spdx=check_spdx)

def _norm_git_z_path(raw: str) -> str:
    s = re.sub(r"/{2,}", "/", raw.replace("\\", "/")).lstrip("/")
    return "/".join(seg for seg in s.split("/") if seg and seg != ".")

def _parse_numstat_z(raw: str) -> Tuple[int, int, int, List[str], List[Tuple[Optional[str], str]]]:
    """Parse git diff --numstat -z (or mocked newline numstat) preserving literal spaces & '-' pairs (I5)."""
    tokens = raw.split("\x00") if "\x00" in raw else raw.splitlines()
    i, n, entries, added, deleted, paths, seen, bin_pairs = 0, len(tokens), 0, 0, 0, [], set(), []
    while i < n:
        ps = tokens[i].split("\t", 2) if tokens[i] else []
        if len(ps) < 3:
            i += 1
            continue
        is_dash = ps[0] == "-" or ps[1] == "-"
        added += int(ps[0]) if ps[0].isdigit() else 0
        deleted += int(ps[1]) if ps[1].isdigit() else 0
        entries += 1
        cands, i = (tokens[i + 1 : i + 3], i + 3) if ps[2] == "" else ([ps[2]], i + 1)
        normed = [_norm_git_z_path(c) for c in cands if _norm_git_z_path(c)]
        if is_dash and normed:
            bin_pairs.append((normed[0], normed[1]) if len(normed) >= 2 else (None, normed[0]))
        for rn in normed:
            if rn not in seen:
                paths.append(rn)
                seen.add(rn)
    return entries, added, deleted, paths, bin_pairs

def _text_blob_churn(repo_root: Path, base_ref: str, is_staged: bool, old_p: Optional[str], new_p: str) -> Tuple[int, int]:
    """Compute exact text line churn when .gitattributes '-diff'/'binary' forces numstat '-\\t-'."""
    op = run_git(repo_root, ["show", f"{'HEAD' if is_staged else base_ref}:{old_p or new_p}"], text=False)
    old_b = op.stdout if op.returncode == 0 else b""
    if is_staged:
        np_p = run_git(repo_root, ["show", f":{new_p}"], text=False)
        new_b = np_p.stdout if np_p.returncode == 0 else b""
    else:
        try:
            new_b = (repo_root / new_p).read_bytes() if (repo_root / new_p).is_file() else b""
        except OSError:
            new_b = b""
    old_t, new_t = decode_bytes_with_bom(old_b), decode_bytes_with_bom(new_b)
    if old_t is None or new_t is None:
        return 0, 0
    ops = difflib.SequenceMatcher(None, old_t.splitlines(), new_t.splitlines()).get_opcodes()
    return sum(j2 - j1 for tg, _, _, j1, j2 in ops if tg in ("insert", "replace")), sum(i2 - i1 for tg, i1, i2, _, _ in ops if tg in ("delete", "replace"))

def _load_salami_state(state_dir: Optional[Path]) -> Tuple[Dict[str, int], Set[str], Optional[str]]:
    salami, recorded = {"consecutive_s_count": 0, "cumulative_churn_lines": 0}, set()
    if state_dir is None:
        return salami, recorded, None
    for fn in ("salami_ledger.json", "salami.json"):
        if (state_dir / fn).is_file():
            try:
                d = read_json(state_dir / fn, default=None)
                if not isinstance(d, dict):
                    raise ValueError("not an object")
                salami = {
                    "consecutive_s_count": int(d.get("consecutive_s_count") or d.get("consecutive_s_merges") or 0),
                    "cumulative_churn_lines": int(d.get("cumulative_churn_lines") or d.get("cumulative_churn") or 0),
                }
                if isinstance(d.get("merges"), list):
                    recorded = {str(m.get("commit_sha", "")).strip() for m in d["merges"] if isinstance(m, dict) and str(m.get("commit_sha", "")).strip()}
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                return salami, recorded, str(exc)
            break
    return salami, recorded, None

def classify_risk_tier(repo_root: Path, base_ref: str, policy: Dict[str, Any], state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Classify S/M/L risk tier objectively from git numstat + untracked + Protected Zones (LAW-10)."""
    rt, is_staged = policy.get("risk_tiers", {}), base_ref in ("--cached", "STAGED")
    proc = run_git(repo_root, ["diff", "--cached", "--numstat", "-z"] if is_staged else ["diff", "--numstat", "-z", base_ref])
    salami, recorded_shas, s_err = _load_salami_state(state_dir)
    fail_res = lambda err, det: {"gate_id": "v1-risk-tier-and-salami", "passed": False, "error": err, "detail": det, "base_ref": base_ref, "tier": "L", "raw_tier": "L", "files_changed": 0, "lines_added": 0, "lines_deleted": 0, "gross_churn": 0, "changed_files": [], "protected_zone_hits": [], "v3_hits": [], "v4_hits": [], "anti_salami_triggered": False, "salami_state": salami}
    if s_err is not None:
        return fail_res("CORRUPT_SALAMI_LEDGER", s_err)
    if proc.returncode != 0:
        return fail_res("INVALID_BASE_REF", (proc.stderr or "").strip() or f"git diff failed for {base_ref!r}")
    entries, added, deleted, paths, bin_pairs = _parse_numstat_z(proc.stdout or "")
    for bp_old, bp_new in bin_pairs:
        ba, bd = _text_blob_churn(repo_root, base_ref, is_staged, bp_old, bp_new)
        added += ba
        deleted += bd
    seen = set(paths)
    if not is_staged and (up := run_git(repo_root, ["ls-files", "--others", "--exclude-standard", "-z"])).returncode == 0:
        for raw in (up.stdout or "").split("\x00"):
            rel = _norm_git_z_path(raw)
            fp = repo_root / rel
            if rel and rel not in seen and fp.is_file():
                paths.append(rel)
                seen.add(rel)
                entries += 1
                try:
                    txt = read_text_with_bom(fp)
                    added += len(txt.splitlines()) if txt is not None else 0
                except OSError:
                    continue
    gross = added + deleted
    pz = [p for p in paths if is_protected_governance_rel(p) or any(glob_match(p, g) for g in rt.get("protected_zones", []))]
    v3 = [p for p in paths if any(glob_match(p, g) for g in rt.get("v3_model_check_paths", []))]
    v4 = [p for p in paths if any(glob_match(p, g) for g in rt.get("v4_formal_proof_paths", []))]
    sf, sc, mf, mc = int(rt.get("tier_s_max_files", 3)), int(rt.get("tier_s_max_gross_churn_lines", 80)), int(rt.get("tier_m_max_files", 15)), int(rt.get("tier_m_max_gross_churn_lines", 500))
    raw_t = "L" if (pz or v3 or v4 or entries > mf or gross > mc) else ("S" if (entries <= sf and gross <= sc) else "M")
    already_rec = False
    if not is_staged and recorded_shas:
        hp, dp = run_git(repo_root, ["rev-parse", "HEAD"]), run_git(repo_root, ["status", "--porcelain", "--untracked-files=normal"])
        already_rec = hp.returncode == 0 and dp.returncode == 0 and not (dp.stdout or "").strip() and (hp.stdout or "").strip() in recorded_shas
    eff_cnt = salami["consecutive_s_count"] if already_rec else (salami["consecutive_s_count"] + 1)
    eff_ch = max(salami["cumulative_churn_lines"], gross) if already_rec else (salami["cumulative_churn_lines"] + gross)
    anti = raw_t == "S" and (eff_cnt >= int(rt.get("anti_salami_max_consecutive_s", 4)) or eff_ch >= int(rt.get("anti_salami_cumulative_churn_lines", 240)))
    return {"gate_id": "v1-risk-tier-and-salami", "passed": True, "tier": "M" if anti else raw_t, "raw_tier": raw_t, "files_changed": entries, "lines_added": added, "lines_deleted": deleted, "gross_churn": gross, "changed_files": paths, "protected_zone_hits": pz, "v3_hits": v3, "v4_hits": v4, "anti_salami_triggered": anti, "already_recorded_head": already_rec, "salami_state": salami}

def run_bundled_script(script_rel: str, args: Sequence[str], cwd: Optional[Path] = None, timeout: int = 180, state_dir: Optional[Path] = None, *, task_id: Optional[str] = None, stage_id: Optional[str] = None, workflow_id: Optional[str] = None, commit_sha: Optional[str] = None) -> Dict[str, Any]:
    rel = norm_rel(script_rel)
    sroot, spath = (PLUGIN_ROOT / "skills").resolve(), (PLUGIN_ROOT / rel).resolve()
    if sroot not in spath.parents or not spath.is_file():
        return {"script": rel, "exit_code": 1, "passed": False, "error": f"BUNDLED_SCRIPT_NOT_FOUND: {rel}", "stdout": "", "stderr": "", "parsed": None}
    sid, t0 = (rel.split("/")[1] if len(rel.split("/")) >= 2 else "1gov"), time.monotonic()
    try:
        p = subprocess.run([sys.executable, str(spath), *list(args)], cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout, check=False)
        rc, out, err = p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as exc:
        rc, out, err = 124, (exc.stdout if isinstance(exc.stdout, str) else ""), f"SCRIPT_TIMEOUT: exceeded {timeout}s"
    if state_dir is not None:
        dig = hashlib.sha256((rel + "\0" + "\0".join(str(a) for a in args)).encode("utf-8")).hexdigest()[:16]
        record_layer5_skill_receipt(state_dir, sid, rel, rc, task_id=task_id, stage_id=stage_id, workflow_id=workflow_id, input_digest=dig, run_id=uuid.uuid4().hex[:12], commit_sha=commit_sha)
    parsed = None
    if out.strip().startswith(("{", "[")):
        try:
            parsed = json.loads(out.strip())
        except json.JSONDecodeError:
            parsed = None
    return {"script": rel, "exit_code": rc, "passed": rc == 0, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": out, "stderr": err, "parsed": parsed, "invoked_skill_record": {"skill_id": sid, "asset_ref": rel, "executed_by": "layer5", "exit_code": rc}}

def _exec_shell(cmd: str, cwd: Path, timeout: int, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    t0, env = time.monotonic(), ({**os.environ, **extra_env} if extra_env else None)
    try:
        p = exec_guarded_command(cmd, cwd, timeout=timeout, env=env)
        return {"cmd": cmd, "exit_code": p.returncode, "passed": p.returncode == 0, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": redact_secrets((p.stdout or "")[-2000:])[0], "stderr": redact_secrets((p.stderr or "")[-2000:])[0]}
    except subprocess.TimeoutExpired:
        return {"cmd": cmd, "exit_code": 124, "passed": False, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": "", "stderr": f"TIMEOUT: exceeded {timeout}s"}
    except ValueError as exc:
        return {"cmd": cmd, "exit_code": 1, "passed": False, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": "", "stderr": redact_secrets(str(exc))[0]}

def _guard_command_for_gate(cmd: str, repo_root: Path, state_dir: Optional[Path]) -> Optional[List[str]]:
    gs = Path(state_dir) if state_dir is not None else (Path.home() / ".local" / "state" / "1gov")
    erole = effective_session_role()
    err, t_sc, t_fb = resolve_effective_task_scope(gs, use_env=True)
    if err:
        return [err]
    forb = list(dict.fromkeys([*t_fb, *(x.strip() for x in DEFAULT_FORBIDDEN_SCOPE.split(",") if x.strip())]))
    g = check_destructive_command(cmd, repo_root, gs, role=erole, task_scope=t_sc or None, task_forbidden=forb or None)
    return None if g["passed"] else list(g["violations"])

def _extract_test_counts(combined: str) -> Tuple[Optional[int], int]:
    ut_skips, py_skips = sum(int(m) for m in _UNITTEST_SKIP_RE.findall(combined)), sum(int(m) for m in _PYTEST_SKIP_RE.findall(combined))
    if any(p.search(combined) for p in _ZERO_TEST_RES):
        return 0, ut_skips + py_skips
    if ut_runs := [int(m) for m in _UNITTEST_RAN_RE.findall(combined)]:
        return max(0, sum(ut_runs) - ut_skips), ut_skips
    for p in _POS_TEST_RES:
        if m := p.search(combined):
            return int(m.group(1)), py_skips
    cnt = len(re.findall(r"(?m)^---\s+PASS:", combined)) or len(re.findall(r"(?m)^ok\s+\d+\b", combined))
    return (cnt, 0) if cnt > 0 else ((0, py_skips) if py_skips > 0 else (None, 0))

def _extract_test_count(combined: str) -> Optional[int]:
    return _extract_test_counts(combined)[0]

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
        out.append((Path(ws[0].text).name.lower(), [w.text for w in ws[1:]]))
    return out

def _is_valid_v2_test_cmd(cmd: str) -> bool:
    invs = _cmd_invocations(cmd)
    non_cd = [(e, a) for e, a in (invs or ()) if e != "cd"]
    return bool(invs and non_cd) and all((e in _V2_TEST_RUNNERS and (e != "npm" or a[:1] == ["test"]) and (e != "node" or "--test" in a)) or (_PY_EXE_RE.match(e) is not None and (_py_invoked_mod(a)[0] or "") in _PY_TEST_MODS) for e, a in non_cd)

def _cmd_invokes_toolchain(cmd: str, avail: Dict[str, Any]) -> bool:
    invs = _cmd_invocations(cmd)
    alow, non_cd = {k.lower() for k in avail}, [(e, a) for e, a in (invs or ()) if e != "cd"]
    return bool(invs and non_cd) and all(e in alow or (_PY_EXE_RE.match(e) is not None and (_py_invoked_mod(a)[0] or "") in alow) for e, a in non_cd)

def run_v2_tests(repo_root: Path, test_cmd: Optional[str], counter_metric_cmd: Optional[str], timeout: int = 300, state_dir: Optional[Path] = None, pythonpath: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Run guarded V2 tests requiring real runner + positive non-skipped executed-test evidence."""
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
    for lbl, cmd in (("DESTRUCTIVE_TEST_CMD_BLOCKED", eff), ("DESTRUCTIVE_COUNTER_METRIC_CMD_BLOCKED", (counter_metric_cmd or "").strip())):
        if cmd and (viols := _guard_command_for_gate(cmd, repo_root, state_dir)):
            return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": lbl, "violations": viols, "test_result": None, "counter_metric_result": None}
    if not _is_valid_v2_test_cmd(eff):
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "executed_tests": 0, "skipped_tests": 0, "error": "FORGED_TEST_CMD_NOT_A_RUNNER (ZERO_TESTS_EXECUTED / LAW-12.3): --test-cmd must invoke an allowlisted test runner", "test_result": None, "counter_metric_result": None}
    raw_pp = [x.strip() for x in pythonpath.split(",") if x.strip()] if isinstance(pythonpath, str) else [str(x) for x in (pythonpath or ())]
    invs = _cmd_invocations(eff) or ()
    is_py = any(e in ("pytest", "py.test", "unittest") or (_PY_EXE_RE.match(e) is not None and (_py_invoked_mod(a)[0] or "") in _PY_TEST_MODS) for e, a in invs)
    pp_dirs, pp_err = validate_v2_pythonpaths(repo_root, raw_pp, auto_src=bool(not raw_pp and is_py))
    if pp_err:
        return {"gate_id": "v2-unit-integration-acc", "passed": False, "error": pp_err, "test_result": None, "counter_metric_result": None}
    pp_env = {"PYTHONPATH": os.pathsep.join(list(dict.fromkeys([os.path.realpath(str(repo_root)), *pp_dirs])))} if pp_dirs else None
    tres = _exec_shell(eff, repo_root, timeout, extra_env=pp_env)
    ecnt, scnt = _extract_test_counts(f"{tres.get('stdout', '')}\n{tres.get('stderr', '')}")
    zerr = None
    if tres["passed"] and (ecnt is None or ecnt <= 0):
        tres["passed"], zerr = False, "ZERO_TESTS_EXECUTED: behavioral runner produced no positive executed-test count (LAW-12.3)"
    cm_c = (counter_metric_cmd or "").strip()
    cm_r = _exec_shell(cm_c, repo_root, timeout) if cm_c else None
    return {"gate_id": "v2-unit-integration-acc", "passed": bool(tres["passed"]) and (cm_r is None or bool(cm_r["passed"])), "executed_tests": ecnt, "skipped_tests": scnt, **({"error": zerr} if zerr else {}), **({"pythonpath": pp_dirs} if pp_dirs else {}), "test_result": tres, "counter_metric_result": cm_r}

def resolve_formal_modules_union(rigor: str, policy: Dict[str, Any], handoff: Optional[Dict[str, Any]] = None, caller_modules: Optional[Sequence[str]] = None) -> List[str]:
    lvl = rigor.strip().upper()
    rt = policy.get("risk_tiers", {}) if isinstance(policy, dict) else {}
    pay = (handoff.get("payload") or {}) if isinstance(handoff, dict) else {}
    raw = list(rt.get("v3_model_check_paths" if lvl == "V3" else "v4_formal_proof_paths", []) or []) + list(pay.get("v3_modules" if lvl == "V3" else "v4_modules", []) or []) + list(caller_modules or [])
    return list(dict.fromkeys(str(m).strip() for m in raw if str(m or "").strip()))

def run_formal_gate(rigor: str, modules: List[str], policy: Dict[str, Any], repo_root: Path, formal_cmd: Optional[str] = None, state_dir: Optional[Path] = None, timeout: int = 600, phase: str = "impl", formal_spec: Optional[str] = None) -> Dict[str, Any]:
    """Fail-closed V3/V4 built-in & external formal verification enforcing policy-mandated union (LAW-12.1)."""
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
        iso = execute_formal_in_isolation(lvl, proof_files, [repo_root / rf for rf in res_f if (repo_root / rf).is_file()], repo_root, phase=eff_phase, timeout=timeout)
        return {"gate_id": gid, "rigor": lvl, "skipped": False, "modules": mods, "resolved_files": res_f, "available_toolchains": avail, "repo_root": str(repo_root), **iso}
    if not avail:
        return fail(f"FORMAL_TOOLCHAIN_MISSING_{lvl}: required for {len(mods)} labeled module(s); add formal/{lvl.lower()}_*.py or install an external {lvl} toolchain", available_toolchains={}, missing_toolchains=cands, install_hint=f"Add formal/{lvl.lower()}_*.py for built-in {lvl}, install a {lvl} toolchain ({' / '.join(cands)}), or obtain an Owner-approved LAW-05 waiver.")
    if miss:
        return fail(f"FORMAL_MODULE_NOT_FOUND: {', '.join(miss)}", resolved_files=res_f, available_toolchains=avail)
    return fail(f"FORMAL_CMD_REQUIRED_{lvl}: pass --formal-cmd or add formal/{lvl.lower()}_*.py to execute real {lvl} verification", resolved_files=res_f, available_toolchains=avail)

__all__ = ["check_destructive_command", "scan_secrets_in_files", "scan_secrets_in_blobs", "classify_risk_tier", "run_bundled_script", "run_v2_tests", "run_formal_gate", "resolve_formal_modules_union"]
