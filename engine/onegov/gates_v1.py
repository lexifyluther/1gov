from __future__ import annotations

import difflib, hashlib, importlib.util, json, os, re, subprocess, sys, threading, time, uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import (
    decode_bytes_with_bom, glob_match, is_protected_governance_rel, norm_rel,
    read_json, read_text_with_bom, redact_secrets, run_git,
)
from onegov.state import record_layer5_skill_receipt
from onegov.targets import path_is_within

_LICENSE_REF_RE = re.compile(r"licenses/[A-Za-z0-9._-]+\.txt")
_HONESTY_REL = "skills/1gov-build/scripts/honesty-gate.py"
_HONESTY_LOCK = threading.Lock()
_HONESTY_MOD: Any = None
_EXPLORE_MODS: Dict[str, Any] = {}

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
    for p in (Path(x) for x in paths):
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
            if not rel or rel == ".specify" or rel.startswith(".specify/"):
                continue
            fp = repo_root / rel
            if rel not in seen and fp.is_file():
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
        env = {**os.environ, "PYTHONUTF8": "1"}
        p = subprocess.run([sys.executable, str(spath), *list(args)], cwd=str(cwd) if cwd else None, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=timeout, check=False)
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

def _load_honesty_mod() -> Any:
    global _HONESTY_MOD
    if _HONESTY_MOD is not None:
        return _HONESTY_MOD
    sroot, raw_p = (PLUGIN_ROOT / "skills").resolve(), PLUGIN_ROOT / _HONESTY_REL
    if raw_p.is_symlink():
        return None
    spath = raw_p.resolve()
    if sroot not in spath.parents or not spath.is_file():
        return None
    with _HONESTY_LOCK:
        if _HONESTY_MOD is None:
            spec = importlib.util.spec_from_file_location("_onegov_honesty_gate", spath)
            if spec is None or spec.loader is None:
                return None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _HONESTY_MOD = mod
    return _HONESTY_MOD

def run_inproc_honesty_gate(
    args_list: Sequence[str], *, state_dir: Optional[Path] = None,
    task_id: Optional[str] = None, stage_id: Optional[str] = None,
    workflow_id: Optional[str] = None, commit_sha: Optional[str] = None,
) -> Dict[str, Any]:
    str_args, t0 = [str(a) for a in args_list], time.monotonic()
    mod = _load_honesty_mod()
    if mod is None:
        return {"script": _HONESTY_REL, "exit_code": 1, "passed": False, "error": f"BUNDLED_SCRIPT_NOT_FOUND: {_HONESTY_REL}", "stdout": "", "stderr": "", "parsed": None}
    rc, payload, err = 1, None, ""
    try:
        rc, payload = mod.evaluate_honesty(str_args)
        if rc == 2 and isinstance(payload, dict):
            err, payload = str(payload.get("error") or ""), None
    except SystemExit as exc:
        rc = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        if state_dir is not None:
            dig = hashlib.sha256((_HONESTY_REL + "\0" + "\0".join(str_args)).encode("utf-8")).hexdigest()[:16]
            record_layer5_skill_receipt(state_dir, "1gov-build", _HONESTY_REL, rc, task_id=task_id, stage_id=stage_id, workflow_id=workflow_id, input_digest=dig, run_id=uuid.uuid4().hex[:12], commit_sha=commit_sha)
    out = json.dumps(payload) if (isinstance(payload, dict) and "--json" in str_args) else ""
    return {"script": _HONESTY_REL, "exit_code": rc, "passed": rc == 0, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": out, "stderr": err, "parsed": payload, "invoked_skill_record": {"skill_id": "1gov-build", "asset_ref": _HONESTY_REL, "executed_by": "layer5", "exit_code": rc}}

def run_inproc_explore_script(
    script_rel: str, args_list: Sequence[str], *, state_dir: Optional[Path] = None,
    task_id: Optional[str] = None, stage_id: Optional[str] = None,
    workflow_id: Optional[str] = None, commit_sha: Optional[str] = None,
) -> Dict[str, Any]:
    import contextlib, io
    rel, str_args, t0 = norm_rel(script_rel), [str(a) for a in args_list], time.monotonic()
    sroot, raw_p = (PLUGIN_ROOT / "skills").resolve(), PLUGIN_ROOT / rel
    if raw_p.is_symlink() or sroot not in (spath := raw_p.resolve()).parents or not spath.is_file():
        return {"script": rel, "exit_code": 1, "passed": False, "error": f"BUNDLED_SCRIPT_NOT_FOUND: {rel}", "stdout": "", "stderr": "", "parsed": None}
    with _HONESTY_LOCK:
        mod = _EXPLORE_MODS.get(rel)
        if mod is None:
            sdir = str(spath.parent)
            if sdir not in sys.path:
                sys.path.insert(0, sdir)
            spec = importlib.util.spec_from_file_location(f"_onegov_exp_{spath.stem.replace('-', '_')}", spath)
            if spec is None or spec.loader is None:
                return {"script": rel, "exit_code": 1, "passed": False, "error": f"BUNDLED_SCRIPT_NOT_FOUND: {rel}", "stdout": "", "stderr": "", "parsed": None}
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _EXPLORE_MODS[rel] = mod
    rc, buf_out, buf_err = 1, io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc = int(mod.main(str_args))
    except SystemExit as exc:
        rc = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        if isinstance(exc.code, str):
            buf_err.write(exc.code)
    finally:
        if state_dir is not None:
            dig = hashlib.sha256((rel + "\0" + "\0".join(str_args)).encode("utf-8")).hexdigest()[:16]
            record_layer5_skill_receipt(state_dir, "1gov-explore", rel, rc, task_id=task_id, stage_id=stage_id, workflow_id=workflow_id, input_digest=dig, run_id=uuid.uuid4().hex[:12], commit_sha=commit_sha)
    out, err, parsed = buf_out.getvalue(), buf_err.getvalue(), None
    if rc == 0 and out.strip().startswith("{"):
        try:
            parsed = json.loads(out.strip())
        except json.JSONDecodeError:
            parsed = None
    return {"script": rel, "exit_code": rc, "passed": rc == 0, "duration_ms": int((time.monotonic() - t0) * 1000), "stdout": out, "stderr": err, "parsed": parsed, "invoked_skill_record": {"skill_id": "1gov-explore", "asset_ref": rel, "executed_by": "layer5", "exit_code": rc}}

def run_v1_public_hygiene(
    repo_root: Path, policy: Dict[str, Any], *,
    base_ref: Optional[str] = None, staged: bool = False,
    scan_history: Optional[bool] = None, release_check: bool = False,
    rev_range: Optional[str] = None,
) -> Dict[str, Any]:
    from onegov.public_hygiene import scan_public_hygiene
    return scan_public_hygiene(
        repo_root, policy, base_ref=base_ref, staged=staged,
        scan_history=scan_history, release_check=release_check, rev_range=rev_range,
    )

def _collect_lint_paths(repo_root: Path, *, base_ref: Optional[str], staged: bool, full_repo: bool, files: Optional[Sequence[str]]) -> Tuple[List[str], str]:
    root = Path(repo_root).resolve()
    if files:
        return list(dict.fromkeys(r for f in files if str(f).strip() for r in (norm_rel(str((Path(f).resolve().relative_to(root)) if Path(f).is_absolute() and path_is_within(Path(f).resolve(), root, strict_allow=True)[0] else f)),) if r)), "files"
    _skip_sp = lambda p: not p or p == ".specify" or p.startswith(".specify/")
    if full_repo:
        if any((d / ".git").exists() for d in (root, *root.parents)):
            p = run_git(root, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
            if p.returncode == 0:
                return sorted({r for x in (p.stdout or "").split("\x00") if x and not _skip_sp(r := norm_rel(x))}), "full_repo"
        return sorted(norm_rel(str((Path(r) / fn).relative_to(root))) for r, ds, fs in os.walk(root) for _ in [ds.__setitem__(slice(None), [d for d in ds if d not in {".git", ".specify", "node_modules", "__pycache__", ".venv", "venv"}])] for fn in fs), "full_repo"
    if staged:
        p = run_git(root, ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRTUXB"])
        return (sorted({r for x in (p.stdout or "").split("\x00") if x and not _skip_sp(r := norm_rel(x))}) if p.returncode == 0 else []), "staged"
    dp, up = run_git(root, ["diff", "--name-only", "-z", "--diff-filter=ACMRTUXB", base_ref or "HEAD"]), run_git(root, ["ls-files", "--others", "--exclude-standard", "-z"])
    return sorted({r for x in ((dp.stdout if dp.returncode == 0 else "") + "\x00" + (up.stdout if up.returncode == 0 else "")).split("\x00") if x and not _skip_sp(r := norm_rel(x))}), "diff"

def _git_show_text(repo_root: Path, rev_spec: str) -> Optional[str]:
    p = run_git(repo_root, ["show", rev_spec], text=False)
    return decode_bytes_with_bom(p.stdout) if p.returncode == 0 else None

def run_v1_arch_and_comment_lint(repo_root: Path, policy: Dict[str, Any], *, base_ref: Optional[str] = None, staged: bool = False, full_repo: bool = False, files: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    root = Path(repo_root).resolve()
    rels, scope = _collect_lint_paths(root, base_ref=base_ref, staged=staged, full_repo=full_repo, files=files)
    old_contents: Optional[Dict[str, Optional[str]]] = None
    file_contents: Optional[Dict[str, str]] = None
    if scope == "staged":
        old_contents, file_contents, kept = {}, {}, []
        for rel in rels:
            if (new_txt := _git_show_text(root, f":{rel}")) is not None:
                kept.append(rel)
                file_contents[rel] = new_txt
                old_contents[rel] = _git_show_text(root, f"HEAD:{rel}")
        rels = kept
    elif scope == "diff":
        eff_base = base_ref or "HEAD"
        old_contents = {rel: _git_show_text(root, f"{eff_base}:{rel}") for rel in rels}
    from onegov.lint_rules import lint_repo_files
    return {**lint_repo_files(root, rels, policy, old_contents=old_contents, file_contents=file_contents), "scope": scope}

_V2_ATTRS = frozenset({"_V2_RAW_SCAN_MAX_CHARS", "_V2_TEST_RUNNERS", "_bounded_scan_text", "_exec_shell", "_exec_shell_with_raw", "_extract_test_count", "_extract_test_counts", "extract_test_count", "extract_test_counts", "resolve_formal_modules_union", "run_formal_gate", "run_v2_tests"})

def __getattr__(name: str) -> Any:
    if name == "check_destructive_command":
        from onegov.guard_cmd import check_destructive_command
        return check_destructive_command
    if name in _V2_ATTRS:
        import onegov.gates_v2 as _gv2
        return getattr(_gv2, name)
    raise AttributeError(f"module 'onegov.gates_v1' has no attribute {name!r}")

__all__ = [
    "check_destructive_command", "scan_secrets_in_files", "scan_secrets_in_blobs",
    "run_v1_public_hygiene", "run_v1_arch_and_comment_lint", "classify_risk_tier",
    "run_bundled_script", "run_inproc_explore_script", "run_inproc_honesty_gate", "extract_test_count", "extract_test_counts",
    "run_v2_tests", "run_formal_gate", "resolve_formal_modules_union",
]
