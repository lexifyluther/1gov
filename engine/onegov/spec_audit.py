from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.common import norm_rel
from onegov.platform_compat import is_path_within_case_aware

_SEMVER_RE = re.compile(r"\b(\d+\.\d+\.\d+)\b")
_ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_UNFILLED_RE = re.compile(r"\[[A-Z][A-Z0-9_]{2,}\]")
_ENTITY_FIELD_RE = re.compile(r"`?([A-Z][A-Za-z0-9_]{1,63})\.([a-z][a-z0-9_]{0,63})`?")
_CHK_ID_RE = re.compile(r"\ACHK(\d{3,})\Z")
_CHK_MD_RE = re.compile(r"^\s*-\s+\[([ xX])\]\s+(CHK\d{3,})\b(.*)$")
_IMPL_VERB_RE = re.compile(r"\A\s*(?:verify|test|confirm|check)\b", re.I)
_TRACE_MARKER_RE = re.compile(r"(?:\[Spec\b|\b(?:REQ|DES|TASK|ACC|INV|SC|FR)-[A-Za-z0-9._-]+|\b(?:Gap|Ambiguity|Conflict|Edge Case|Assumption)\b)", re.I)
_VIEWPORT_RE = re.compile(r"\A(\d{3,4})x(\d{3,4})\Z")
_PASS_ID_RE = re.compile(r"\A[ABCDEF]\d+\Z")
_US_HEAD_RE = re.compile(r"(?m)^#{1,6}\s+(?:User Story\s+\d+|US-[A-Za-z0-9._-]+)\b.*?(?:Priority:\s*(P[123])|\((P[123])\b)", re.I)
_INDEP_TEST_RE = re.compile(r"\*\*Independent Test\*\*\s*:", re.I)
_SC_KIND_RE = re.compile(r"\b(buildable|post_launch)\b", re.I)
_MAX_BOUND_RE = re.compile(r"\b(?:max_len|maxlength|max|limit)\s*[:=]\s*(\d+)\b", re.I)
_MIN_BOUND_RE = re.compile(r"\b(?:min_len|minlength|min)\s*[:=]\s*(\d+)\b", re.I)
_NULLABLE_RE = re.compile(r"\bnullable\s*[:=]\s*(true|false)\b", re.I)
_REQ_IMPL_LEAK_RE = re.compile(
    r"(?:^|[\s`(\"])(?:engine|src|lib|app|pkg|internal|cmd)/[A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|go|rs|java|rb)\b"
    r"|\b(?:SELECT\s+\*\s+FROM|CREATE\s+TABLE|pip\s+install|npm\s+install)\b",
    re.I,
)
_VALID_DIMENSIONS = frozenset({"completeness", "clarity", "consistency", "measurability", "coverage", "edge_case", "non_functional"})
_VALID_SCENARIO_CLASSES = frozenset({"happy_path", "negative_error", "boundary", "persistence", "security_authz"})
_VALID_ARTIFACT_ROLES = frozenset({"screenshot", "console_log", "network_log", "api_trace", "cli_output", "eval_metrics", "infra_plan", "design_ref_diff"})
_TEST_PATH_RE = re.compile(r"(?:^|/)tests?/|test_[A-Za-z0-9_]+\.py$|\.spec\.(?:ts|js|tsx|jsx)$", re.I)
_CLARIFY_STATES = frozenset({"clear", "resolved", "deferred", "outstanding"})


def _is_v24(val: Any) -> bool:
    s = str(val or "").strip()
    try:
        parts = tuple(int(p) for p in s.split(".")[:2])
        return parts >= (2, 4)
    except ValueError:
        return False
def _field_val(body: str, keys: Sequence[str]) -> str:
    pat = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:" + "|".join(re.escape(k) for k in keys) + r")(?:\*\*)?\s*:\s*(.+)$", re.I)
    for ln in body.splitlines():
        if m := pat.match(ln):
            return m.group(1).strip().strip("`")
    return ""
def _parse_constitution_doc(chosen_src: str, chosen_path: Path, repo_root: Path) -> Dict[str, Any]:
    raw = chosen_path.read_text(encoding="utf-8", errors="replace")
    unfilled = sorted(set(_UNFILLED_RE.findall(raw)) - {"ALL_CAPS", "NEEDS_CLARIFICATION"})
    ver_m = re.search(r"(?i)\*\*Version\*\*\s*:\s*(\d+\.\d+\.\d+)", raw) or _SEMVER_RE.search("\n".join(raw.splitlines()[:25]))
    rat_m = re.search(r"(?i)\*\*Ratified\*\*\s*:\s*(\d{4}-\d{2}-\d{2})", raw)
    amd_m = re.search(r"(?i)\*\*Last Amended\*\*\s*:\s*(\d{4}-\d{2}-\d{2})", raw)
    version, ratified, amended = (ver_m.group(1) if ver_m else ""), (rat_m.group(1) if rat_m else ""), (amd_m.group(1) if amd_m else "")
    principles: List[Dict[str, str]] = []
    for m in re.finditer(r"(?m)^#{2,4}\s+((?:Principle\s+[IVX0-9]+|Article\s+[IVX0-9]+|INV-[A-Za-z0-9._-]+|\d+\.)[^\n]*)$", raw):
        hdr = m.group(1).strip()
        tail = raw[m.end() : m.end() + 400]
        level = "MUST" if re.search(r"\b(?:MUST|NON-NEGOTIABLE|FORBIDDEN|NEVER)\b", hdr + " " + tail) else "SHOULD"
        principles.append({"id": hdr.split(":", 1)[0].strip(), "title": hdr, "normative_level": level})
    errs, warns = [], []
    if chosen_src in ("explicit", "specify", "docs_constitution") and not unfilled:
        if not version:
            errs.append(f"CONSTITUTION_INVALID_VERSION: '{chosen_path.name}' missing strict SemVer")
        if ratified and amended and amended < ratified:
            errs.append(f"CONSTITUTION_DATE_INVERSION: last_amended ({amended}) < ratified ({ratified})")
        if not principles:
            errs.append(f"CONSTITUTION_NO_PRINCIPLES: '{chosen_path.name}' declares 0 principles")
    if unfilled:
        warns.append(f"CONSTITUTION_UNFILLED_TEMPLATE: deferred due to placeholders {', '.join(unfilled[:5])}")
    rel_s = norm_rel(str(chosen_path.resolve().relative_to(repo_root.resolve()))) if is_path_within_case_aware(chosen_path, repo_root) else str(chosen_path)
    return {
        "found": True, "source_kind": chosen_src, "path": rel_s,
        "version": version, "ratified_date": ratified, "last_amended_date": amended, "principles": principles,
        "unfilled_placeholders": unfilled, "exception_route": "owner_external_ledger", "errors": errs, "warnings": warns,
    }


def resolve_constitution(repo_root: Path, *, explicit: Optional[str] = None, overview_rel: str = "docs/PROJECT-OVERVIEW.md") -> Dict[str, Any]:
    cands: List[Tuple[str, Path]] = []
    if explicit and explicit.strip():
        ep = Path(explicit.strip())
        cands.append(("explicit", ep if ep.is_absolute() else (repo_root / ep)))
    cands.extend([
        ("specify", repo_root / ".specify" / "memory" / "constitution.md"),
        ("docs_constitution", repo_root / "docs" / "01-CONSTITUTION.md"),
        ("docs_constitution", repo_root / "docs" / "CONSTITUTION.md"),
        ("project_overview", repo_root / overview_rel),
    ])
    fallback: Optional[Dict[str, Any]] = None
    for lbl, p in cands:
        if not p.is_file() or p.is_symlink():
            continue
        parsed = _parse_constitution_doc(lbl, p, repo_root)
        if lbl == "specify" and (parsed["unfilled_placeholders"] or not parsed["principles"]):
            if fallback is None:
                fallback = parsed
            continue
        return parsed
    return fallback if fallback is not None else {"found": False, "source_kind": "none", "path": "", "unfilled_placeholders": [], "principles": [], "errors": [], "warnings": []}
def extract_canonical_data_fields(text: str) -> List[Dict[str, Any]]:
    fields: List[Dict[str, Any]] = []
    seen = set()
    for ln in text.splitlines():
        if "|" not in ln or re.match(r"^\s*\|?\s*:?-{3,}:?\s*\|", ln):
            continue
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if len(cells) < 3:
            continue
        m = _ENTITY_FIELD_RE.search(cells[0])
        if not m:
            continue
        ent, fld, ftype, cons = m.group(1), m.group(2), cells[1].strip("`"), cells[2].strip()
        key = f"{ent}.{fld}"
        if key in seen or not ftype:
            continue
        seen.add(key)
        c_list = [x.strip() for x in re.split(r"[;,]", cons) if x.strip()]
        if c_list or re.search(r"\(\d+\)|enum|required|unique|nullable", ftype, re.I):
            fields.append({"key": key, "entity_name": ent, "field_name": fld, "field_type": ftype, "constraints": c_list or [ftype]})
    return fields
def check_entity_field_coverage(fields: Sequence[Dict[str, Any]], tasks: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    uncited, contradictions, cited_map = [], [], {}
    impl_tasks = {}
    for tid, t in sorted(tasks.items()):
        body = str(t.get("body") or "")
        ws_raw = _field_val(body, ("write scope", "write_scope"))
        ws_vals = [p.strip("`'\" ") for p in re.split(r"[,;]+", ws_raw) if p.strip("`'\" ")]
        if ws_vals and all(_TEST_PATH_RE.search(p) for p in ws_vals):
            continue
        impl_tasks[tid] = body
    for fld in fields:
        key = fld["key"]
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(key)}(?![A-Za-z0-9_])")
        c_text = " ".join(fld.get("constraints") or [])
        dm_max, dm_min = {int(x) for x in _MAX_BOUND_RE.findall(c_text)}, {int(x) for x in _MIN_BOUND_RE.findall(c_text)}
        dm_null = _NULLABLE_RE.search(c_text)
        matched: List[str] = []
        seen_c: set[Tuple[str, str]] = set()
        def _add_c(tid_k: str, msg: str) -> None:
            if (tid_k, msg) not in seen_c:
                seen_c.add((tid_k, msg))
                contradictions.append({"pass_id": f"F{len(contradictions) + 1}", "audit_layer": "layer_a_deterministic", "severity": "HIGH", "locations": [tid_k, key], "summary": msg})
        for tid, body in impl_tasks.items():
            for m in pat.finditer(body):
                if tid not in matched:
                    matched.append(tid)
                win = body[max(0, m.start() - 60) : min(len(body), m.end() + 80)]
                t_max, t_min = {int(x) for x in _MAX_BOUND_RE.findall(win)}, {int(x) for x in _MIN_BOUND_RE.findall(win)}
                if dm_max and t_max and not (t_max & dm_max) and max(t_max) > max(dm_max):
                    _add_c(tid, f"Task {tid} max bound {sorted(t_max)} exceeds data model {key} {sorted(dm_max)}")
                if dm_min and t_min and not (t_min & dm_min) and min(t_min) < min(dm_min):
                    _add_c(tid, f"Task {tid} min bound {sorted(t_min)} undercuts data model {key} {sorted(dm_min)}")
                if dm_null and (tn := _NULLABLE_RE.search(win)) and tn.group(1).lower() != dm_null.group(1).lower():
                    _add_c(tid, f"Task {tid} nullable={tn.group(1)} contradicts data model {key} nullable={dm_null.group(1)}")
        cited_map[key] = matched
        if not matched:
            uncited.append(key)
    return {"total": len(fields), "cited": len(fields) - len(uncited), "uncited": uncited, "cited_by_impl_tasks": cited_map, "contradictions": contradictions}
def validate_domain_quality_checks(checks: Any, *, required: bool = False, require_all_pass: bool = True) -> Dict[str, Any]:
    errs: List[str] = []
    if not isinstance(checks, list):
        return {"passed": not required, "errors": ["MISSING_DOMAIN_QUALITY_CHECKS: domain_quality_checks[] required"] if required else [], "count": 0}
    if required and not checks:
        return {"passed": False, "errors": ["MISSING_DOMAIN_QUALITY_CHECKS: Tier L / UI sdd_spec review requires non-empty domain_quality_checks[]"], "count": 0}
    if not checks:
        return {"passed": True, "errors": [], "count": 0}
    seen_ids, seq_nums, traced, failed_ids = set(), [], 0, []
    for idx, item in enumerate(checks):
        if not isinstance(item, dict):
            errs.append(f"INVALID_DOMAIN_QUALITY_CHECK[{idx}]: entry must be object")
            continue
        cid = str(item.get("id") or "").strip()
        m = _CHK_ID_RE.match(cid)
        if not m or cid in seen_ids:
            errs.append(f"INVALID_CHK_ID[{idx}]: '{cid}' invalid or duplicate")
        else:
            seen_ids.add(cid)
            seq_nums.append(int(m.group(1)))
        dim = str(item.get("dimension") or "").strip()
        if dim not in _VALID_DIMENSIONS:
            errs.append(f"INVALID_CHK_DIMENSION ({cid}): '{dim}' invalid")
        q = str(item.get("question") or "").strip()
        if not q.endswith("?"):
            errs.append(f"INVALID_CHK_QUESTION ({cid}): must be an interrogative ending with '?'")
        if _IMPL_VERB_RE.match(q):
            errs.append(f"PROHIBITED_IMPL_TEST_CHK ({cid}): checklist item must test requirement quality, not runtime implementation")
        tref = str(item.get("trace_ref") or "").strip()
        if _TRACE_MARKER_RE.search(tref) or _TRACE_MARKER_RE.search(q):
            traced += 1
        st = str(item.get("status") or "").strip()
        if st not in ("pass", "fail"):
            errs.append(f"INVALID_CHK_STATUS ({cid}): expected 'pass' or 'fail'")
        elif st == "fail":
            failed_ids.append(cid)
    if seq_nums and seq_nums != sorted(seq_nums):
        errs.append("NON_SEQUENTIAL_CHK_IDS: domain_quality_checks IDs must be strictly sequential")
    ratio = traced / len(checks) if checks else 1.0
    if ratio < 0.80:
        errs.append(f"LOW_CHK_TRACEABILITY: {ratio:.0%} traced (< 80% required)")
    if require_all_pass and failed_ids:
        errs.append(f"FAILED_DOMAIN_QUALITY_CHECKS: {', '.join(failed_ids[:8])} failed requirement quality review")
    return {"passed": not errs, "errors": errs, "count": len(checks), "trace_ratio": round(ratio, 3), "failed_ids": failed_ids}
def check_speckit_checklists_readonly(feature_dir: Path, attested_checks: Sequence[Dict[str, Any]] = ()) -> Dict[str, Any]:
    cdir = Path(feature_dir) / "checklists"
    if not cdir.is_dir() or cdir.is_symlink():
        return {"found": False, "passed": True, "errors": [], "unchecked": []}
    attested_pass = {str(c.get("id") or "").strip() for c in attested_checks if isinstance(c, dict) and c.get("status") == "pass"}
    unchecked, errs = [], []
    for fp in sorted(cdir.glob("*.md")):
        if fp.is_symlink():
            continue
        for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            if m := _CHK_MD_RE.match(ln):
                mark, cid = m.group(1).strip().lower(), m.group(2)
                if mark != "x" and cid not in attested_pass:
                    unchecked.append(f"{fp.name}:{cid}")
    if unchecked:
        errs.append(f"UNCHECKED_SPECKIT_CHECKLIST_ITEMS: {', '.join(unchecked[:8])} lack [x] or signed reviewer pass")
    return {"found": True, "passed": not errs, "errors": errs, "unchecked": unchecked}
def parse_acceptance_contract(acc_id: str, body: str) -> Dict[str, Any]:
    ev_kind = (_field_val(body, ("evidence kind", "evidence_kind")) or "").split()[0].lower() if _field_val(body, ("evidence kind", "evidence_kind")) else ""
    sclass = _field_val(body, ("scenario class", "scenario_class")).lower() or "happy_path"
    precond = _field_val(body, ("preconditions", "precondition"))
    p_chan = _field_val(body, ("primary channel", "primary_channel", "channel"))
    f_chan = _field_val(body, ("fallback channel", "fallback_channel"))
    vp_raw = _field_val(body, ("viewports", "viewport"))
    viewports = [m.group(0) for m in re.finditer(r"\d{3,4}x\d{3,4}", vp_raw)]
    states_raw = _field_val(body, ("ui states", "ui_states", "states"))
    ui_states = [s.strip().strip("`'\"") for s in re.split(r"[,;/]", states_raw) if s.strip()] or (["default"] if ev_kind == "screenshot_and_log" else [])
    dref = _field_val(body, ("design reference", "design_reference")) or "none"
    exp_exit_raw = _field_val(body, ("expected exit code", "expected_exit_code"))
    exp_exit = int(exp_exit_raw) if re.match(r"\A-?\d+\Z", exp_exit_raw) else 0
    mc_raw = _field_val(body, ("max console errors", "max_console_errors"))
    mp_raw = _field_val(body, ("max page errors", "max_page_errors"))
    req_arts = [a.strip().lower() for a in re.split(r"[,;]", _field_val(body, ("required artifacts", "required_artifacts"))) if a.strip()]
    return {
        "acc_id": acc_id, "evidence_kind": ev_kind, "scenario_class": sclass, "preconditions": precond,
        "primary_channel": p_chan, "fallback_channel": f_chan, "viewports": viewports, "ui_states": ui_states,
        "runtime_error_budget": {"max_console_errors": int(mc_raw) if mc_raw.isdigit() else 0, "max_page_errors": int(mp_raw) if mp_raw.isdigit() else 0},
        "reload_persistence": _field_val(body, ("reload persistence", "reload_persistence")).lower() == "true",
        "expected_exit_code": exp_exit, "design_reference": dref, "required_artifacts": req_arts,
        "isolation_group": _field_val(body, ("isolation group", "isolation_group")) or "default",
        "desktop_only": "desktop_only" in body.lower(),
    }


def validate_acceptance_contracts_v24(accs: Dict[str, Dict[str, Any]], *, strict_v24: bool = False) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    parsed: Dict[str, Dict[str, Any]] = {}
    errs: List[str] = []
    has_neg = False
    for aid, info in sorted(accs.items()):
        c = parse_acceptance_contract(aid, str(info.get("body") or ""))
        parsed[aid] = c
        if c["scenario_class"] == "negative_error":
            has_neg = True
        if c["scenario_class"] not in _VALID_SCENARIO_CLASSES:
            errs.append(f"INVALID_ACC_SCENARIO_CLASS ({aid}): '{c['scenario_class']}'")
        if strict_v24:
            if not c["preconditions"]:
                errs.append(f"MISSING_ACC_PRECONDITIONS ({aid}): v2.4 ACC-* requires explicit Preconditions")
            if c["evidence_kind"] == "screenshot_and_log":
                if not c["viewports"]:
                    errs.append(f"MISSING_ACC_VIEWPORTS ({aid}): UI ACC-* requires explicit Viewports (WxH)")
                elif not c["desktop_only"]:
                    ws = [int(v.split("x", 1)[0]) for v in c["viewports"] if _VIEWPORT_RE.match(v)]
                    if not (any(w >= 1280 for w in ws) and any(w <= 430 for w in ws)):
                        errs.append(f"INCOMPLETE_RESPONSIVE_VIEWPORTS ({aid}): require desktop (>=1280) and mobile (<=430) or desktop_only")
            bad_arts = [a for a in c["required_artifacts"] if a not in _VALID_ARTIFACT_ROLES]
            if bad_arts:
                errs.append(f"INVALID_ACC_REQUIRED_ARTIFACTS ({aid}): {', '.join(bad_arts)}")
    if strict_v24 and parsed and not has_neg:
        errs.append("MISSING_NEGATIVE_ACC_SCENARIO: feature requires >= 1 negative_error ACC-* scenario")
    return parsed, errs


def validate_stage1_cognitive_audits(handoff: Dict[str, Any], policy: Optional[Dict[str, Any]] = None, *, require_domain_checks: bool = False) -> Dict[str, Any]:
    errs: List[str] = []
    htype = str(handoff.get("handoff_type") or "").strip()
    payload = handoff.get("payload") if isinstance(handoff.get("payload"), dict) else {}
    v24 = True
    if htype in ("discover_packet", "plan_packet") and isinstance(ca := payload.get("clarification_audit"), dict):
        q = ca.get("questions_asked")
        if not isinstance(q, int) or isinstance(q, bool) or not (0 <= q <= 5):
            errs.append("INVALID_CLARIFICATION_AUDIT: questions_asked must be 0..5")
        cats = ca.get("categories")
        if not isinstance(cats, dict) or (v24 and len(cats) < 10) or any(str(v) not in _CLARIFY_STATES for v in (cats or {}).values()):
            errs.append("INVALID_CLARIFICATION_AUDIT: requires 10 ambiguity categories with clear|resolved|deferred|outstanding")
    if htype == "plan_packet":
        if isinstance(sq := payload.get("spec_quality_audit"), dict):
            it = sq.get("iterations_used")
            if not isinstance(it, int) or isinstance(it, bool) or not (1 <= it <= 3) or sq.get("all_mandatory_passed") is not True or int(sq.get("unresolved_clarifications") or 0) > 0 or int(sq.get("impl_leaks") or 0) > 0:
                errs.append("SPEC_QUALITY_AUDIT_FAILED: iterations_used must be 1..3 with all_mandatory_passed=true and 0 leaks/clarifications")
        if isinstance(con := payload.get("constitution_audit"), dict):
            if con.get("pre_design_passed") is not True or con.get("post_design_passed") is not True:
                if not (con.get("owner_exception_ids") or []):
                    errs.append("CONSTITUTION_AUDIT_FAILED: failed constitution check requires LAW-05 owner_exception_ids")
    if htype == "review_packet" and payload.get("review_subject") == "sdd_spec":
        verdict = str(payload.get("verdict") or "").strip()
        is_app = verdict in ("approved", "approved_with_residual_waiver")
        sa = payload.get("spec_analysis")
        if isinstance(sa, dict):
            fnds = sa.get("findings") if isinstance(sa.get("findings"), list) else []
            crits = [f for f in fnds if isinstance(f, dict) and str(f.get("severity") or "").upper() == "CRITICAL"]
            if len(fnds) > 50 or sa.get("read_only") is not True:
                errs.append("INVALID_SPEC_ANALYSIS_PAYLOAD: read_only must be true and findings <= 50")
            if any(not isinstance(f, dict) or not _PASS_ID_RE.match(str(f.get("pass_id") or "")) for f in fnds):
                errs.append("INVALID_SPEC_ANALYSIS_PASS_ID: findings must use stable A1..F# IDs")
            if is_app and (crits or int(sa.get("critical_count") or 0) > 0):
                errs.append("CRITICAL_SPEC_ANALYSIS_BLOCKS_APPROVAL: CRITICAL findings prohibit Stage 1 approval")
        dq_req = bool(require_domain_checks and v24 and is_app)
        dq = validate_domain_quality_checks(payload.get("domain_quality_checks"), required=dq_req, require_all_pass=is_app)
        if not dq["passed"] and (is_app or payload.get("domain_quality_checks") is not None):
            errs.extend(dq["errors"])
    return {"passed": not errs, "errors": errs, **({"error": errs[0]} if errs else {})}


def run_layer_a_spec_audit(repo_root: Path, docs: Sequence[Tuple[str, str]], ents: Dict[str, Dict[str, Dict[str, Any]]], *, policy: Optional[Dict[str, Any]] = None, constitution_path: Optional[str] = None, data_model_path: Optional[str] = None, feature_dir: Optional[str] = None, strict_v24: bool = False) -> Dict[str, Any]:
    ov_rel = str(((policy or {}).get("docs") or {}).get("overview_roadmap_path") or "docs/PROJECT-OVERVIEW.md")
    const = resolve_constitution(repo_root, explicit=constitution_path, overview_rel=ov_rel)
    findings: List[Dict[str, Any]] = []
    errors: List[str] = list(const["errors"])
    warnings: List[str] = list(const["warnings"])
    combined = "\n\n".join(txt for _, txt in docs)
    dm_text = combined
    if data_model_path and (dmp := (Path(data_model_path) if Path(data_model_path).is_absolute() else (repo_root / data_model_path))).is_file():
        dm_text = dm_text + "\n\n" + dmp.read_text(encoding="utf-8", errors="replace")
    fields = extract_canonical_data_fields(dm_text)
    ef_res = check_entity_field_coverage(fields, ents.get("TASK") or {}) if ents.get("TASK") else {"total": len(fields), "cited": 0, "uncited": [], "cited_by_impl_tasks": {}, "contradictions": []}
    for uc in ef_res["uncited"]:
        findings.append({"pass_id": f"E{len(findings) + 1}", "audit_layer": "layer_a_deterministic", "severity": "HIGH", "locations": [uc], "summary": f"Constrained field {uc} uncited by non-test implementing TASK-*"})
        if strict_v24:
            errors.append(f"UNCITED_ENTITY_FIELD ({uc}): constrained field missing implementing TASK-* citation")
    findings.extend(ef_res["contradictions"])
    if strict_v24:
        errors.extend(f"ENTITY_FIELD_CONTRADICTION: {c['summary']}" for c in ef_res["contradictions"])
    for rid, r in sorted((ents.get("REQ") or {}).items()):
        if m := _REQ_IMPL_LEAK_RE.search(str(r.get("body") or "")):
            msg = f"REQ_IMPL_LEAK ({rid}): implementation detail '{m.group(0).strip()}' leaked into requirement"
            findings.append({"pass_id": f"C{len(findings) + 1}", "audit_layer": "layer_a_deterministic", "severity": "HIGH", "locations": [rid], "summary": msg})
            if strict_v24:
                errors.append(msg)
    us_matches = _US_HEAD_RE.findall(combined)
    p1_count = sum(1 for a, b in us_matches if (a or b).upper() == "P1")
    if p1_count >= 3:
        warnings.append(f"MVP_PRIORITY_INFLATION: {p1_count} user stories marked P1; narrow MVP cut")
    if us_matches and not _INDEP_TEST_RE.search(combined):
        warnings.append("MISSING_US_INDEPENDENT_TEST: user stories should declare Independent Test criteria")
    acc_contracts, acc_errs = validate_acceptance_contracts_v24(ents.get("ACC") or {}, strict_v24=strict_v24)
    errors.extend(acc_errs)
    fdir_p = (Path(feature_dir) if Path(feature_dir).is_absolute() else (repo_root / feature_dir)) if feature_dir else None
    ck_res = check_speckit_checklists_readonly(fdir_p) if fdir_p is not None else {"found": False, "passed": True, "errors": [], "unchecked": []}
    if not ck_res["passed"] and strict_v24:
        errors.extend(ck_res["errors"])
    overflow = max(0, len(findings) - 50)
    shown = findings[:50]
    counts = {sev: sum(1 for f in findings if f.get("severity") == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return {
        "gate_id": "v0-spec-audit", "passed": not errors, "constitution": const, "entity_field_coverage": ef_res,
        "acceptance_contracts": acc_contracts, "speckit_checklists": ck_res,
        "spec_analysis_layer_a": {"counts": counts, "findings": shown, "overflow_count": overflow, "read_only": True},
        "errors": errors, "warnings": warnings,
    }


__all__ = [
    "check_entity_field_coverage", "check_speckit_checklists_readonly", "extract_canonical_data_fields",
    "parse_acceptance_contract", "resolve_constitution", "run_layer_a_spec_audit",
    "validate_acceptance_contracts_v24", "validate_domain_quality_checks", "validate_stage1_cognitive_audits",
]
