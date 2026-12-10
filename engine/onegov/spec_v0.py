"""1GOV Layer 5 Stage 1 Discover & Plan V0 Quality Funnel."""
from __future__ import annotations

import argparse, hashlib, json, re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from onegov import PLUGIN_ROOT
from onegov.capsule import build_index
from onegov.common import normalize_spec_key
from onegov.gates import check_cli_root_hygiene, check_handoff_envelope, classify_risk_tier, run_bundled_script, run_v0_sync_governance, validate_project_policy
from onegov.gates_v1 import resolve_formal_modules_union
from onegov.roles_data import load_policy_docs_safe
from onegov.roles_flow import mark_stage1_plan_pending_review
from onegov.state import record_gate_receipt

_ID_CORE = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_ID_RES = {p: re.compile(rf"(?<![A-Za-z0-9_-])({p}-{_ID_CORE})(?![A-Za-z0-9_-])") for p in ("SC", "INV", "NG", "MS", "INT", "REQ")}
_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
_ANY_HEAD_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_REQ_HEAD_RE = re.compile(rf"^(#{{1,6}})\s+(?:\*\*)?(REQ-{_ID_CORE})(?:\*\*)?(?=\s|$|[:—\-–\[(\)])")
_REQ_BUL_RE = re.compile(rf"^(\s*)-\s+(?:\[[ xX]\]\s+)?(?:\*\*)?(REQ-{_ID_CORE})(?:\*\*)?(?=\s*[:—\-–\[]|\s+\S)")
_MILESTONE_REF_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?Milestone(?:\s+Ref)?(?:\*\*)?\s*:\s*(.*)$", re.I | re.M)
_STAGE_ID_RE = re.compile(r"^\s*-\s+\*\*Stage ID:\*\*\s*`?([A-Za-z0-9._-]+)`?", re.M)
_PH_TOKEN_RE = re.compile(r"(?i:\[NEEDS\s+CLARIFICATION[^\]]*\])|(?<![A-Za-z0-9_-])(?:TBD|TODO)(?![A-Za-z0-9_-])|(?i:(?<![A-Za-z0-9_-])(?:tbd|todo)\s*:)")
_ANGLE_PH_RE = re.compile(r"\A<[^>\n]{1,120}>\Z")
_EMPTY_METRIC_VALS = frozenset({"", "-", "—", "–", "none", "n/a", "na", "null", "nil"})
_META_IGNORE_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:Explore\s+Context\s+Ref|Requirements\s+Source|Protected\s+Zones\s+Touched)(?:\s*\([^)]*\))?(?:\*\*)?\s*:", re.I)
_STATE_SIGNAL_RE = re.compile(
    r"(?:<state_dir>|state_dir|external_state|~/\.local/state|~/\.config|"
    r"\b(?:sqlite|postgres(?:ql)?|mysql|mongodb|redis|dynamodb|firestore|supabase|indexeddb|localstorage|sessionstorage|"
    r"database|db\s+(?:table|schema|store|read|write)|persistent\s+(?:state|storage|store|file|writes?)|"
    r"external\s+(?:state|storage|store|db|database|file)|state\s+(?:file|store|storage)|telemetry\s+(?:file|store)|"
    r"persist(?:s|ed|ing|ence)?\s+(?:to|in|into|on)|(?:reads?|writes?|stored|saved)\s+(?:from|to|in)\s+(?:disk|file|db|database|storage|state|json|yaml|sqlite))\b|"
    r"\b(?:read|reads|write|writes|persist|persists|store|stores|save|saves)\b[^\n.]{0,40}\b[\w./-]+\.(?:json|yaml|yml|toml|csv|sqlite|db)\b|"
    r"\b[\w./-]+\.(?:sqlite|db|jsonl|parquet)\b)", re.I,
)
_UI_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z0-9_./*-]+\.(?:html|css|jsx|tsx|vue|svelte))(?![A-Za-z0-9_])", re.I)
_VISUAL_EV_RE = re.compile(r"\bscreenshot_and_log\b", re.I)
_SSOT_HEAD_RE = re.compile(r"(?:data\s+source|lifecycle\s+truth|\bssot\b)", re.I)
_WIREFRAME_HEAD_RE = re.compile(r"(?:wireframe|(?:ux/ui|ui)\b[^\n]*(?:interaction|layout|contract))", re.I)
_LAYOUT_SIGNAL_RE = re.compile(r"(?:\b(?:layout|wireframe|region|panel|grid|sidebar|header|canvas|viewport|column|zone|toolbar|nav(?:bar|igation)?|screen)\b|\+---|\|---|\u250c|\u2502)", re.I)
_INTERACTION_SIGNAL_RE = re.compile(r"(?:\b(?:interaction|flow|click|drag|drop|hover|focus|submit|select|navigate|toggle|modal|drawer|keyboard|trigger|transition|action|state)\b|->|\u2192)", re.I)
_TYPE_TO_WF: Dict[str, str] = {
    "discover_packet": "stage1-discover.yaml", "explore_packet": "stage1-explore.yaml", "plan_packet": "stage1-plan.yaml",
    "build_packet": "stage2-build.yaml", "debug_packet": "stage2-debug.yaml", "review_packet": "stage2-review.yaml",
    "appeal_packet": "stage2-review.yaml", "verify_phase1_seal": "stage2-verify.yaml",
    "verify_phase2_report": "stage2-verify.yaml", "converge_packet": "stage2-converge.yaml",
}

def _strip_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)

def _strip_non_body(text: str) -> str:
    out, fence = [], None
    for ln in _strip_comments(text).splitlines():
        s = ln.lstrip()
        if fence is None:
            m = re.match(r"^(`{3,}|~{3,})", s)
            fence = (m.group(1)[0], len(m.group(1))) if m else None
            out.append("" if fence else ln)
        else:
            fence = None if re.match(rf"^{re.escape(fence[0])}{{{fence[1]},}}\s*$", s) else fence
            out.append("")
    return "\n".join(out)

def _resolve_doc_path(raw: str, repo: Path) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else ((repo / p) if (repo / p).exists() else p.resolve())

def _extract_spec_stage_id(paths: Sequence[Path]) -> Optional[str]:
    for p in paths:
        if p.is_file() and (m := _STAGE_ID_RE.search(_strip_non_body(p.read_text(encoding="utf-8", errors="replace")))):
            return m.group(1).strip() or None
    return None

def _cell_invalid(raw: str, *, allow_na: bool = False) -> bool:
    s = raw.strip().strip("`*").strip()
    return (not s) or bool(_ANGLE_PH_RE.match(s) or _PH_TOKEN_RE.search(s)) or ((not allow_na) and s.lower() in _EMPTY_METRIC_VALS)

def _col_idx(hdrs: Sequence[str], kws: Sequence[str]) -> Optional[int]:
    return next((i for i, h in enumerate(hdrs) if any(k in h for k in kws)), None)

def _cell(row: Sequence[str], idx: Optional[int]) -> str:
    return row[idx] if (idx is not None and idx < len(row)) else ""

def _parse_tables(cleaned: str) -> List[Dict[str, Any]]:
    lines, tables, cur_head, i = cleaned.splitlines(), [], "", 0
    srow = lambda ln: [c.strip() for c in ln.strip().strip("|").split("|")]
    while i < len(lines):
        if hm := _ANY_HEAD_RE.match(lines[i]):
            cur_head = hm.group(2).strip()
        if i + 1 < len(lines) and "|" in lines[i] and _TABLE_SEP_RE.match(lines[i + 1]):
            hdrs, rows, j = [h.lower().strip() for h in srow(lines[i])], [], i + 2
            while j < len(lines) and "|" in lines[j] and lines[j].strip() and not _TABLE_SEP_RE.match(lines[j]):
                rows.append((j + 1, srow(lines[j])))
                j += 1
            tables.append({"heading": cur_head, "headers": hdrs, "rows": rows})
            i = j
            continue
        i += 1
    return tables

def _parse_req_blocks(cleaned: str) -> Dict[str, str]:
    blocks, cur, buf = {}, None, []
    for ln in cleaned.splitlines():
        hm, ah = _REQ_HEAD_RE.match(ln), _ANY_HEAD_RE.match(ln)
        if hm:
            if cur:
                blocks[cur[0]] = "\n".join(buf)
            cur, buf = (hm.group(2), len(hm.group(1)), "h"), [ln]
        elif ah and cur and (cur[2] == "b" or len(ah.group(1)) <= cur[1]):
            blocks[cur[0]] = "\n".join(buf)
            cur, buf = None, []
        elif cur is None or cur[2] == "b":
            if bm := _REQ_BUL_RE.match(ln):
                ind = len(bm.group(1))
                if cur and cur[2] == "b" and ind > cur[1]:
                    buf.append(ln)
                else:
                    if cur:
                        blocks[cur[0]] = "\n".join(buf)
                    cur, buf = (bm.group(2), ind, "b"), [ln]
            elif cur and cur[2] == "b":
                if not ln.strip() or (len(ln) - len(ln.lstrip(" "))) <= cur[1]:
                    blocks[cur[0]] = "\n".join(buf)
                    cur, buf = None, []
                else:
                    buf.append(ln)
        elif cur:
            buf.append(ln)
    if cur:
        blocks[cur[0]] = "\n".join(buf)
    if not blocks:
        for tbl in _parse_tables(cleaned):
            for _, cells in tbl["rows"]:
                if m := _ID_RES["REQ"].search(_cell(cells, 0)):
                    blocks.setdefault(m.group(1), " | ".join(cells))
    return blocks


def resolve_overview_path(args: Any, repo: Path, policy: Dict[str, Any], phase: str) -> Tuple[Optional[Path], Optional[str]]:
    """Resolve overview path: explicit --overview -> --spec (discover) -> policy default."""
    if ov_raw := str(getattr(args, "overview", None) or "").strip():
        p = _resolve_doc_path(ov_raw, repo)
        return (p, None) if p.is_file() else (None, f"OVERVIEW_FILE_NOT_FOUND: '{ov_raw}' not found")
    if phase == "discover" and (sp_raw := str(getattr(args, "spec", None) or "").strip()):
        p = _resolve_doc_path(sp_raw, repo)
        return (p, None) if p.is_file() else (None, f"OVERVIEW_FILE_NOT_FOUND: '{sp_raw}' not found")
    default_rel = load_policy_docs_safe(repo, policy)["overview_roadmap_path"]
    p = _resolve_doc_path(default_rel, repo)
    if p.is_file():
        return p, None
    return (None, f"OVERVIEW_FILE_NOT_FOUND: '{default_rel}' not found") if phase == "discover" else (None, None)


def run_discover_v0(overview_path: Path) -> Dict[str, Any]:
    """Validate Stage 1.1 Discover overview doc: SC-* (+5 fields), INV-*, NG-*, MS-*, INT-* table."""
    if not overview_path.is_file():
        err = f"OVERVIEW_FILE_NOT_FOUND: '{overview_path}' not found"
        return {"gate_id": "v0-discover-quality", "passed": False, "overview_path": str(overview_path), "error": err, "errors": [err], "counts": {}}
    cleaned = _strip_non_body(overview_path.read_text(encoding="utf-8", errors="replace"))
    errors, sc_ids, int_ids = [], set(), set()
    for tbl in _parse_tables(cleaned):
        hdrs = tbl["headers"]
        cols = (("Baseline", _col_idx(hdrs, ("baseline",)), True), ("Floor", _col_idx(hdrs, ("floor", "passable", "minimum")), False), ("Target", _col_idx(hdrs, ("target", "goal")), False), ("Verification Signal", _col_idx(hdrs, ("signal", "verification", "measure")), False))
        c_cnt = _col_idx(hdrs, ("counter", "guardrail"))
        for rln, cells in tbl["rows"]:
            if m_sc := _ID_RES["SC"].search(_cell(cells, 0)):
                sid = m_sc.group(1)
                sc_ids.add(sid)
                if c_cnt is None or _cell_invalid(_cell(cells, c_cnt)):
                    errors.append(f"SC_MISSING_COUNTER_METRIC ({sid}): non-empty Counter-Metric required (line {rln})")
                if miss := [lbl for lbl, ci, ana in cols if ci is None or _cell_invalid(_cell(cells, ci), allow_na=ana)]:
                    errors.append(f"SC_INCOMPLETE_ROW ({sid}): missing/placeholder {', '.join(miss)} (line {rln})")
            if (m_int := _ID_RES["INT"].search(_cell(cells, 0))) and len(cells) >= 2 and not _cell_invalid(_cell(cells, 1)):
                int_ids.add(m_int.group(1))
    inv_ids, ng_ids, ms_ids = (sorted(set(_ID_RES[k].findall(cleaned))) for k in ("INV", "NG", "MS"))
    for cond, msg in (
        (not sc_ids, "MISSING_DISCOVER_SC: discover overview requires >= 1 structured SC-* table row"),
        (not inv_ids, "MISSING_DISCOVER_INV: discover overview requires >= 1 INV-* invariant"),
        (not ng_ids, "MISSING_DISCOVER_NG: discover overview requires >= 1 NG-* non-goal"),
        (not ms_ids, "MISSING_DISCOVER_MS: discover overview requires >= 1 MS-* milestone"),
        (not int_ids, "MISSING_OWNER_INTENT_INT: discover overview requires >= 1 verbatim INT-* row in Owner Must-Have Intent table"),
    ):
        if cond:
            errors.append(msg)
    return {
        "gate_id": "v0-discover-quality", "passed": not errors, "overview_path": str(overview_path),
        "counts": {"sc": len(sc_ids), "inv": len(inv_ids), "ng": len(ng_ids), "ms": len(ms_ids), "int": len(int_ids)},
        "ids": {"sc_ids": sorted(sc_ids), "inv_ids": inv_ids, "ng_ids": ng_ids, "ms_ids": ms_ids, "int_ids": sorted(int_ids)},
        **({"error": errors[0]} if errors else {}), "errors": errors,
    }


def check_req_overview_alignment(req_path: Path, overview_path: Path) -> Dict[str, Any]:
    """Verify every SC/INV/NG cited in requirements exists in overview and 100% of active-milestone INT-* map to REQ-*."""
    for lbl, fp in (("requirements", req_path), ("overview", overview_path)):
        if not fp.is_file():
            err = f"ALIGNMENT_INPUT_NOT_FOUND: {lbl} file '{fp}' not found"
            return {"gate_id": "v0-req-overview-alignment", "passed": False, "error": err, "errors": [err]}
    req_c, ov_c = _strip_non_body(req_path.read_text(encoding="utf-8", errors="replace")), _strip_non_body(overview_path.read_text(encoding="utf-8", errors="replace"))
    ov_sets = {p: set(_ID_RES[p].findall(ov_c)) for p in ("SC", "INV", "NG")}
    ghost_refs = [rid for p in ("SC", "INV", "NG") for rid in sorted(set(_ID_RES[p].findall(req_c)) - ov_sets[p])]
    errors = [f"GHOST_OVERVIEW_REF ({rid}): cited in {req_path.name} but absent from {overview_path.name}" for rid in ghost_refs]
    int_ms_map: Dict[str, Set[str]] = {}
    for tbl in _parse_tables(ov_c):
        c_ms = _col_idx(tbl["headers"], ("milestone", "ms", "stage"))
        for _, cells in tbl["rows"]:
            if m_int := _ID_RES["INT"].search(_cell(cells, 0)):
                ms_src = _cell(cells, c_ms) if c_ms is not None else " ".join(cells[1:])
                int_ms_map.setdefault(m_int.group(1), set()).update(_ID_RES["MS"].findall(ms_src))
    ms_match = _MILESTONE_REF_RE.search(req_c)
    active_ms = set(_ID_RES["MS"].findall(ms_match.group(1))) if ms_match else set()
    req_ints = sorted(iid for iid, mss in int_ms_map.items() if (not active_ms) or (not mss) or bool(mss & active_ms))
    covered_ints = {iid for body in _parse_req_blocks(req_c).values() for iid in _ID_RES["INT"].findall(body)}
    uncovered = [iid for iid in req_ints if iid not in covered_ints]
    errors.extend(f"UNCOVERED_OWNER_INTENT ({iid}): active-milestone intent from {overview_path.name} not traced in any REQ-* block" for iid in uncovered)
    return {
        "gate_id": "v0-req-overview-alignment", "passed": not errors, "req_path": str(req_path), "overview_path": str(overview_path),
        "active_milestones": sorted(active_ms), "required_int_ids": req_ints, "covered_int_ids": sorted(covered_ints & set(req_ints)),
        "ghost_refs": ghost_refs, "uncovered_int_ids": uncovered, **({"error": errors[0]} if errors else {}), "errors": errors,
    }


def _extract_wireframe_body(des_no_comments: str) -> Optional[str]:
    lvl, buf = None, []
    for ln in des_no_comments.splitlines():
        if hm := _ANY_HEAD_RE.match(ln):
            if lvl is not None and len(hm.group(1)) <= lvl:
                break
            if lvl is None and _WIREFRAME_HEAD_RE.search(hm.group(2)):
                lvl = len(hm.group(1))
                continue
        if lvl is not None:
            buf.append(ln)
    return "\n".join(buf) if lvl is not None else None


def check_design_ssot_and_ui(des_path: Path, tasks_path: Optional[Path] = None) -> Dict[str, Any]:
    """Verify SSOT truth table for stateful designs and UX/UI Wireframe Contract for UI surfaces."""
    if not des_path.is_file():
        err = f"DESIGN_FILE_NOT_FOUND: '{des_path}' not found"
        return {"gate_id": "v0-design-ssot-ui", "passed": False, "error": err, "errors": [err]}
    des_raw = des_path.read_text(encoding="utf-8", errors="replace")
    des_no_c, des_c = _strip_comments(des_raw), _strip_non_body(des_raw)
    tsk_c = _strip_non_body(tasks_path.read_text(encoding="utf-8", errors="replace")) if (tasks_path and tasks_path.is_file()) else ""
    needs_ssot = bool(_STATE_SIGNAL_RE.search("\n".join(ln for ln in des_c.splitlines() if not _META_IGNORE_RE.match(ln))))
    has_ssot = any(
        [r for _, r in tbl["rows"] if len(r) >= 3 and not _cell_invalid(r[0]) and not _cell_invalid(r[1])]
        and ((_col_idx(tbl["headers"], ("writer", "ssot", "owner", "truth")) is not None and _col_idx(tbl["headers"], ("artifact", "state", "source", "store", "table", "file", "data", "entity")) is not None) or (_SSOT_HEAD_RE.search(tbl["heading"]) and len(tbl["headers"]) >= 3))
        for tbl in _parse_tables(des_c)
    )
    ui_signals = sorted(dict.fromkeys(_UI_PATH_RE.findall(f"{des_c}\n{tsk_c}") + _VISUAL_EV_RE.findall(f"{des_c}\n{tsk_c}")))
    needs_ui = bool(ui_signals)
    wf_body = _extract_wireframe_body(des_no_c)
    wf_clean = re.sub(r"<[^>\n]{2,120}>", "", wf_body or "")
    wf_ph = _PH_TOKEN_RE.search(wf_clean) if wf_body is not None else None
    has_wf = bool(wf_body is not None and not wf_ph and _LAYOUT_SIGNAL_RE.search(wf_clean) and _INTERACTION_SIGNAL_RE.search(wf_clean) and _ID_RES["INT"].search(wf_clean))
    ui_err = (
        f"UNRESOLVED_UI_WIREFRAME_PLACEHOLDER: UI wireframe contains unresolved placeholder '{wf_ph.group(0).strip()}'"
        if (wf_body is not None and wf_ph is not None)
        else f"MISSING_UI_WIREFRAME_CONTRACT: UI surface ({', '.join(ui_signals[:4])}) requires UX/UI Wireframe & Interaction Contract (layout, interaction flow, INT-* mapping)"
    )
    errors = (
        (["MISSING_DESIGN_SSOT_TABLE: stateful design requires Data Source & Lifecycle Truth (SSOT) table"] if (needs_ssot and not has_ssot) else [])
        + ([ui_err] if (needs_ui and not has_wf) else [])
    )
    return {
        "gate_id": "v0-design-ssot-ui", "passed": not errors, "des_path": str(des_path), "tasks_path": str(tasks_path) if tasks_path else None,
        "needs_ssot": needs_ssot, "has_ssot_table": has_ssot, "needs_ui_wireframe": needs_ui, "ui_signals": ui_signals,
        "has_ui_wireframe": has_wf, **({"error": errors[0]} if errors else {}), "errors": errors,
    }


def _run_phase_checks(
    args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path,
    spec_docs: Sequence[str], sid: Optional[str], resolve_pol_fn: Callable[..., Tuple[Path, Optional[Path]]], sub: Dict[str, Any],
) -> Optional[Path]:
    phase = str(getattr(args, "phase", None) or "").strip().lower()
    if phase == "discover":
        ov_p, ov_err = resolve_overview_path(args, repo, policy, "discover")
        sub["discover_v0"] = {"gate_id": "v0-discover-quality", "passed": False, "error": ov_err, "errors": [ov_err]} if (ov_err or ov_p is None) else run_discover_v0(ov_p)
        return ov_p
    if not (phase or getattr(args, "check_traceability", False) or getattr(args, "check_parallel_contracts", False)):
        return None
    if phase not in ("requirements", "design", "tasks") or not spec_docs:
        sub["sdd_trace"] = {"passed": False, "error": "MISSING_SDD_TRACE_INPUTS: require --phase (discover|requirements|design|tasks) and spec inputs"}
        return None
    eff_sid = sid or _extract_spec_stage_id([_resolve_doc_path(str(d), repo) for d in spec_docs])
    pol_p, _ = resolve_pol_fn(repo, state_dir, None)
    fpairs = (("--spec", getattr(args, "spec", None)), ("--req", getattr(args, "req", None)), ("--des", getattr(args, "des", None)), ("--tasks", getattr(args, "tasks", None)))
    sa = ["--phase", phase, "--policy", str(pol_p), "--json"] + (["--check-parallel-contracts"] if getattr(args, "check_parallel_contracts", False) else []) + (["--strict-quality"] if getattr(args, "strict_quality", False) else []) + [x for fl, v in fpairs if v for x in (fl, str(_resolve_doc_path(str(v), repo)))]
    sr = run_bundled_script("skills/1gov-plan/scripts/sdd-trace-check.py", sa, state_dir=state_dir, task_id=getattr(args, "task_id", None), stage_id=eff_sid, workflow_id="stage1/plan")
    sub["sdd_trace"] = sr["parsed"] or {"passed": sr["passed"], "stderr": sr["stderr"]}
    if phase == "requirements" or (phase in ("design", "tasks") and getattr(args, "overview", None)):
        ov_p, ov_err = resolve_overview_path(args, repo, policy, phase)
        req_raw = getattr(args, "req", None) or getattr(args, "spec", None)
        if ov_err:
            sub["req_overview_alignment"] = {"gate_id": "v0-req-overview-alignment", "passed": False, "error": ov_err, "errors": [ov_err]}
        elif ov_p is not None and req_raw:
            sub["req_overview_alignment"] = check_req_overview_alignment(_resolve_doc_path(str(req_raw), repo), ov_p)
    if phase in ("design", "tasks") and (des_raw := getattr(args, "des", None) or getattr(args, "spec", None)):
        tsk_raw = getattr(args, "tasks", None) or (getattr(args, "spec", None) if phase == "tasks" else None)
        sub["design_ssot_ui"] = check_design_ssot_and_ui(_resolve_doc_path(str(des_raw), repo), tasks_path=_resolve_doc_path(str(tsk_raw), repo) if tsk_raw else None)
    if phase == "tasks" and all(bool(sub[k].get("passed")) for k in ("sdd_trace", "design_ssot_ui", "req_overview_alignment") if k in sub):
        sdd_r = sub["sdd_trace"]
        norm_specs = list(dict.fromkeys(normalize_spec_key(_resolve_doc_path(str(d), repo), repo) for d in spec_docs))
        raw_t = getattr(args, "tasks", None) or getattr(args, "spec", None) or spec_docs[-1]
        mark_stage1_plan_pending_review(state_dir, eff_sid or str(sdd_r.get("stage_id") or "").strip() or "STAGE-ACTIVE", spec_files=norm_specs, primary_tasks_path=normalize_spec_key(_resolve_doc_path(str(raw_t), repo), repo), has_visual_acc=bool(sdd_r.get("has_visual_acc", False)), visual_acc_ids=list(sdd_r.get("visual_acc_ids") or []))
    return None


def run_v0_gate(
    args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path, *,
    resolve_pol_fn: Callable[[Path, Path, Optional[str]], Tuple[Path, Optional[Path]]],
    load_struct_fn: Callable[[str], Any], load_ctx_fn: Callable[[argparse.Namespace], Optional[Dict[str, Any]]],
    run_mandatory_fn: Callable[[str, Dict[str, Any], Path, Optional[Dict[str, Any]]], Dict[str, Any]],
    evaluate_fn: Callable[[Sequence[Tuple[str, Dict[str, Any]]]], Tuple[bool, Optional[str]]],
    head_sha_fn: Callable[[Path], str],
) -> Dict[str, Any]:
    """Run full V0 structural, Discover/Plan quality funnel, mandatory-skill, index & receipt gate."""
    pp = validate_project_policy(repo)
    sub: Dict[str, Any] = {"sync": run_v0_sync_governance(PLUGIN_ROOT, repo_root=repo, state_dir=state_dir), "project_policy": {k: v for k, v in pp.items() if k != "policy"}, "cli_hygiene": check_cli_root_hygiene(repo, policy)}
    spec_docs = [v for v in (getattr(args, "spec", None), getattr(args, "req", None), getattr(args, "des", None), getattr(args, "tasks", None)) if v]
    sid = (getattr(args, "stage_id", None) or "").strip() or None
    ov_resolved = _run_phase_checks(args, repo, policy, state_dir, spec_docs, sid, resolve_pol_fn, sub)
    if getattr(args, "verify_mandatory_skills", False) and not getattr(args, "handoff", None):
        sub["mandatory_skills"] = {"passed": False, "error": "MISSING_HANDOFF_FOR_MANDATORY_SKILLS: pass --handoff"}
    ho: Optional[Dict[str, Any]] = None
    if getattr(args, "handoff", None):
        ho = load_struct_fn(args.handoff)
        sub["handoff"] = check_handoff_envelope(ho, policy)
        if getattr(args, "verify_mandatory_skills", False):
            wf_n = getattr(args, "workflow", None) or _TYPE_TO_WF.get(str(ho.get("handoff_type", "")), "")
            sub["mandatory_skills"] = run_mandatory_fn(wf_n, ho, state_dir, load_ctx_fn(args)) if wf_n else {"passed": False, "error": "UNKNOWN_WORKFLOW_FOR_HANDOFF: pass --workflow"}
    if getattr(args, "classify_risk", False):
        sub["risk_tier"] = classify_risk_tier(repo, getattr(args, "base", None) or "HEAD", policy, state_dir)
    if getattr(args, "resolve_formal_labels", False):
        sub["formal_labels"] = {"passed": True, "v3_modules": resolve_formal_modules_union("V3", policy, handoff=ho), "v4_modules": resolve_formal_modules_union("V4", policy, handoff=ho)}
    if getattr(args, "build_index", False):
        idx_docs = list(spec_docs) or ([str(ov_resolved)] if ov_resolved is not None else [])
        miss = [str(d) for d in idx_docs if not _resolve_doc_path(str(d), repo).is_file()]
        min_l = int(policy.get("size_caps", {}).get("index_sharding_min_lines", 250))
        sub["indexes"] = {"passed": False, "error": "MISSING_INDEX_INPUT", "missing": miss, "files": []} if (not idx_docs or miss) else {"passed": True, "files": [build_index(_resolve_doc_path(str(d), repo).resolve(), min_lines=min_l) for d in idx_docs]}
    ok, _ = evaluate_fn(list(sub.items()))
    res: Dict[str, Any] = {"rigor": "V0", "passed": ok, "checks": sub}
    sha = (head_sha_fn(repo) or "").strip() or "UNBORN"
    rec_phase = str(getattr(args, "phase", None) or "").strip().lower() or "sync"
    dig = hashlib.sha256(json.dumps(res, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
    record_gate_receipt(state_dir, sha, "V0", ok, details_digest=dig, skipped=False, phase=rec_phase, backend="builtin_v0")
    return res
