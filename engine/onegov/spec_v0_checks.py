from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_ID_CORE = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_ID_RES = {p: re.compile(rf"(?<![A-Za-z0-9_-])({p}-{_ID_CORE})(?![A-Za-z0-9_-])") for p in ("SC", "INV", "NG", "MS", "INT", "REQ")}
_CLAUSE_TOKEN_RE = re.compile(r"\A([A-Za-z](?:[A-Za-z0-9._-]*[A-Za-z0-9]))")
_RESERVED_SDD_PREFIXES = frozenset({"SC", "INV", "NG", "MS", "INT", "UNK", "REQ", "DES", "TASK", "ACC", "STAGE"})
_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
_ANY_HEAD_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_REQ_HEAD_RE = re.compile(rf"^(#{{1,6}})\s+(?:\*\*)?(REQ-{_ID_CORE})(?:\*\*)?(?=\s|$|[:—\-–\[(\).;,])")
_REQ_BUL_RE = re.compile(rf"^(\s*)-\s+(?:\[[ xX]\]\s+)?(?:\*\*)?(REQ-{_ID_CORE})(?:\*\*)?(?=\s*[:—\-–\[.;,]|\s+\S)")
_MILESTONE_LABEL_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:milestone(?:\s+ref)?|cot\s+moc(?:\s+tham\s+chieu)?|chang(?:\s+tham\s+chieu)?)(?:\*\*)?\s*:$")
_STAGE_LABEL_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:stage\s+id|ma\s+chang)(?:\*\*)?\s*:$")
_STAGE_VAL_RE = re.compile(r"`?([A-Za-z0-9._-]+)`?")
_PH_TOKEN_RE = re.compile(r"(?i:\[NEEDS\s+CLARIFICATION[^\]]*\])|(?<![A-Za-z0-9_-])(?:TBD|TODO)(?![A-Za-z0-9_-])|(?i:(?<![A-Za-z0-9_-])(?:tbd|todo)\s*:)")
_ANGLE_PH_RE = re.compile(r"\A<[^>\n]{1,120}>\Z")
_EMPTY_METRIC_VALS = frozenset({"", "-", "—", "–", "none", "n/a", "na", "null", "nil", "khong ap dung", "khong co"})
_META_IGNORE_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:Explore\s+Context\s+Ref|Requirements\s+Source|Protected\s+Zones\s+Touched)(?:\s*\([^)]*\))?(?:\*\*)?\s*:", re.I)
_STATE_SIGNAL_RE = re.compile(
    r"(?:<state_dir>|state_dir|external_state|~/\.local/state|~/\.config|"
    r"\b(?:sqlite|postgres(?:ql)?|mysql|mongodb|redis|dynamodb|firestore|supabase|indexeddb|localstorage|sessionstorage|"
    r"database|db\s+(?:table|schema|store|read|write)|persistent\s+(?:state|storage|store|file|writes?)|"
    r"external\s+(?:state|storage|store|db|database|file)|state\s+(?:file|store|storage)|telemetry\s+(?:file|store)|"
    r"persist(?:s|ed|ing|ence)?\s+(?:to|in|into|on)|(?:reads?|writes?|stored|saved)\s+(?:from|to|in)\s+(?:disk|file|db|database|storage|state|json|yaml|sqlite)|"
    r"co\s+so\s+du\s+lieu|luu\s+tru\s+trang\s+thai)\b|"
    r"\b(?:read|reads|write|writes|persist|persists|store|stores|save|saves)\b[^\n.]{0,40}\b[\w./-]+\.(?:json|yaml|yml|toml|csv|sqlite|db)\b|"
    r"\b[\w./-]+\.(?:sqlite|db|jsonl|parquet)\b)", re.I,
)
_UI_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])(?:[A-Za-z0-9_./*-]+\.(?:html|css|jsx|tsx|vue|svelte))(?![A-Za-z0-9_])", re.I)
_VISUAL_EV_RE = re.compile(r"\bscreenshot_and_log\b", re.I)
_SSOT_HEAD_RE = re.compile(r"(?:data\s+source|lifecycle\s+truth|\bssot\b|bang\s+nguon\s+du\s+lieu|nguon\s+du\s+lieu|vong\s+doi\s+du\s+lieu)")
_WIREFRAME_HEAD_RE = re.compile(r"(?:wireframe|(?:ux/ui|ui)\b[^\n]*(?:interaction|layout|contract)|hop\s+dong\s+khung\s+day|khung\s+day|giao\s+dien[^\n]*(?:bo\s+cuc|tuong\s+tac|hop\s+dong))")
_LAYOUT_SIGNAL_RE = re.compile(r"(?:\b(?:layout|wireframe|region|panel|grid|sidebar|header|canvas|viewport|column|zone|toolbar|nav(?:bar|igation)?|screen|bo\s+cuc|khung\s+day|vung|khung|luoi|thanh\s+ben|thanh\s+cong\s+cu|man\s+hinh|dieu\s+huong)\b|\+---|\|---|\u250c|\u2502)")
_INTERACTION_SIGNAL_RE = re.compile(r"(?:\b(?:interaction|flow|click|drag|drop|hover|focus|submit|select|navigate|toggle|modal|drawer|keyboard|trigger|transition|action|state|tuong\s+tac|luong|nhap|bam|keo|tha|chon|chuyen\s+trang|bat\s+tat|hop\s+thoai|kich\s+hoat|hanh\s+dong|trang\s+thai)\b|->|\u2192)")
_LEDGER_COL0_KWS = ("source clause", "clause", "defect id", "gap id", "finding id", "dieu khoan nguon", "dieu khoan", "ma loi")
_LEDGER_HEAD_KWS = ("source-clause", "source clause", "clause ledger", "coverage ledger", "dieu khoan nguon", "bang dieu khoan")
_MATRIX_HEAD_KWS = ("source-clause", "source clause", "clause coverage", "coverage matrix", "dieu khoan nguon", "ma tran dieu khoan")
_MS_COL_KWS = ("milestone", "ms", "stage", "cot moc", "chang", "moc")

def _fold_text(text: str) -> str:
    norm = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D"))
    return "".join(ch for ch in norm if unicodedata.category(ch) != "Mn").lower()

def _find_ids(prefix: str, text: str) -> List[str]:
    return [m.group(1).rstrip(".,;:") for m in _ID_RES[prefix].finditer(text)]

def _first_id(prefix: str, text: str) -> Optional[str]:
    m = _ID_RES[prefix].search(text)
    return m.group(1).rstrip(".,;:") if m else None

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
        if not p.is_file():
            continue
        for ln in _strip_non_body(p.read_text(encoding="utf-8", errors="replace")).splitlines():
            if ":" in ln:
                lhs, rhs = ln.split(":", 1)
                if _STAGE_LABEL_RE.match(_fold_text(lhs) + ":"):
                    if m := _STAGE_VAL_RE.match(re.sub(r"^\s*\*\*\s*", "", rhs).strip()):
                        return m.group(1).rstrip(".,;:") or None
    return None

def _extract_milestone_refs(cleaned: str) -> List[str]:
    found: List[str] = []
    for ln in cleaned.splitlines():
        if ":" in ln:
            lhs, rhs = ln.split(":", 1)
            if _MILESTONE_LABEL_RE.match(_fold_text(lhs) + ":"):
                found.extend(ms for ms in _find_ids("MS", rhs) if ms not in found)
    return found

def _cell_invalid(raw: str, *, allow_na: bool = False) -> bool:
    s = raw.strip().strip("`*").strip()
    if (not s) or bool(_ANGLE_PH_RE.match(s) or _PH_TOKEN_RE.search(s)):
        return True
    return False if allow_na else (_fold_text(s) in _EMPTY_METRIC_VALS)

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
            hdrs, rows, j = [_fold_text(h).strip() for h in srow(lines[i])], [], i + 2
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
            cur, buf = (hm.group(2).rstrip(".,;:"), len(hm.group(1)), "h"), [ln]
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
                    cur, buf = (bm.group(2).rstrip(".,;:"), ind, "b"), [ln]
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
                if rid := _first_id("REQ", _cell(cells, 0)):
                    blocks.setdefault(rid, " | ".join(cells))
    return blocks

def _extract_clause_id(raw_cell: str) -> Optional[str]:
    if _cell_invalid(raw_cell):
        return None
    m = _CLAUSE_TOKEN_RE.match(raw_cell.strip().lstrip("`* ").strip())
    if not m:
        return None
    cid = m.group(1).rstrip(".,;:")
    pref = cid.split("-", 1)[0].upper() if "-" in cid else cid.upper()
    return None if pref in _RESERVED_SDD_PREFIXES else cid

def _clause_pattern(cid: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_.-]){re.escape(cid)}(?![A-Za-z0-9_-])(?!(?:\.[A-Za-z0-9]))")

def _extract_clause_ledger(ov_cleaned: str) -> Dict[str, Set[str]]:
    ledger: Dict[str, Set[str]] = {}
    for tbl in _parse_tables(ov_cleaned):
        hdrs = tbl["headers"]
        if not hdrs:
            continue
        h0, fhead = hdrs[0], _fold_text(tbl["heading"])
        if not (any(k in h0 for k in _LEDGER_COL0_KWS) or (any(k in fhead for k in _LEDGER_HEAD_KWS) and any(k in h0 for k in ("id", "clause", "source", "dieu khoan", "ma")))):
            continue
        c_ms = _col_idx(hdrs, _MS_COL_KWS)
        for _, cells in tbl["rows"]:
            if cid := _extract_clause_id(_cell(cells, 0)):
                ms_src = _cell(cells, c_ms) if c_ms is not None else " ".join(cells[1:])
                ledger.setdefault(cid, set()).update(_find_ids("MS", ms_src))
    return ledger

def _extract_clause_matrix(req_cleaned: str, defined_reqs: Set[str]) -> Tuple[bool, Dict[str, List[str]]]:
    has_matrix, mapped = False, {}
    for tbl in _parse_tables(req_cleaned):
        hdrs = tbl["headers"]
        if len(hdrs) < 2:
            continue
        h0, fhead = hdrs[0], _fold_text(tbl["heading"])
        if not (any(k in h0 for k in _LEDGER_COL0_KWS) or any(k in fhead for k in _MATRIX_HEAD_KWS)):
            continue
        rel_req = _col_idx(hdrs[1:], ("req", "requirement", "yeu cau"))
        c_req = (rel_req + 1) if rel_req is not None else None
        if c_req is None and not any(k in fhead for k in _MATRIX_HEAD_KWS):
            continue
        has_matrix = True
        for _, cells in tbl["rows"]:
            if cid := _extract_clause_id(_cell(cells, 0)):
                src = _cell(cells, c_req) if c_req is not None else " ".join(cells[1:])
                rids = [r for r in _find_ids("REQ", src) if r in defined_reqs]
                if rids:
                    mapped[cid] = list(dict.fromkeys(mapped.get(cid, []) + rids))
    return has_matrix, mapped

def run_discover_v0(overview_path: Path) -> Dict[str, Any]:
    if not overview_path.is_file():
        err = f"OVERVIEW_FILE_NOT_FOUND: '{overview_path}' not found"
        return {"gate_id": "v0-discover-quality", "passed": False, "overview_path": str(overview_path), "error": err, "errors": [err], "counts": {}}
    cleaned = _strip_non_body(overview_path.read_text(encoding="utf-8", errors="replace"))
    errors, sc_ids, int_ids = [], set(), set()
    for tbl in _parse_tables(cleaned):
        hdrs = tbl["headers"]
        cols = (
            ("Baseline", _col_idx(hdrs, ("baseline", "hien trang")), True),
            ("Floor", _col_idx(hdrs, ("floor", "passable", "minimum", "nguong san", "nguong", "toi thieu")), False),
            ("Target", _col_idx(hdrs, ("target", "goal", "muc tieu")), False),
            ("Verification Signal", _col_idx(hdrs, ("signal", "verification", "measure", "cach do", "tin hieu", "xac minh")), False),
        )
        c_cnt = _col_idx(hdrs, ("counter", "guardrail", "chi so doi trong", "doi trong", "rao chan"))
        for rln, cells in tbl["rows"]:
            if sid := _first_id("SC", _cell(cells, 0)):
                sc_ids.add(sid)
                if c_cnt is None or _cell_invalid(_cell(cells, c_cnt)):
                    errors.append(f"SC_MISSING_COUNTER_METRIC ({sid}): non-empty Counter-Metric required (line {rln})")
                if miss := [lbl for lbl, ci, ana in cols if ci is None or _cell_invalid(_cell(cells, ci), allow_na=ana)]:
                    errors.append(f"SC_INCOMPLETE_ROW ({sid}): missing/placeholder {', '.join(miss)} (line {rln})")
            if (iid := _first_id("INT", _cell(cells, 0))) and len(cells) >= 2 and not _cell_invalid(_cell(cells, 1)):
                int_ids.add(iid)
    inv_ids, ng_ids, ms_ids = (sorted(set(_find_ids(k, cleaned))) for k in ("INV", "NG", "MS"))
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
        "source_clause_count": len(_extract_clause_ledger(cleaned)),
        "ids": {"sc_ids": sorted(sc_ids), "inv_ids": inv_ids, "ng_ids": ng_ids, "ms_ids": ms_ids, "int_ids": sorted(int_ids)},
        **({"error": errors[0]} if errors else {}), "errors": errors,
    }

def _check_clause_coverage(
    req_c: str, req_blocks: Dict[str, str], req_clauses: List[str], max_clauses: int,
    req_name: str, ov_name: str, errors: List[str],
) -> Tuple[List[str], List[str], bool]:
    if not req_clauses:
        return [], [], False
    pats = {cid: _clause_pattern(cid) for cid in req_clauses}
    covered: Set[str] = set()
    for rid, body in sorted(req_blocks.items()):
        cited = [cid for cid in req_clauses if pats[cid].search(body)]
        covered.update(cited)
        if len(cited) > max_clauses:
            errors.append(f"SUPERFICIAL_CLAUSE_COLLAPSE ({rid}): cites {len(cited)} active source clauses (max {max_clauses}): {', '.join(cited[:6])}")
    uncovered = [cid for cid in req_clauses if cid not in covered]
    errors.extend(f"UNCOVERED_SOURCE_CLAUSE ({cid}): active-milestone source clause from {ov_name} not traced atomically in any REQ-* block" for cid in uncovered)
    has_mat, mat_map = _extract_clause_matrix(req_c, set(req_blocks))
    if len(req_clauses) >= 4:
        if not has_mat:
            errors.append(f"MISSING_SOURCE_CLAUSE_MATRIX: {len(req_clauses)} active source clauses require Source-Clause Coverage Matrix table in {req_name}")
        else:
            errors.extend(f"UNMAPPED_SOURCE_CLAUSE_ROW ({cid}): active source clause missing defined REQ-* row in Source-Clause Coverage Matrix" for cid in req_clauses if not mat_map.get(cid))
    return sorted(covered & set(req_clauses)), uncovered, has_mat

def check_req_overview_alignment(req_path: Path, overview_path: Path, *, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    for lbl, fp in (("requirements", req_path), ("overview", overview_path)):
        if not fp.is_file():
            err = f"ALIGNMENT_INPUT_NOT_FOUND: {lbl} file '{fp}' not found"
            return {"gate_id": "v0-req-overview-alignment", "passed": False, "error": err, "errors": [err]}
    req_c, ov_c = _strip_non_body(req_path.read_text(encoding="utf-8", errors="replace")), _strip_non_body(overview_path.read_text(encoding="utf-8", errors="replace"))
    ov_sets = {p: set(_find_ids(p, ov_c)) for p in ("SC", "INV", "NG", "MS")}
    active_ms = set(_extract_milestone_refs(req_c))
    ghost_refs = [rid for p in ("SC", "INV", "NG") for rid in sorted(set(_find_ids(p, req_c)) - ov_sets[p])] + sorted(active_ms - ov_sets["MS"])
    errors = [f"GHOST_OVERVIEW_REF ({rid}): cited in {req_path.name} but absent from {overview_path.name}" for rid in ghost_refs]
    scaps = (policy or {}).get("size_caps") or {}
    allow_multi, max_clauses = bool(scaps.get("allow_multi_milestone_stage_spec", False)), max(1, int(scaps.get("max_clauses_per_req", 4)))
    if len(active_ms) > 1 and not allow_multi:
        errors.append(f"MULTI_MILESTONE_BDUF_FORBIDDEN: {req_path.name} targets {len(active_ms)} milestones ({', '.join(sorted(active_ms))}); single milestone required")
    int_ms_map: Dict[str, Set[str]] = {}
    for tbl in _parse_tables(ov_c):
        c_ms = _col_idx(tbl["headers"], _MS_COL_KWS)
        for _, cells in tbl["rows"]:
            if iid := _first_id("INT", _cell(cells, 0)):
                ms_src = _cell(cells, c_ms) if c_ms is not None else " ".join(cells[1:])
                int_ms_map.setdefault(iid, set()).update(_find_ids("MS", ms_src))
    req_ints = sorted(iid for iid, mss in int_ms_map.items() if (not active_ms) or (not mss) or bool(mss & active_ms))
    req_blocks = _parse_req_blocks(req_c)
    covered_ints = {iid for body in req_blocks.values() for iid in _find_ids("INT", body)}
    uncovered = [iid for iid in req_ints if iid not in covered_ints]
    errors.extend(f"UNCOVERED_OWNER_INTENT ({iid}): active-milestone intent from {overview_path.name} not traced in any REQ-* block" for iid in uncovered)
    req_int_set = set(req_ints)
    if len(req_int_set) > max_clauses:
        for rid, body in sorted(req_blocks.items()):
            cited_i = sorted(set(_find_ids("INT", body)) & req_int_set)
            if len(cited_i) > max_clauses:
                errors.append(f"SUPERFICIAL_INTENT_COLLAPSE ({rid}): cites {len(cited_i)} active INT-* IDs (max {max_clauses})")
    req_clauses = sorted(cid for cid, mss in _extract_clause_ledger(ov_c).items() if (not active_ms) or (not mss) or bool(mss & active_ms))
    cov_c, uncov_c, has_mat = _check_clause_coverage(req_c, req_blocks, req_clauses, max_clauses, req_path.name, overview_path.name, errors)
    return {
        "gate_id": "v0-req-overview-alignment", "passed": not errors, "req_path": str(req_path), "overview_path": str(overview_path),
        "active_milestones": sorted(active_ms), "required_int_ids": req_ints, "covered_int_ids": sorted(covered_ints & req_int_set),
        "ghost_refs": ghost_refs, "uncovered_int_ids": uncovered,
        "required_clause_ids": req_clauses, "covered_clause_ids": cov_c, "uncovered_clause_ids": uncov_c, "has_clause_matrix": has_mat,
        **({"error": errors[0]} if errors else {}), "errors": errors,
    }

def _extract_wireframe_body(des_no_comments: str) -> Optional[str]:
    lvl, buf = None, []
    for ln in des_no_comments.splitlines():
        if hm := _ANY_HEAD_RE.match(ln):
            if lvl is not None and len(hm.group(1)) <= lvl:
                break
            if lvl is None and _WIREFRAME_HEAD_RE.search(_fold_text(hm.group(2))):
                lvl = len(hm.group(1))
                continue
        if lvl is not None:
            buf.append(ln)
    return "\n".join(buf) if lvl is not None else None

def check_design_ssot_and_ui(des_path: Path, tasks_path: Optional[Path] = None) -> Dict[str, Any]:
    if not des_path.is_file():
        err = f"DESIGN_FILE_NOT_FOUND: '{des_path}' not found"
        return {"gate_id": "v0-design-ssot-ui", "passed": False, "error": err, "errors": [err]}
    des_raw = des_path.read_text(encoding="utf-8", errors="replace")
    des_no_c, des_c = _strip_comments(des_raw), _strip_non_body(des_raw)
    tsk_c = _strip_non_body(tasks_path.read_text(encoding="utf-8", errors="replace")) if (tasks_path and tasks_path.is_file()) else ""
    needs_ssot = bool(_STATE_SIGNAL_RE.search(_fold_text("\n".join(ln for ln in des_c.splitlines() if not _META_IGNORE_RE.match(ln)))))
    has_ssot = any(
        [r for _, r in tbl["rows"] if len(r) >= 3 and not _cell_invalid(r[0]) and not _cell_invalid(r[1])]
        and (
            (_col_idx(tbl["headers"], ("writer", "ssot", "owner", "truth", "ben ghi", "nguoi ghi", "chu so huu")) is not None
             and _col_idx(tbl["headers"], ("artifact", "state", "source", "store", "table", "file", "data", "entity", "nguon du lieu", "du lieu", "trang thai", "bang", "tep")) is not None)
            or (bool(_SSOT_HEAD_RE.search(_fold_text(tbl["heading"]))) and len(tbl["headers"]) >= 3)
        )
        for tbl in _parse_tables(des_c)
    )
    ui_signals = sorted(dict.fromkeys(_UI_PATH_RE.findall(f"{des_c}\n{tsk_c}") + _VISUAL_EV_RE.findall(f"{des_c}\n{tsk_c}")))
    needs_ui, wf_body = bool(ui_signals), _extract_wireframe_body(des_no_c)
    wf_clean = re.sub(r"<[^>\n]{2,120}>", "", wf_body or "")
    wf_ph = _PH_TOKEN_RE.search(wf_clean) if wf_body is not None else None
    wf_folded = _fold_text(wf_clean)
    has_wf = bool(wf_body is not None and not wf_ph and _LAYOUT_SIGNAL_RE.search(wf_folded) and _INTERACTION_SIGNAL_RE.search(wf_folded) and bool(_find_ids("INT", wf_clean)))
    ui_err = (
        f"UNRESOLVED_UI_WIREFRAME_PLACEHOLDER: UI wireframe contains unresolved placeholder '{wf_ph.group(0).strip()}'"
        if (wf_body is not None and wf_ph is not None)
        else f"MISSING_UI_WIREFRAME_CONTRACT: UI surface ({', '.join(ui_signals[:4])}) requires UX/UI Wireframe & Interaction Contract (layout, interaction flow, INT-* mapping)"
    )
    errors = (["MISSING_DESIGN_SSOT_TABLE: stateful design requires Data Source & Lifecycle Truth (SSOT) table"] if (needs_ssot and not has_ssot) else []) + ([ui_err] if (needs_ui and not has_wf) else [])
    return {
        "gate_id": "v0-design-ssot-ui", "passed": not errors, "des_path": str(des_path), "tasks_path": str(tasks_path) if tasks_path else None,
        "needs_ssot": needs_ssot, "has_ssot_table": has_ssot, "needs_ui_wireframe": needs_ui, "ui_signals": ui_signals,
        "has_ui_wireframe": has_wf, **({"error": errors[0]} if errors else {}), "errors": errors,
    }
