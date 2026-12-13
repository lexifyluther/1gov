from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from onegov.common import atomic_write_json, canonical_sha256, parse_utc, read_json, utc_now_iso, validate_safe_id
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.state import load_gate_receipts, load_layer5_skill_receipts, state_lock, verify_gate_receipt, verify_skill_receipt

WORKFLOW_REVIEW_SUBJECT: Dict[str, str] = {"stage1/discover": "vision_prd", "stage1/plan": "sdd_spec", "stage2/review": "code"}
_PASS_OUTCOMES = frozenset({"pass", "approved", "approved_with_residual_waiver", "done", "ok"})
_REVIEW_PASS_VERDICTS = frozenset({"approved", "approved_with_residual_waiver"})
_STAGE2_TASK_WORKFLOWS = frozenset({"stage2/build", "stage2/debug", "stage2/review"})
_FIVE_WHYS_SUBJECTS = frozenset({"vision_prd", "sdd_spec"})
_DIAG_RANK = {"RECEIPT_STALE_TIMESTAMP": 1, "RECEIPT_COMMIT_SHA_MISMATCH": 2, "RECEIPT_SCOPE_MISMATCH": 3}

def _best_diag(cur: Optional[str], cand: Optional[str]) -> Optional[str]:
    return cur if not cand else (cand if (not cur or _DIAG_RANK.get(cand, 9) < _DIAG_RANK.get(cur, 9)) else cur)
def _try_parse_utc(raw: Any) -> Optional[dt.datetime]:
    try:
        return None if (raw is None or (isinstance(raw, str) and not raw)) else parse_utc(raw)
    except (TypeError, ValueError):
        return None
def _safe_id(raw: Any, label: str) -> Optional[str]:
    s = str(raw or "").strip()
    try:
        return validate_safe_id(s, label) if s else None
    except ValueError:
        return None
def _load_hmac_doc(fp: Path, sd: Path, *, strip_seal: bool = False) -> Optional[Dict[str, Any]]:
    doc = read_json(fp, default=None) if (fp.is_file() and not fp.is_symlink()) else None
    if not isinstance(doc, dict):
        return None
    body = {k: v for k, v in doc.items() if k not in ("seal_hash", "seal_hmac")} if strip_seal else doc
    if strip_seal and doc.get("seal_hash") and canonical_sha256(body) != str(doc["seal_hash"]).strip().lower():
        return None
    return doc if verify_record_hmac(body, sd, sig_field="receipt_hmac")[0] else None

def compute_step_freshness_floor(prev_state: Optional[Dict[str, Any]], wf_id: str, step_id: str = "", transition_kind: str = "normal") -> Optional[dt.datetime]:
    if not isinstance(prev_state, dict) or not prev_state:
        return None
    prev_wf = str(prev_state.get("workflow_id") or "").strip()
    k1, k2 = ("step_entered_at_utc", "updated_at_utc") if (prev_wf and prev_wf == str(wf_id or "").strip()) else ("updated_at_utc", "step_entered_at_utc")
    return _try_parse_utc(prev_state.get(k1)) or _try_parse_utc(prev_state.get(k2))
def is_receipt_fresh(recorded_at_utc: Any, floor_dt: Optional[dt.datetime]) -> bool:
    rec_dt, f_dt = _try_parse_utc(recorded_at_utc), (None if floor_dt is None else _try_parse_utc(floor_dt))
    return rec_dt is not None and (floor_dt is None or (f_dt is not None and rec_dt >= f_dt))
def receipt_matches_scope(rec: Any, *, task_id: Optional[str] = None, stage_id: Optional[str] = None, require_task: bool = False, require_stage: bool = False) -> bool:
    if not isinstance(rec, dict):
        return False
    for exp_raw, fld, req in ((task_id, "task_id", require_task), (stage_id, "stage_id", require_stage)):
        exp_v, rec_v = str(exp_raw or "").strip(), str(rec.get(fld) or "").strip()
        if (exp_v and ((req and rec_v != exp_v) or (rec_v and rec_v != exp_v))) or (not exp_v and req and not rec_v):
            return False
    return True
def resolve_active_scope(prev_state: Optional[Dict[str, Any]], wf_id: str, task_id: Optional[str] = None, stage_id: Optional[str] = None) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    req_t, req_s = str(task_id or "").strip() or None, str(stage_id or "").strip() or None
    if not isinstance(prev_state, dict) or not prev_state:
        return req_t, req_s, None
    same_wf = str(prev_state.get("workflow_id") or "").strip() == str(wf_id or "").strip()
    prev_t, prev_s = str(prev_state.get("active_task_id") or "").strip() or None, str(prev_state.get("active_stage_id") or "").strip() or None
    if same_wf and str(prev_state.get("current_step_id") or "").strip() != "workflow_complete":
        if (prev_t and req_t and req_t != prev_t) or (prev_s and req_s and req_s != prev_s):
            return None, None, "RECEIPT_SCOPE_MISMATCH"
        return req_t or prev_t, req_s or prev_s, None
    return (req_t or prev_t, req_s or prev_s, None) if same_wf else (req_t, req_s, None)

def _check_bindings(rec: Dict[str, Any], *, task_id: Optional[str], stage_id: Optional[str], require_task: bool, require_stage: bool, head_sha: str, rec_sha: str, sha_required: bool, allow_unborn: bool, ts_val: Any, floor_dt: Optional[dt.datetime]) -> Optional[str]:
    if not receipt_matches_scope(rec, task_id=task_id, stage_id=stage_id, require_task=require_task, require_stage=require_stage):
        return "RECEIPT_SCOPE_MISMATCH"
    if head_sha and ((allow_unborn and rec_sha != head_sha) or (not allow_unborn and sha_required and (not rec_sha or head_sha == "UNBORN" or rec_sha == "UNBORN" or rec_sha != head_sha)) or (not allow_unborn and not sha_required and bool(rec_sha) and head_sha != "UNBORN" and rec_sha != head_sha)):
        return "RECEIPT_COMMIT_SHA_MISMATCH"
    return None if is_receipt_fresh(ts_val, floor_dt) else "RECEIPT_STALE_TIMESTAMP"
def _scan_bound(items: Iterable[Tuple[Dict[str, Any], str, Any, bool, bool]], *, task_id: Optional[str], stage_id: Optional[str], req_t: bool, req_s: bool, head_sha: str, floor_dt: Optional[dt.datetime]) -> Tuple[bool, Optional[str]]:
    diag: Optional[str] = None
    for doc, r_sha, ts_v, sha_req, allow_unborn in items:
        err = _check_bindings(doc, task_id=task_id, stage_id=stage_id, require_task=req_t, require_stage=req_s, head_sha=head_sha, rec_sha=r_sha, sha_required=sha_req, allow_unborn=allow_unborn, ts_val=ts_v, floor_dt=floor_dt)
        if err is None:
            return True, None
        diag = _best_diag(diag, err)
    return False, diag

def sign_sealed_handoff_receipt(state_dir: Union[str, Path], ho: Dict[str, Any], *, head_sha: str = "", task_id: Optional[str] = None, stage_id: Optional[str] = None, workflow_id: Optional[str] = None) -> Path:
    if not isinstance(ho, dict):
        raise ValueError("INVALID_HANDOFF_OBJECT")
    sd, htype = Path(state_dir), validate_safe_id(str(ho.get("handoff_type") or "").strip(), "handoff_type")
    tid, sid = str(task_id or ho.get("task_id") or "").strip() or None, str(stage_id or ho.get("stage_id") or "").strip() or None
    wfid, scope = str(workflow_id or ho.get("workflow_id") or "").strip() or None, (tid or sid)
    fname = f"{htype}.{validate_safe_id(scope, 'scope')}.sealed.json" if scope else f"{htype}.sealed.json"
    hdir, out_p = sd / "handoffs", sd / "handoffs" / fname
    if hdir.is_symlink() or out_p.is_symlink():
        raise ValueError("SEALED_HANDOFF_SYMLINK_FORBIDDEN")
    body = {"schema_version": "2.3", "handoff_type": htype, "handoff_id": str(ho.get("handoff_id") or "").strip(), "handoff_sha256": canonical_sha256(ho), "task_id": tid, "stage_id": sid, "workflow_id": wfid, "status": str(ho.get("status") or "").strip(), "commit_sha": str(head_sha or "").strip(), "sealed_at_utc": utc_now_iso()}
    atomic_write_json(out_p, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}, secret_policy="redact")
    return out_p

def verify_sealed_review_receipt(state_dir: Union[str, Path], wf_id: str, outcome: str, *, floor_dt: Optional[dt.datetime] = None, head_sha: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None, receipt_ref: Optional[str] = None) -> Tuple[bool, Optional[str]]:
    exp_subj = WORKFLOW_REVIEW_SUBJECT.get(wf_id)
    if not exp_subj:
        return False, "WILDCARD_REVIEW_RECEIPT_FORBIDDEN"
    sd, hdir, ref = Path(state_dir), Path(state_dir) / "handoffs", str(receipt_ref or "").strip()
    if not hdir.is_dir() or hdir.is_symlink():
        return False, None
    cands: List[Tuple[Dict[str, Any], str, Any, bool, bool]] = []
    for fp in sorted(hdir.glob(f"review_packet.*.{exp_subj}.sealed.json")):
        sdoc = _load_hmac_doc(fp, sd)
        if not sdoc or (ref and ref not in (str(fp), fp.name, str(sdoc.get("handoff_id") or ""))) or str(sdoc.get("workflow_id") or "").strip() != wf_id or str(sdoc.get("review_subject") or "").strip() != exp_subj:
            continue
        v = str(sdoc.get("verdict") or "").strip()
        if (v == "approved_with_residual_waiver") if outcome == "approved_with_residual_waiver" else ((v in _REVIEW_PASS_VERDICTS) if outcome in _PASS_OUTCOMES else (v == outcome or (outcome in ("fail", "rejected") and bool(v) and v not in _REVIEW_PASS_VERDICTS))):
            cands.append((sdoc, str(sdoc.get("head_sha") or sdoc.get("commit_sha") or "").strip(), sdoc.get("sealed_at_utc") or sdoc.get("recorded_at_utc"), exp_subj == "code", False))
    return _scan_bound(cands, task_id=task_id, stage_id=stage_id, req_t=bool(task_id) and wf_id in _STAGE2_TASK_WORKFLOWS, req_s=bool(stage_id), head_sha=str(head_sha or "").strip(), floor_dt=floor_dt)

def _verify_phase1_seal_proof(sd: Path, outcome: str, *, floor_dt: Optional[dt.datetime], head_sha: Optional[str], stage_id: Optional[str], receipt_ref: Optional[str]) -> Tuple[bool, Optional[str]]:
    ref, exp_s, safe_s, files = str(receipt_ref or "").strip(), str(stage_id or "").strip(), _safe_id(stage_id, "stage_id"), []
    for base in (sd / "evidence", sd / "verify"):
        if base.is_dir() and not base.is_symlink():
            dirs = ([base / safe_s] if safe_s else []) + [d for d in sorted(base.iterdir()) if d.is_dir() and not d.is_symlink()]
            for d in dict.fromkeys(d for d in dirs if d.is_dir() and not d.is_symlink()):
                files.extend([*(reversed(sorted((d / "rounds").glob("round-*/phase1-seal.json"))) if ((d / "rounds").is_dir() and not (d / "rounds").is_symlink()) else ()), d / "phase1-seal.json"])
    cands: List[Tuple[Dict[str, Any], str, Any, bool, bool]] = []
    for fp in dict.fromkeys(files):
        doc = _load_hmac_doc(fp, sd, strip_seal=True)
        if not doc or str(doc.get("handoff_type") or "") != "verify_phase1_seal" or (ref and ref not in (str(fp), fp.name, str(doc.get("seal_hash") or ""))):
            continue
        v = str((doc.get("payload") if isinstance(doc.get("payload"), dict) else {}).get("verdict") or doc.get("verdict") or "").strip()
        if (outcome in _PASS_OUTCOMES and v == "pass") or (outcome not in _PASS_OUTCOMES and (v == outcome or (outcome == "confirmed_fraud" and v == "quarantined_fraud"))):
            cands.append((doc, str(doc.get("target_commit_sha") or "").strip(), doc.get("sealed_at_utc"), True, False))
    return _scan_bound(cands, task_id=None, stage_id=exp_s or None, req_t=False, req_s=bool(exp_s), head_sha=str(head_sha or "").strip(), floor_dt=floor_dt)

def _verify_sealed_handoff_file(sd: Path, wf_id: str, htype: str, outcome: str, *, floor_dt: Optional[dt.datetime], head_sha: Optional[str], task_id: Optional[str], stage_id: Optional[str], receipt_ref: Optional[str]) -> Tuple[bool, Optional[str]]:
    hdir, safe_ht = sd / "handoffs", _safe_id(htype, "handoff_type")
    if not safe_ht or not hdir.is_dir() or hdir.is_symlink():
        return False, None
    files = [hdir / f"{safe_ht}.{sc}.sealed.json" for sc in (_safe_id(task_id, "scope"), _safe_id(stage_id, "scope")) if sc] + [hdir / f"{safe_ht}.sealed.json", *sorted(hdir.glob(f"{safe_ht}.*.sealed.json"))]
    ref, is_pass, cands = str(receipt_ref or "").strip(), outcome in _PASS_OUTCOMES, []
    for fp in dict.fromkeys(files):
        doc = _load_hmac_doc(fp, sd)
        if not doc or (doc.get("handoff_type") and str(doc.get("handoff_type")).strip() != htype) or (ref and ref not in (str(fp), fp.name, str(doc.get("handoff_id") or ""))):
            continue
        dwf, st = str(doc.get("workflow_id") or "").strip(), str(doc.get("status") or "").strip()
        if (not dwf or dwf == wf_id) and ((is_pass and st in _PASS_OUTCOMES) or (not is_pass and (st == outcome or (outcome in ("fail", "failed", "blocked") and bool(st) and st not in _PASS_OUTCOMES)))):
            cands.append((doc, str(doc.get("commit_sha") or "").strip(), doc.get("sealed_at_utc") or doc.get("recorded_at_utc"), wf_id.startswith("stage2/"), False))
    return _scan_bound(cands, task_id=task_id, stage_id=stage_id, req_t=bool(task_id) and wf_id in _STAGE2_TASK_WORKFLOWS, req_s=bool(stage_id), head_sha=str(head_sha or "").strip(), floor_dt=floor_dt)

def verify_cognitive_step_proof(state_dir: Union[str, Path], wf_id: str, step: Dict[str, Any], outcome: str, *, floor_dt: Optional[dt.datetime] = None, head_sha: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None, receipt_ref: Optional[str] = None) -> Tuple[bool, Optional[str]]:
    sd, htype = Path(state_dir), str(step.get("handoff_type") or "").strip()
    if not htype:
        return False, "COGNITIVE_STEP_PROOF_REQUIRED"
    ok, err = (
        verify_sealed_review_receipt(sd, wf_id, outcome, floor_dt=floor_dt, head_sha=head_sha, task_id=task_id, stage_id=stage_id, receipt_ref=receipt_ref) if htype == "review_packet" else
        _verify_phase1_seal_proof(sd, outcome, floor_dt=floor_dt, head_sha=head_sha, stage_id=stage_id, receipt_ref=receipt_ref) if htype == "verify_phase1_seal" else
        _verify_sealed_handoff_file(sd, wf_id, htype, outcome, floor_dt=floor_dt, head_sha=head_sha, task_id=task_id, stage_id=stage_id, receipt_ref=receipt_ref)
    )
    return (True, None) if ok else (False, err or "COGNITIVE_STEP_PROOF_REQUIRED")

def _check_skill_and_gate_receipts(sd: Path, wf_id: str, step: Dict[str, Any], outcome: str, *, ref: str, floor_dt: Optional[dt.datetime], head_sha: Optional[str], task_id: Optional[str], stage_id: Optional[str]) -> Tuple[bool, Optional[str]]:
    is_pass, h_sha, req_t, req_s = outcome in _PASS_OUTCOMES, str(head_sha or "").strip(), bool(task_id) and wf_id in _STAGE2_TASK_WORKFLOWS, bool(stage_id)
    mand = [m for m in (step.get("mandatory_internal_skills") or []) if isinstance(m, dict)]
    req_sk = {(str(m.get("skill_id") or ""), str(m.get("asset_ref") or "")) for m in mand if m.get("enforcement") == "layer5_auto_run"} or {(str(m.get("skill_id") or ""), str(m.get("asset_ref") or "")) for m in mand}
    rigors = {rg for rg in ("V0", "V1", "V2", "V3", "V4") if re.search(rf"\b{rg}\b", str(step.get("layer5_command") or ""))}
    cands: List[Tuple[Dict[str, Any], str, Any, bool, bool]] = []
    if req_sk or not rigors:
        cands.extend(
            (r, str(r.get("commit_sha") or "").strip(), r.get("recorded_at_utc"), wf_id.startswith("stage2/"), False)
            for r in reversed(load_layer5_skill_receipts(sd))
            if verify_skill_receipt(r, sd)[0] and (not ref or str(r.get("run_id") or "").strip() == ref)
            and (not str(r.get("workflow_id") or "").strip() or str(r.get("workflow_id") or "").strip() == wf_id)
            and ((not req_sk and str(r.get("workflow_id") or "").strip() == wf_id) or (bool(req_sk) and (str(r.get("skill_id") or ""), str(r.get("asset_ref") or "")) in req_sk))
            and (not is_pass or r.get("exit_code") == 0)
        )
    if rigors:
        cands.extend(
            (gr, str(gr.get("commit_sha") or "").strip(), gr.get("recorded_at_utc"), str(gr.get("rigor") or "").upper() != "V0", str(gr.get("rigor") or "").upper() == "V0")
            for gr in reversed(load_gate_receipts(sd))
            if verify_gate_receipt(gr, sd)[0] and (not ref or str(gr.get("run_id") or "").strip() == ref)
            and str(gr.get("rigor") or "").upper() in rigors and (not is_pass or (gr.get("passed") is True and gr.get("skipped") is not True))
        )
    return _scan_bound(cands, task_id=task_id, stage_id=stage_id, req_t=req_t, req_s=req_s, head_sha=h_sha, floor_dt=floor_dt)

def verify_backing_receipt(state_dir: Union[str, Path], wf_id: str, step: Dict[str, Any], outcome: str, *, prev_state: Optional[Dict[str, Any]] = None, transition_kind: str = "normal", receipt_ref: Optional[str] = None, head_sha: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None) -> Optional[str]:
    sd, sid, kind = Path(state_dir), str(step.get("step_id") or ""), str(step.get("kind") or "")
    if kind == "owner_gate":
        return f"WORKFLOW_NEXT_RECEIPT_REQUIRED (OWNER_GATE_AGENT_ADVANCE_FORBIDDEN): agents cannot advance owner_gate '{sid}' in '{wf_id}'"
    eff_t, eff_s, sc_err = resolve_active_scope(prev_state, wf_id, task_id, stage_id)
    if sc_err:
        return f"WORKFLOW_NEXT_RECEIPT_REQUIRED ({sc_err}): scope mismatch against active workflow state on ({wf_id}, {sid})"
    floor_dt, ref = compute_step_freshness_floor(prev_state, wf_id, sid, transition_kind), str(receipt_ref or "").strip()
    if kind == "cognitive":
        ok, cerr = verify_cognitive_step_proof(sd, wf_id, step, outcome, floor_dt=floor_dt, head_sha=head_sha, task_id=eff_t, stage_id=eff_s, receipt_ref=ref or None)
        return None if ok else f"WORKFLOW_NEXT_RECEIPT_REQUIRED ({cerr or 'COGNITIVE_STEP_PROOF_REQUIRED'}): no verified cognitive proof backing ({wf_id}, {sid}, {outcome})"
    l5_cmd, htype = str(step.get("layer5_command") or ""), str(step.get("handoff_type") or "").strip()
    if wf_id in WORKFLOW_REVIEW_SUBJECT and "capsule build" not in l5_cmd and (htype == "review_packet" or "review dispatch" in l5_cmd):
        ok, rerr = verify_sealed_review_receipt(sd, wf_id, outcome, floor_dt=floor_dt, head_sha=head_sha, task_id=eff_t, stage_id=eff_s, receipt_ref=ref or None)
        return None if ok else f"WORKFLOW_NEXT_RECEIPT_REQUIRED ({rerr or 'LAW-02.2'}): no verified sealed review receipt backing ({wf_id}, {sid}, {outcome})"
    ok, diag = _check_skill_and_gate_receipts(sd, wf_id, step, outcome, ref=ref, floor_dt=floor_dt, head_sha=head_sha, task_id=eff_t, stage_id=eff_s)
    if not ok and "handoff seal" in l5_cmd and htype:
        ok, h_diag = _verify_sealed_handoff_file(sd, wf_id, htype, outcome, floor_dt=floor_dt, head_sha=head_sha, task_id=eff_t, stage_id=eff_s, receipt_ref=ref or None)
        diag = _best_diag(diag, h_diag)
    if ok:
        return None
    if diag:
        return f"WORKFLOW_NEXT_RECEIPT_REQUIRED ({diag}): backing receipt rejected for ({wf_id}, {sid}, {outcome})"
    hdir = sd / "handoffs"
    if hdir.is_dir() and not hdir.is_symlink() and any(p.is_file() and not p.is_symlink() for p in hdir.glob("review_packet.*.sealed.json")):
        return f"WORKFLOW_NEXT_RECEIPT_REQUIRED (WILDCARD_REVIEW_RECEIPT_FORBIDDEN): sealed review packets cannot back non-review step ({wf_id}, {sid})"
    return f"WORKFLOW_NEXT_RECEIPT_REQUIRED (LAW-02.2): no verified HMAC receipt backing ({wf_id}, {sid}, {outcome})"

def _five_whys_target(sd: Path, stage_id: str, review_subject: str, *, check_stage: bool) -> Tuple[Optional[str], Optional[Path], Optional[str]]:
    subj = str(review_subject or "").strip()
    if subj not in _FIVE_WHYS_SUBJECTS or not str(stage_id or "").strip():
        return None, None, None
    safe_sid = _safe_id(stage_id, "stage_id")
    if not safe_sid:
        return None, None, "FIVE_WHYS_MARKER_HMAC_INVALID"
    if check_stage:
        wsp = sd / "workflow_state.json"
        if wsp.is_symlink():
            return None, None, "FIVE_WHYS_STAGE_MISMATCH: workflow_state.json cannot be a symlink"
        ws = read_json(wsp, default=None) if wsp.is_file() else None
        active_sid = str(ws.get("active_stage_id") or "").strip() if isinstance(ws, dict) else ""
        if active_sid and active_sid != safe_sid:
            return None, None, f"FIVE_WHYS_STAGE_MISMATCH: stage_id '{safe_sid}' != active_stage_id '{active_sid}'"
    hdir, mp = sd / "handoffs", sd / "handoffs" / f"five_whys.{safe_sid}.{subj}.verified.json"
    return (safe_sid, mp, "FIVE_WHYS_MARKER_HMAC_INVALID") if (hdir.is_symlink() or mp.is_symlink()) else (safe_sid, mp, None)

def invalidate_verified_five_whys(state_dir: Union[str, Path], stage_id: str, review_subject: str) -> bool:
    sd = Path(state_dir)
    safe_sid, mp, _ = _five_whys_target(sd, stage_id, review_subject, check_stage=False)
    if not safe_sid or mp is None or (sd / "handoffs").is_symlink():
        return False
    with state_lock(sd, "five_whys_markers"):
        if mp.is_symlink() or mp.is_file():
            mp.unlink()
            return True
    return False
def record_verified_five_whys(state_dir: Union[str, Path], stage_id: str, review_subject: str, rca: Dict[str, Any], handoff_id: str, *, verdict: str = "") -> Optional[Path]:
    sd, subj = Path(state_dir), str(review_subject or "").strip()
    if subj not in _FIVE_WHYS_SUBJECTS or str(verdict or "").strip() == "quarantined_fraud":
        return None
    safe_sid, mp, err = _five_whys_target(sd, validate_safe_id(str(stage_id or "").strip(), "stage_id"), subj, check_stage=True)
    if err:
        raise ValueError(err)
    if not isinstance(rca, dict) or not safe_sid or mp is None:
        return None
    if rca.get("root_problem_confirmed") is False or str(rca.get("dropped_intent_check") or "").strip() == "drift_detected":
        invalidate_verified_five_whys(sd, safe_sid, subj)
        return None
    chain = rca.get("why_chain")
    if rca.get("root_problem_confirmed") is not True or str(rca.get("dropped_intent_check") or "").strip() != "aligned" or not isinstance(chain, list) or len(chain) < 3:
        return None
    body = {"schema_version": "2.3", "stage_id": safe_sid, "review_subject": subj, "why_chain_sha256": canonical_sha256(chain), "verified_at_utc": utc_now_iso(), "source_handoff_id": str(handoff_id or "").strip()}
    with state_lock(sd, "five_whys_markers"):
        atomic_write_json(mp, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}, secret_policy="redact")
    return mp
def load_verified_five_whys(state_dir: Union[str, Path], stage_id: str, review_subject: str) -> Tuple[Optional[Path], Optional[str]]:
    sd, subj = Path(state_dir), str(review_subject or "").strip()
    safe_sid, mp, err = _five_whys_target(sd, stage_id, subj, check_stage=True)
    if err or not safe_sid or mp is None or not mp.exists():
        return None, err
    doc = _load_hmac_doc(mp, sd)
    if not doc or str(doc.get("stage_id") or "") != safe_sid or str(doc.get("review_subject") or "") != subj:
        return None, "FIVE_WHYS_MARKER_HMAC_INVALID"
    return mp, None
