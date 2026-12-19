from __future__ import annotations

import datetime as dt, hashlib
from typing import Any, Dict, List, Optional, Tuple
from onegov.platform_compat import formal_scratch_dir, ro_state_path
from onegov.review_dispatch import dispatch_review_handoff
from onegov.router import load_workflow_state, route_workflow_outcome, validate_workflow_transition
from onegov.router_receipts import (WORKFLOW_REVIEW_SUBJECT, atomic_write_json, canonical_sha256, compute_step_freshness_floor, is_receipt_fresh, load_verified_five_whys, receipt_matches_scope, record_verified_five_whys, resolve_active_scope, sign_record, verify_backing_receipt, verify_cognitive_step_proof, verify_sealed_review_receipt)
from onegov.verify_gates import (APPROVED_REVIEW_VERDICTS, RATCHET_ASSET_REF, check_verify_prerequisites, latest_sealed_verify_round, sign_sealed_debug_packet)

_RO_STATE = ro_state_path("1gov-v3-receipt-ro-state")
_SHA1, _SHA2 = "1" * 40, "2" * 40
_T_ENTER, _T_BEFORE, _T_UPD = "2026-12-11T12:00:00Z", "2026-12-11T11:59:59Z", "2026-12-11T11:30:00Z"
_VALID_RCA: Dict[str, Any] = {
    "why_chain": ["First root cause verified", "Second structural cause found", "Third contract gap confirmed"],
    "root_problem_confirmed": True, "dropped_intent_check": "aligned",
}

def _probe_rework_and_skip_guards() -> bool:
    r_disc = validate_workflow_transition(_RO_STATE, "stage1-discover.yaml", "pass", handoff_type="discover_packet", require_receipt=False, forbid_fresh_skip=False)
    r_plan = validate_workflow_transition(_RO_STATE, "stage1-plan.yaml", "pass", handoff_type="plan_packet", require_receipt=False, forbid_fresh_skip=False)
    r_skip_d = validate_workflow_transition(_RO_STATE, "stage1-discover.yaml", "approved", handoff_type="review_packet", require_receipt=False, forbid_fresh_skip=True)
    r_skip_p = validate_workflow_transition(_RO_STATE, "stage1-plan.yaml", "approved", handoff_type="review_packet", require_receipt=False, forbid_fresh_skip=True)
    r_skip_b = route_workflow_outcome(_RO_STATE, "stage2-build.yaml", "pass", handoff_type="build_packet", require_receipt=True)
    r_bad = validate_workflow_transition(_RO_STATE, "stage1-discover.yaml", "bogus_verdict", handoff_type="discover_packet", require_receipt=False, forbid_fresh_skip=False)
    return (
        r_disc.get("passed") is True and r_disc.get("step_id") == "seal_discover_handoff"
        and r_disc.get("current_step_id") == "assemble_discover_review_capsule"
        and r_plan.get("passed") is True and r_plan.get("step_id") == "gate_v0_tasks_and_contracts"
        and r_skip_d.get("passed") is False and "FORWARD_STEP_SKIP_FORBIDDEN" in str(r_skip_d.get("error") or "")
        and r_skip_p.get("passed") is False and "FORWARD_STEP_SKIP_FORBIDDEN" in str(r_skip_p.get("error") or "")
        and r_skip_b.get("passed") is False and "FORWARD_STEP_SKIP_FORBIDDEN" in str(r_skip_b.get("error") or "")
        and r_bad.get("passed") is False and "UNDECLARED_OUTCOME" in str(r_bad.get("error") or "")
        and load_workflow_state(_RO_STATE) == {}
    )

def _rw_probe(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return (s[0], s[1], s[2], s[3], True, _probe_rework_and_skip_guards()) if (not s[4] and s[0] == 0) else None

def _rw_advance(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return (s[0] + 1, s[1] + 1, s[2], "normal", True, s[5]) if (s[4] and s[0] < 4) else None

def _rw_rework_backward(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return (2, s[1] + 1, s[2] + 1, "rework_backward", True, s[5]) if (s[4] and s[0] in (3, 4) and s[2] < 2) else None

def _rw_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[4] and s[0] == 4) else None

def _probe_five_whys_guards() -> bool:
    ok_m = lambda *_a, **_kw: {"passed": True}
    no_s = lambda *_a, **_kw: {"passed": True, "exit_code": 0, "parsed": {}}
    no_f = lambda *_a, **_kw: {"fraud_locked": True}
    def _run(wf: str, pay: Dict[str, Any], defs: List[Dict[str, Any]]) -> Tuple[int, str]:
        ho = {"handoff_type": "review_packet", "from_role": "reviewer", "task_id": "TASK-M-1", "stage_id": "STAGE-M-1", "status": "pass", "payload": pay, "defects": defs}
        rc, body = dispatch_review_handoff(ho=ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg=wf, ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_m, lock_fraud_fn=no_f, run_script_fn=no_s, require_five_whys=True, forbid_fresh_skip=False)
        return rc, str(body.get("error") or "")
    res_def = [{"defect_id": "DEF-R1", "severity": "minor", "error_class": "honest_technical", "defect_class": "defense_in_depth_residual", "prevention_tier": "tier2_zero_token_lint"}]
    rc_s, e_s = _run("stage1-plan.yaml", {"verdict": "approved", "review_subject": "sdd_spec"}, [])
    rc_v, e_v = _run("stage1-discover.yaml", {"verdict": "approved", "review_subject": "vision_prd"}, [])
    rc_w, e_w = _run("stage1-plan.yaml", {"verdict": "approved_with_residual_waiver", "review_subject": "sdd_spec"}, res_def)
    rc_d, e_d = _run("stage1-plan.yaml", {"verdict": "approved", "review_subject": "sdd_spec", "root_cause_audit": {**_VALID_RCA, "dropped_intent_check": "drift_detected"}}, [])
    rc_u, e_u = _run("stage1-plan.yaml", {"verdict": "approved", "review_subject": "sdd_spec", "root_cause_audit": {**_VALID_RCA, "root_problem_confirmed": False}}, [])
    rc_c, e_c = _run("stage2-review.yaml", {"verdict": "approved", "review_subject": "code"}, [])
    fraud_none = record_verified_five_whys(_RO_STATE, "STAGE-M-1", "sdd_spec", _VALID_RCA, "HO-1", verdict="quarantined_fraud") is None
    code_none = record_verified_five_whys(_RO_STATE, "STAGE-M-1", "code", _VALID_RCA, "HO-2", verdict="approved") is None
    abs_load = load_verified_five_whys(_RO_STATE, "STAGE-M-1", "sdd_spec") == (None, None)
    bad_load = load_verified_five_whys(_RO_STATE, "../escape", "sdd_spec") == (None, "FIVE_WHYS_MARKER_HMAC_INVALID")
    return (
        rc_s == 1 and "REVIEW_FIVE_WHYS_REQUIRED" in e_s
        and rc_v == 1 and "REVIEW_FIVE_WHYS_REQUIRED" in e_v
        and rc_w == 1 and "REVIEW_FIVE_WHYS_REQUIRED" in e_w
        and rc_d == 1 and "REVIEW_INTENT_DRIFT_BLOCKS_APPROVAL" in e_d
        and rc_u == 1 and "REVIEW_FIVE_WHYS_UNCONFIRMED" in e_u
        and rc_c == 1 and "REVIEW_CAPSULE_MISSING" in e_c
        and fraud_none and code_none and abs_load and bad_load
    )

def _fw_probe(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return (s[0], s[1], s[2], s[3], s[4], True, _probe_five_whys_guards()) if not s[5] else None

def _fw_confirm(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    st, _, can_r, _, fraud, probed, ok = s
    return (st, st, True, False, False, True, ok) if (probed and not fraud and not can_r) else None

def _fw_reuse(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    st, mst, can_r, reused, fraud, probed, ok = s
    return (st, mst, True, True, False, True, ok) if (probed and not fraud and can_r and mst == st and not reused) else None

def _fw_drift_invalidate(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    st, _, can_r, _, fraud, probed, ok = s
    return (st, 0, False, False, False, True, ok) if (probed and not fraud and can_r) else None

def _fw_next_stage(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    st, mst, _, _, fraud, probed, ok = s
    return (2, mst, False, False, False, True, ok) if (probed and not fraud and st == 1) else None

def _fw_fraud(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    st, mst, _, _, fraud, probed, ok = s
    return (st, mst, False, False, True, True, ok) if (probed and not fraud) else None

def _fw_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[5] and (s[4] or (s[0] == 2 and s[3]))) else None

def _probe_receipt_binding_guards() -> bool:
    prev_same = {"workflow_id": "stage2/build", "current_step_id": "enforce_v1_gates_and_risk_tier", "step_entered_at_utc": _T_ENTER, "updated_at_utc": _T_UPD, "active_task_id": "TASK-M-1", "active_stage_id": "STAGE-M-1"}
    prev_other = {"workflow_id": "stage2/debug", "current_step_id": "diagnose_root_cause", "step_entered_at_utc": _T_UPD, "updated_at_utc": _T_ENTER}
    fl_same = compute_step_freshness_floor(prev_same, "stage2/build", "enforce_v1_gates_and_risk_tier")
    fl_other = compute_step_freshness_floor(prev_other, "stage2/build", "enforce_v1_gates_and_risk_tier")
    fl_empty = compute_step_freshness_floor({}, "stage2/build", "enforce_v1_gates_and_risk_tier")
    fresh_ok = (
        isinstance(fl_same, dt.datetime) and isinstance(fl_other, dt.datetime) and fl_empty is None
        and is_receipt_fresh(_T_ENTER, fl_same) is True and is_receipt_fresh(_T_BEFORE, fl_same) is False
        and is_receipt_fresh(_T_ENTER, fl_other) is True and is_receipt_fresh(_T_BEFORE, fl_other) is False
    )
    sc_conflict = resolve_active_scope(prev_same, "stage2/build", task_id="TASK-M-2", stage_id="STAGE-M-1") == (None, None, "RECEIPT_SCOPE_MISMATCH")
    sc_match = (
        receipt_matches_scope({"task_id": "TASK-M-1", "stage_id": "STAGE-M-1"}, task_id="TASK-M-1", stage_id="STAGE-M-1", require_task=True, require_stage=True) is True
        and receipt_matches_scope({"stage_id": "STAGE-M-1"}, task_id="TASK-M-1", stage_id="STAGE-M-1", require_task=True, require_stage=True) is False
    )
    wild_ok = verify_sealed_review_receipt(_RO_STATE, "stage2/build", "pass", head_sha=_SHA2, task_id="TASK-M-1") == (False, "WILDCARD_REVIEW_RECEIPT_FORBIDDEN")
    cog_step = {"step_id": "implement_vertical_slice", "kind": "cognitive", "handoff_type": "build_packet"}
    cog_ok = verify_cognitive_step_proof(_RO_STATE, "stage2/build", cog_step, "pass", head_sha=_SHA2, task_id="TASK-M-1") == (False, "COGNITIVE_STEP_PROOF_REQUIRED")
    own_err = verify_backing_receipt(_RO_STATE, "stage1/discover", {"step_id": "owner_ratify_vision", "kind": "owner_gate"}, "pass")
    cog_err = verify_backing_receipt(_RO_STATE, "stage2/build", cog_step, "pass", head_sha=_SHA2, task_id="TASK-M-1")
    scp_err = verify_backing_receipt(_RO_STATE, "stage2/build", {"step_id": "enforce_v1_gates_and_risk_tier", "kind": "deterministic", "layer5_command": "1gov gate run --rigor V1"}, "pass", prev_state=prev_same, task_id="TASK-M-2")
    r_step0 = validate_workflow_transition(_RO_STATE, "stage1-discover.yaml", "pass", step_id="preflight_policy_and_hardware", require_receipt=True)
    return (
        WORKFLOW_REVIEW_SUBJECT == {"stage1/discover": "vision_prd", "stage1/plan": "sdd_spec", "stage2/review": "code"}
        and fresh_ok and sc_conflict and sc_match and wild_ok and cog_ok
        and "OWNER_GATE_AGENT_ADVANCE_FORBIDDEN" in str(own_err or "")
        and "COGNITIVE_STEP_PROOF_REQUIRED" in str(cog_err or "")
        and "RECEIPT_SCOPE_MISMATCH" in str(scp_err or "")
        and r_step0.get("passed") is False and "WORKFLOW_NEXT_RECEIPT_REQUIRED" in str(r_step0.get("error") or "")
    )

def _rb_probe(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return (s[0], s[1], s[2], s[3], True, _probe_receipt_binding_guards()) if not s[4] else None

def _rb_mint(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, epoch, head_v, rec, probed, ok = s
    if not probed or step_idx >= 3 or rec == (step_idx, epoch, head_v):
        return None
    return (step_idx, epoch, head_v, (step_idx, epoch, head_v), True, ok)

def _rb_head_bump(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, epoch, head_v, rec, probed, ok = s
    return (step_idx, epoch, 2, rec, True, ok) if (probed and step_idx < 3 and head_v == 1) else None

def _rb_advance(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, epoch, head_v, rec, probed, ok = s
    return (step_idx + 1, epoch + 1, head_v, None, True, ok) if (probed and step_idx < 3 and rec == (step_idx, epoch, head_v)) else None

def _rb_rework(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, epoch, head_v, _, probed, ok = s
    return (0, epoch + 1, head_v, None, True, ok) if (probed and step_idx in (1, 2) and epoch < 4) else None

def _rb_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[4] and s[0] == 3) else None

def _probe_verify_gates_guards() -> bool:
    tok = hashlib.sha256(f"{dt.datetime.now(dt.timezone.utc).isoformat()}-{id(object())}".encode("utf-8")).hexdigest()[:16]
    sd, t_r1, t_r2 = formal_scratch_dir(f"1gov-v3-vg-{tok}"), "2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z"
    def _seal(rnd: int, ts: str, sha: str, verdict: str) -> None:
        raw = {"schema_version": "2.4", "handoff_type": "verify_phase1_seal", "stage_id": "STAGE-M-1", "round": rnd, "sealed_at_utc": ts, "target_commit_sha": sha, "payload": {"verdict": verdict}}
        signed = {**raw, "hmac_signed": True, "receipt_hmac": sign_record(raw, sd)}
        atomic_write_json(f"{sd}/verify/STAGE-M-1/rounds/round-{rnd:03d}/phase1-seal.json", {**signed, "seal_hash": canonical_sha256(signed)}, secret_policy="redact")
    r_none = latest_sealed_verify_round(sd, "STAGE-M-1") is None
    rc_nr, e_nr = check_verify_prerequisites(sd, "STAGE-M-1", _SHA1)
    rev_b = {"schema_version": "2.4", "handoff_type": "review_packet", "review_subject": "code", "verdict": "approved", "head_sha": _SHA2, "task_id": "TASK-M-1", "stage_id": "STAGE-M-1"}
    atomic_write_json(f"{sd}/handoffs/review_packet.TASK-M-1.code.sealed.json", {**rev_b, "hmac_signed": True, "receipt_hmac": sign_record(rev_b, sd)}, secret_policy="redact")
    rc_r1, e_r1 = check_verify_prerequisites(sd, "STAGE-M-1", _SHA2)
    _seal(1, t_r1, _SHA1, "fail")
    r1, (rc_dbg, e_dbg) = latest_sealed_verify_round(sd, "STAGE-M-1"), check_verify_prerequisites(sd, "STAGE-M-1", _SHA2)
    sign_sealed_debug_packet(sd, {"handoff_id": "HO-DBG-1", "status": "pass", "payload": {"fix_delegated_to_builder": False}}, head_sha=_SHA2, task_id="TASK-M-1", stage_id="STAGE-M-1")
    rc_rat, e_rat = check_verify_prerequisites(sd, "STAGE-M-1", _SHA2)
    _seal(2, t_r2, _SHA2, "quarantined_fraud")
    r2, (rc_fr, e_fr) = latest_sealed_verify_round(sd, "STAGE-M-1"), check_verify_prerequisites(sd, "STAGE-M-1", _SHA2)
    rc_af, e_af = check_verify_prerequisites(sd, "STAGE-M-1", _SHA2, prev_round_info={"round": 3, "verdict": "fail", "any_prior_fraud": True, "sealed_at_utc": t_r2, "commit_sha": _SHA1})
    bad_sid = False
    try:
        check_verify_prerequisites(sd, "../escape", _SHA2)
    except ValueError:
        bad_sid = True
    return (
        APPROVED_REVIEW_VERDICTS == ("approved", "approved_with_residual_waiver") and RATCHET_ASSET_REF == "skills/1gov-debug/scripts/ratchet-verify.py"
        and r_none and bad_sid and rc_nr == 1 and "VERIFY_REQUIRES_APPROVED_CODE_REVIEW" in str(e_nr or "")
        and rc_r1 == 0 and e_r1 is None and isinstance(r1, dict) and r1.get("round") == 1 and r1.get("verdict") == "fail"
        and rc_dbg == 1 and "VERIFY_ROUND_REQUIRES_DEBUG_PACKET" in str(e_dbg or "") and rc_rat == 1 and "VERIFY_ROUND_REQUIRES_RATCHET_PROOF" in str(e_rat or "")
        and isinstance(r2, dict) and r2.get("round") == 2 and r2.get("any_prior_fraud") is True
        and rc_fr == 2 and "VERIFY_ROUND_FRAUD_LOCKED" in str(e_fr or "") and rc_af == 2 and "VERIFY_ROUND_FRAUD_LOCKED" in str(e_af or "")
    )

def _vg_probe(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return (*s[:8], True, _probe_verify_gates_guards()) if not s[8] else None

def _vg_r1_outcomes(s: Tuple[Any, ...]) -> List[Tuple[Any, ...]]:
    ph, _, _, csha, _, _, fr, tmp, probed, ok = s
    if not probed or ph != "r1_ready" or fr or tmp:
        return []
    return [
        ("r1_pass", 1, 1, csha, False, False, False, False, True, ok),
        ("r1_fail", 1, 1, csha, False, False, False, False, True, ok),
        ("fraud_locked", 1, 1, csha, False, False, True, False, True, ok),
        ("seal_tampered", 1, 1, csha, False, False, False, True, True, ok),
    ]

def _vg_commit_fix(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, rnd, psha, _, dbg, rat, fr, tmp, probed, ok = s
    return ("debugging", rnd, psha, 2, dbg, rat, False, False, True, ok) if (probed and ph == "r1_fail" and not fr and not tmp) else None

def _vg_bind_debug(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, rnd, psha, csha, dbg, rat, fr, tmp, probed, ok = s
    return (ph, rnd, psha, csha, True, rat, False, False, True, ok) if (probed and ph == "debugging" and csha != psha and not dbg) else None

def _vg_bind_ratchet(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, rnd, psha, csha, dbg, rat, fr, tmp, probed, ok = s
    return (ph, rnd, psha, csha, dbg, True, False, False, True, ok) if (probed and ph == "debugging" and csha != psha and not rat) else None

def _vg_prepare_r2(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, _, psha, csha, dbg, rat, fr, tmp, probed, ok = s
    return ("r2_ready", 2, psha, csha, True, True, False, False, True, ok) if (probed and ph == "debugging" and not fr and not tmp and dbg and rat and csha != psha) else None

def _vg_r2_outcomes(s: Tuple[Any, ...]) -> List[Tuple[Any, ...]]:
    ph, rnd, psha, csha, dbg, rat, fr, tmp, probed, ok = s
    if not probed or ph != "r2_ready" or fr or tmp:
        return []
    return [("r2_pass", rnd, psha, csha, dbg, rat, False, False, True, ok), ("fraud_locked", rnd, psha, csha, dbg, rat, True, False, True, ok)]

def _vg_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[8] and s[0] in ("r1_pass", "r2_pass", "fraud_locked", "seal_tampered")) else None

V3_MODELS: List[Dict[str, Any]] = [
    {
        "name": "backward_rework_and_forward_skip_fsm", "initial_states": [(0, 0, 0, "init", False, True)],
        "actions": {"probe_rework": _rw_probe, "advance": _rw_advance, "rework_backward": _rw_rework_backward, "absorb": _rw_absorb},
        "invariants": {
            "cursor_and_rework_bounded": lambda s: 0 <= s[0] <= 4 and 0 <= s[2] <= 2 and s[1] >= 0,
            "rework_lands_on_capsule_and_bumps_epoch": lambda s: (s[3] != "rework_backward") or (s[0] == 2 and s[2] >= 1 and s[1] >= 1),
            "live_router_rework_guards_hold": lambda s: s[5] is True,
        },
        "invalid_states": [(-1, 0, 0, "init", True, True), (4, 0, 0, "rework_backward", True, True), (0, 0, 0, "init", True, False)],
        "max_states": 300, "max_depth": 14, "allow_deadlocks": False,
    },
    {
        "name": "five_whys_reuse_and_invalidation_fsm", "initial_states": [(1, 0, False, False, False, False, True)],
        "actions": {"probe_5w": _fw_probe, "confirm_rca": _fw_confirm, "reuse_clean": _fw_reuse, "drift_invalidate": _fw_drift_invalidate, "next_stage": _fw_next_stage, "fraud": _fw_fraud, "absorb": _fw_absorb},
        "invariants": {
            "reuse_bound_to_active_stage_no_fraud": lambda s: (not s[2]) or (not s[4] and s[1] == s[0] and s[0] in (1, 2)),
            "reused_implies_verified_marker": lambda s: (not s[3]) or (s[2] and not s[4] and s[1] == s[0]),
            "fraud_blocks_marker_reuse": lambda s: (not s[4]) or (not s[2] and not s[3]),
            "live_five_whys_guards_hold": lambda s: s[6] is True,
        },
        "invalid_states": [(2, 1, True, False, False, True, True), (1, 0, False, True, False, True, True), (1, 1, True, False, True, True, True), (1, 0, False, False, False, True, False)],
        "max_states": 200, "max_depth": 12, "allow_deadlocks": False,
    },
    {
        "name": "receipt_bound_router_fsm", "initial_states": [(0, 0, 1, None, False, True)],
        "actions": {"probe_rb": _rb_probe, "mint": _rb_mint, "head_bump": _rb_head_bump, "advance": _rb_advance, "rework": _rb_rework, "absorb": _rb_absorb},
        "invariants": {
            "agent_bounded_by_owner_gate": lambda s: 0 <= s[0] <= 3,
            "epoch_tracks_bound_progress": lambda s: s[1] >= s[0],
            "owner_gate_never_backed_by_agent": lambda s: (s[0] < 3) or (s[3] is None),
            "live_receipt_guards_hold": lambda s: s[5] is True,
        },
        "invalid_states": [(4, 4, 1, None, True, True), (2, 1, 1, None, True, True), (3, 3, 1, (3, 3, 1), True, True), (0, 0, 1, None, True, False)],
        "max_states": 400, "max_depth": 14, "allow_deadlocks": False,
    },
    {
        "name": "verify_multiround_ratchet_fsm", "initial_states": [("r1_ready", 1, 0, 1, False, False, False, False, False, True)],
        "actions": {"probe_vg": _vg_probe, "r1_outcomes": _vg_r1_outcomes, "commit_fix": _vg_commit_fix, "bind_debug": _vg_bind_debug, "bind_ratchet": _vg_bind_ratchet, "prepare_r2": _vg_prepare_r2, "r2_outcomes": _vg_r2_outcomes, "absorb": _vg_absorb},
        "invariants": {
            "round2_requires_bound_debug_and_ratchet_new_sha": lambda s: (s[0] not in ("r2_ready", "r2_pass")) or (s[4] and s[5] and s[3] != s[2] and not s[6] and not s[7]),
            "fraud_and_tamper_block_round2_and_pass": lambda s: (not (s[6] or s[7])) or (s[0] in ("fraud_locked", "seal_tampered")),
            "live_verify_gate_guards_hold": lambda s: s[9] is True,
        },
        "invalid_states": [("r2_ready", 2, 1, 2, True, False, False, False, True, True), ("r2_ready", 2, 1, 2, False, True, False, False, True, True), ("r2_ready", 2, 1, 1, True, True, False, False, True, True), ("r2_pass", 2, 1, 2, True, True, True, False, True, True), ("r1_ready", 1, 0, 1, False, False, False, False, True, False)],
        "max_states": 300, "max_depth": 12, "allow_deadlocks": False,
    },
]
