from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from onegov.merge_gates import (
    check_merge_review_verify,
    check_merge_tier_evidence,
    load_plan_formal_modules,
    stage1_has_visual_acc,
)
from onegov.platform_compat import ro_state_path
from onegov.roles_flow import dispatch_review_handoff
from onegov.router import load_workflow_state, route_workflow_outcome, validate_workflow_transition

_RO_STATE = ro_state_path("1gov-v3-ro-state")
_DUMMY_SHA = "a" * 40


@dataclass(frozen=True)
class _MergeArgs:
    action: str = "complete"
    verify_all_gates: bool = True
    review_handoff: Optional[str] = None
    verify_stage: Optional[str] = None


def _probe_router_guards() -> Tuple[bool, bool, bool]:
    r_skip = route_workflow_outcome(_RO_STATE, "stage2-build.yaml", "pass", step_id="enforce_v1_gates_and_risk_tier", require_receipt=True)
    r_rec = route_workflow_outcome(_RO_STATE, "stage2-build.yaml", "pass", step_id="prepare_workspace_and_capsule", require_receipt=True)
    r_out = route_workflow_outcome(_RO_STATE, "stage2-review.yaml", "bogus_outcome", step_id="dispatch_review_verdict", require_receipt=False)
    r_vok = validate_workflow_transition(_RO_STATE, "stage2-review.yaml", "approved_with_residual_waiver", step_id="dispatch_review_verdict", require_receipt=False)
    r_vsk = validate_workflow_transition(_RO_STATE, "stage2-build.yaml", "pass", step_id="enforce_v1_gates_and_risk_tier", require_receipt=True)
    skip_ok = (
        r_skip.get("passed") is False
        and "FORWARD_STEP_SKIP_FORBIDDEN" in str(r_skip.get("error") or "")
        and r_vsk.get("passed") is False
        and "FORWARD_STEP_SKIP_FORBIDDEN" in str(r_vsk.get("error") or "")
    )
    rec_ok = (r_rec.get("passed") is False) and ("WORKFLOW_NEXT_RECEIPT_REQUIRED" in str(r_rec.get("error") or ""))
    out_ok = (
        r_out.get("passed") is False
        and "UNDECLARED_OUTCOME" in str(r_out.get("error") or "")
        and r_vok.get("passed") is True
        and load_workflow_state(_RO_STATE) == {}
    )
    return skip_ok, rec_ok, out_ok


def _router_mint_receipt(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, has_rec, rework_n, fraud, skip_ok, rec_ok, out_ok = s
    return (step_idx, True, rework_n, False, skip_ok, rec_ok, out_ok) if (not fraud and step_idx < 3 and not has_rec) else None


def _router_advance(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, has_rec, rework_n, fraud, skip_ok, rec_ok, out_ok = s
    return (step_idx + 1, False, rework_n, False, skip_ok, rec_ok, out_ok) if (not fraud and step_idx < 3 and has_rec) else None


def _router_cognitive_to_seal(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, has_rec, rework_n, fraud, skip_ok, rec_ok, out_ok = s
    return (2, False, rework_n, False, skip_ok, rec_ok, out_ok) if (not fraud and step_idx == 1 and not has_rec) else None


def _router_probe_unbacked(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, has_rec, rework_n, fraud, _, _, _ = s
    if fraud or step_idx != 0 or has_rec:
        return None
    skip_ok, rec_ok, out_ok = _probe_router_guards()
    return (0 if (skip_ok and rec_ok and out_ok) else 2, False, rework_n, False, skip_ok, rec_ok, out_ok)


def _router_rework_backward(s: Tuple[Any, ...]) -> List[Tuple[Any, ...]]:
    step_idx, _, rework_n, fraud, skip_ok, rec_ok, out_ok = s
    if fraud or step_idx <= 0 or rework_n >= 2:
        return []
    return [(prev, False, rework_n + 1, False, skip_ok, rec_ok, out_ok) for prev in range(step_idx)]


def _router_lock_fraud(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    step_idx, _, rework_n, fraud, skip_ok, rec_ok, out_ok = s
    return (step_idx, False, rework_n, True, skip_ok, rec_ok, out_ok) if (not fraud and step_idx < 3) else None


def _router_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[3] or s[0] == 3) else None


def _probe_merge_fail_closed() -> bool:
    rev_l, ver_l = check_merge_review_verify(_MergeArgs(), ".", "L", False, {}, _RO_STATE, set(), _DUMMY_SHA, "TASK-DEMO-06")
    rev_m_sal, _ = check_merge_review_verify(_MergeArgs(), ".", "M", True, {}, _RO_STATE, set(), _DUMMY_SHA, "TASK-DEMO-06")
    raw_rej = {"handoff_type": "review_packet", "from_role": "reviewer", "task_id": "TASK-DEMO-06", "status": "fail", "payload": {"verdict": "rejected_technical", "review_subject": "code"}, "defects": []}
    rev_unbacked, _ = check_merge_review_verify(_MergeArgs(review_handoff="raw_rej.json"), ".", "L", False, {}, _RO_STATE, set(), _DUMMY_SHA, "TASK-DEMO-06", load_struct_fn=lambda _p: raw_rej)
    ev_l = check_merge_tier_evidence(_RO_STATE, _DUMMY_SHA, "L", True, {"v3_hits": ["engine/onegov/router.py"], "v4_hits": ["engine/onegov/budget.py"]}, {})
    ev_s = check_merge_tier_evidence(_RO_STATE, _DUMMY_SHA, "S", True, {"v3_hits": [], "v4_hits": []}, {})
    return (
        rev_l.get("passed") is False
        and ver_l.get("passed") is False
        and rev_m_sal.get("passed") is False
        and rev_unbacked.get("passed") is False
        and ev_l.get("passed") is False
        and set(ev_l.get("missing_rigors") or []) == {"V2", "V3", "V4"}
        and ev_s.get("passed") is True
        and stage1_has_visual_acc(_RO_STATE) is False
        and load_plan_formal_modules(_RO_STATE, "V3") == []
    )


def _merge_approve_review(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return ("review", 0, True, False, False, False, s[6]) if s[0] == "build" else None


def _merge_probe_premature(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    phase, rnd, rev_ok, dbg_ok, ver_ok, merged, _ = s
    if merged or phase == "merged":
        return None
    if _probe_merge_fail_closed():
        return (phase, rnd, rev_ok, dbg_ok, ver_ok, False, True)
    return ("merged", rnd, rev_ok, dbg_ok, ver_ok, True, False)


def _merge_start_verify_r1(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return ("verify_r1", 1, True, False, False, False, s[6]) if (s[0] == "review" and s[2]) else None


def _merge_verify_r1_pass(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return ("merged", 1, True, False, True, True, s[6]) if s[0] == "verify_r1" else None


def _merge_verify_r1_fail(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return ("debug_ratchet", 1, True, False, False, False, s[6]) if s[0] == "verify_r1" else None


def _merge_debug_ratchet(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return ("verify_r2", 2, True, True, False, False, s[6]) if s[0] == "debug_ratchet" else None


def _merge_verify_r2_pass(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return ("merged", 2, True, True, True, True, s[6]) if (s[0] == "verify_r2" and s[3]) else None


def _merge_terminal(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if s[0] == "merged" else None


def _probe_saturation_and_core_guards() -> bool:
    calls: List[Tuple[str, List[str]]] = []
    def _waive_script(script_rel: str, argv: List[str], *_a: Any, **_kw: Any) -> Dict[str, Any]:
        calls.append((script_rel, list(argv)))
        return {"passed": True, "exit_code": 0, "parsed": {"outcome": "approved_with_residual_waiver"}}
    ok_mand = lambda *_a, **_kw: {"passed": True}
    no_fraud = lambda *_a, **_kw: {"fraud_locked": True}
    res_def = {"defect_id": "DEF-R1", "severity": "minor", "error_class": "honest_technical", "defect_class": "defense_in_depth_residual", "location": "engine/onegov/router.py:10", "prevention_tier": "tier2_zero_token_lint"}
    blk_def = {"defect_id": "DEF-B1", "severity": "minor", "error_class": "honest_technical", "location": "engine/onegov/router.py:10", "prevention_tier": "tier2_zero_token_lint"}
    maj_res = {**res_def, "defect_id": "DEF-MAJ1", "severity": "major"}
    base_ho = {"handoff_type": "review_packet", "from_role": "reviewer", "task_id": "TASK-1", "stage_id": "ST-1", "status": "pass", "payload": {"verdict": "approved_with_residual_waiver", "review_subject": "code"}, "defects": [blk_def]}
    rc_blk, body_blk = dispatch_review_handoff(ho=base_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage2-review.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_waive_script)
    rc_maj, body_maj = dispatch_review_handoff(ho={**base_ho, "status": "fail", "payload": {"verdict": "rejected_technical", "review_subject": "code"}, "defects": [maj_res]}, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage2-review.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_waive_script)
    tax_ok = (
        rc_blk == 1 and "RESIDUAL_WAIVER_FORBIDDEN_WITH_BLOCKING_DEFECT" in str(body_blk.get("error") or "")
        and rc_maj == 1 and "DEFECT_CLASS_SEVERITY_VIOLATION" in str(body_maj.get("error") or "")
        and not calls
    )
    neg_ho = {"handoff_type": "review_packet", "from_role": "reviewer", "task_id": "TASK-1", "stage_id": "ST-1", "status": "fail", "payload": {"verdict": "rejected_technical", "review_subject": "code", "core_contract_passed": False}, "defects": [res_def]}
    neg_blocked_auto_waive = False
    try:
        rc_neg, body_neg = dispatch_review_handoff(ho=neg_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage2-review.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_waive_script, forbid_fresh_skip=False)
        neg_blocked_auto_waive = (rc_neg != 0 and body_neg.get("outcome") != "approved_with_residual_waiver")
    except OSError:
        neg_blocked_auto_waive = True
    neg_argv = calls[-1][1] if calls else []
    neg_flags_ok = ("--explicit-core-fail" in neg_argv and "--core-contract-ok" not in neg_argv and "--defect-kind" in neg_argv and neg_argv[neg_argv.index("--defect-kind") + 1] == "blocking")
    pos_ho = {**neg_ho, "payload": {"verdict": "rejected_technical", "review_subject": "code", "core_contract_passed": True}}
    rc_pos, body_pos = dispatch_review_handoff(ho=pos_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage2-review.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_waive_script, forbid_fresh_skip=False)
    pos_argv = calls[-1][1] if calls else []
    pos_ok = ("--core-contract-ok" in pos_argv and "--defect-kind" in pos_argv and pos_argv[pos_argv.index("--defect-kind") + 1] == "residual_only" and rc_pos == 1 and "REVIEW_CAPSULE_MISSING" in str(body_pos.get("error") or ""))
    return tax_ok and neg_blocked_auto_waive and neg_flags_ok and pos_ok


def _probe_roles_flow_guards() -> Tuple[bool, bool]:
    script_calls: List[str] = []
    def _rec_script(script_rel: str, *_a: Any, **_kw: Any) -> Dict[str, Any]:
        script_calls.append(script_rel)
        return {"passed": True, "exit_code": 0, "parsed": {}}
    ok_mand = lambda *_a, **_kw: {"passed": True}
    no_fraud = lambda *_a, **_kw: {"fraud_locked": True}
    bad_ho = {"from_role": "reviewer", "task_id": "TASK-1", "stage_id": "ST-1", "status": "fail", "payload": {"verdict": "rejected_technical", "review_subject": "code"}, "defects": []}
    rc_s, body_s = dispatch_review_handoff(ho=bad_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage2-review.yaml", ctx_json={}, env_check={"passed": False, "errors": ["SCHEMA_ERR"]}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_rec_script)
    schema_iso = (rc_s == 1 and body_s.get("outcome") == "invalid_review_envelope" and not script_calls)
    rc_r, body_r = dispatch_review_handoff(ho={**bad_ho, "from_role": "builder"}, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage2-review.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_rec_script)
    rc_subj, body_subj = dispatch_review_handoff(ho=bad_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage1-plan.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_rec_script)
    role_ok = (rc_r == 1 and "FORBIDDEN_REVIEW_DISPATCH_ROLE" in str(body_r.get("error") or "") and rc_subj == 1 and "REVIEW_SUBJECT_MISMATCH" in str(body_subj.get("error") or ""))
    spec_ho = {"handoff_type": "review_packet", "from_role": "reviewer", "task_id": "TASK-1", "stage_id": "ST-1", "status": "pass", "payload": {"verdict": "approved", "review_subject": "sdd_spec"}, "defects": []}
    rc_5w, body_5w = dispatch_review_handoff(ho=spec_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage1-plan.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_rec_script, require_five_whys=True, forbid_fresh_skip=False)
    waiv_5w = {**spec_ho, "payload": {"verdict": "approved_with_residual_waiver", "review_subject": "sdd_spec"}, "defects": [{"defect_id": "DEF-R1", "severity": "minor", "error_class": "honest_technical", "defect_class": "defense_in_depth_residual", "prevention_tier": "tier2_zero_token_lint"}]}
    rc_w5, body_w5 = dispatch_review_handoff(ho=waiv_5w, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage1-plan.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_rec_script, require_five_whys=True, forbid_fresh_skip=False)
    drift_ho = {**spec_ho, "payload": {"verdict": "approved", "review_subject": "sdd_spec", "root_cause_audit": {"why_chain": ["First concrete cause", "Second concrete cause", "Third concrete cause"], "root_problem_confirmed": True, "dropped_intent_check": "drift_detected"}}}
    rc_dr, body_dr = dispatch_review_handoff(ho=drift_ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg="stage1-plan.yaml", ctx_json={}, env_check={"passed": True}, run_mandatory_fn=ok_mand, lock_fraud_fn=no_fraud, run_script_fn=_rec_script, require_five_whys=True, forbid_fresh_skip=False)
    whys_ok = (
        rc_5w == 1 and "REVIEW_FIVE_WHYS_REQUIRED" in str(body_5w.get("error") or "")
        and rc_w5 == 1 and "REVIEW_FIVE_WHYS_REQUIRED" in str(body_w5.get("error") or "")
        and rc_dr == 1 and "REVIEW_INTENT_DRIFT_BLOCKS_APPROVAL" in str(body_dr.get("error") or "")
    )
    return schema_iso, (schema_iso and role_ok and whys_ok and _probe_saturation_and_core_guards())


def _probe_fresh_skip_fails_closed() -> bool:
    calls: List[str] = []
    def _rec(*args: Any, **_kw: Any) -> Dict[str, Any]:
        calls.append(str(args[0]) if args else "call")
        return {"passed": True, "exit_code": 0, "parsed": {}, "fraud_locked": True}
    blk_def = {"defect_id": "DEF-B1", "severity": "minor", "error_class": "honest_technical", "location": "engine/onegov/router.py:10", "prevention_tier": "tier2_zero_token_lint"}
    cases = (
        ("stage2-review.yaml", "approved", "code", "pass", [], None),
        ("stage2-review.yaml", "rejected_technical", "code", "fail", [blk_def], True),
        ("stage1-plan.yaml", "approved", "sdd_spec", "pass", [], True),
        ("stage1-discover.yaml", "approved", "vision_prd", "pass", [], True),
    )
    for wf, verd, subj, st, defs, flag in cases:
        ho = {"handoff_type": "review_packet", "from_role": "reviewer", "task_id": "TASK-1", "stage_id": "ST-1", "status": st, "payload": {"verdict": verd, "review_subject": subj}, "defects": defs}
        kw = {} if flag is None else {"forbid_fresh_skip": flag}
        rc, body = dispatch_review_handoff(ho=ho, repo=".", policy={}, state_dir=_RO_STATE, workflow_arg=wf, ctx_json={}, env_check={"passed": True}, run_mandatory_fn=_rec, lock_fraud_fn=_rec, run_script_fn=_rec, **kw)
        if rc != 1 or "FORWARD_STEP_SKIP_FORBIDDEN" not in str(body.get("error") or ""):
            return False
    return (not calls) and (load_workflow_state(_RO_STATE) == {})


def _rev_schema_error(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, retries, sub_r, tot_r, fraud, core_neg, _, _ = s
    if fraud or status != "pending" or retries != 0 or tot_r != 0:
        return None
    schema_iso, guards_ok = _probe_roles_flow_guards()
    return (status, retries if schema_iso else retries + 1, sub_r, tot_r, False, core_neg, guards_ok, _probe_fresh_skip_fails_closed())


def _rev_blocking_reject(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, retries, sub_r, tot_r, fraud, _, guards_ok, fresh_ok = s
    if fraud or status not in ("pending", "rejected") or retries >= 2 or sub_r >= 4 or tot_r >= 6:
        return None
    nr, ns, nt = retries + 1, sub_r + 1, tot_r + 1
    nxt = "breaker_tripped" if nr >= 2 else ("saturation_paused" if (ns >= 4 or nt >= 6) else "rejected")
    return (nxt, nr, ns, nt, False, False, guards_ok, fresh_ok)


def _rev_residual_same_subsys(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, retries, sub_r, tot_r, fraud, core_neg, guards_ok, fresh_ok = s
    if fraud or status not in ("pending", "rejected") or core_neg or sub_r >= 4 or tot_r >= 6:
        return None
    ns, nt = sub_r + 1, tot_r + 1
    if ns >= 2:
        return ("approved_with_residual_waiver", 0, ns, nt, False, False, guards_ok, fresh_ok)
    return ("rejected", retries, ns, nt, False, False, guards_ok, fresh_ok)


def _rev_residual_rotate_subsys(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, retries, _, tot_r, fraud, core_neg, guards_ok, fresh_ok = s
    if fraud or status not in ("pending", "rejected") or core_neg or tot_r >= 6:
        return None
    nt = tot_r + 1
    return ("saturation_paused" if nt >= 6 else "rejected", retries, 1, nt, False, False, guards_ok, fresh_ok)


def _rev_residual_neg_core(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, retries, sub_r, tot_r, fraud, _, guards_ok, fresh_ok = s
    if fraud or status not in ("pending", "rejected") or retries >= 2 or sub_r >= 4 or tot_r >= 6:
        return None
    nr, ns, nt = retries + 1, sub_r + 1, tot_r + 1
    nxt = "breaker_tripped" if nr >= 2 else ("saturation_paused" if (ns >= 4 or nt >= 6) else "rejected")
    return (nxt, nr, ns, nt, False, True, guards_ok, fresh_ok)


def _rev_approve(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, _, sub_r, tot_r, fraud, core_neg, guards_ok, fresh_ok = s
    return ("approved", 0, sub_r, tot_r, False, False, guards_ok, fresh_ok) if (not fraud and not core_neg and status in ("pending", "rejected")) else None


def _rev_confirm_fraud(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, retries, sub_r, tot_r, fraud, core_neg, guards_ok, fresh_ok = s
    return ("quarantined", retries, sub_r, tot_r, True, core_neg, guards_ok, fresh_ok) if (not fraud and status not in ("approved", "approved_with_residual_waiver")) else None


def _rev_owner_reset_non_fraud(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    status, _, _, _, fraud, _, guards_ok, fresh_ok = s
    return ("pending", 0, 0, 0, False, False, guards_ok, fresh_ok) if (not fraud and status in ("breaker_tripped", "saturation_paused")) else None


def _rev_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[4] or s[0] in ("approved", "approved_with_residual_waiver")) else None


V3_MODELS: List[Dict[str, Any]] = [
    {
        "name": "stage_router_rework_and_fraud_fsm",
        "initial_states": [(0, False, 0, False, True, True, True)],
        "actions": {
            "mint_receipt": _router_mint_receipt,
            "advance_with_receipt": _router_advance,
            "cognitive_to_seal": _router_cognitive_to_seal,
            "probe_unbacked_skip": _router_probe_unbacked,
            "rework_backward": _router_rework_backward,
            "lock_fraud": _router_lock_fraud,
            "terminal_absorb": _router_absorb,
        },
        "invariants": {
            "valid_step_and_rework_bounds": lambda s: 0 <= s[0] <= 3 and 0 <= s[2] <= 2,
            "no_forward_skip_or_unbacked_advance": lambda s: s[4] is True and s[5] is True and s[6] is True,
            "fraud_clears_receipt_and_blocks_complete": lambda s: (not s[3]) or (s[1] is False and s[0] < 3),
            "ro_state_stays_unmutated": lambda s: s[0] >= 0 and load_workflow_state(_RO_STATE) == {},
        },
        "invalid_states": [
            (-1, False, 0, False, True, True, True),
            (2, False, 0, False, False, True, True),
            (1, True, 0, True, True, True, True),
            (3, False, 0, True, True, True, True),
        ],
        "max_states": 500, "max_depth": 16, "allow_deadlocks": False,
    },
    {
        "name": "cross_stage_merge_gate_sequencing_fsm",
        "initial_states": [("build", 0, False, False, False, False, True)],
        "actions": {
            "approve_review": _merge_approve_review,
            "probe_premature_merge": _merge_probe_premature,
            "start_verify_r1": _merge_start_verify_r1,
            "verify_r1_pass": _merge_verify_r1_pass,
            "verify_r1_fail": _merge_verify_r1_fail,
            "complete_debug_ratchet": _merge_debug_ratchet,
            "verify_r2_pass": _merge_verify_r2_pass,
            "merged_terminal": _merge_terminal,
        },
        "invariants": {
            "merge_requires_review_and_verify": lambda s: (not s[5]) or (s[2] and s[4] and s[6]),
            "verify_requires_approved_review": lambda s: (s[0] not in ("verify_r1", "verify_r2")) or s[2],
            "round2_requires_debug_ratchet": lambda s: (s[1] < 2) or s[3],
            "live_merge_gate_enforced": lambda s: s[6] is True,
        },
        "invalid_states": [
            ("merged", 0, False, False, False, True, True),
            ("verify_r1", 1, False, False, False, False, True),
            ("verify_r2", 2, True, False, False, False, True),
            ("build", 0, False, False, False, False, False),
        ],
        "max_states": 200, "max_depth": 12, "allow_deadlocks": False,
    },
    {
        "name": "review_dispatch_saturation_and_fraud_fsm",
        "initial_states": [("pending", 0, 0, 0, False, False, True, True)],
        "actions": {
            "schema_error_dispatch": _rev_schema_error,
            "blocking_rejection": _rev_blocking_reject,
            "residual_same_subsys": _rev_residual_same_subsys,
            "residual_rotate_subsys": _rev_residual_rotate_subsys,
            "residual_explicit_core_fail": _rev_residual_neg_core,
            "approve_resets_retries": _rev_approve,
            "confirm_fraud": _rev_confirm_fraud,
            "owner_reset_non_fraud": _rev_owner_reset_non_fraud,
            "absorbing_terminal": _rev_absorb,
        },
        "invariants": {
            "retries_and_round_caps_bounded": lambda s: 0 <= s[1] <= 2 and 0 <= s[2] <= 4 and 0 <= s[3] <= 6 and s[2] <= s[3],
            "approval_and_waiver_block_fraud_and_neg_core": lambda s: (s[0] not in ("approved", "approved_with_residual_waiver")) or (s[1] == 0 and not s[4] and not s[5]),
            "fraud_implies_quarantined": lambda s: (not s[4]) or (s[0] == "quarantined"),
            "saturation_pause_only_at_cap": lambda s: (s[0] != "saturation_paused") or (not s[4] and (s[2] >= 4 or s[3] >= 6)),
            "live_dispatch_guards_hold": lambda s: s[6] is True,
            "fresh_workflow_skip_fails_closed": lambda s: s[7] is True,
        },
        "invalid_states": [
            ("rejected", 3, 1, 1, False, False, True, True),
            ("rejected", 1, 5, 5, False, False, True, True),
            ("rejected", 1, 1, 7, False, False, True, True),
            ("approved_with_residual_waiver", 0, 2, 2, False, True, True, True),
            ("approved_with_residual_waiver", 1, 2, 2, False, False, True, True),
            ("pending", 0, 0, 0, True, False, True, True),
            ("saturation_paused", 0, 1, 2, False, False, True, True),
            ("pending", 0, 0, 0, False, False, False, True),
            ("pending", 0, 0, 0, False, False, True, False),
        ],
        "max_states": 1000, "max_depth": 16, "allow_deadlocks": False,
    },
]
