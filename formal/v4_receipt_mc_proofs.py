from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional, Tuple

from onegov.platform_compat import ro_state_path
from onegov.router_receipts import (
    WORKFLOW_REVIEW_SUBJECT, compute_step_freshness_floor, is_receipt_fresh,
    load_verified_five_whys, receipt_matches_scope, record_verified_five_whys,
    resolve_active_scope, verify_backing_receipt, verify_cognitive_step_proof,
    verify_sealed_review_receipt,
)
from onegov.session_attest import (
    CLI_ENV_ATTESTED_CLIS, HOOK_ATTESTED_CLIS, TIER_LABELS, TIER_RANK,
    classify_anti_spoof, evaluate_maker_checker_assurance, load_verified_attestations,
    record_session_attestation, resolve_runtime_session_id, tier_satisfies_policy,
)

_RO_STATE = ro_state_path("1gov-v4-mc-ro-state")
_T_ENTER = dt.datetime(2026, 12, 11, 12, 0, 0, tzinfo=dt.timezone.utc)
_T_UPD = dt.datetime(2026, 12, 11, 11, 30, 0, tzinfo=dt.timezone.utc)
_SHA2 = "2" * 40
_VALID_RCA: Dict[str, Any] = {
    "why_chain": ["First root cause verified", "Second structural cause found", "Third contract gap confirmed"],
    "root_problem_confirmed": True, "dropped_intent_check": "aligned",
}
_CLI_ENVS: Dict[str, Dict[str, str]] = {
    "claude": {"CLAUDECODE": "1", "CLAUDE_SESSION_ID": "sess-cl-1"},
    "gemini": {"GEMINI_CLI": "1", "GEMINI_SESSION_ID": "sess-gm-1"},
    "antigravity": {"ANTIGRAVITY_AGENT": "1", "ANTIGRAVITY_CONVERSATION_ID": "sess-ag-1"},
    "codex": {"CODEX_CI": "1", "CODEX_THREAD_ID": "sess-cx-1"},
    "opencode": {"OPENCODE": "1", "OPENCODE_SESSION_ID": "sess-oc-1"},
    "cursor": {"CURSOR_AGENT": "1", "CURSOR_TRACE_ID": "sess-cu-1"},
    "headless": {},
}
_HOOK_MODES = frozenset({"claude", "gemini", "antigravity"})
_ENV_MODES = frozenset({"codex", "opencode", "cursor"})
_ALL_ROLES = ("", "orchestrator", "builder", "architect", "scout", "debugger", "reviewer", "verifier", "arbitrator")

def _iso(base: dt.datetime, delta_sec: int = 0) -> str:
    return (base + dt.timedelta(seconds=delta_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")

def _fresh_floor(wf_match: bool, has_prev: bool) -> Optional[dt.datetime]:
    if not has_prev:
        return compute_step_freshness_floor({}, "stage2/build", "enforce_v1_gates_and_risk_tier")
    prev = {"workflow_id": ("stage2/build" if wf_match else "stage2/debug"), "current_step_id": "enforce_v1_gates_and_risk_tier", "step_entered_at_utc": _iso(_T_ENTER), "updated_at_utc": _iso(_T_UPD)}
    return compute_step_freshness_floor(prev, "stage2/build", "enforce_v1_gates_and_risk_tier")

def _fresh_eval(wf_match: bool, has_prev: bool, delta_sec: int) -> bool:
    base = _T_ENTER if (not has_prev or wf_match) else _T_UPD
    return is_receipt_fresh(_iso(base, delta_sec), _fresh_floor(wf_match, has_prev))

def _fresh_zero_slack_axiom(wf_match: bool, has_prev: bool, delta_sec: Any) -> bool:
    if not isinstance(wf_match, bool) or not isinstance(has_prev, bool) or not isinstance(delta_sec, int) or isinstance(delta_sec, bool):
        return False
    fl = _fresh_floor(wf_match, has_prev)
    if not has_prev:
        return fl is None and is_receipt_fresh(_iso(_T_ENTER, delta_sec), fl) is True
    exp_fl = _T_ENTER if wf_match else _T_UPD
    return fl == exp_fl and is_receipt_fresh(_iso(exp_fl, delta_sec), fl) == (delta_sec >= 0)

def _fresh_malformed_axiom(wf_match: bool, has_prev: bool, delta_sec: Any) -> bool:
    if not isinstance(delta_sec, int) or isinstance(delta_sec, bool):
        return False
    fl = _fresh_floor(wf_match, has_prev)
    return not is_receipt_fresh("", fl) and not is_receipt_fresh(None, fl) and not is_receipt_fresh("not-a-timestamp", fl)

def _scope_eval(rec_task: str, exp_task: Optional[str], req_task: bool, rec_stage: str, exp_stage: Optional[str], req_stage: bool) -> bool:
    return receipt_matches_scope({"task_id": rec_task, "stage_id": rec_stage}, task_id=exp_task, stage_id=exp_stage, require_task=req_task, require_stage=req_stage)

def _scope_exact_axiom(rec_task: Any, exp_task: Optional[str], req_task: bool, rec_stage: Any, exp_stage: Optional[str], req_stage: bool) -> bool:
    if not isinstance(rec_task, str) or not isinstance(rec_stage, str):
        return False
    t_ok = (not exp_task and (not req_task or bool(rec_task))) or (bool(exp_task) and ((rec_task == exp_task) if req_task else (not rec_task or rec_task == exp_task)))
    s_ok = (not exp_stage and (not req_stage or bool(rec_stage))) or (bool(exp_stage) and ((rec_stage == exp_stage) if req_stage else (not rec_stage or rec_stage == exp_stage)))
    return _scope_eval(rec_task, exp_task, req_task, rec_stage, exp_stage, req_stage) == (t_ok and s_ok)

def _scope_active_and_five_whys_axiom(rec_task: Any, exp_task: Optional[str], req_task: bool, rec_stage: Any, exp_stage: Optional[str], req_stage: bool) -> bool:
    if not isinstance(rec_task, str) or not isinstance(rec_stage, str):
        return False
    if rec_task == "TASK-A" and exp_task == "TASK-A" and req_task and rec_stage == "STAGE-A" and exp_stage == "STAGE-A" and req_stage:
        prev_mid = {"workflow_id": "stage2/build", "current_step_id": "enforce_v1_gates_and_risk_tier", "active_task_id": "TASK-A", "active_stage_id": "STAGE-A"}
        prev_done = {**prev_mid, "current_step_id": "workflow_complete"}
        act_ok = (
            resolve_active_scope(prev_mid, "stage2/build", task_id="TASK-B", stage_id="STAGE-A") == (None, None, "RECEIPT_SCOPE_MISMATCH")
            and resolve_active_scope(prev_mid, "stage2/build", task_id="TASK-A", stage_id="STAGE-B") == (None, None, "RECEIPT_SCOPE_MISMATCH")
            and resolve_active_scope(prev_mid, "stage2/build") == ("TASK-A", "STAGE-A", None)
            and resolve_active_scope(prev_done, "stage2/build", task_id="TASK-B", stage_id="STAGE-B") == ("TASK-B", "STAGE-B", None)
        )
        wild_ok = all(verify_sealed_review_receipt(_RO_STATE, w, "pass", head_sha=_SHA2) == (False, "WILDCARD_REVIEW_RECEIPT_FORBIDDEN") for w in ("stage2/build", "stage2/verify", "stage2/debug"))
        own_ok = "OWNER_GATE_AGENT_ADVANCE_FORBIDDEN" in str(verify_backing_receipt(_RO_STATE, "stage1/discover", {"step_id": "owner_ratify_vision", "kind": "owner_gate"}, "pass") or "")
        cog_ok = verify_cognitive_step_proof(_RO_STATE, "stage2/build", {"step_id": "implement_vertical_slice", "kind": "cognitive", "handoff_type": "build_packet"}, "pass", head_sha=_SHA2, task_id="TASK-A") == (False, "COGNITIVE_STEP_PROOF_REQUIRED")
        fw_ok = (
            WORKFLOW_REVIEW_SUBJECT == {"stage1/discover": "vision_prd", "stage1/plan": "sdd_spec", "stage2/review": "code"}
            and record_verified_five_whys(_RO_STATE, "STAGE-A", "sdd_spec", _VALID_RCA, "HO-1", verdict="quarantined_fraud") is None
            and record_verified_five_whys(_RO_STATE, "STAGE-A", "code", _VALID_RCA, "HO-2", verdict="approved") is None
            and load_verified_five_whys(_RO_STATE, "STAGE-A", "sdd_spec") == (None, None)
            and load_verified_five_whys(_RO_STATE, "../bad", "sdd_spec") == (None, "FIVE_WHYS_MARKER_HMAC_INVALID")
            and receipt_matches_scope("not-a-dict", task_id="TASK-A", require_task=True) is False
        )
        return act_ok and wild_ok and own_ok and cog_ok and fw_ok
    return True

def _tier_order_axiom(actual_tier: Any, min_tier: Any) -> bool:
    if not isinstance(actual_tier, str) or not isinstance(min_tier, str):
        return False
    ranks_ok = (
        TIER_RANK == {"MC-1": 1, "MC-2": 2, "MC-3": 3}
        and TIER_RANK["MC-1"] < TIER_RANK["MC-2"] < TIER_RANK["MC-3"]
        and set(TIER_LABELS) == set(TIER_RANK)
        and HOOK_ATTESTED_CLIS == frozenset({"claude-code", "gemini-cli", "antigravity"})
        and CLI_ENV_ATTESTED_CLIS == frozenset({"codex", "opencode", "cursor"})
        and HOOK_ATTESTED_CLIS.isdisjoint(CLI_ENV_ATTESTED_CLIS)
    )
    expected = (actual_tier in TIER_RANK) and (min_tier in TIER_RANK) and (TIER_RANK[actual_tier] <= TIER_RANK[min_tier])
    trans_ok = all((not (tier_satisfies_policy(a, b) and tier_satisfies_policy(b, c))) or tier_satisfies_policy(a, c) for a in TIER_RANK for b in TIER_RANK for c in TIER_RANK)
    return ranks_ok and trans_ok and (tier_satisfies_policy(actual_tier, min_tier) == expected)

def _mc_eval(cli_mode: str, phase: str, min_tier: str, prep_tier: Optional[str], same_sess: bool) -> Tuple[bool, Optional[str]]:
    res = evaluate_maker_checker_assurance(_RO_STATE, "sess-maker", ("sess-maker" if same_sess else "sess-checker"), env=_CLI_ENVS[cli_mode], phase=phase, min_tier_override=min_tier, prepared_assurance_tier=prep_tier)
    return (bool(res["passed"]), res["assurance_tier"])

def _mc_zero_spoof_and_downgrade_axiom(cli_mode: str, phase: str, min_tier: str, prep_tier: Optional[str], same_sess: bool) -> bool:
    if cli_mode not in _CLI_ENVS or phase not in ("prepare", "seal") or min_tier not in TIER_RANK:
        return False
    env = _CLI_ENVS[cli_mode]
    res = evaluate_maker_checker_assurance(_RO_STATE, "sess-maker", ("sess-maker" if same_sess else "sess-checker"), env=env, phase=phase, min_tier_override=min_tier, prepared_assurance_tier=prep_tier)
    err = str(res.get("error") or "")
    if same_sess:
        return res["passed"] is False and "MAKER_CHECKER_VIOLATION" in err
    if cli_mode in _HOOK_MODES:
        return res["passed"] is False and res["assurance_tier"] is None and ("MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF" in err or "MAKER_CHECKER_UNATTESTED_SESSION" in err)
    exp_tier = "MC-2" if cli_mode in _ENV_MODES else "MC-3"
    if phase == "seal" and prep_tier is not None and TIER_RANK[exp_tier] > TIER_RANK[prep_tier]:
        return res["passed"] is False and "MAKER_CHECKER_TIER_DOWNGRADE_FORBIDDEN" in err
    if not tier_satisfies_policy(exp_tier, min_tier):
        return res["passed"] is False and "MAKER_CHECKER_TIER_BELOW_POLICY" in err
    return res["passed"] is True and res["assurance_tier"] == exp_tier and res["assurance_label"] == TIER_LABELS[exp_tier]

def _mc_runtime_helpers_axiom(cli_mode: str, phase: str, min_tier: str, prep_tier: Optional[str], same_sess: bool) -> bool:
    if cli_mode not in _CLI_ENVS:
        return False
    if cli_mode == "headless" and phase == "prepare" and min_tier == "MC-3" and prep_tier is None and not same_sess:
        bad_ph = evaluate_maker_checker_assurance(_RO_STATE, "m", "c", env={}, phase="bogus")
        bad_mt = evaluate_maker_checker_assurance(_RO_STATE, "m", "c", env={}, min_tier_override="MC-9")
        bad_pt = evaluate_maker_checker_assurance(_RO_STATE, "m", "c", env={}, phase="seal", prepared_assurance_tier="MC-9")
        ro_att = load_verified_attestations(_RO_STATE) == ({}, None)
        no_wr = (
            record_session_attestation("", host_cli="claude-code", session_id="s1") is None
            and record_session_attestation(_RO_STATE, host_cli="", session_id="s1") is None
            and record_session_attestation(_RO_STATE, host_cli="claude-code", session_id="") is None
        )
        sid_ok = all(resolve_runtime_session_id(_CLI_ENVS[k]).startswith("sess-") for k in ("claude", "gemini", "antigravity", "codex", "opencode", "cursor")) and resolve_runtime_session_id({}) == ""
        return not bad_ph["passed"] and not bad_mt["passed"] and not bad_pt["passed"] and ro_att and no_wr and sid_ok
    return True

def _write_spoof_axiom(
    phase: str, cur_role: str, cur_saw_write: bool, matches_maker: bool,
    matches_checker: bool, maker_hook: bool, checker_hook: bool, same_conv: bool, checker_wrote: bool,
) -> bool:
    if cur_role not in _ALL_ROLES or phase not in ("prepare", "seal") or not all(
        isinstance(v, bool) for v in (cur_saw_write, matches_maker, matches_checker, maker_hook, checker_hook, same_conv, checker_wrote)
    ):
        return False
    res = classify_anti_spoof(
        phase=phase, cur_role=cur_role, cur_saw_write=cur_saw_write,
        matches_maker=matches_maker, matches_checker=matches_checker,
        maker_hook=maker_hook, checker_hook=checker_hook,
        same_conv=same_conv, checker_wrote=checker_wrote,
    )
    blocked = isinstance(res, str) and "MAKER_CHECKER_HOOK_SPOOF_BLOCKED" in res
    if same_conv or (matches_maker and matches_checker) or checker_wrote:
        return blocked
    if cur_role == "orchestrator":
        if matches_checker:
            return blocked
        if not cur_saw_write:
            return res is None
        exp_allow = (matches_maker or maker_hook) if phase == "prepare" else checker_hook
        return (res is None) if exp_allow else blocked
    if cur_saw_write:
        return (res is None) if (phase == "prepare" and matches_maker and not matches_checker) else blocked
    if phase == "seal":
        return (res is None) if (cur_role in ("reviewer", "verifier") and matches_checker and not matches_maker) else blocked
    return (res is None) if (matches_maker and not matches_checker) else blocked

V4_PROOFS: List[Dict[str, Any]] = [
    {
        "name": "receipt_freshness_zero_slack_and_floor_soundness", "kind": "exhaustive",
        "domain": {"wf_match": (True, False), "has_prev": (False, True), "delta_sec": (-3600, -1, 0, 1, 60)},
        "fn": _fresh_eval,
        "axioms": {"exact_ge_zero_slack": _fresh_zero_slack_axiom, "malformed_timestamps_fail_closed": _fresh_malformed_axiom},
        "falsifying_inputs": [{"wf_match": True, "has_prev": True, "delta_sec": "bad"}],
    },
    {
        "name": "receipt_scope_and_five_whys_binding_soundness", "kind": "exhaustive",
        "domain": {"rec_task": ("", "TASK-A", "TASK-B"), "exp_task": (None, "TASK-A"), "req_task": (False, True), "rec_stage": ("", "STAGE-A", "STAGE-B"), "exp_stage": (None, "STAGE-A"), "req_stage": (False, True)},
        "fn": _scope_eval,
        "axioms": {"scope_exact_matching_and_required_fields": _scope_exact_axiom, "active_scope_head_wildcard_and_five_whys_sound": _scope_active_and_five_whys_axiom},
        "falsifying_inputs": [{"rec_task": 999, "exp_task": "TASK-A", "req_task": True, "rec_stage": "STAGE-A", "exp_stage": "STAGE-A", "req_stage": True}],
    },
    {
        "name": "maker_checker_tier_order_and_policy_monotonicity", "kind": "exhaustive",
        "domain": {"actual_tier": ("MC-1", "MC-2", "MC-3", "MC-0", "MC-4", ""), "min_tier": ("MC-1", "MC-2", "MC-3", "MC-9", "")},
        "fn": tier_satisfies_policy,
        "axioms": {"strict_total_order_and_policy_monotonicity": _tier_order_axiom},
        "falsifying_inputs": [{"actual_tier": 123, "min_tier": "MC-3"}],
    },
    {
        "name": "maker_checker_zero_spoof_and_downgrade_soundness", "kind": "exhaustive",
        "domain": {"cli_mode": tuple(_CLI_ENVS.keys()), "phase": ("prepare", "seal"), "min_tier": ("MC-1", "MC-2", "MC-3"), "prep_tier": (None, "MC-1", "MC-2", "MC-3"), "same_sess": (False, True)},
        "fn": _mc_eval,
        "axioms": {"env_only_hook_blocked_and_downgrade_forbidden": _mc_zero_spoof_and_downgrade_axiom, "runtime_helpers_and_invalid_inputs_fail_closed": _mc_runtime_helpers_axiom},
        "falsifying_inputs": [{"cli_mode": "unknown_cli", "phase": "prepare", "min_tier": "MC-3", "prep_tier": None, "same_sess": False}],
    },
    {
        "name": "maker_checker_write_role_anti_spoof_soundness", "kind": "exhaustive",
        "domain": {
            "phase": ("prepare", "seal"), "cur_role": _ALL_ROLES, "cur_saw_write": (False, True),
            "matches_maker": (False, True), "matches_checker": (False, True),
            "maker_hook": (False, True), "checker_hook": (False, True),
            "same_conv": (False, True), "checker_wrote": (False, True),
        },
        "fn": classify_anti_spoof,
        "axioms": {"write_role_orchestrator_and_checker_invariants": _write_spoof_axiom},
        "falsifying_inputs": [{"phase": "seal", "cur_role": "superadmin", "cur_saw_write": True, "matches_maker": True, "matches_checker": False, "maker_hook": True, "checker_hook": True, "same_conv": False, "checker_wrote": False}],
    },
]
