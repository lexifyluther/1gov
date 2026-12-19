from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import atomic_write_json, format_utc, read_json, utc_now
from onegov.router_receipts import verify_backing_receipt
from onegov.state import state_lock
from onegov.yamlish import load_yaml_file

_DEFAULT_PASS_OUTCOMES = frozenset({"pass", "approved", "approved_with_residual_waiver", "done", "ok", "overturned_temporary"})
_DEFAULT_FAIL_OUTCOMES = frozenset({
    "fail", "failed", "error", "blocked", "rejected", "rejected_technical", "escaped_defects",
    "paused_checkpoint", "blocked_inbox", "quarantined_fraud", "confirmed_fraud", "appealed",
})
_REVIEW_ESCALATION_OUTCOMES = frozenset({"ask_owner", "route_to_inbox", "pause_checkpoint"})


def _list_valid_workflows(plugin_root: Path = PLUGIN_ROOT) -> List[str]:
    wf_dir = (Path(plugin_root) / "workflows").resolve()
    out: List[str] = []
    if wf_dir.is_dir():
        for fp in sorted(wf_dir.glob("*.yaml")):
            wf = load_yaml_file(fp)
            if isinstance(wf, dict) and wf.get("workflow_id"):
                out.append(f"{wf['workflow_id']} ({fp.name})")
            else:
                out.append(fp.name)
    return out


def _find_workflow(workflow_ref: str, plugin_root: Path = PLUGIN_ROOT) -> Dict[str, Any]:
    ref = str(workflow_ref or "").strip()
    wf_dir = (Path(plugin_root) / "workflows").resolve()
    cands = [Path(ref), wf_dir / ref] if ref else []
    if ref and not ref.endswith(".yaml"):
        cands.extend([wf_dir / f"{ref}.yaml", wf_dir / f"{ref.replace('/', '-')}.yaml"])
    for cand in cands:
        if cand.is_file():
            real = cand.resolve()
            if real.parent == wf_dir or wf_dir in real.parents:
                wf = load_yaml_file(real)
                if isinstance(wf, dict):
                    return wf
    if ref and wf_dir.is_dir():
        for fp in sorted(wf_dir.glob("*.yaml")):
            wf = load_yaml_file(fp)
            if isinstance(wf, dict) and (wf.get("workflow_id") == ref or fp.stem == ref):
                return wf
    valid = _list_valid_workflows(plugin_root)
    raise ValueError(f"UNKNOWN_WORKFLOW: {workflow_ref!r} (valid: {', '.join(valid)})")


def _next_step_after_continue(steps: List[Dict[str, Any]], idx: int, outcome: str) -> str:
    for j in range(idx + 1, len(steps)):
        sid = str(steps[j].get("step_id") or "")
        when = str(steps[j].get("when") or "")
        if "builder_disputes_scope" in when and outcome != "builder_disputes_scope":
            continue
        if sid:
            return sid
    return "workflow_complete"


def _resolve_target(steps: List[Dict[str, Any]], idx: int, outcome: str) -> Dict[str, Any]:
    step = steps[idx]
    on_outcome = step.get("on_outcome") if isinstance(step.get("on_outcome"), dict) else {}
    if on_outcome:
        if outcome in on_outcome:
            raw_target = str(on_outcome[outcome])
        elif outcome == "approved_with_residual_waiver" and "approved" in on_outcome:
            raw_target = str(on_outcome["approved"])
        elif outcome in _REVIEW_ESCALATION_OUTCOMES and "rejected_technical" in on_outcome:
            raw_target = outcome
        else:
            return {"valid": False, "error": f"UNDECLARED_OUTCOME: '{outcome}' not in on_outcome {sorted(on_outcome.keys())} for step '{step.get('step_id')}'"}
        step_ids = {str(s.get("step_id", "")) for s in steps}
        if raw_target == "continue":
            adv = _next_step_after_continue(steps, idx, outcome)
            kind = "terminal" if adv == "workflow_complete" else "step"
            return {"valid": True, "target": raw_target, "current_step_id": adv, "target_kind": kind, "source": "on_outcome"}
        kind = "step" if raw_target in step_ids else "workflow_or_action"
        cur = raw_target if kind == "step" else str(step.get("step_id") or "")
        return {"valid": True, "target": raw_target, "current_step_id": cur, "target_kind": kind, "source": "on_outcome"}
    if outcome in _DEFAULT_PASS_OUTCOMES:
        adv = _next_step_after_continue(steps, idx, outcome)
        kind = "terminal" if adv == "workflow_complete" else "step"
        return {"valid": True, "target": adv, "current_step_id": adv, "target_kind": kind, "source": "end_of_workflow" if kind == "terminal" else "sequential_next"}
    if outcome in _DEFAULT_FAIL_OUTCOMES:
        fallback = str(step.get("on_fail") or "block_step")
        return {"valid": True, "target": fallback, "current_step_id": str(step.get("step_id") or ""), "target_kind": "action", "source": "on_fail"}
    return {"valid": False, "error": f"UNDECLARED_OUTCOME: '{outcome}' not valid for step '{step.get('step_id')}'"}


def load_workflow_state(state_dir: Path) -> Dict[str, Any]:
    data = read_json(Path(state_dir) / "workflow_state.json", default={})
    return data if isinstance(data, dict) else {}


def _persisted_step_index(steps: List[Dict[str, Any]], wf_id: str, state_dir: Path) -> Tuple[int, bool]:
    cur_state = load_workflow_state(state_dir)
    if cur_state.get("workflow_id") != wf_id:
        return 0, False
    cur_sid = str(cur_state.get("current_step_id") or "")
    if cur_sid == "workflow_complete":
        return len(steps), True
    return next((i for i, s in enumerate(steps) if s.get("step_id") == cur_sid), 0), False


def _match_handoff_slice(steps: List[Dict[str, Any]], start: int, stop: int, handoff_type: str) -> Optional[int]:
    direct_oo = [i for i in range(start, stop) if steps[i].get("handoff_type") == handoff_type and isinstance(steps[i].get("on_outcome"), dict)]
    if direct_oo:
        return direct_oo[-1]
    ht_hits = [i for i in range(start, stop) if steps[i].get("handoff_type") == handoff_type]
    if ht_hits:
        ht_idx = ht_hits[-1]
        if ht_idx + 1 < stop and isinstance(steps[ht_idx + 1].get("on_outcome"), dict) and not steps[ht_idx + 1].get("handoff_type"):
            return ht_idx + 1
        return ht_idx
    return None


def _select_step_index(
    steps: List[Dict[str, Any]], wf_id: str, state_dir: Path, step_id: Optional[str], handoff_type: Optional[str]
) -> Optional[int]:
    if step_id:
        return next((i for i, s in enumerate(steps) if s.get("step_id") == step_id), None)
    cur_idx, is_complete = _persisted_step_index(steps, wf_id, state_dir)
    if handoff_type:
        if not is_complete and (fwd := _match_handoff_slice(steps, cur_idx, len(steps), handoff_type)) is not None:
            return fwd
        if (bwd := _match_handoff_slice(steps, 0, min(cur_idx, len(steps)), handoff_type)) is not None:
            return bwd
        if not is_complete:
            oo_fwd = [i for i in range(cur_idx, len(steps)) if isinstance(steps[i].get("on_outcome"), dict) and not steps[i].get("handoff_type")]
            if oo_fwd:
                return oo_fwd[0]
            if cur_idx > 0:
                return cur_idx
            return next((i for i, s in enumerate(steps) if isinstance(s.get("on_outcome"), dict)), len(steps) - 1)
        return len(steps) - 1
    return (len(steps) - 1) if is_complete else cur_idx


def _step_passed_in_history(prev: Dict[str, Any], wf_id: str, step_id: str) -> bool:
    for ent in prev.get("history") or []:
        if isinstance(ent, dict) and ent.get("workflow_id") == wf_id and ent.get("previous_step_id") == step_id:
            if str(ent.get("outcome") or "").strip() in _DEFAULT_PASS_OUTCOMES or ent.get("next_target") == "continue":
                return True
    return False


def _validate_transition(
    steps: List[Dict[str, Any]], wf_id: str, idx: int, prev: Dict[str, Any], state_dir: Path,
    step_id: Optional[str], require_receipt: bool, forbid_fresh_skip: bool = False,
    handoff_type: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    same_wf = prev.get("workflow_id") == wf_id
    cur_idx, is_complete = _persisted_step_index(steps, wf_id, state_dir)
    if same_wf and (step_id is not None or handoff_type is not None):
        if is_complete or idx < cur_idx:
            return "rework_backward", None
        if idx == cur_idx:
            return "normal", None
        if (
            idx == cur_idx + 1
            and not require_receipt
            and steps[cur_idx].get("kind") == "cognitive"
            and steps[idx].get("kind") == "deterministic"
        ):
            return "cognitive_to_seal", None
        if step_id is not None or require_receipt or forbid_fresh_skip:
            for s in steps[cur_idx:idx]:
                if not s.get("when") and not s.get("only_for_tiers"):
                    sid_s = str(s.get("step_id") or "")
                    if require_receipt or idx > cur_idx + 1 or not _step_passed_in_history(prev, wf_id, sid_s):
                        return "", f"FORWARD_STEP_SKIP_FORBIDDEN: cannot skip mandatory step '{sid_s}' to '{steps[idx].get('step_id')}'"
        return "conditional_forward", None
    if not same_wf and (step_id is not None or handoff_type is not None) and idx > 0 and (require_receipt or forbid_fresh_skip):
        for s in steps[:idx]:
            if not s.get("when") and not s.get("only_for_tiers"):
                return "", f"FORWARD_STEP_SKIP_FORBIDDEN: cannot skip mandatory step '{s.get('step_id')}' on fresh workflow '{wf_id}'"
    return "normal", None


def validate_workflow_transition(
    state_dir: Path, workflow_ref: str, outcome: Optional[str] = None, *,
    step_id: Optional[str] = None, handoff_type: Optional[str] = None,
    plugin_root: Path = PLUGIN_ROOT, require_receipt: bool = False,
    receipt_ref: Optional[str] = None, forbid_fresh_skip: bool = False,
    head_sha: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None,
) -> Dict[str, Any]:
    prev = load_workflow_state(state_dir)
    eff_ref = str(workflow_ref or "").strip() or str(prev.get("workflow_id") or "").strip()
    wf = _find_workflow(eff_ref, plugin_root)
    wf_id = str(wf.get("workflow_id", ""))
    steps = [s for s in (wf.get("steps") or []) if isinstance(s, dict)]
    if not steps:
        return {"passed": False, "error": f"EMPTY_WORKFLOW_STEPS: {wf_id}"}
    idx = _select_step_index(steps, wf_id, state_dir, step_id, handoff_type)
    if idx is None:
        return {"passed": False, "error": f"UNKNOWN_STEP_ID: '{step_id}' in workflow '{wf_id}'"}
    trans_kind, terr = _validate_transition(steps, wf_id, idx, prev, state_dir, step_id, require_receipt, forbid_fresh_skip=forbid_fresh_skip, handoff_type=handoff_type)
    if terr:
        return {"passed": False, "workflow_id": wf_id, "step_id": steps[idx].get("step_id"), "error": terr}
    if outcome is None:
        return {"passed": True, "workflow_id": wf_id, "step_id": steps[idx].get("step_id"), "transition_kind": trans_kind}
    clean_out = str(outcome).strip()
    resolved = _resolve_target(steps, idx, clean_out)
    if not resolved["valid"]:
        return {"passed": False, "workflow_id": wf_id, "step_id": steps[idx].get("step_id"), "error": resolved["error"]}
    if require_receipt and (rerr := verify_backing_receipt(
        state_dir, wf_id, steps[idx], clean_out, prev_state=prev, transition_kind=trans_kind,
        receipt_ref=receipt_ref, head_sha=head_sha, task_id=task_id, stage_id=stage_id,
    )):
        return {"passed": False, "workflow_id": wf_id, "step_id": steps[idx].get("step_id"), "error": rerr}
    return {
        "passed": True, "workflow_id": wf_id, "step_id": steps[idx].get("step_id"),
        "outcome": clean_out, "next_target": resolved["target"], "target_kind": resolved["target_kind"],
        "routing_source": resolved["source"], "transition_kind": trans_kind,
        "current_step_id": resolved["current_step_id"],
    }


def route_workflow_outcome(
    state_dir: Path, workflow_ref: str, outcome: str, *,
    step_id: Optional[str] = None, handoff_type: Optional[str] = None, plugin_root: Path = PLUGIN_ROOT,
    require_receipt: bool = False, receipt_ref: Optional[str] = None, forbid_fresh_skip: bool = False,
    head_sha: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None,
) -> Dict[str, Any]:
    check = validate_workflow_transition(
        state_dir, workflow_ref, outcome, step_id=step_id, handoff_type=handoff_type,
        plugin_root=plugin_root, require_receipt=require_receipt, receipt_ref=receipt_ref,
        forbid_fresh_skip=forbid_fresh_skip, head_sha=head_sha, task_id=task_id, stage_id=stage_id,
    )
    if not check.get("passed"):
        return check
    now_str = format_utc(utc_now())
    req_tid = str(task_id or "").strip() or None
    req_sid = str(stage_id or "").strip() or None
    path = Path(state_dir) / "workflow_state.json"
    with state_lock(Path(state_dir), "workflow_state"):
        prev_l = load_workflow_state(state_dir)
        same_wf = str(prev_l.get("workflow_id") or "") == check["workflow_id"]
        eff_tid = req_tid or (str(prev_l.get("active_task_id") or "").strip() or None if same_wf else None)
        eff_sid = req_sid or (str(prev_l.get("active_stage_id") or "").strip() or None if same_wf else None)
        record = {
            "schema_version": "2.4", "workflow_id": check["workflow_id"],
            "previous_step_id": check["step_id"], "outcome": check["outcome"],
            "next_target": check["next_target"], "target_kind": check["target_kind"],
            "routing_source": check["routing_source"], "transition_kind": check["transition_kind"],
            "current_step_id": check["current_step_id"], "step_entered_at_utc": now_str,
            "active_task_id": eff_tid, "active_stage_id": eff_sid, "updated_at_utc": now_str,
        }
        hist = list(prev_l.get("history") or [])[-99:]
        hist.append({k: record[k] for k in ("workflow_id", "previous_step_id", "outcome", "next_target", "current_step_id", "routing_source", "transition_kind", "updated_at_utc")})
        record["history"] = hist
        atomic_write_json(path, record)
    return {"passed": True, **record}
