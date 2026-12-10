"""1GOV Layer 5 Deterministic Workflow Outcome Router (LAW-02.2)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import atomic_write_json, format_utc, read_json, utc_now
from onegov.state import state_lock
from onegov.yamlish import load_yaml_file


def _find_workflow(workflow_ref: str, plugin_root: Path = PLUGIN_ROOT) -> Dict[str, Any]:
    ref = str(workflow_ref or "").strip()
    wf_dir = (Path(plugin_root) / "workflows").resolve()
    for cand in (Path(ref), wf_dir / ref):
        if cand.is_file():
            real = cand.resolve()
            if real.parent == wf_dir or wf_dir in real.parents:
                wf = load_yaml_file(real)
                if isinstance(wf, dict):
                    return wf
    for fp in sorted(wf_dir.glob("*.yaml")):
        wf = load_yaml_file(fp)
        if isinstance(wf, dict) and (wf.get("workflow_id") == ref or fp.stem == ref):
            return wf
    raise ValueError(f"UNKNOWN_WORKFLOW: {workflow_ref!r}")


def _next_step_after_continue(steps: List[Dict[str, Any]], idx: int, outcome: str) -> str:
    """Advance strictly past completed step on 'continue', skipping unrelated appeal-only steps."""
    for j in range(idx + 1, len(steps)):
        sid = str(steps[j].get("step_id") or "")
        when = str(steps[j].get("when") or "")
        if "builder_disputes_scope" in when and outcome != "builder_disputes_scope":
            continue
        if sid:
            return sid
    return "workflow_complete"


_DEFAULT_PASS_OUTCOMES = frozenset({"pass", "approved", "done", "ok"})
_DEFAULT_FAIL_OUTCOMES = frozenset({
    "fail", "failed", "error", "blocked", "rejected",
    "paused_checkpoint", "blocked_inbox", "quarantined_fraud", "appealed", "overturned_temporary",
})


def _resolve_target(steps: List[Dict[str, Any]], idx: int, outcome: str) -> Dict[str, Any]:
    step = steps[idx]
    on_outcome = step.get("on_outcome") if isinstance(step.get("on_outcome"), dict) else {}
    if on_outcome:
        if outcome not in on_outcome:
            return {"valid": False, "error": f"UNDECLARED_OUTCOME: '{outcome}' not in on_outcome {sorted(on_outcome.keys())} for step '{step.get('step_id')}'"}
        raw_target = str(on_outcome[outcome])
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


def _select_step_index(
    steps: List[Dict[str, Any]], wf_id: str, state_dir: Path, step_id: Optional[str], handoff_type: Optional[str]
) -> Optional[int]:
    if step_id:
        return next((i for i, s in enumerate(steps) if s.get("step_id") == step_id), None)
    cur_idx, is_complete = _persisted_step_index(steps, wf_id, state_dir)
    if handoff_type:
        if not is_complete:
            direct_oo = [i for i in range(cur_idx, len(steps)) if steps[i].get("handoff_type") == handoff_type and isinstance(steps[i].get("on_outcome"), dict)]
            if direct_oo:
                return direct_oo[-1]
            ht_hits = [i for i in range(cur_idx, len(steps)) if steps[i].get("handoff_type") == handoff_type]
            if ht_hits:
                ht_idx = ht_hits[-1]
                if ht_idx + 1 < len(steps) and isinstance(steps[ht_idx + 1].get("on_outcome"), dict) and not steps[ht_idx + 1].get("handoff_type"):
                    return ht_idx + 1
                return ht_idx
            oo_fwd = [i for i in range(cur_idx, len(steps)) if isinstance(steps[i].get("on_outcome"), dict) and not steps[i].get("handoff_type")]
            if oo_fwd:
                return oo_fwd[0]
            if cur_idx > 0:
                return cur_idx
            return next((i for i, s in enumerate(steps) if isinstance(s.get("on_outcome"), dict)), len(steps) - 1)
        return len(steps) - 1
    return (len(steps) - 1) if is_complete else cur_idx


def route_workflow_outcome(
    state_dir: Path, workflow_ref: str, outcome: str, *,
    step_id: Optional[str] = None, handoff_type: Optional[str] = None, plugin_root: Path = PLUGIN_ROOT,
) -> Dict[str, Any]:
    """Validate an outcome against workflows/*.yaml on_outcome and advance persisted workflow state."""
    wf = _find_workflow(workflow_ref, plugin_root)
    wf_id = str(wf.get("workflow_id", ""))
    steps = [s for s in (wf.get("steps") or []) if isinstance(s, dict)]
    if not steps:
        return {"passed": False, "error": f"EMPTY_WORKFLOW_STEPS: {wf_id}"}
    idx = _select_step_index(steps, wf_id, state_dir, step_id, handoff_type)
    if idx is None:
        return {"passed": False, "error": f"UNKNOWN_STEP_ID: '{step_id}' in workflow '{wf_id}'"}
    resolved = _resolve_target(steps, idx, str(outcome).strip())
    if not resolved["valid"]:
        return {"passed": False, "workflow_id": wf_id, "step_id": steps[idx].get("step_id"), "error": resolved["error"]}
    now_str = format_utc(utc_now())
    record = {
        "schema_version": "2.2", "workflow_id": wf_id,
        "previous_step_id": steps[idx].get("step_id"), "outcome": str(outcome).strip(),
        "next_target": resolved["target"], "target_kind": resolved["target_kind"],
        "routing_source": resolved["source"], "current_step_id": resolved["current_step_id"],
        "updated_at_utc": now_str,
    }
    path = Path(state_dir) / "workflow_state.json"
    with state_lock(Path(state_dir), "workflow_state"):
        prev = load_workflow_state(state_dir)
        hist = list(prev.get("history") or [])[-99:]
        hist.append({k: record[k] for k in ("workflow_id", "previous_step_id", "outcome", "next_target", "current_step_id", "routing_source", "updated_at_utc")})
        record["history"] = hist
        atomic_write_json(path, record)
    return {"passed": True, **record}
