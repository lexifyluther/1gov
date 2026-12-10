"""1GOV Layer 5 Handoff Schema & Task-Bound Mandatory Skill Gates (LAW-09.1, LAW-17.1)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import is_int
from onegov.schema_check import validate_against_schema
from onegov.state import load_layer5_skill_receipts

_PLAN_PHASE_ORDER = {"requirements": 1, "design": 2, "tasks": 3}
_STAGE_SCOPED_WFS = frozenset({"stage1/discover", "stage1/plan", "stage2/verify", "stage2/converge"})
_WHEN_CMP_RE = re.compile(r"^(.+?)\s*(==|!=|>=|<=|>|<)\s*(.+)$")


def _resolve_atom(tok: str, ns: Dict[str, Any]) -> Any:
    t = tok.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"'):
        return t[1:-1]
    if t in ("true", "false", "null", "none"):
        return {"true": True, "false": False, "null": None, "none": None}[t]
    if re.match(r"\A-?\d+\Z", t):
        return int(t)
    if re.match(r"\A-?\d+\.\d+\Z", t):
        return float(t)
    cur: Any = ns
    for seg in t.split("."):
        if cur is None:
            return None
        cur = len(cur) if (seg == "length" and isinstance(cur, (list, dict, str, tuple))) else (cur.get(seg) if isinstance(cur, dict) else None)
    return cur


def _eval_when(expr: str, handoff: Dict[str, Any], context: Optional[Dict[str, Any]]) -> bool:
    ns = dict(context or {})
    htype = str(handoff.get("handoff_type", ""))
    if htype:
        ns.setdefault(htype, handoff)
    if htype == "debug_packet" and "breaker_class" not in ns and (ec := (handoff.get("payload") or {}).get("error_class")) is not None:
        ns["breaker_class"] = ec
    for or_part in expr.split("||"):
        ok_and = True
        for atom in or_part.split("&&"):
            m = _WHEN_CMP_RE.match(atom.strip())
            if not m:
                if not bool(_resolve_atom(atom, ns)):
                    ok_and = False
                    break
                continue
            lhs, op, rhs = _resolve_atom(m.group(1), ns), m.group(2), _resolve_atom(m.group(3), ns)
            if op == "==":
                ok = (type(lhs) is type(rhs) and lhs == rhs) if (isinstance(lhs, bool) or isinstance(rhs, bool)) else (lhs == rhs)
            elif op == "!=":
                ok = lhs is not None and ((type(lhs) is not type(rhs) or lhs != rhs) if (isinstance(lhs, bool) or isinstance(rhs, bool)) else (lhs != rhs))
            else:
                ok = (not isinstance(lhs, bool) and not isinstance(rhs, bool) and isinstance(lhs, (int, float)) and isinstance(rhs, (int, float))) and ((lhs > rhs) if op == ">" else (lhs >= rhs) if op == ">=" else (lhs < rhs) if op == "<" else (lhs <= rhs))
            if not ok:
                ok_and = False
                break
        if ok_and:
            return True
    return False


def _step_applies(step: Dict[str, Any], handoff: Dict[str, Any], wf_id: str, context: Optional[Dict[str, Any]]) -> bool:
    when = step.get("when")
    if isinstance(when, str) and when.strip() and not _eval_when(when.strip(), handoff, context):
        return False
    if step.get("only_for_tiers") and handoff.get("risk_tier") and handoff["risk_tier"] not in step["only_for_tiers"]:
        return False
    if step.get("handoff_type") and handoff.get("handoff_type") and step["handoff_type"] != handoff["handoff_type"]:
        return False
    if wf_id == "stage1/plan" and handoff.get("handoff_type") == "plan_packet":
        lim = _PLAN_PHASE_ORDER.get(str((handoff.get("payload") or {}).get("sdd_phase") or "tasks"), 3)
        sid = str(step.get("step_id", ""))
        if (1 if "requirements" in sid else (2 if "design" in sid else 3)) > lim:
            return False
    return True


def _receipt_matches(rec: Dict[str, Any], key: Tuple[str, str], ho_task: str, ho_stage: str, wf_id: str, bound: bool) -> bool:
    if (str(rec.get("skill_id", "")), str(rec.get("asset_ref", ""))) != key or rec.get("executed_by") != "layer5" or not is_int(rec.get("exit_code")) or rec.get("exit_code") != 0 or not str(rec.get("recorded_at_utc") or "").strip():
        return False
    rec_wf = str(rec.get("workflow_id") or "").strip()
    if rec_wf and wf_id and rec_wf != wf_id:
        return False
    if wf_id in ("stage1/discover", "stage1/plan") and key[1] == "skills/1gov-review/scripts/diff-capsule.py" and rec_wf != wf_id:
        return False
    rt, rs = str(rec.get("task_id") or "").strip(), str(rec.get("stage_id") or "").strip()
    if (rt and ho_task and rt != ho_task) or (rs and ho_stage and rs != ho_stage):
        return False
    if bound:
        if wf_id in _STAGE_SCOPED_WFS:
            return bool((ho_stage and rs == ho_stage) or (ho_task and rt == ho_task))
        if ho_task and rt != ho_task:
            return False
        if not ho_task and ho_stage and rs != ho_stage:
            return False
    return True


def check_mandatory_skill_usage(workflow: Dict[str, Any], handoff: Dict[str, Any], context: Optional[Dict[str, Any]] = None, state_dir: Optional[Path] = None, *, require_task_bound: bool = True) -> Dict[str, Any]:
    wf_id, steps = str(workflow.get("workflow_id", "")), [s for s in (workflow.get("steps") or []) if isinstance(s, dict)]
    ho_type, decl = str(handoff.get("handoff_type") or "").strip(), {str(s["handoff_type"]).strip() for s in steps if s.get("handoff_type")}
    if ho_type and decl and ho_type not in decl:
        return {"gate_id": "v0-mandatory-skill-usage", "workflow_id": wf_id, "passed": False, "error": f"HANDOFF_TYPE_WORKFLOW_MISMATCH: '{ho_type}' not declared by '{wf_id}' (expected {sorted(decl)})", "required_skills": [], "invoked_count": 0, "missing_skills": [], "failed_skills": []}
    required, seen = [], set()
    for step in steps:
        if _step_applies(step, handoff, wf_id, context):
            for it in step.get("mandatory_internal_skills", []) or []:
                k = (str(it.get("skill_id", "")), str(it.get("asset_ref", "")))
                if all(k) and k not in seen:
                    seen.add(k)
                    required.append({"skill_id": k[0], "asset_ref": k[1], "enforcement": str(it.get("enforcement", "agent_mandatory_call"))})
    inv = handoff.get("invoked_internal_skills") if isinstance(handoff.get("invoked_internal_skills"), list) else []
    imap = {(str(r.get("skill_id", "")), str(r.get("asset_ref", ""))): r for r in inv if isinstance(r, dict)}
    recs = load_layer5_skill_receipts(state_dir) if state_dir is not None else None
    ht, hs, missing, failed = str(handoff.get("task_id") or "").strip(), str(handoff.get("stage_id") or "").strip(), [], []
    for req in required:
        key, enf = (req["skill_id"], req["asset_ref"]), req["enforcement"]
        rec = imap.get(key)
        if rec is None:
            missing.append(req)
        elif not is_int(rec.get("exit_code")) or rec.get("exit_code") != 0:
            failed.append({"skill_id": key[0], "asset_ref": key[1], "exit_code": rec.get("exit_code"), "reason": "nonzero_or_invalid_exit_code"})
        elif enf == "layer5_auto_run":
            if rec.get("executed_by") != "layer5":
                failed.append({"skill_id": key[0], "asset_ref": key[1], "executed_by": rec.get("executed_by"), "reason": "executed_by_must_be_layer5"})
            elif recs is not None and not any(_receipt_matches(r, key, ht, hs, wf_id, require_task_bound) for r in recs):
                failed.append({"skill_id": key[0], "asset_ref": key[1], "reason": "missing_or_mismatched_layer5_receipt"})
        elif enf == "agent_mandatory_call":
            if rec.get("executed_by") != "agent":
                failed.append({"skill_id": key[0], "asset_ref": key[1], "executed_by": rec.get("executed_by"), "reason": "executed_by_must_be_agent"})
            elif not (PLUGIN_ROOT / key[1]).is_file():
                failed.append({"skill_id": key[0], "asset_ref": key[1], "reason": "bundled_asset_missing"})
    return {"gate_id": "v0-mandatory-skill-usage", "workflow_id": wf_id, "passed": not missing and not failed and (len(inv) > 0 or not required), "required_skills": required, "invoked_count": len(inv), "missing_skills": missing, "failed_skills": failed}


def check_handoff_envelope(handoff: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(handoff, dict):
        return {"gate_id": "v0-handoff-schema-guard", "passed": False, "errors": ["Handoff must be a JSON object"]}
    errs = validate_against_schema(handoff, "handoff.schema.json")
    mc = int(policy.get("size_caps", {}).get("handoff_summary_max_chars", 160))
    if isinstance(handoff.get("terse_code"), str) and len(handoff["terse_code"]) > mc:
        errs.append(f"terse_code exceeds policy cap ({len(handoff['terse_code'])} > {mc} chars)")
    for i, df in enumerate(handoff.get("defects") or []):
        if isinstance(df, dict) and isinstance(df.get("factual_finding"), str) and len(df["factual_finding"]) > mc:
            errs.append(f"defects[{i}].factual_finding exceeds policy cap ({mc} chars)")
    if handoff.get("ratchet_exemptions") and handoff.get("from_role") != "reviewer":
        errs.append("ratchet_exemptions only valid when from_role == 'reviewer' (LAW-09.3)")
    if handoff.get("status") == "quarantined_fraud" and not any(isinstance(d, dict) and d.get("error_class") == "confirmed_fraud" for d in (handoff.get("defects") or [])):
        errs.append("quarantined_fraud requires >= 1 defect with error_class == 'confirmed_fraud'")
    return {"gate_id": "v0-handoff-schema-guard", "passed": not errs, "errors": list(dict.fromkeys(errs))}


__all__ = ["check_mandatory_skill_usage", "check_handoff_envelope"]
