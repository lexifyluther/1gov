from __future__ import annotations

import re
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import is_int
from onegov.roles_session import normalize_role_id
from onegov.schema_check import validate_against_schema
from onegov.spec_audit import validate_stage1_cognitive_audits
from onegov.state import load_layer5_skill_receipts, verify_skill_receipt


class PreventionTier(str, Enum):
    TIER1_API_TYPE = "tier1_api_type"
    TIER2_ZERO_TOKEN_LINT = "tier2_zero_token_lint"
    TIER3_AUTOMATED_TEST = "tier3_automated_test"
    TIER4_PROSE_ONLY = "tier4_prose_only"
    tier1_api_type = "tier1_api_type"
    tier2_zero_token_lint = "tier2_zero_token_lint"
    tier3_automated_test = "tier3_automated_test"
    tier4_prose_only = "tier4_prose_only"


class DefectClass(str, Enum):
    BLOCKING_CONTRACT = "blocking_contract"
    DEFENSE_IN_DEPTH_RESIDUAL = "defense_in_depth_residual"
    blocking_contract = "blocking_contract"
    defense_in_depth_residual = "defense_in_depth_residual"


_VALID_PREVENTION_TIERS = frozenset(t.value for t in PreventionTier)
_VALID_DEFECT_CLASSES = frozenset(c.value for c in DefectClass)
_PURE_DOC_EXTS = frozenset({".md", ".txt", ".rst"})
_BOILERPLATE_JUST_RE = re.compile(
    r"\A(?:none|n/?a|tbd|todo|placeholder|docs?|doc\s+only|prose\s+only|ok|fixed|done|see\s+above|"
    r"no\s+code|not\s+needed|not\s+applicable|trust\s+me|just\s+a\s+doc|simple\s+fix|quick\s+fix|"
    r"misc|other|test|testing|wip|same\s+as\s+above|no\s+change)[\s.!?-]*\Z",
    re.I,
)
_LOC_TRAILING_RE = re.compile(r"\s+(?:\(L?\d+[^)]*\)|lines?\s+\d+.*)\Z", re.I)
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:[\\/]")

_PLAN_PHASE_ORDER = {"requirements": 1, "design": 2, "tasks": 3}
_STAGE_SCOPED_WFS = frozenset({"stage1/discover", "stage1/explore", "stage1/plan", "stage2/verify", "stage2/converge"})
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
                ok = lhs is not None and ((type(lhs) is type(rhs) or lhs != rhs) if (isinstance(lhs, bool) or isinstance(rhs, bool)) else (lhs != rhs))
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


def _receipt_matches(
    rec: Dict[str, Any], key: Tuple[str, str], ho_task: str, ho_stage: str, wf_id: str, bound: bool,
    *, state_dir: Optional[Path] = None, cur_commit_sha: str = "",
) -> bool:
    if state_dir is not None and not verify_skill_receipt(rec, state_dir)[0]:
        return False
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
        if wf_id == "stage1/explore":
            rsha = str(rec.get("commit_sha") or "").strip()
            if (ho_stage and rs == ho_stage) or (ho_task and rt == ho_task):
                return True
            return bool(rec_wf == "stage1/explore" and (not cur_commit_sha or not rsha or rsha == cur_commit_sha))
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
        return {"gate_id": "v0-mandatory-skill-usage", "workflow_id": wf_id, "passed": False, "error": f"HANDOFF_TYPE_WORKFLOW_MISMATCH: '{ho_type}' not declared by '{wf_id}' (expected {sorted(decl)})", "fix_hint": f"Use one of {sorted(decl)} for workflow '{wf_id}' or pass --workflow matching handoff_type '{ho_type}'", "required_skills": [], "invoked_count": 0, "missing_skills": [], "failed_skills": [], "auto_merged_layer5_skills": []}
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
    cur_sha = str((context or {}).get("commit_sha") or "").strip()
    ht, hs = str(handoff.get("task_id") or "").strip(), str(handoff.get("stage_id") or "").strip()
    missing, failed, auto_merged = [], [], []
    for req in required:
        key, enf = (req["skill_id"], req["asset_ref"]), req["enforcement"]
        rec = imap.get(key)
        if rec is None:
            if enf == "layer5_auto_run" and recs is not None and (m := next((r for r in reversed(recs) if _receipt_matches(r, key, ht, hs, wf_id, require_task_bound, state_dir=state_dir, cur_commit_sha=cur_sha)), None)):
                auto_merged.append({"skill_id": key[0], "asset_ref": key[1], "executed_by": "layer5", "exit_code": 0, "run_id": m.get("run_id")})
            else:
                missing.append(req)
        elif not is_int(rec.get("exit_code")) or rec.get("exit_code") != 0:
            failed.append({"skill_id": key[0], "asset_ref": key[1], "exit_code": rec.get("exit_code"), "reason": "nonzero_or_invalid_exit_code"})
        elif enf == "layer5_auto_run":
            if rec.get("executed_by") != "layer5":
                failed.append({"skill_id": key[0], "asset_ref": key[1], "executed_by": rec.get("executed_by"), "reason": "executed_by_must_be_layer5", "fix_hint": "omit layer5_auto_run entries so Layer 5 auto-merges verified receipts, or set executed_by='layer5'"})
            elif recs is not None and not any(_receipt_matches(r, key, ht, hs, wf_id, require_task_bound, state_dir=state_dir, cur_commit_sha=cur_sha) for r in recs):
                failed.append({"skill_id": key[0], "asset_ref": key[1], "reason": "missing_or_mismatched_layer5_receipt"})
        elif enf == "agent_mandatory_call":
            if rec.get("executed_by") != "agent":
                failed.append({"skill_id": key[0], "asset_ref": key[1], "executed_by": rec.get("executed_by"), "reason": "executed_by_must_be_agent", "fix_hint": "set executed_by='agent' for agent_mandatory_call skills"})
            elif not (PLUGIN_ROOT / key[1]).is_file():
                failed.append({"skill_id": key[0], "asset_ref": key[1], "reason": "bundled_asset_missing"})
    eff_cnt = len(inv) + len(auto_merged)
    return {"gate_id": "v0-mandatory-skill-usage", "workflow_id": wf_id, "passed": not missing and not failed and (eff_cnt > 0 or not required), "required_skills": required, "invoked_count": eff_cnt, "missing_skills": missing, "failed_skills": failed, "auto_merged_layer5_skills": auto_merged}


def _normalize_handoff_roles(handoff: Dict[str, Any]) -> Dict[str, Any]:
    ho = dict(handoff)
    for k in ("from_role", "to_role"):
        if isinstance(ho.get(k), str) and ho[k].strip().lower().startswith("1gov-"):
            ho[k] = normalize_role_id(ho[k])
    return ho


def _strip_location_paths(raw: Any) -> List[str]:
    if not isinstance(raw, str) or not raw.strip():
        return []
    out: List[str] = []
    for piece in raw.split(","):
        s = piece.strip().split("#", 1)[0].strip()
        if not s:
            continue
        s = (s[:2] + s[2:].split(":", 1)[0]) if _WIN_DRIVE_PREFIX_RE.match(s) else s.split(":", 1)[0]
        s = _LOC_TRAILING_RE.sub("", s).strip().replace("\\", "/")
        if s and s not in out:
            out.append(s)
    return out


def _is_pure_doc_path(raw_path: str) -> bool:
    s = raw_path.strip().replace("\\", "/")
    return bool(s and not s.endswith("/") and PurePosixPath(s).suffix.lower() in _PURE_DOC_EXTS)


def _is_substantive_tier4_justification(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = " ".join(val.strip().split())
    if not (10 <= len(s) <= 160) or _BOILERPLATE_JUST_RE.match(s):
        return False
    return len({w.lower() for w in re.findall(r"[A-Za-z0-9]{2,}", s)}) >= 2


def _collect_handoff_targets(handoff: Dict[str, Any], *, include_defects: bool = True) -> List[str]:
    targets: List[str] = []
    for cf in handoff.get("changed_files") or []:
        if isinstance(cf, dict) and isinstance(cf.get("path"), str) and cf["path"].strip():
            targets.append(cf["path"].strip().replace("\\", "/"))
    payload = handoff.get("payload") if isinstance(handoff.get("payload"), dict) else {}
    targets.extend(_strip_location_paths(payload.get("root_cause_location")))
    tws = payload.get("task_write_scopes")
    if isinstance(tws, dict):
        for scope_vals in tws.values():
            if isinstance(scope_vals, list):
                targets.extend(item.strip().replace("\\", "/") for item in scope_vals if isinstance(item, str) and item.strip())
    if include_defects:
        for df in handoff.get("defects") or []:
            if isinstance(df, dict):
                targets.extend(_strip_location_paths(df.get("location")))
    return list(dict.fromkeys(targets))


def _check_tier4_use(label: str, just: Any, targets: List[str], errs: List[str]) -> None:
    if not _is_substantive_tier4_justification(just):
        errs.append(f"PROSE_ONLY_PREVENTION_FORBIDDEN: {label} requires substantive tier4_justification (10..160 chars, non-boilerplate) (LAW-09.1)")
    non_doc = [p for p in targets if not _is_pure_doc_path(p)]
    if non_doc:
        errs.append(f"PROSE_ONLY_PREVENTION_FORBIDDEN: code target requires tier1_api_type, tier2_zero_token_lint, or tier3_automated_test ({label}: {', '.join(non_doc[:4])}) (LAW-09.1)")


def check_defect_taxonomy(handoff: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(handoff, dict):
        err = "INVALID_HANDOFF: handoff must be a JSON object"
        return {"gate_id": "v0-defect-taxonomy-guard", "passed": False, "error": err, "errors": [err], "blocking_defects": [], "residual_defects": []}
    errs: List[str] = []
    blocking_ids: List[str] = []
    residual_ids: List[str] = []
    defects = [d for d in (handoff.get("defects") or []) if isinstance(d, dict)]
    for i, df in enumerate(defects):
        did = str(df.get("defect_id") or f"DEF-{i}").strip()
        sev = str(df.get("severity") or "").strip()
        ec = str(df.get("error_class") or "").strip()
        raw_cls = df.get("defect_class")
        if raw_cls is None:
            blocking_ids.append(did)
            continue
        if not isinstance(raw_cls, str) or raw_cls not in _VALID_DEFECT_CLASSES:
            errs.append(f"INVALID_DEFECT_CLASS: defects[{i}] ({did}) defect_class '{raw_cls}' invalid")
            blocking_ids.append(did)
            continue
        if raw_cls == DefectClass.DEFENSE_IN_DEPTH_RESIDUAL.value:
            bad = False
            if ec == "confirmed_fraud":
                errs.append(f"DEFECT_CLASS_FRAUD_VIOLATION: defects[{i}] ({did}) cannot tag confirmed_fraud as defense_in_depth_residual")
                bad = True
            elif ec != "honest_technical":
                errs.append(f"DEFECT_CLASS_ERROR_CLASS_VIOLATION: defects[{i}] ({did}) defense_in_depth_residual requires honest_technical, got '{ec}'")
                bad = True
            if sev in ("critical", "major") or sev != "minor":
                errs.append(f"DEFECT_CLASS_SEVERITY_VIOLATION: defects[{i}] ({did}) cannot tag severity='{sev}' as defense_in_depth_residual")
                bad = True
            (blocking_ids if bad else residual_ids).append(did)
        else:
            blocking_ids.append(did)
    htype = str(handoff.get("handoff_type") or "").strip()
    payload = handoff.get("payload") if isinstance(handoff.get("payload"), dict) else {}
    if htype == "review_packet" and str(payload.get("verdict") or "").strip() == "approved_with_residual_waiver" and blocking_ids:
        errs.append(f"RESIDUAL_WAIVER_FORBIDDEN_WITH_BLOCKING_DEFECT: blocking/untyped defects present ({', '.join(blocking_ids[:5])})")
    uniq = list(dict.fromkeys(errs))
    return {
        "gate_id": "v0-defect-taxonomy-guard", "passed": not uniq, "errors": uniq,
        **({"error": uniq[0]} if uniq else {}),
        "blocking_defects": blocking_ids, "residual_defects": residual_ids,
    }


def check_four_tier_prevention(handoff: Dict[str, Any], policy: Dict[str, Any], *, require_four_tier: bool = False) -> Dict[str, Any]:
    if not isinstance(handoff, dict):
        err = "INVALID_HANDOFF: handoff must be a JSON object"
        return {"gate_id": "v0-four-tier-prevention-gate", "passed": False, "active": True, "error": err, "errors": [err]}
    lcfg = (policy.get("lint") if isinstance(policy, dict) else None) or {}
    if not bool(lcfg.get("enforce_four_tier_prevention", True)):
        return {"gate_id": "v0-four-tier-prevention-gate", "passed": True, "active": False, "skipped": True, "errors": []}
    errs: List[str] = []
    htype, payload = str(handoff.get("handoff_type") or "").strip(), (handoff.get("payload") if isinstance(handoff.get("payload"), dict) else {})
    defects, pay_tier = [d for d in (handoff.get("defects") or []) if isinstance(d, dict)], payload.get("prevention_tier")
    if pay_tier is not None and pay_tier not in _VALID_PREVENTION_TIERS:
        errs.append(f"INVALID_PREVENTION_TIER: payload.prevention_tier '{pay_tier}' invalid (LAW-09.1)")
    for i, df in enumerate(defects):
        if (dt := df.get("prevention_tier")) is not None and dt not in _VALID_PREVENTION_TIERS:
            errs.append(f"INVALID_PREVENTION_TIER: defects[{i}].prevention_tier '{dt}' invalid (LAW-09.1)")
    if htype == "debug_packet":
        non_infra = [i for i, d in enumerate(defects) if str(d.get("error_class") or "").strip() != "infra_transient"]
        errs.extend(f"MISSING_PREVENTION_TIER: debug_packet defects[{i}] requires prevention_tier (LAW-09.1)" for i in non_infra if not defects[i].get("prevention_tier") and not pay_tier)
        if str(payload.get("error_class") or "").strip() == "honest_technical" and not pay_tier and not non_infra:
            errs.append("MISSING_PREVENTION_TIER: debug_packet with error_class='honest_technical' requires prevention_tier (LAW-09.1)")
    elif htype == "review_packet" and defects:
        errs.extend(f"MISSING_PREVENTION_TIER: review_packet defects[{i}] requires prevention_tier (LAW-09.1)" for i, df in enumerate(defects) if not df.get("prevention_tier") and not pay_tier)
    elif htype in ("discover_packet", "build_packet") and not pay_tier:
        errs.append(f"MISSING_PREVENTION_TIER: {htype} requires payload.prevention_tier (LAW-09.1)")
    elif htype == "plan_packet" and str(payload.get("sdd_phase") or "").strip() in ("requirements", "design", "tasks") and not pay_tier:
        errs.append(f"MISSING_PREVENTION_TIER: plan_packet in sdd_phase='{payload.get('sdd_phase')}' requires payload.prevention_tier (LAW-09.1)")
    base_targets, all_targets = _collect_handoff_targets(handoff, include_defects=False), _collect_handoff_targets(handoff, include_defects=True)
    if pay_tier == PreventionTier.TIER4_PROSE_ONLY.value:
        _check_tier4_use("payload.prevention_tier", payload.get("tier4_justification"), all_targets, errs)
        if htype in ("discover_packet", "plan_packet"):
            if bool(payload.get("v3_modules")) or bool(payload.get("v4_modules")):
                errs.append(f"PROSE_ONLY_PREVENTION_FORBIDDEN: {htype} with v3_modules/v4_modules cannot use tier4_prose_only (LAW-09.1)")
            if payload.get("pure_doc_deliverable") is not True:
                errs.append(f"PROSE_ONLY_PREVENTION_FORBIDDEN: {htype} tier4_prose_only requires payload.pure_doc_deliverable=true (LAW-09.1)")
        elif htype == "build_packet" and payload.get("pure_doc_deliverable") is not True:
            errs.append("PROSE_ONLY_PREVENTION_FORBIDDEN: build_packet tier4_prose_only requires payload.pure_doc_deliverable=true (LAW-09.1)")
    for i, df in enumerate(defects):
        if df.get("prevention_tier") == PreventionTier.TIER4_PROSE_ONLY.value:
            _check_tier4_use(f"defects[{i}].prevention_tier", df.get("tier4_justification") or payload.get("tier4_justification"), list(dict.fromkeys([*base_targets, *_strip_location_paths(df.get("location"))])), errs)
    if htype == "debug_packet" and payload.get("fix_delegated_to_builder") is False:
        uses_t3 = (pay_tier == PreventionTier.TIER3_AUTOMATED_TEST.value) or any(d.get("prevention_tier") == PreventionTier.TIER3_AUTOMATED_TEST.value for d in defects)
        if uses_t3 and (not isinstance(handoff.get("ratchet_proofs"), list) or not handoff.get("ratchet_proofs")):
            errs.append("MISSING_RATCHET_PROOFS_FOR_TIER3: debug_packet declaring tier3_automated_test with fix_delegated_to_builder=false requires non-empty ratchet_proofs (LAW-09.3)")
    uniq = list(dict.fromkeys(errs))
    return {"gate_id": "v0-four-tier-prevention-gate", "passed": not uniq, "active": True, "errors": uniq, **({"error": uniq[0]} if uniq else {})}


def check_handoff_envelope(handoff: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(handoff, dict):
        return {"gate_id": "v0-handoff-schema-guard", "passed": False, "errors": ["Handoff must be a JSON object"]}
    ho = _normalize_handoff_roles(handoff)
    errs = validate_against_schema(ho, "handoff.schema.json")
    mc = int(policy.get("size_caps", {}).get("handoff_summary_max_chars", 160))
    if isinstance(ho.get("terse_code"), str) and len(ho["terse_code"]) > mc:
        errs.append(f"terse_code exceeds policy cap ({len(ho['terse_code'])} > {mc} chars)")
    for i, df in enumerate(ho.get("defects") or []):
        if isinstance(df, dict) and isinstance(df.get("factual_finding"), str) and len(df["factual_finding"]) > mc:
            errs.append(f"defects[{i}].factual_finding exceeds policy cap ({mc} chars)")
    if ho.get("ratchet_exemptions") and ho.get("from_role") != "reviewer":
        errs.append("ratchet_exemptions only valid when from_role == 'reviewer' (LAW-09.3)")
    if ho.get("status") == "quarantined_fraud" and not any(isinstance(d, dict) and d.get("error_class") == "confirmed_fraud" for d in (ho.get("defects") or [])):
        errs.append("quarantined_fraud requires >= 1 defect with error_class == 'confirmed_fraud'")
    tax = check_defect_taxonomy(ho)
    if not tax["passed"]:
        errs.extend(tax["errors"])
    ft = check_four_tier_prevention(ho, policy)
    if not ft["passed"]:
        errs.extend(ft["errors"])
    s1a = validate_stage1_cognitive_audits(ho, policy)
    if not s1a["passed"]:
        errs.extend(s1a["errors"])
    hint = ("verify_phase2_report payload requires phase1_seal_hash (64-hex), escaped_defect_ids (id list), and requires_ratchet (bool)" if (errs and ho.get("handoff_type") == "verify_phase2_report") else None)
    return {"gate_id": "v0-handoff-schema-guard", "passed": not errs, "errors": list(dict.fromkeys(errs)), **({"fix_hint": hint} if hint else {}), "defect_taxonomy": tax, "four_tier_prevention": ft}


__all__ = ["DefectClass", "PreventionTier", "check_defect_taxonomy", "check_four_tier_prevention", "check_mandatory_skill_usage", "check_handoff_envelope"]
