from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_IDEMPOTENT_HANDOFF_IDS = 200


def parse_csv_tokens(raw: str) -> List[str]:
    out: List[str] = []
    for part in str(raw or "").split(","):
        tok = part.strip()
        if tok and tok not in out:
            out.append(tok)
    return out


def init_saturation_fields(st: Dict[str, Any]) -> Dict[str, Any]:
    st.setdefault("stage2_review_rejections", 0)
    st.setdefault("review_rounds_total", 0)
    if not isinstance(st.get("subsystem_rounds"), dict):
        st["subsystem_rounds"] = {}
    if not isinstance(st.get("residual_waivers"), list):
        st["residual_waivers"] = []
    if not isinstance(st.get("processed_handoff_ids"), list):
        st["processed_handoff_ids"] = []
    if not isinstance(st.get("processed_handoff_cache"), dict):
        st["processed_handoff_cache"] = {}
    st.setdefault("resolved", False)
    return st


def lookup_idempotent_replay(
    st: Dict[str, Any], handoff_id: str, sf: Path,
) -> Optional[Tuple[int, Dict[str, Any]]]:
    hid = str(handoff_id or "").strip()
    if not hid:
        return None
    init_saturation_fields(st)
    if hid not in st["processed_handoff_ids"]:
        return None
    cached = st["processed_handoff_cache"].get(hid)
    if isinstance(cached, dict) and isinstance(cached.get("result"), dict):
        res = copy.deepcopy(cached["result"])
        res["idempotent_replay"] = True
        res["state_file"] = str(sf)
        return int(cached.get("exit_code", 0)), res
    return 0, {
        "task_id": st.get("task_id", ""),
        "outcome": "idempotent_replay",
        "idempotent_replay": True,
        "infra_retries": int(st.get("infra_retries", 0)),
        "tech_retries": int(st.get("tech_retries", 0)),
        "stage2_review_rejections": int(st.get("stage2_review_rejections", 0)),
        "review_rounds_total": int(st.get("review_rounds_total", 0)),
        "fraud_locked": bool(st.get("fraud_locked", False)),
        "state_file": str(sf),
    }


def record_idempotent_replay(
    st: Dict[str, Any], handoff_id: str, exit_code: int, result: Dict[str, Any],
) -> None:
    hid = str(handoff_id or "").strip()
    if not hid:
        return
    init_saturation_fields(st)
    ids: List[str] = st["processed_handoff_ids"]
    cache: Dict[str, Any] = st["processed_handoff_cache"]
    if hid not in ids:
        ids.append(hid)
    clean_res = copy.deepcopy({k: v for k, v in result.items() if k != "idempotent_replay"})
    cache[hid] = {"exit_code": int(exit_code), "result": clean_res}
    while len(ids) > MAX_IDEMPOTENT_HANDOFF_IDS:
        dropped = ids.pop(0)
        cache.pop(dropped, None)


def reset_saturation_counters(
    st: Dict[str, Any], *, clear_infra: bool = False, mark_resolved: bool = False, now: str = "",
) -> None:
    init_saturation_fields(st)
    st["tech_retries"] = 0
    st["stage2_review_rejections"] = 0
    st["review_rounds_total"] = 0
    st["subsystem_rounds"] = {}
    if clear_infra:
        st["infra_retries"] = 0
    if mark_resolved:
        st["resolved"] = True
        if now:
            st["resolved_at_utc"] = now


def evaluate_review_saturation(
    st: Dict[str, Any], *, tid: str, now: str, sf: Path, max_tech: int,
    max_subsys_rounds: int, residual_threshold: int, review_scope: str,
    defect_kind: str, subsystems: str, core_contract_ok: bool,
    explicit_core_fail: bool, waived_defect_ids: str = "", handoff_id: str = "",
) -> Tuple[int, Dict[str, Any]]:
    init_saturation_fields(st)
    max_sub = max(1, int(max_subsys_rounds))
    res_thr = max(1, int(residual_threshold))
    max_total = min(6, max_sub * 2)
    subs = parse_csv_tokens(subsystems) or ["default"]
    waived_ids = parse_csv_tokens(waived_defect_ids)
    eff_kind = "blocking" if explicit_core_fail else ("residual_only" if defect_kind == "residual_only" else "blocking")
    eff_core_ok = bool(core_contract_ok) and not bool(explicit_core_fail)
    st["resolved"] = False
    st["review_rounds_total"] = int(st.get("review_rounds_total", 0)) + 1
    sr: Dict[str, Dict[str, int]] = st["subsystem_rounds"]
    for sub in subs:
        rec = sr.get(sub)
        if not isinstance(rec, dict):
            rec = {"total_rounds": 0, "blocking_rounds": 0, "residual_rounds": 0}
            sr[sub] = rec
        rec["total_rounds"] = int(rec.get("total_rounds", 0)) + 1
        if eff_kind == "residual_only":
            rec["residual_rounds"] = int(rec.get("residual_rounds", 0)) + 1
        else:
            rec["blocking_rounds"] = int(rec.get("blocking_rounds", 0)) + 1
    if eff_kind == "blocking":
        if review_scope == "stage2":
            st["stage2_review_rejections"] = int(st.get("stage2_review_rejections", 0)) + 1
        else:
            st["tech_retries"] = int(st.get("tech_retries", 0)) + 1
    tot = int(st["review_rounds_total"])
    max_seen_sub = max(int(sr[s]["total_rounds"]) for s in subs)
    all_reach_res = all(int(sr[s]["total_rounds"]) >= res_thr for s in subs)
    s2_rej = int(st.get("stage2_review_rejections", 0))
    tech_r = int(st.get("tech_retries", 0))
    tech_exceeded = (max(s2_rej, tech_r) > max_tech) if review_scope == "stage2" else (tech_r > max_tech)
    if tot > max_total or max_seen_sub > max_sub:
        out, act, code = "review_saturation_exceeded", "pause_checkpoint", 1
    elif eff_kind == "residual_only" and not explicit_core_fail and (eff_core_ok or all_reach_res):
        out, act, code = "approved_with_residual_waiver", "auto_waive_residual", 0
        st["residual_waivers"].append({
            "ts": now, "review_scope": review_scope, "subsystems": subs,
            "defect_ids": waived_ids, "handoff_id": str(handoff_id or "").strip(),
        })
    elif tot >= max_total or max_seen_sub >= max_sub:
        out, act, code = "review_saturation_exceeded", "pause_checkpoint", 1
    elif tech_exceeded:
        out, act, code = "tech_budget_exceeded", "route_to_inbox", 1
    else:
        out, act, code = "honest_technical", "continue", 0
    st.setdefault("history", []).append({
        "ts": now, "error_class": "honest_technical", "review_scope": review_scope,
        "defect_kind": eff_kind, "subsystems": subs, "outcome": out,
    })
    return code, {
        "task_id": tid, "error_class": "honest_technical", "outcome": out, "next_action": act,
        "escalate_model_tier": "deep", "review_scope": review_scope, "defect_kind": eff_kind,
        "subsystems": subs, "subsystem_rounds": {s: dict(sr[s]) for s in subs},
        "review_rounds_total": tot, "max_review_rounds_per_subsystem": max_sub,
        "max_total_review_rounds_per_task": max_total, "stage2_review_rejections": s2_rej,
        "tech_retries": tech_r, "max_tech": max_tech, "infra_retries": int(st.get("infra_retries", 0)),
        "auto_waived": (out == "approved_with_residual_waiver"),
        "waived_defect_ids": (waived_ids if out == "approved_with_residual_waiver" else []),
        "fraud_locked": False, "state_file": str(sf),
    }
