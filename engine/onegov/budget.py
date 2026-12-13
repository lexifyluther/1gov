from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.budget_clock import (
    close_auto_pauses_in_ledger, compute_active_work_minutes,
    load_budget_ledger as _load_ledger, uncommitted_other as _uncommitted_other,
    write_budget_ledger as _write_ledger,
)
from onegov.common import (
    bounded_checkpoint_id, canonical_sha256, effective_session_role, file_sha256, format_utc,
    is_agent_session, is_int, is_num, normalize_role_id, parse_utc, read_json, run_git, state_lock,
    utc_now, validate_safe_id,
)
from onegov.roles_data import load_role_profile
from onegov.state import save_checkpoint

_DEFAULT_CEILINGS = {"max_tokens_per_task": 120000, "max_cost_usd_per_session": 15.0, "max_wall_minutes_per_task": 45.0, "max_tool_steps_per_task": 80}
_DEFAULT_TIER_MULTS: Dict[str, float] = {"S": 0.35, "M": 0.70, "L": 1.00}
_CHECKER_SLOT_ROLE: Dict[str, str] = {"vision_review": "reviewer", "spec_review": "reviewer", "code_review": "reviewer", "verify": "verifier"}
_GOV_ROLES = frozenset({"orchestrator", "arbitrator"})

def _nonneg_int(val: Any, label: str) -> int:
    if not is_int(val) or val < 0:
        raise ValueError(f"CORRUPT_BUDGET_FIELD: {label} must be integer >= 0")
    return int(val)

def _nonneg_num(val: Any, label: str) -> float:
    if not is_num(val) or float(val) < 0:
        raise ValueError(f"CORRUPT_BUDGET_FIELD: {label} must be finite number >= 0")
    return float(val)

def _norm_tier(tier: str) -> str:
    t = str(tier or "").strip().upper()
    if t not in _DEFAULT_TIER_MULTS:
        raise ValueError(f"INVALID_RISK_TIER: {tier!r} (expected S, M, or L)")
    return t

def _opt_sha(path: Path) -> str:
    return file_sha256(path) if path.is_file() and not path.is_symlink() else ""

def _pol_ceilings(policy: Dict[str, Any]) -> Tuple[int, float, float, int, Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    pol = policy if isinstance(policy, dict) else {}
    bpol = pol.get("budgets") if isinstance(pol.get("budgets"), dict) else {}
    spol = pol.get("size_caps") if isinstance(pol.get("size_caps"), dict) else {}
    apol = pol.get("autonomy") if isinstance(pol.get("autonomy"), dict) else {}
    mt, ms = int(bpol.get("max_tokens_per_task", _DEFAULT_CEILINGS["max_tokens_per_task"])), int(bpol.get("max_tool_steps_per_task", _DEFAULT_CEILINGS["max_tool_steps_per_task"]))
    mc, mw = float(bpol.get("max_cost_usd_per_session", bpol.get("max_session_cost_usd", _DEFAULT_CEILINGS["max_cost_usd_per_session"]))), float(bpol.get("max_wall_minutes_per_task", _DEFAULT_CEILINGS["max_wall_minutes_per_task"]))
    return mt, mc, mw, ms, bpol, spol, apol

def compute_role_budget(role_id: str, tier: str, policy: Dict[str, Any], *, mode: Optional[str] = None, plugin_root: Optional[Path] = None, weight_override: Optional[float] = None) -> Dict[str, Any]:
    t, rp = _norm_tier(tier), load_role_profile(normalize_role_id(role_id), plugin_root)
    max_tok, b_sess, max_min, max_steps, bpol, spol, apol = _pol_ceilings(policy)
    task_share = float(bpol.get("task_cost_share", 0.29))
    tmults = bpol.get("tier_multipliers") if isinstance(bpol.get("tier_multipliers"), dict) else _DEFAULT_TIER_MULTS
    tier_mult, usable_floor = float(tmults.get(t, _DEFAULT_TIER_MULTS[t])), min(max_tok, int(spol.get("context_capsule_max_tokens", 16000)) + 4000)
    step_floor, min_floor = min(max_steps, 5), min(max_min, 5.0)
    rb = rp.get("budgets") if isinstance(rp.get("budgets"), dict) else {}
    if weight_override is not None and (not is_num(weight_override) or float(weight_override) <= 0.0 or float(weight_override) > 1.0):
        raise ValueError(f"INVALID_WEIGHT_OVERRIDE: {weight_override!r} must be in (0, 1]")
    w = float(weight_override) if weight_override is not None else float(rb.get("weight", 1.0))
    soft_ratio, max_ext, approver = float(rb.get("soft_grant_ratio", 0.65)), int(rb.get("max_autonomous_extensions", 0)), rb.get("extension_approver")
    hard_cost, hard_tok = round(b_sess * task_share * w * tier_mult, 4), max(usable_floor, round(max_tok * w * tier_mult))
    hard_stp, hard_min = max(step_floor, round(max_steps * w * tier_mult)), max(min_floor, round(max_min * w * tier_mult, 2))
    ext_max = max(hard_min, float(bpol.get("hard_minutes_extended_max", 120.0)))
    eff_mode = str(mode or apol.get("mode") or apol.get("default_mode") or "A2").strip()
    init_ratio = 1.0 if (t == "S" or eff_mode == "A1" or max_ext == 0) else soft_ratio
    return {
        "role_id": rp["role_id"], "tier": t, "mode": eff_mode, "weight": w, "tier_multiplier": tier_mult,
        "task_cost_share": task_share, "usable_floor": usable_floor, "init_ratio": init_ratio, "soft_grant_ratio": soft_ratio,
        "max_autonomous_extensions": max_ext, "extension_approver": approver,
        "soft_cost_usd": round(hard_cost * init_ratio, 4), "hard_cost_usd": hard_cost,
        "soft_tokens": min(hard_tok, max(usable_floor, round(hard_tok * init_ratio))), "hard_tokens": hard_tok,
        "soft_steps": min(hard_stp, max(step_floor, round(hard_stp * init_ratio))), "hard_steps": hard_stp,
        "soft_minutes": min(hard_min, max(min_floor, round(hard_min * init_ratio, 2))), "hard_minutes": hard_min,
        "hard_minutes_extended_max": ext_max, "session_ceiling_usd": b_sess,
    }

def compute_remaining_checkers_reserve(tier: str, policy: Dict[str, Any], completed_checkers: Sequence[str] = (), *, session_kind: str = "stage", plugin_root: Optional[Path] = None) -> float:
    t, sk = _norm_tier(tier), str(session_kind or "stage").strip().lower()
    if sk not in ("discover", "stage"):
        raise ValueError(f"INVALID_SESSION_KIND: {session_kind!r} (expected discover or stage)")
    req: Tuple[str, ...] = () if t == "S" else (("vision_review",) if sk == "discover" else (("spec_review", "code_review") if t == "M" else ("spec_review", "code_review", "verify")))
    done = {str(s).strip() for s in (completed_checkers.split(",") if isinstance(completed_checkers, str) else (completed_checkers or ())) if str(s).strip()}
    return round(sum(compute_role_budget(_CHECKER_SLOT_ROLE[s], t, policy, plugin_root=plugin_root)["hard_cost_usd"] for s in req if s not in done), 4)

def compute_repo_progress_digest(repo_root: Path, state_dir: Path) -> str:
    repo, sd = Path(repo_root), Path(state_dir)
    hp, sp, dp = run_git(repo, ["rev-parse", "HEAD"]), run_git(repo, ["status", "--porcelain"]), run_git(repo, ["diff", "--stat"])
    head = hp.stdout.strip() if hp.returncode == 0 and (hp.stdout or "").strip() else "UNBORN"
    st_dir = sd / "staging_evidence"
    ev = [[fp.relative_to(st_dir).as_posix(), file_sha256(fp)] for fp in sorted(p for p in st_dir.rglob("*") if p.is_file() and not p.is_symlink())] if (st_dir.is_dir() and not st_dir.is_symlink()) else []
    return canonical_sha256({"head": head, "status": sp.stdout if sp.returncode == 0 else "", "diff_stat": dp.stdout if dp.returncode == 0 else "", "gate_receipts": _opt_sha(sd / "telemetry" / "gate_receipts.json"), "skill_receipts": _opt_sha(sd / "telemetry" / "skill_receipts.json"), "staging_evidence": ev})

def reserve_task_budget(state_dir: Path, task_id: str, role_id: str, tier: str, policy: Dict[str, Any], *, base_role_id: Optional[str] = None, weight_override: Optional[float] = None, repo_root: Optional[Path] = None, mode: Optional[str] = None, plugin_root: Optional[Path] = None, has_worktree: bool = False, replace_task_ids: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    tid, rid = validate_safe_id(task_id, "task_id"), normalize_role_id(role_id)
    replace_set = {validate_safe_id(str(x).strip(), "task_id") for x in (replace_task_ids or ()) if str(x).strip()} - {tid}
    b = compute_role_budget(normalize_role_id(base_role_id or rid), tier, policy, mode=mode, plugin_root=plugin_root, weight_override=weight_override)
    path = Path(state_dir) / "telemetry" / "budgets.json"
    with state_lock(Path(state_dir), "budgets"):
        scost, tasks, reservations = _load_ledger(path)
        existing = tasks.get(tid)
        if existing is not None and not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{tid}' record must be object")
        used_self = _nonneg_num(existing.get("cost_usd_used", 0.0), "cost_usd_used") if isinstance(existing, dict) else 0.0
        cur_ratio = _nonneg_num(existing.get("granted_ratio", b["init_ratio"]), "granted_ratio") if isinstance(existing, dict) else b["init_ratio"]
        eff_res_usd = round(b["hard_cost_usd"] * min(1.0, cur_ratio), 4)
        eff_res = {k: v for k, v in reservations.items() if k not in replace_set} if replace_set else reservations
        projected = round(scost + _uncommitted_other(eff_res, tasks, tid) + max(0.0, eff_res_usd - used_self), 4)
        if projected > b["session_ceiling_usd"] + 1e-9:
            return {"reserved": False, "passed": False, "task_id": tid, "role_id": rid, "tier": b["tier"], "error": f"SESSION_BUDGET_INSUFFICIENT: projected {projected} > {b['session_ceiling_usd']} USD", "projected_usd": projected, "session_ceiling_usd": b["session_ceiling_usd"], "limits": b}
        now_iso = format_utc(utc_now())
        digest = compute_repo_progress_digest(Path(repo_root), Path(state_dir)) if repo_root is not None else ""
        replaced = [rt for rt in sorted(replace_set) if reservations.pop(rt, None) is not None]
        reservations[tid] = {"role_id": rid, "tier": b["tier"], "reserved_usd": eff_res_usd, "reserved_at_utc": now_iso, "has_worktree": bool(has_worktree)}
        rec = dict(existing) if isinstance(existing, dict) else {}
        for k, v in (("tokens_used", 0), ("tool_steps_used", 0), ("cost_usd_used", 0.0), ("extensions_used", 0), ("granted_ratio", b["init_ratio"]), ("started_at_utc", now_iso)):
            rec.setdefault(k, v)
        rec["role_id"], rec["tier"], rec["updated_at_utc"] = rid, b["tier"], now_iso
        rec["last_progress_digest"] = digest if (digest and not str(rec.get("last_progress_digest") or "").strip()) else rec.get("last_progress_digest", digest)
        tasks[tid] = rec
        _write_ledger(path, scost, tasks, reservations, now_iso)
    return {"reserved": True, "passed": True, "task_id": tid, "role_id": rid, "tier": b["tier"], "reserved_usd": eff_res_usd, "granted_ratio": rec["granted_ratio"], "last_progress_digest": rec["last_progress_digest"], "session_cost_usd": scost, "limits": b, **({"replaced_task_ids": replaced} if replace_task_ids is not None else {})}

def reconcile_session_reservations(state_dir: Path, *, active_task_ids: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    path = Path(state_dir) / "telemetry" / "budgets.json"
    keep_ids = {validate_safe_id(str(t).strip(), "task_id") for t in active_task_ids if str(t).strip()} if active_task_ids is not None else None
    with state_lock(Path(state_dir), "budgets"):
        if not path.is_file():
            return {"reconciled": True, "passed": True, "session_cost_usd": 0.0, "uncommitted_reserved_usd": 0.0, "total_committed_plus_reserved_usd": 0.0, "pruned_task_ids": [], "active_reservations": 0}
        scost, tasks, reservations = _load_ledger(path)
        pruned = [tid for tid in list(reservations) if (not isinstance(reservations[tid], dict)) or (not is_num(reservations[tid].get("reserved_usd", 0.0))) or float(reservations[tid].get("reserved_usd", 0.0)) <= 0.0 or (keep_ids is not None and tid not in keep_ids)]
        for tid in pruned:
            reservations.pop(tid, None)
        if pruned:
            _write_ledger(path, scost, tasks, reservations, format_utc(utc_now()))
        uncommitted = _uncommitted_other(reservations, tasks, "")
    return {"reconciled": True, "passed": True, "session_cost_usd": scost, "uncommitted_reserved_usd": uncommitted, "total_committed_plus_reserved_usd": round(scost + uncommitted, 6), "pruned_task_ids": pruned, "active_reservations": len(reservations)}

def release_task_budget(state_dir: Path, task_id: str) -> Dict[str, Any]:
    tid, path = validate_safe_id(task_id, "task_id"), Path(state_dir) / "telemetry" / "budgets.json"
    with state_lock(Path(state_dir), "budgets"):
        if not path.is_file():
            return {"released": False, "passed": True, "task_id": tid, "existed": False}
        scost, tasks, reservations = _load_ledger(path)
        removed = reservations.pop(tid, None)
        if removed is not None:
            _write_ledger(path, scost, tasks, reservations, format_utc(utc_now()))
    return {"released": removed is not None, "passed": True, "task_id": tid, "existed": removed is not None, "released_reservation": removed}

def record_budget_usage(state_dir: Path, task_id: str, *, tokens_delta: int = 0, cost_usd_delta: float = 0.0, tool_steps_delta: int = 0, elapsed_minutes: Optional[float] = None, tokens: Optional[int] = None, tool_steps: Optional[int] = None, cost_usd: Optional[float] = None, role_id: Optional[str] = None, tier: Optional[str] = None, repo_root: Optional[Path] = None, auto_step: bool = False) -> Dict[str, Any]:
    stid = validate_safe_id(task_id, "task_id")
    tok_d, stp_d, cst_d = (tokens if tokens is not None else tokens_delta), (tool_steps if tool_steps is not None else tool_steps_delta), (cost_usd if cost_usd is not None else cost_usd_delta)
    for ok, msg in ((is_int(tok_d) and tok_d >= 0, "INVALID_TOKENS_DELTA: must be integer >= 0"), (is_num(cst_d) and float(cst_d) >= 0, "INVALID_COST_DELTA: must be finite number >= 0"), (is_int(stp_d) and stp_d >= 0, "INVALID_TOOL_STEPS_DELTA: must be integer >= 0"), (elapsed_minutes is None or (is_num(elapsed_minutes) and float(elapsed_minutes) >= 0), "INVALID_ELAPSED_MINUTES: must be finite number >= 0")):
        if not ok:
            raise ValueError(msg)
    norm_t = _norm_tier(tier) if (tier is not None and str(tier).strip()) else None
    path, now = Path(state_dir) / "telemetry" / "budgets.json", utc_now()
    now_iso = format_utc(now)
    with state_lock(Path(state_dir), "budgets"):
        scost_prev, tasks, reservations = _load_ledger(path)
        existing = tasks.get(stid, {})
        if not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{stid}' record must be object")
        rec = dict(existing)
        for k, v in (("started_at_utc", now_iso), ("extensions_used", 0), ("last_progress_digest", "")):
            rec.setdefault(k, v)
        if role_id and str(role_id).strip() and not rec.get("role_id"):
            rec["role_id"] = str(role_id).strip()
        if norm_t and not rec.get("tier"):
            rec["tier"] = norm_t
        if repo_root is not None and not str(rec.get("last_progress_digest") or "").strip():
            rec["last_progress_digest"] = compute_repo_progress_digest(Path(repo_root), Path(state_dir))
        if int(tok_d) > 0 or int(stp_d) > 0:
            close_auto_pauses_in_ledger(rec, Path(state_dir), now_iso, task_id=stid)
        rec["tokens_used"] = _nonneg_int(rec.get("tokens_used", 0), "tokens_used") + int(tok_d)
        rec["tool_steps_used"] = _nonneg_int(rec.get("tool_steps_used", 0), "tool_steps_used") + int(stp_d)
        if auto_step:
            rec["auto_steps_recorded"] = _nonneg_int(rec.get("auto_steps_recorded", 0), "auto_steps_recorded") + int(stp_d)
        rec["cost_usd_used"] = round(_nonneg_num(rec.get("cost_usd_used", 0.0), "cost_usd_used") + float(cst_d), 6)
        if elapsed_minutes is not None:
            raw_el, wall_el = float(elapsed_minutes), max(0.0, (now.replace(microsecond=0) - parse_utc(rec["started_at_utc"])).total_seconds() / 60.0)
            prev_el = _nonneg_num(rec["elapsed_minutes_override"], "elapsed_minutes_override") if "elapsed_minutes_override" in rec else 0.0
            if raw_el < max(prev_el, wall_el):
                raise ValueError(f"BUDGET_ELAPSED_DECREASE_FORBIDDEN: {raw_el} < {max(prev_el, wall_el)}")
            rec["elapsed_minutes_override"] = raw_el
        rec["updated_at_utc"], tasks[stid], scost = now_iso, rec, round(scost_prev + float(cst_d), 6)
        _write_ledger(path, scost, tasks, reservations, now_iso)
    return {"task_id": stid, "task": rec, "session_cost_usd": scost}

def _resolve_progress_digest(repo_root: Optional[Path], state_dir: Path, progress_digest: str) -> Tuple[str, Optional[str]]:
    if is_agent_session():
        return (compute_repo_progress_digest(Path(repo_root), Path(state_dir)), None) if repo_root is not None else ("", "NO_PROGRESS_EVIDENCE: repo_root required inside agent session")
    return (compute_repo_progress_digest(Path(repo_root), Path(state_dir)), None) if repo_root is not None else (str(progress_digest or "").strip(), None)

def _check_bonus(trec: Optional[Dict[str, Any]], hard_min: float, ext_max: float, viols: List[str]) -> float:
    raw_b = trec.get("extended_minutes_bonus", 0.0) if isinstance(trec, dict) else 0.0
    if not is_num(raw_b) or float(raw_b) < 0.0 or float(raw_b) > max(0.0, round(ext_max - hard_min, 6)) + 1e-9:
        viols.append("CORRUPT_BUDGET_LEDGER: invalid extended_minutes_bonus")
        return 0.0
    return float(raw_b)

def _check_ext_gates(state_dir: Path, tid: str, rid: str, b: Dict[str, Any], t: Dict[str, Any], scost: float, tasks: Dict[str, Any], reservations: Dict[str, Any], target_res: float, rem_res: float, repo_root: Optional[Path], progress_digest: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    cur_digest, d_err = _resolve_progress_digest(repo_root, state_dir, progress_digest)
    prev_digest = str(t.get("last_progress_digest") or "").strip()
    if d_err or not cur_digest or not prev_digest or cur_digest == prev_digest:
        return "", {"granted": False, "task_id": tid, "role_id": rid, "error": d_err or "NO_PROGRESS_EVIDENCE: missing or unchanged progress digest"}
    projected = round(scost + _uncommitted_other(reservations, tasks, tid) + max(0.0, target_res - _nonneg_num(t.get("cost_usd_used", 0.0), "cost_usd_used")) + rem_res, 4)
    if projected > b["session_ceiling_usd"] + 1e-9:
        return "", {"granted": False, "task_id": tid, "role_id": rid, "error": f"CHECKER_RESERVE_OR_SESSION_CEILING_EXCEEDED: projected {projected} > {b['session_ceiling_usd']} USD", "projected_usd": projected, "session_ceiling_usd": b["session_ceiling_usd"], "remaining_checkers_reserve_usd": rem_res}
    return cur_digest, None

def request_budget_extension(state_dir: Path, task_id: str, role_id: str, tier: str, policy: Dict[str, Any], *, base_role_id: Optional[str] = None, weight_override: Optional[float] = None, repo_root: Optional[Path] = None, progress_digest: str = "", completed_checkers: Sequence[str] = (), session_kind: str = "stage", mode: Optional[str] = None, plugin_root: Optional[Path] = None, extra_minutes: float = 0.0) -> Dict[str, Any]:
    tid, rid = validate_safe_id(task_id, "task_id"), normalize_role_id(role_id)
    core_role, is_agent = normalize_role_id(base_role_id or rid), is_agent_session()
    if is_agent and normalize_role_id(effective_session_role()) != "orchestrator":
        return {"granted": False, "task_id": tid, "role_id": rid, "error": "EXTENSION_APPROVER_FORBIDDEN: only orchestrator or Owner may extend budgets"}
    if not is_num(extra_minutes) or float(extra_minutes) < 0.0:
        return {"granted": False, "task_id": tid, "role_id": rid, "error": "INVALID_EXTRA_MINUTES: must be finite number >= 0"}
    extra_m, b = float(extra_minutes), compute_role_budget(core_role, tier, policy, mode=mode, plugin_root=plugin_root, weight_override=weight_override)
    if (extra_m == 0.0 or is_agent) and (core_role in _GOV_ROLES or b["max_autonomous_extensions"] <= 0):
        return {"granted": False, "task_id": tid, "role_id": rid, "error": f"GOVERNANCE_ROLE_EXTENSION_FORBIDDEN: role '{core_role}' cannot extend autonomously"}
    path = Path(state_dir) / "telemetry" / "budgets.json"
    with state_lock(Path(state_dir), "budgets"):
        scost, tasks, reservations = _load_ledger(path)
        existing = tasks.get(tid) or {}
        if not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{tid}' record must be object")
        t = dict(existing)
        ext_used, old_ratio = _nonneg_int(t.get("extensions_used", 0), "extensions_used"), _nonneg_num(t.get("granted_ratio", b["init_ratio"]), "granted_ratio")
        rem_res, now_iso = compute_remaining_checkers_reserve(b["tier"], policy, completed_checkers, session_kind=session_kind, plugin_root=plugin_root), format_utc(utc_now())
        if extra_m > 0.0:
            ext_max = float(b["hard_minutes_extended_max"])
            eff_cap = min(ext_max, round(b["hard_minutes"] * 1.5, 2)) if is_agent else ext_max
            new_bonus = round(_nonneg_num(t.get("extended_minutes_bonus", 0.0), "extended_minutes_bonus") + extra_m, 4)
            req_tot = round(b["hard_minutes"] + new_bonus, 2)
            if req_tot > eff_cap + 1e-9:
                return {"granted": False, "task_id": tid, "role_id": rid, "error": f"BUDGET_EXTENDED_MINUTES_CAP_EXCEEDED: {req_tot} > {eff_cap} min (LAW-04.1)", "requested_total_minutes": req_tot, "max_allowed_minutes": eff_cap}
            cur_digest = str(t.get("last_progress_digest") or "").strip()
            if is_agent:
                if ext_used >= b["max_autonomous_extensions"]:
                    return {"granted": False, "task_id": tid, "role_id": rid, "extensions_used": ext_used, "error": f"MAX_AUTONOMOUS_EXTENSIONS_REACHED: {ext_used} >= {b['max_autonomous_extensions']}"}
                cur_digest, fail = _check_ext_gates(state_dir, tid, rid, b, t, scost, tasks, reservations, round(b["hard_cost_usd"] * min(1.0, old_ratio), 4), rem_res, repo_root, progress_digest)
                if fail:
                    return fail
            for k, v in (("started_at_utc", now_iso), ("tokens_used", 0), ("tool_steps_used", 0), ("cost_usd_used", 0.0), ("granted_ratio", old_ratio)):
                t.setdefault(k, v)
            new_ext = ext_used + 1 if is_agent else ext_used
            t.update({"role_id": rid, "tier": b["tier"], "extensions_used": new_ext, "extended_minutes_bonus": new_bonus, "last_progress_digest": cur_digest, "updated_at_utc": now_iso})
            tasks[tid] = t
            _write_ledger(path, scost, tasks, reservations, now_iso)
            base_min = min(b["hard_minutes"], max(min(b["hard_minutes"], 5.0), round(b["hard_minutes"] * min(1.0, old_ratio), 2)))
            return {"granted": True, "task_id": tid, "role_id": rid, "extensions_used": new_ext, "granted_ratio": old_ratio, "extended_minutes_bonus": new_bonus, "granted_minutes": min(eff_cap, round(base_min + new_bonus, 2)), "hard_minutes_extended_max": ext_max, "delta_usd": 0.0, "remaining_checkers_reserve_usd": rem_res}
        if ext_used >= b["max_autonomous_extensions"] or old_ratio >= 1.0 - 1e-9:
            msg = "MAX_AUTONOMOUS_EXTENSIONS_REACHED: granted_ratio already at 1.0" if old_ratio >= 1.0 - 1e-9 else f"MAX_AUTONOMOUS_EXTENSIONS_REACHED: {ext_used} >= {b['max_autonomous_extensions']}"
            return {"granted": False, "task_id": tid, "role_id": rid, "extensions_used": ext_used, "granted_ratio": old_ratio, "error": msg}
        new_ratio = min(1.0, round(old_ratio + (1.0 - b["soft_grant_ratio"]) / b["max_autonomous_extensions"], 4))
        new_delta, new_res = round(b["hard_cost_usd"] * max(0.0, new_ratio - old_ratio), 4), round(b["hard_cost_usd"] * new_ratio, 4)
        cur_digest, fail = _check_ext_gates(state_dir, tid, rid, b, t, scost, tasks, reservations, new_res, rem_res, repo_root, progress_digest)
        if fail:
            return fail
        for k, v in (("started_at_utc", now_iso), ("tokens_used", 0), ("tool_steps_used", 0), ("cost_usd_used", 0.0)):
            t.setdefault(k, v)
        t.update({"role_id": rid, "tier": b["tier"], "extensions_used": ext_used + 1, "granted_ratio": new_ratio, "last_progress_digest": cur_digest, "updated_at_utc": now_iso})
        prev_r = reservations.get(tid) if isinstance(reservations.get(tid), dict) else {}
        tasks[tid], reservations[tid] = t, {**prev_r, "role_id": rid, "tier": b["tier"], "reserved_usd": new_res, "reserved_at_utc": prev_r.get("reserved_at_utc") or now_iso}
        _write_ledger(path, scost, tasks, reservations, now_iso)
    return {"granted": True, "task_id": tid, "role_id": rid, "extensions_used": ext_used + 1, "granted_ratio": new_ratio, "delta_usd": new_delta, "reserved_usd": new_res, "remaining_checkers_reserve_usd": rem_res}

def _active_granted(limits: Dict[str, Any], trec: Optional[Dict[str, Any]], max_steps_pol: int, viols: List[str]) -> Dict[str, Any]:
    raw_r = trec.get("granted_ratio", limits["init_ratio"]) if isinstance(trec, dict) else limits["init_ratio"]
    bad_r = not is_num(raw_r) or float(raw_r) < 0.0 or float(raw_r) > 1.0 + 1e-9
    if bad_r:
        viols.append("CORRUPT_BUDGET_LEDGER: invalid granted_ratio")
    ratio = float(limits["init_ratio"]) if bad_r else min(1.0, float(raw_r))
    ext_max, bonus = float(limits["hard_minutes_extended_max"]), _check_bonus(trec, float(limits["hard_minutes"]), float(limits["hard_minutes_extended_max"]), viols)
    g_tok = min(limits["hard_tokens"], max(limits["usable_floor"], round(limits["hard_tokens"] * ratio)))
    g_stp = min(limits["hard_steps"], max(min(max_steps_pol, 5), round(limits["hard_steps"] * ratio)))
    base_min = min(limits["hard_minutes"], max(min(limits["hard_minutes"], 5.0), round(limits["hard_minutes"] * ratio, 2)))
    return {**limits, "granted_ratio": ratio, "extended_minutes_bonus": bonus, "granted_tokens": g_tok, "granted_steps": g_stp, "granted_minutes": min(ext_max, round(base_min + bonus, 2)), "granted_cost_usd": round(limits["hard_cost_usd"] * ratio, 4)}

def _check_task_usage(c: Any, stid: str, caps: Dict[str, Any], now_dt: Any, check_cost: bool, state_dir: Path) -> Tuple[List[str], Dict[str, float]]:
    clk = {"raw_wall_minutes": 0.0, "verified_paused_minutes": 0.0, "active_work_minutes": 0.0}
    if not isinstance(c, dict):
        return [f"CORRUPT_BUDGET_LEDGER: task '{stid}' record is not an object"], clk
    viols: List[str] = []
    for field, cap, code in (("tokens_used", caps["tokens"], "BUDGET_TASK_TOKENS_EXCEEDED"), ("tool_steps_used", caps["steps"], "BUDGET_TASK_STEPS_EXCEEDED")):
        v = c.get(field, 0)
        if not is_int(v) or v < 0:
            viols.append(f"CORRUPT_BUDGET_LEDGER: invalid {field}")
        elif v > cap:
            viols.append(f"{code}: {v} > {cap} (LAW-04.1)")
    if check_cost:
        cv = c.get("cost_usd_used", 0.0)
        if not is_num(cv) or float(cv) < 0:
            viols.append("CORRUPT_BUDGET_LEDGER: invalid cost_usd_used")
        elif float(cv) > caps["cost"] + 1e-9:
            viols.append(f"BUDGET_TASK_COST_EXCEEDED: {float(cv)} > {caps['cost']} USD (LAW-04.1)")
    _, raw_wall, paused_m, clk_viols = compute_active_work_minutes(c, now_dt, Path(state_dir), task_id=stid)
    viols.extend(clk_viols)
    ov_el = 0.0
    if "elapsed_minutes_override" in c:
        el = c["elapsed_minutes_override"]
        if not is_num(el) or float(el) < 0:
            viols.append("CORRUPT_BUDGET_LEDGER: invalid elapsed_minutes_override")
        else:
            ov_el = float(el)
    eff_wall = max(raw_wall, ov_el)
    eff_active = round(max(0.0, eff_wall - paused_m), 6) if "CORRUPT_BUDGET_STARTED_AT_UTC" not in clk_viols else 0.0
    clk = {"raw_wall_minutes": round(eff_wall, 6), "verified_paused_minutes": paused_m, "active_work_minutes": eff_active}
    if "CORRUPT_BUDGET_STARTED_AT_UTC" not in clk_viols and eff_active > caps["minutes"] + 1e-9:
        viols.append(f"BUDGET_WALL_MINUTES_EXCEEDED: {eff_active:.2f} > {caps['minutes']} min (LAW-04.1)")
    return viols, clk

def check_budget_limits(state_dir: Path, task_id: Optional[str], policy: Dict[str, Any], *, pause_on_breach: bool = True, now_utc: Optional[str] = None, role: Optional[str] = None, base_role_id: Optional[str] = None, tier: Optional[str] = None, mode: Optional[str] = None, weight_override: Optional[float] = None, plugin_root: Optional[Path] = None) -> Dict[str, Any]:
    mt, mc, mw, ms, bpol, _, _ = _pol_ceilings(policy)
    ext_max, use_3d = max(mw, float(bpol.get("hard_minutes_extended_max", 120.0))), bool(role and tier)
    limits: Dict[str, Any] = compute_role_budget(base_role_id or str(role), str(tier), policy, mode=mode, plugin_root=plugin_root, weight_override=weight_override) if use_3d else {"max_tokens_per_task": mt, "max_cost_usd_per_session": mc, "max_wall_minutes_per_task": mw, "hard_minutes_extended_max": ext_max, "max_tool_steps_per_task": ms}
    path, clk = Path(state_dir) / "telemetry" / "budgets.json", {"raw_wall_minutes": 0.0, "verified_paused_minutes": 0.0, "active_work_minutes": 0.0}
    with state_lock(Path(state_dir), "budgets"):
        if not path.is_file():
            return {"gate_id": "guard-budget-limits", "passed": True, "violations": [], "action": "continue", "checkpoint": None, "session_cost_usd": 0.0, "usage": None, "task_usage": None, "limits": (_active_granted(limits, None, ms, []) if use_3d else limits), **clk}
        try:
            raw = read_json(path, default=None)
        except (OSError, json.JSONDecodeError) as exc:
            return {"gate_id": "guard-budget-limits", "passed": False, "error_class": "budget_exceeded", "violations": [f"CORRUPT_BUDGET_LEDGER: {exc}"], "usage": None, "limits": limits, **clk}
    if not isinstance(raw, dict) or ("tasks" in raw and not isinstance(raw["tasks"], dict)) or ("reservations" in raw and not isinstance(raw["reservations"], dict)) or not is_num(raw.get("session_cost_usd", 0.0)) or float(raw.get("session_cost_usd", 0.0)) < 0:
        return {"gate_id": "guard-budget-limits", "passed": False, "error_class": "budget_exceeded", "violations": ["CORRUPT_BUDGET_LEDGER: invalid root, tasks, or session_cost_usd"], "usage": None, "limits": limits, **clk}
    scost, tasks, viols = float(raw.get("session_cost_usd", 0.0)), raw.get("tasks") or {}, []
    sess_cap = float(limits["session_ceiling_usd"]) if use_3d else mc
    if scost > sess_cap + 1e-9:
        viols.append(f"BUDGET_SESSION_COST_EXCEEDED: {scost} > {sess_cap} USD (LAW-04.1)")
    now_dt, trec = (parse_utc(now_utc) if now_utc else utc_now()), None
    stid = validate_safe_id(task_id.strip(), "task_id") if (task_id and task_id.strip()) else None
    if stid and stid in tasks:
        trec = tasks[stid] if isinstance(tasks[stid], dict) else None
        if use_3d:
            eff_lim = _active_granted(limits, trec, ms, viols)
            caps = {"tokens": eff_lim["granted_tokens"], "steps": eff_lim["granted_steps"], "cost": eff_lim["granted_cost_usd"], "minutes": eff_lim["granted_minutes"]}
        else:
            bonus = _check_bonus(trec, mw, ext_max, viols)
            eff_lim = {**limits, "extended_minutes_bonus": bonus, "effective_wall_minutes_limit": min(ext_max, round(mw + bonus, 2))}
            caps = {"tokens": mt, "steps": ms, "cost": mc, "minutes": eff_lim["effective_wall_minutes_limit"]}
        t_viols, clk = _check_task_usage(tasks[stid], stid, caps, now_dt, use_3d, Path(state_dir))
        viols.extend(t_viols)
    else:
        eff_lim = _active_granted(limits, None, ms, viols) if use_3d else limits
    cp = str(save_checkpoint(Path(state_dir), bounded_checkpoint_id("budget-pause", stid or "session"), {"violations": viols, "error_class": "budget_exceeded"})) if (viols and pause_on_breach) else None
    t_stats = {"tokens_used": trec.get("tokens_used", 0), "tool_steps_used": trec.get("tool_steps_used", 0), "auto_steps_recorded": trec.get("auto_steps_recorded", 0), "cost_usd_used": trec.get("cost_usd_used", 0.0)} if isinstance(trec, dict) else {}
    return {"gate_id": "guard-budget-limits", "passed": not viols, "violations": viols, "action": "pause_and_checkpoint" if viols else "continue", "checkpoint": cp, "session_cost_usd": scost, "usage": trec, "task_usage": trec, "limits": eff_lim, **clk, **t_stats, **({"error_class": "budget_exceeded"} if viols else {})}

def check_spike_expiry(state_dir: Path, task_id: Optional[str], *, now_utc: Optional[str] = None) -> Dict[str, Any]:
    if not task_id or not str(task_id).strip():
        return {"gate_id": "guard-spike-timebox", "passed": True, "checked": False}
    stid = validate_safe_id(str(task_id).strip(), "task_id")
    mp = Path(state_dir) / "scratch" / stid / "spike-meta.json"
    if not mp.is_file():
        return {"gate_id": "guard-spike-timebox", "passed": True, "checked": False}
    try:
        meta = read_json(mp, default=None)
    except (OSError, json.JSONDecodeError) as exc:
        return {"gate_id": "guard-spike-timebox", "passed": False, "error": f"CORRUPT_SPIKE_META: {exc}"}
    if not isinstance(meta, dict) or meta.get("enforce_timeout") is not True:
        err = "CORRUPT_SPIKE_META" if not isinstance(meta, dict) else "SPIKE_TIMEOUT_ENFORCEMENT_DISABLED (LAW-06.2)"
        return {"gate_id": "guard-spike-timebox", "passed": False, "error": err}
    now_dt = parse_utc(now_utc) if now_utc else utc_now()
    try:
        expired = now_dt >= parse_utc(meta.get("expires_at_utc"))
    except ValueError:
        return {"gate_id": "guard-spike-timebox", "passed": False, "error": "CORRUPT_SPIKE_EXPIRES_AT_UTC"}
    return {"gate_id": "guard-spike-timebox", "passed": not expired, "checked": True, "enforced": True, "expired": expired, "expires_at_utc": meta.get("expires_at_utc"), "checked_at_utc": format_utc(now_dt), **({"error": f"SPIKE_TIMEBOX_EXPIRED: spike '{stid}' exceeded {meta.get('expires_at_utc')}"} if expired else {})}
