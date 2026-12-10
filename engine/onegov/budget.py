"""1GOV Layer 5 3D Task/Session Budget, Anti-Spoof Top-Up & Spike Timebox (LAW-04.1, LAW-06.2)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.common import (
    atomic_write_json, bounded_checkpoint_id, canonical_sha256, effective_session_role,
    file_sha256, format_utc, is_agent_session, is_int, is_num, parse_utc, read_json,
    run_git, utc_now, validate_safe_id,
)
from onegov.roles_data import load_role_profile
from onegov.state import save_checkpoint, state_lock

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
    mt = int(bpol.get("max_tokens_per_task", _DEFAULT_CEILINGS["max_tokens_per_task"]))
    mc = float(bpol.get("max_cost_usd_per_session", bpol.get("max_session_cost_usd", _DEFAULT_CEILINGS["max_cost_usd_per_session"])))
    mw = float(bpol.get("max_wall_minutes_per_task", _DEFAULT_CEILINGS["max_wall_minutes_per_task"]))
    ms = int(bpol.get("max_tool_steps_per_task", _DEFAULT_CEILINGS["max_tool_steps_per_task"]))
    return mt, mc, mw, ms, bpol, spol, apol

def _load_ledger(path: Path) -> Tuple[float, Dict[str, Any], Dict[str, Any]]:
    raw = read_json(path, default={})
    if not isinstance(raw, dict) or ("tasks" in raw and not isinstance(raw["tasks"], dict)) or ("reservations" in raw and not isinstance(raw["reservations"], dict)):
        raise ValueError("CORRUPT_BUDGET_LEDGER: root, tasks, and reservations must be JSON objects")
    return _nonneg_num(raw.get("session_cost_usd", 0.0), "session_cost_usd"), dict(raw.get("tasks") or {}), dict(raw.get("reservations") or {})

def _write_ledger(path: Path, scost: float, tasks: Dict[str, Any], reservations: Dict[str, Any], now_iso: str) -> None:
    doc = {"schema_version": "2.2", "session_cost_usd": scost, "reservations": reservations, "tasks": tasks, "updated_at_utc": now_iso}
    atomic_write_json(path, doc, secret_policy="redact")

def _uncommitted_other(reservations: Dict[str, Any], tasks: Dict[str, Any], exclude_tid: str) -> float:
    total = 0.0
    for k, r in reservations.items():
        if k == exclude_tid or not isinstance(r, dict):
            continue
        trec = tasks.get(k)
        used = float(trec.get("cost_usd_used", 0.0)) if isinstance(trec, dict) and is_num(trec.get("cost_usd_used", 0.0)) else 0.0
        res_v = float(r.get("reserved_usd", 0.0)) if is_num(r.get("reserved_usd", 0.0)) else 0.0
        total += max(0.0, res_v - used)
    return round(total, 6)

def compute_role_budget(role_id: str, tier: str, policy: Dict[str, Any], *, mode: Optional[str] = None, plugin_root: Optional[Path] = None, weight_override: Optional[float] = None) -> Dict[str, Any]:
    t, rp = _norm_tier(tier), load_role_profile(str(role_id or "").strip(), plugin_root)
    max_tok, b_sess, max_min, max_steps, bpol, spol, apol = _pol_ceilings(policy)
    task_share = float(bpol.get("task_cost_share", 0.29))
    tmults = bpol.get("tier_multipliers") if isinstance(bpol.get("tier_multipliers"), dict) else _DEFAULT_TIER_MULTS
    tier_mult = float(tmults.get(t, _DEFAULT_TIER_MULTS[t]))
    usable_floor = min(max_tok, int(spol.get("context_capsule_max_tokens", 16000)) + 4000)
    step_floor, min_floor = min(max_steps, 5), min(max_min, 5.0)
    rb = rp.get("budgets") if isinstance(rp.get("budgets"), dict) else {}
    if weight_override is not None:
        if not is_num(weight_override) or float(weight_override) <= 0.0 or float(weight_override) > 1.0:
            raise ValueError(f"INVALID_WEIGHT_OVERRIDE: {weight_override!r} must be in (0, 1]")
        w = float(weight_override)
    else:
        w = float(rb.get("weight", 1.0))
    soft_ratio, max_ext, approver = float(rb.get("soft_grant_ratio", 0.65)), int(rb.get("max_autonomous_extensions", 0)), rb.get("extension_approver")
    hard_cost, hard_tok = round(b_sess * task_share * w * tier_mult, 4), max(usable_floor, round(max_tok * w * tier_mult))
    hard_stp, hard_min = max(step_floor, round(max_steps * w * tier_mult)), max(min_floor, round(max_min * w * tier_mult, 2))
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
        "session_ceiling_usd": b_sess,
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
    return canonical_sha256({
        "head": head, "status": sp.stdout if sp.returncode == 0 else "", "diff_stat": dp.stdout if dp.returncode == 0 else "",
        "gate_receipts": _opt_sha(sd / "telemetry" / "gate_receipts.json"),
        "skill_receipts": _opt_sha(sd / "telemetry" / "skill_receipts.json"), "staging_evidence": ev,
    })

def reserve_task_budget(state_dir: Path, task_id: str, role_id: str, tier: str, policy: Dict[str, Any], *, base_role_id: Optional[str] = None, weight_override: Optional[float] = None, repo_root: Optional[Path] = None, mode: Optional[str] = None, plugin_root: Optional[Path] = None) -> Dict[str, Any]:
    tid, rid = validate_safe_id(task_id, "task_id"), str(role_id or "").strip()
    b = compute_role_budget((base_role_id or rid).strip(), tier, policy, mode=mode, plugin_root=plugin_root, weight_override=weight_override)
    path = Path(state_dir) / "telemetry" / "budgets.json"
    with state_lock(Path(state_dir), "budgets"):
        scost, tasks, reservations = _load_ledger(path)
        existing = tasks.get(tid)
        if existing is not None and not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{tid}' record must be object")
        used_self = _nonneg_num(existing.get("cost_usd_used", 0.0), "cost_usd_used") if isinstance(existing, dict) else 0.0
        projected = round(scost + _uncommitted_other(reservations, tasks, tid) + max(0.0, b["soft_cost_usd"] - used_self), 4)
        if projected > b["session_ceiling_usd"] + 1e-9:
            return {"reserved": False, "passed": False, "task_id": tid, "role_id": rid, "tier": b["tier"], "error": f"SESSION_BUDGET_INSUFFICIENT: projected {projected} > {b['session_ceiling_usd']} USD", "projected_usd": projected, "session_ceiling_usd": b["session_ceiling_usd"], "limits": b}
        now_iso = format_utc(utc_now())
        digest = compute_repo_progress_digest(Path(repo_root), Path(state_dir)) if repo_root is not None else ""
        reservations[tid] = {"role_id": rid, "tier": b["tier"], "reserved_usd": b["soft_cost_usd"], "reserved_at_utc": now_iso}
        rec = dict(existing) if isinstance(existing, dict) else {}
        for k, v in (("role_id", rid), ("tier", b["tier"]), ("tokens_used", 0), ("tool_steps_used", 0), ("cost_usd_used", 0.0), ("extensions_used", 0), ("granted_ratio", b["init_ratio"]), ("started_at_utc", now_iso)):
            rec.setdefault(k, v)
        if digest and not str(rec.get("last_progress_digest") or "").strip():
            rec["last_progress_digest"] = digest
        else:
            rec.setdefault("last_progress_digest", digest)
        rec["updated_at_utc"] = now_iso
        tasks[tid] = rec
        _write_ledger(path, scost, tasks, reservations, now_iso)
    return {"reserved": True, "passed": True, "task_id": tid, "role_id": rid, "tier": b["tier"], "reserved_usd": b["soft_cost_usd"], "granted_ratio": rec["granted_ratio"], "last_progress_digest": rec["last_progress_digest"], "session_cost_usd": scost, "limits": b}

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

def record_budget_usage(state_dir: Path, task_id: str, *, tokens_delta: int = 0, cost_usd_delta: float = 0.0, tool_steps_delta: int = 0, elapsed_minutes: Optional[float] = None, tokens: Optional[int] = None, tool_steps: Optional[int] = None, cost_usd: Optional[float] = None, role_id: Optional[str] = None, tier: Optional[str] = None, repo_root: Optional[Path] = None) -> Dict[str, Any]:
    stid = validate_safe_id(task_id, "task_id")
    tok_d, stp_d, cst_d = (tokens if tokens is not None else tokens_delta), (tool_steps if tool_steps is not None else tool_steps_delta), (cost_usd if cost_usd is not None else cost_usd_delta)
    if not is_int(tok_d) or tok_d < 0:
        raise ValueError("INVALID_TOKENS_DELTA: must be integer >= 0")
    if not is_num(cst_d) or float(cst_d) < 0:
        raise ValueError("INVALID_COST_DELTA: must be finite number >= 0")
    if not is_int(stp_d) or stp_d < 0:
        raise ValueError("INVALID_TOOL_STEPS_DELTA: must be integer >= 0")
    if elapsed_minutes is not None and (not is_num(elapsed_minutes) or float(elapsed_minutes) < 0):
        raise ValueError("INVALID_ELAPSED_MINUTES: must be finite number >= 0")
    norm_t = _norm_tier(tier) if (tier is not None and str(tier).strip()) else None
    path, now = Path(state_dir) / "telemetry" / "budgets.json", utc_now()
    with state_lock(Path(state_dir), "budgets"):
        scost_prev, tasks, reservations = _load_ledger(path)
        existing = tasks.get(stid, {})
        if not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{stid}' record must be object")
        rec = dict(existing)
        rec.setdefault("started_at_utc", format_utc(now))
        rec.setdefault("extensions_used", 0)
        rec.setdefault("last_progress_digest", "")
        if role_id and str(role_id).strip() and not rec.get("role_id"):
            rec["role_id"] = str(role_id).strip()
        if norm_t and not rec.get("tier"):
            rec["tier"] = norm_t
        if repo_root is not None and not str(rec.get("last_progress_digest") or "").strip():
            rec["last_progress_digest"] = compute_repo_progress_digest(Path(repo_root), Path(state_dir))
        rec["tokens_used"] = _nonneg_int(rec.get("tokens_used", 0), "tokens_used") + int(tok_d)
        rec["tool_steps_used"] = _nonneg_int(rec.get("tool_steps_used", 0), "tool_steps_used") + int(stp_d)
        rec["cost_usd_used"] = round(_nonneg_num(rec.get("cost_usd_used", 0.0), "cost_usd_used") + float(cst_d), 6)
        if elapsed_minutes is not None:
            raw_el, wall_el = float(elapsed_minutes), max(0.0, (now.replace(microsecond=0) - parse_utc(rec["started_at_utc"])).total_seconds() / 60.0)
            prev_el = _nonneg_num(rec["elapsed_minutes_override"], "elapsed_minutes_override") if "elapsed_minutes_override" in rec else 0.0
            if raw_el < max(prev_el, wall_el):
                raise ValueError(f"BUDGET_ELAPSED_DECREASE_FORBIDDEN: {raw_el} < {max(prev_el, wall_el)}")
            rec["elapsed_minutes_override"] = raw_el
        rec["updated_at_utc"] = format_utc(now)
        tasks[stid] = rec
        scost = round(scost_prev + float(cst_d), 6)
        _write_ledger(path, scost, tasks, reservations, format_utc(now))
    return {"task_id": stid, "task": rec, "session_cost_usd": scost}

def _resolve_progress_digest(repo_root: Optional[Path], state_dir: Path, progress_digest: str) -> Tuple[str, Optional[str]]:
    if is_agent_session():
        return (compute_repo_progress_digest(Path(repo_root), Path(state_dir)), None) if repo_root is not None else ("", "NO_PROGRESS_EVIDENCE: repo_root required inside agent session")
    return (compute_repo_progress_digest(Path(repo_root), Path(state_dir)), None) if repo_root is not None else (str(progress_digest or "").strip(), None)

def request_budget_extension(state_dir: Path, task_id: str, role_id: str, tier: str, policy: Dict[str, Any], *, base_role_id: Optional[str] = None, weight_override: Optional[float] = None, repo_root: Optional[Path] = None, progress_digest: str = "", completed_checkers: Sequence[str] = (), session_kind: str = "stage", mode: Optional[str] = None, plugin_root: Optional[Path] = None) -> Dict[str, Any]:
    tid, core_role = validate_safe_id(task_id, "task_id"), (base_role_id or role_id or "").strip()
    if is_agent_session() and effective_session_role() != "orchestrator":
        return {"granted": False, "task_id": tid, "role_id": role_id, "error": "EXTENSION_APPROVER_FORBIDDEN: only orchestrator or Owner may extend budgets"}
    b = compute_role_budget(core_role, tier, policy, mode=mode, plugin_root=plugin_root, weight_override=weight_override)
    if core_role in _GOV_ROLES or b["max_autonomous_extensions"] <= 0:
        return {"granted": False, "task_id": tid, "role_id": role_id, "error": f"GOVERNANCE_ROLE_EXTENSION_FORBIDDEN: role '{core_role}' cannot extend autonomously"}
    path = Path(state_dir) / "telemetry" / "budgets.json"
    with state_lock(Path(state_dir), "budgets"):
        scost, tasks, reservations = _load_ledger(path)
        existing = tasks.get(tid) or {}
        if not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{tid}' record must be object")
        t = dict(existing)
        ext_used = _nonneg_int(t.get("extensions_used", 0), "extensions_used")
        if ext_used >= b["max_autonomous_extensions"]:
            return {"granted": False, "task_id": tid, "role_id": role_id, "extensions_used": ext_used, "error": f"MAX_AUTONOMOUS_EXTENSIONS_REACHED: {ext_used} >= {b['max_autonomous_extensions']}"}
        old_ratio = _nonneg_num(t.get("granted_ratio", b["init_ratio"]), "granted_ratio")
        if old_ratio >= 1.0 - 1e-9:
            return {"granted": False, "task_id": tid, "role_id": role_id, "granted_ratio": old_ratio, "error": "MAX_AUTONOMOUS_EXTENSIONS_REACHED: granted_ratio already at 1.0"}
        cur_digest, d_err = _resolve_progress_digest(repo_root, state_dir, progress_digest)
        prev_digest = str(t.get("last_progress_digest") or "").strip()
        if d_err or not cur_digest or not prev_digest or cur_digest == prev_digest:
            return {"granted": False, "task_id": tid, "role_id": role_id, "error": d_err or "NO_PROGRESS_EVIDENCE: missing or unchanged progress digest"}
        step_ratio = (1.0 - b["soft_grant_ratio"]) / b["max_autonomous_extensions"]
        new_ratio = min(1.0, round(old_ratio + step_ratio, 4))
        new_delta = round(b["hard_cost_usd"] * max(0.0, new_ratio - old_ratio), 4)
        used_self = _nonneg_num(t.get("cost_usd_used", 0.0), "cost_usd_used")
        uncommitted_self = max(0.0, round(b["hard_cost_usd"] * new_ratio, 4) - used_self)
        rem_reserve = compute_remaining_checkers_reserve(b["tier"], policy, completed_checkers, session_kind=session_kind, plugin_root=plugin_root)
        projected = round(scost + _uncommitted_other(reservations, tasks, tid) + uncommitted_self + rem_reserve, 4)
        if projected > b["session_ceiling_usd"] + 1e-9:
            return {"granted": False, "task_id": tid, "role_id": role_id, "error": f"CHECKER_RESERVE_OR_SESSION_CEILING_EXCEEDED: projected {projected} > {b['session_ceiling_usd']} USD", "projected_usd": projected, "session_ceiling_usd": b["session_ceiling_usd"], "remaining_checkers_reserve_usd": rem_reserve}
        now_iso = format_utc(utc_now())
        for k, v in (("started_at_utc", now_iso), ("tokens_used", 0), ("tool_steps_used", 0), ("cost_usd_used", 0.0)):
            t.setdefault(k, v)
        t.update({"role_id": str(role_id).strip(), "tier": b["tier"], "extensions_used": ext_used + 1, "granted_ratio": new_ratio, "last_progress_digest": cur_digest, "updated_at_utc": now_iso})
        tasks[tid] = t
        if tid in reservations and isinstance(reservations[tid], dict):
            reservations[tid] = {**reservations[tid], "reserved_usd": round(b["hard_cost_usd"] * new_ratio, 4)}
        _write_ledger(path, scost, tasks, reservations, now_iso)
    return {"granted": True, "task_id": tid, "role_id": role_id, "extensions_used": ext_used + 1, "granted_ratio": new_ratio, "delta_usd": new_delta, "remaining_checkers_reserve_usd": rem_reserve}

def _active_granted(limits: Dict[str, Any], trec: Optional[Dict[str, Any]], max_steps_pol: int, viols: List[str]) -> Dict[str, Any]:
    raw_r = trec.get("granted_ratio", limits["init_ratio"]) if isinstance(trec, dict) else limits["init_ratio"]
    if not is_num(raw_r) or float(raw_r) < 0.0 or float(raw_r) > 1.0 + 1e-9:
        viols.append("CORRUPT_BUDGET_LEDGER: invalid granted_ratio")
        ratio = float(limits["init_ratio"])
    else:
        ratio = min(1.0, float(raw_r))
    g_tok = min(limits["hard_tokens"], max(limits["usable_floor"], round(limits["hard_tokens"] * ratio)))
    g_stp = min(limits["hard_steps"], max(min(max_steps_pol, 5), round(limits["hard_steps"] * ratio)))
    return {**limits, "granted_ratio": ratio, "granted_tokens": g_tok, "granted_steps": g_stp, "granted_cost_usd": round(limits["hard_cost_usd"] * ratio, 4)}

def _check_task_usage(c: Any, stid: str, caps: Dict[str, Any], now_dt: Any, check_cost: bool) -> List[str]:
    if not isinstance(c, dict):
        return [f"CORRUPT_BUDGET_LEDGER: task '{stid}' record is not an object"]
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
    wall_el: Optional[float] = None
    try:
        wall_el = max(0.0, (now_dt - parse_utc(c.get("started_at_utc"))).total_seconds() / 60.0)
    except ValueError:
        viols.append("CORRUPT_BUDGET_STARTED_AT_UTC")
    ov_el = 0.0
    if "elapsed_minutes_override" in c:
        el = c["elapsed_minutes_override"]
        if not is_num(el) or float(el) < 0:
            viols.append("CORRUPT_BUDGET_LEDGER: invalid elapsed_minutes_override")
        else:
            ov_el = float(el)
    if wall_el is not None and max(wall_el, ov_el) > caps["minutes"] + 1e-9:
        viols.append(f"BUDGET_WALL_MINUTES_EXCEEDED: {max(wall_el, ov_el):.2f} > {caps['minutes']} min (LAW-04.1)")
    return viols

def check_budget_limits(state_dir: Path, task_id: Optional[str], policy: Dict[str, Any], *, pause_on_breach: bool = True, now_utc: Optional[str] = None, role: Optional[str] = None, base_role_id: Optional[str] = None, tier: Optional[str] = None, mode: Optional[str] = None, weight_override: Optional[float] = None, plugin_root: Optional[Path] = None) -> Dict[str, Any]:
    mt, mc, mw, ms, _, _, _ = _pol_ceilings(policy)
    use_3d = bool(role and tier)
    limits: Dict[str, Any] = compute_role_budget(base_role_id or str(role), str(tier), policy, mode=mode, plugin_root=plugin_root, weight_override=weight_override) if use_3d else {"max_tokens_per_task": mt, "max_cost_usd_per_session": mc, "max_wall_minutes_per_task": mw, "max_tool_steps_per_task": ms}
    path = Path(state_dir) / "telemetry" / "budgets.json"
    with state_lock(Path(state_dir), "budgets"):
        if not path.is_file():
            eff_lim = _active_granted(limits, None, ms, []) if use_3d else limits
            return {"gate_id": "guard-budget-limits", "passed": True, "violations": [], "action": "continue", "checkpoint": None, "session_cost_usd": 0.0, "usage": None, "task_usage": None, "limits": eff_lim}
        try:
            raw = read_json(path, default=None)
        except (OSError, json.JSONDecodeError) as exc:
            return {"gate_id": "guard-budget-limits", "passed": False, "error_class": "budget_exceeded", "violations": [f"CORRUPT_BUDGET_LEDGER: {exc}"], "usage": None, "limits": limits}
    if not isinstance(raw, dict) or ("tasks" in raw and not isinstance(raw["tasks"], dict)) or ("reservations" in raw and not isinstance(raw["reservations"], dict)) or not is_num(raw.get("session_cost_usd", 0.0)) or float(raw.get("session_cost_usd", 0.0)) < 0:
        return {"gate_id": "guard-budget-limits", "passed": False, "error_class": "budget_exceeded", "violations": ["CORRUPT_BUDGET_LEDGER: invalid root, tasks, or session_cost_usd"], "usage": None, "limits": limits}
    scost, tasks, viols = float(raw.get("session_cost_usd", 0.0)), raw.get("tasks") or {}, []
    sess_cap = float(limits["session_ceiling_usd"]) if use_3d else mc
    if scost > sess_cap + 1e-9:
        viols.append(f"BUDGET_SESSION_COST_EXCEEDED: {scost} > {sess_cap} USD (LAW-04.1)")
    now_dt, trec = (parse_utc(now_utc) if now_utc else utc_now()), None
    stid = validate_safe_id(task_id.strip(), "task_id") if (task_id and task_id.strip()) else None
    if stid and stid in tasks:
        trec = tasks[stid] if isinstance(tasks[stid], dict) else None
        eff_lim = _active_granted(limits, trec, ms, viols) if use_3d else limits
        caps = {"tokens": eff_lim["granted_tokens"], "steps": eff_lim["granted_steps"], "cost": eff_lim["granted_cost_usd"], "minutes": eff_lim["hard_minutes"]} if use_3d else {"tokens": mt, "steps": ms, "cost": mc, "minutes": mw}
        viols.extend(_check_task_usage(tasks[stid], stid, caps, now_dt, use_3d))
    else:
        eff_lim = _active_granted(limits, None, ms, viols) if use_3d else limits
    cp = str(save_checkpoint(Path(state_dir), bounded_checkpoint_id("budget-pause", stid or "session"), {"violations": viols, "error_class": "budget_exceeded"})) if (viols and pause_on_breach) else None
    return {"gate_id": "guard-budget-limits", "passed": not viols, "violations": viols, "action": "pause_and_checkpoint" if viols else "continue", "checkpoint": cp, "session_cost_usd": scost, "usage": trec, "task_usage": trec, "limits": eff_lim, **({"error_class": "budget_exceeded"} if viols else {})}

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
    if not isinstance(meta, dict):
        return {"gate_id": "guard-spike-timebox", "passed": False, "error": "CORRUPT_SPIKE_META"}
    if meta.get("enforce_timeout") is not True:
        return {"gate_id": "guard-spike-timebox", "passed": False, "error": "SPIKE_TIMEOUT_ENFORCEMENT_DISABLED (LAW-06.2)"}
    now_dt = parse_utc(now_utc) if now_utc else utc_now()
    try:
        exp_dt = parse_utc(meta.get("expires_at_utc"))
    except ValueError:
        return {"gate_id": "guard-spike-timebox", "passed": False, "error": "CORRUPT_SPIKE_EXPIRES_AT_UTC"}
    expired = now_dt >= exp_dt
    return {"gate_id": "guard-spike-timebox", "passed": not expired, "checked": True, "enforced": True, "expired": expired, "expires_at_utc": meta.get("expires_at_utc"), "checked_at_utc": format_utc(now_dt), **({"error": f"SPIKE_TIMEBOX_EXPIRED: spike '{stid}' exceeded {meta.get('expires_at_utc')}"} if expired else {})}
