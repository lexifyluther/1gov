from __future__ import annotations

import datetime as dt
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from onegov.common import (
    atomic_write_json, format_utc, is_int, is_num, parse_utc, read_json, state_lock, utc_now, validate_safe_id,
)
from onegov.receipt_auth import sign_record, verify_record_hmac

VALID_PAUSE_REASONS = frozenset({"owner_inbox_wait", "paused_checkpoint", "owner_manual_pause"})
AUTO_CLOSE_PAUSE_REASONS = frozenset({"owner_inbox_wait", "paused_checkpoint"})


def load_budget_ledger(path: Path) -> Tuple[float, Dict[str, Any], Dict[str, Any]]:
    raw = read_json(path, default={})
    if not isinstance(raw, dict) or ("tasks" in raw and not isinstance(raw["tasks"], dict)) or ("reservations" in raw and not isinstance(raw["reservations"], dict)):
        raise ValueError("CORRUPT_BUDGET_LEDGER: root, tasks, and reservations must be JSON objects")
    sc = raw.get("session_cost_usd", 0.0)
    if not is_num(sc) or float(sc) < 0:
        raise ValueError("CORRUPT_BUDGET_FIELD: session_cost_usd must be finite number >= 0")
    return float(sc), dict(raw.get("tasks") or {}), dict(raw.get("reservations") or {})


def write_budget_ledger(path: Path, scost: float, tasks: Dict[str, Any], reservations: Dict[str, Any], now_iso: str) -> None:
    doc = {"schema_version": "2.3", "session_cost_usd": scost, "reservations": reservations, "tasks": tasks, "updated_at_utc": now_iso}
    atomic_write_json(path, doc, secret_policy="redact")


def uncommitted_other(reservations: Dict[str, Any], tasks: Dict[str, Any], exclude_tid: str) -> float:
    total = 0.0
    for k, r in reservations.items():
        if k == exclude_tid or not isinstance(r, dict):
            continue
        trec = tasks.get(k)
        used = float(trec.get("cost_usd_used", 0.0)) if isinstance(trec, dict) and is_num(trec.get("cost_usd_used", 0.0)) else 0.0
        res_v = float(r.get("reserved_usd", 0.0)) if is_num(r.get("reserved_usd", 0.0)) else 0.0
        total += max(0.0, res_v - used)
    return round(total, 6)


def _sign_interval(
    state_dir: Path, *, pause_id: str, task_id: str, reason: str, ref_id: str,
    started_at_utc: str, resumed_at_utc: Optional[str], active_steps_at_pause: int,
) -> Dict[str, Any]:
    body = {
        "pause_id": pause_id, "task_id": task_id, "reason": reason, "ref_id": ref_id,
        "started_at_utc": started_at_utc, "resumed_at_utc": resumed_at_utc,
        "active_steps_at_pause": int(active_steps_at_pause),
    }
    return {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, Path(state_dir))}


def open_pause_interval(
    state_dir: Path, task_id: str, reason: str, *, ref_id: str = "", now_utc: Optional[str] = None,
) -> Dict[str, Any]:
    tid, rsn = validate_safe_id(task_id, "task_id"), str(reason or "").strip()
    if rsn not in VALID_PAUSE_REASONS:
        raise ValueError(f"INVALID_PAUSE_REASON: {reason!r} (expected one of {sorted(VALID_PAUSE_REASONS)})")
    r_id, sd = str(ref_id or "").strip(), Path(state_dir)
    now_dt = parse_utc(now_utc) if now_utc else utc_now()
    now_iso, path = format_utc(now_dt), sd / "telemetry" / "budgets.json"
    with state_lock(sd, "budgets"):
        scost, tasks, reservations = load_budget_ledger(path)
        existing = tasks.get(tid, {})
        if not isinstance(existing, dict):
            raise ValueError(f"CORRUPT_BUDGET_LEDGER: task '{tid}' record must be object")
        rec = dict(existing)
        rec.setdefault("started_at_utc", now_iso)
        for k, v in (("tokens_used", 0), ("tool_steps_used", 0), ("cost_usd_used", 0.0), ("extensions_used", 0), ("last_progress_digest", "")):
            rec.setdefault(k, v)
        if now_dt < parse_utc(rec["started_at_utc"]):
            raise ValueError("INVALID_PAUSE_START_TIME: pause cannot start before task started_at_utc")
        raw_ivs = rec.get("pause_intervals")
        if raw_ivs is not None and not isinstance(raw_ivs, list):
            raise ValueError("CORRUPT_OR_FORGED_PAUSE_INTERVAL: pause_intervals must be a list")
        ivs: List[Any] = list(raw_ivs or [])
        for iv in ivs:
            if isinstance(iv, dict) and iv.get("resumed_at_utc") is None and iv.get("reason") == rsn and str(iv.get("ref_id") or "") == r_id:
                if iv.get("task_id") == tid and verify_record_hmac(iv, sd, sig_field="receipt_hmac")[0]:
                    return {"paused": True, "passed": True, "already_open": True, "task_id": tid, "reason": rsn, "ref_id": r_id, "interval": iv}
        raw_steps = rec.get("tool_steps_used", 0)
        steps_now = int(raw_steps) if (is_int(raw_steps) and int(raw_steps) >= 0) else 0
        pid = f"PAUSE-{now_dt.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
        signed = _sign_interval(
            sd, pause_id=pid, task_id=tid, reason=rsn, ref_id=r_id,
            started_at_utc=now_iso, resumed_at_utc=None, active_steps_at_pause=steps_now,
        )
        ivs.append(signed)
        rec["pause_intervals"], rec["updated_at_utc"] = ivs, now_iso
        tasks[tid] = rec
        write_budget_ledger(path, scost, tasks, reservations, now_iso)
    return {"paused": True, "passed": True, "already_open": False, "task_id": tid, "reason": rsn, "ref_id": r_id, "interval": signed}


def close_pause_interval(
    state_dir: Path, task_id: str, *, reason: Optional[str] = None, ref_id: Optional[str] = None, now_utc: Optional[str] = None,
) -> Dict[str, Any]:
    tid = validate_safe_id(task_id, "task_id")
    rsn = str(reason).strip() if (reason is not None and str(reason).strip()) else None
    if rsn is not None and rsn not in VALID_PAUSE_REASONS:
        raise ValueError(f"INVALID_PAUSE_REASON: {reason!r}")
    r_id, sd = (str(ref_id).strip() if (ref_id is not None and str(ref_id).strip()) else None), Path(state_dir)
    now_dt = parse_utc(now_utc) if now_utc else utc_now()
    now_iso, path = format_utc(now_dt), sd / "telemetry" / "budgets.json"
    with state_lock(sd, "budgets"):
        if not path.is_file():
            return {"resumed": False, "passed": True, "task_id": tid, "closed_count": 0, "resumed_at_utc": now_iso}
        scost, tasks, reservations = load_budget_ledger(path)
        existing = tasks.get(tid)
        if not isinstance(existing, dict) or not isinstance(existing.get("pause_intervals"), list):
            return {"resumed": False, "passed": True, "task_id": tid, "closed_count": 0, "resumed_at_utc": now_iso}
        rec, ivs, closed = dict(existing), list(existing["pause_intervals"]), 0
        for idx, iv in enumerate(ivs):
            if not isinstance(iv, dict) or iv.get("resumed_at_utc") is not None:
                continue
            if (rsn is not None and iv.get("reason") != rsn) or (r_id is not None and str(iv.get("ref_id") or "") != r_id):
                continue
            if iv.get("task_id") != tid or not verify_record_hmac(iv, sd, sig_field="receipt_hmac")[0]:
                continue
            try:
                st_dt = parse_utc(iv.get("started_at_utc"))
            except ValueError:
                continue
            if now_utc is not None and now_dt < st_dt:
                raise ValueError("INVALID_PAUSE_RESUME_TIME: resumed_at_utc precedes started_at_utc")
            ivs[idx] = _sign_interval(
                sd, pause_id=str(iv.get("pause_id") or ""), task_id=tid, reason=str(iv.get("reason") or ""),
                ref_id=str(iv.get("ref_id") or ""), started_at_utc=str(iv["started_at_utc"]),
                resumed_at_utc=format_utc(max(now_dt, st_dt)), active_steps_at_pause=int(iv.get("active_steps_at_pause", 0)),
            )
            closed += 1
        if closed:
            rec["pause_intervals"], rec["updated_at_utc"] = ivs, now_iso
            tasks[tid] = rec
            write_budget_ledger(path, scost, tasks, reservations, now_iso)
    return {"resumed": closed > 0, "passed": True, "task_id": tid, "closed_count": closed, "resumed_at_utc": now_iso}


def close_auto_pauses_in_ledger(rec: Dict[str, Any], state_dir: Path, now_iso: str, *, task_id: str = "") -> int:
    raw_ivs = rec.get("pause_intervals")
    if not isinstance(raw_ivs, list) or not raw_ivs:
        return 0
    sd, now_dt, ivs, closed = Path(state_dir), parse_utc(now_iso), list(raw_ivs), 0
    for idx, iv in enumerate(ivs):
        if not isinstance(iv, dict) or iv.get("resumed_at_utc") is not None or iv.get("reason") not in AUTO_CLOSE_PAUSE_REASONS:
            continue
        iv_tid = str(iv.get("task_id") or "").strip()
        if not iv_tid or (task_id and iv_tid != task_id) or not verify_record_hmac(iv, sd, sig_field="receipt_hmac")[0]:
            continue
        try:
            st_dt = parse_utc(iv.get("started_at_utc"))
        except ValueError:
            continue
        ivs[idx] = _sign_interval(
            sd, pause_id=str(iv.get("pause_id") or ""), task_id=iv_tid, reason=str(iv["reason"]),
            ref_id=str(iv.get("ref_id") or ""), started_at_utc=str(iv["started_at_utc"]),
            resumed_at_utc=format_utc(max(now_dt, st_dt)), active_steps_at_pause=int(iv.get("active_steps_at_pause", 0)),
        )
        closed += 1
    if closed:
        rec["pause_intervals"] = ivs
    return closed


def _validate_interval(
    iv: Any, idx: int, sd: Path, task_start: dt.datetime, eff_now: dt.datetime, task_id: str, cur_steps: int,
) -> Tuple[Optional[Tuple[dt.datetime, dt.datetime]], Optional[str]]:
    if not isinstance(iv, dict):
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] must be object"
    ok_sig, herr = verify_record_hmac(iv, sd, sig_field="receipt_hmac")
    if not ok_sig:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] {herr}"
    if iv.get("reason") not in VALID_PAUSE_REASONS:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] invalid reason"
    iv_tid = iv.get("task_id")
    if not isinstance(iv_tid, str) or not iv_tid.strip() or (task_id and iv_tid != task_id):
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] task_id mismatch"
    steps_at = iv.get("active_steps_at_pause")
    if not is_int(steps_at) or int(steps_at) < 0:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] invalid active_steps_at_pause"
    try:
        p_start = parse_utc(iv.get("started_at_utc"))
    except ValueError:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] invalid started_at_utc"
    if p_start < task_start:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] started_at_utc precedes task start"
    resumed_raw = iv.get("resumed_at_utc")
    if resumed_raw is None:
        if cur_steps > int(steps_at):
            return None, None
        return ((p_start, eff_now), None) if p_start < eff_now else (None, None)
    try:
        p_end = parse_utc(resumed_raw)
    except ValueError:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] invalid resumed_at_utc"
    if p_end < p_start:
        return None, f"CORRUPT_OR_FORGED_PAUSE_INTERVAL: interval[{idx}] resumed_at_utc precedes started_at_utc"
    clamped = min(p_end, eff_now)
    return ((p_start, clamped), None) if clamped > p_start else (None, None)


def compute_active_work_minutes(
    task_rec: Dict[str, Any], now_dt: Union[dt.datetime, str], state_dir: Path, *, task_id: str = "",
) -> Tuple[float, float, float, List[str]]:
    if not isinstance(task_rec, dict):
        return 0.0, 0.0, 0.0, ["CORRUPT_BUDGET_LEDGER: task record must be object"]
    try:
        task_start = parse_utc(task_rec.get("started_at_utc"))
    except ValueError:
        return 0.0, 0.0, 0.0, ["CORRUPT_BUDGET_STARTED_AT_UTC"]
    eff_now = parse_utc(now_dt) if isinstance(now_dt, str) else now_dt
    raw_wall = max(0.0, (eff_now - task_start).total_seconds() / 60.0)
    raw_ivs = task_rec.get("pause_intervals")
    if raw_ivs is None or raw_ivs == []:
        return round(raw_wall, 6), round(raw_wall, 6), 0.0, []
    if not isinstance(raw_ivs, list):
        return round(raw_wall, 6), round(raw_wall, 6), 0.0, ["CORRUPT_OR_FORGED_PAUSE_INTERVAL: pause_intervals must be a list"]
    raw_steps = task_rec.get("tool_steps_used", 0)
    cur_steps = int(raw_steps) if (is_int(raw_steps) and int(raw_steps) >= 0) else 0
    sd, spans, viols = Path(state_dir), [], []
    for idx, iv in enumerate(raw_ivs):
        span, err = _validate_interval(iv, idx, sd, task_start, eff_now, task_id, cur_steps)
        if err:
            viols.append(err)
        elif span is not None:
            spans.append(span)
    if viols:
        return round(raw_wall, 6), round(raw_wall, 6), 0.0, viols
    merged: List[Tuple[dt.datetime, dt.datetime]] = []
    for st, en in sorted(spans):
        if merged and st <= merged[-1][1]:
            if en > merged[-1][1]:
                merged[-1] = (merged[-1][0], en)
        else:
            merged.append((st, en))
    paused_min = min(raw_wall, max(0.0, sum((en - st).total_seconds() for st, en in merged) / 60.0))
    return round(max(0.0, raw_wall - paused_min), 6), round(raw_wall, 6), round(paused_min, 6), []


__all__ = [
    "AUTO_CLOSE_PAUSE_REASONS", "VALID_PAUSE_REASONS", "close_auto_pauses_in_ledger",
    "close_pause_interval", "compute_active_work_minutes", "load_budget_ledger",
    "open_pause_interval", "uncommitted_other", "write_budget_ledger",
]
