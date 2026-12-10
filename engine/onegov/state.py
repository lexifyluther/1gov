"""External runtime state store for 1GOV (LAW-03/05/10.2/13.2/15.2/15.3)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from onegov.common import (
    atomic_write_json,
    format_utc as _format_utc,
    is_agent_session as _is_agent_session,
    is_int,
    parse_utc as _parse_utc,
    read_json,
    redact_obj as _redact_obj,
    resolve_state_dir,
    state_lock,
    utc_now as _utc_now,
    validate_safe_id as _validate_safe_id,
    write_exclusive_json as _write_exclusive_json,
)
from onegov.state_waivers import (
    _check_clause_waivable,
    _load_waiver_signing_key,
    _waiver_hmac,
    add_waiver,
    verify_waivers,
)


def save_checkpoint(
    state_dir: Path,
    stage_id: str,
    payload: Dict[str, Any],
    *,
    redact: bool = True,
) -> Path:
    s_stage = _validate_safe_id(stage_id, "stage_id")
    cp_dir = Path(state_dir) / "checkpoints"
    latest = cp_dir / "latest.json"
    pol = "redact" if redact else "reject"
    safe = _redact_obj(payload) if redact else payload
    with state_lock(Path(state_dir), "checkpoints"):
        prev = read_json(latest, default={}) or {}
        prev_seq = int(prev.get("seq", 0)) if isinstance(prev, dict) else 0
        file_seqs = [
            int(m.group(1))
            for fp in (cp_dir.glob("[0-9]*.json") if cp_dir.is_dir() else ())
            for m in [re.match(r"^(\d+)-", fp.name)]
            if m
        ]
        seq = max([prev_seq, *file_seqs]) + 1
        while True:
            rec = {
                "schema_version": "2.2",
                "seq": seq,
                "stage_id": s_stage,
                "saved_at_utc": _format_utc(_utc_now()),
                "payload": safe,
            }
            cp_p = cp_dir / f"{seq:06d}-{s_stage}.json"
            if _write_exclusive_json(cp_p, rec, secret_policy=pol):
                break
            seq += 1
        atomic_write_json(latest, rec, secret_policy=pol)
    return cp_p


def load_latest_checkpoint(state_dir: Path) -> Optional[Dict[str, Any]]:
    cp_dir = Path(state_dir) / "checkpoints"
    if (cp_dir / "latest.json").exists():
        return read_json(cp_dir / "latest.json")
    files = sorted(p for p in cp_dir.glob("*.json") if p.name != "latest.json") if cp_dir.is_dir() else []
    return read_json(files[-1]) if files else None


def add_inbox_item(
    state_dir: Path,
    item_id: str,
    kind: str,
    summary: str,
    branch: str,
    options: List[str],
    recommended: str,
    *,
    redact: bool = True,
) -> Path:
    sid = _validate_safe_id(item_id, "item_id")
    if not options:
        raise ValueError("INBOX_OPTIONS_EMPTY: at least one option is required")
    path = Path(state_dir) / "inbox" / f"{sid}.json"
    rec = {
        "schema_version": "2.2",
        "item_id": sid,
        "kind": kind,
        "summary": summary,
        "branch": branch,
        "options": list(options),
        "recommended": recommended,
        "status": "pending",
        "created_at_utc": _format_utc(_utc_now()),
        "resolved_at_utc": None,
        "decision": None,
        "owner_note": "",
    }
    pol = "redact" if redact else "reject"
    with state_lock(Path(state_dir), "inbox"):
        atomic_write_json(path, _redact_obj(rec) if redact else rec, secret_policy=pol)
    return path


def list_inbox(state_dir: Path, status: Optional[str] = None) -> List[Dict[str, Any]]:
    idir = Path(state_dir) / "inbox"
    files = sorted(idir.glob("*.json")) if idir.is_dir() else []
    items = [
        it
        for p in files
        for it in [read_json(p)]
        if isinstance(it, dict) and (status is None or it.get("status") == status)
    ]
    return sorted(items, key=lambda x: (str(x.get("created_at_utc", "")), str(x.get("item_id", ""))))


def resolve_inbox_item(
    state_dir: Path,
    item_id: str,
    decision: str,
    owner_note: str = "",
    *,
    redact: bool = True,
) -> Dict[str, Any]:
    if _is_agent_session():
        raise PermissionError("AGENT_SESSION_FORBIDDEN: agents cannot resolve Owner inbox items")
    sid = _validate_safe_id(item_id, "item_id")
    path = Path(state_dir) / "inbox" / f"{sid}.json"
    pol = "redact" if redact else "reject"
    with state_lock(Path(state_dir), "inbox"):
        if not path.exists():
            raise FileNotFoundError(f"INBOX_ITEM_NOT_FOUND: {sid}")
        item = read_json(path)
        item.update({
            "status": "resolved",
            "decision": _redact_obj(decision) if redact else decision,
            "owner_note": _redact_obj(owner_note) if redact else owner_note,
            "resolved_at_utc": _format_utc(_utc_now()),
        })
        atomic_write_json(path, item, secret_policy=pol)
    return item


def record_tier_s_merge(state_dir: Path, commit_sha: str, gross_churn: int) -> Dict[str, Any]:
    sha = str(commit_sha or "").strip()
    if not sha:
        raise ValueError("INVALID_COMMIT_SHA")
    if not is_int(gross_churn) or gross_churn < 0:
        raise ValueError("INVALID_GROSS_CHURN: must be integer >= 0")
    path = Path(state_dir) / "salami_ledger.json"
    with state_lock(Path(state_dir), "salami_ledger"):
        raw = read_json(path, default={"merges": []})
        merges = list(raw.get("merges", [])) if isinstance(raw, dict) and isinstance(raw.get("merges"), list) else []
        dup = any(isinstance(m, dict) and str(m.get("commit_sha", "")).strip() == sha for m in merges)
        if not dup:
            merges.append({"commit_sha": sha, "gross_churn": int(gross_churn), "recorded_at_utc": _format_utc(_utc_now())})
        upd = {
            "schema_version": "2.2",
            "consecutive_s_count": len(merges),
            "cumulative_churn_lines": sum(int(m.get("gross_churn", 0)) for m in merges if isinstance(m, dict)),
            "merges": merges,
            "duplicate_skipped": dup,
            "updated_at_utc": _format_utc(_utc_now()),
        }
        atomic_write_json(path, upd, secret_policy="redact")
    return upd


def reset_salami_ledger(state_dir: Path) -> None:
    doc = {
        "schema_version": "2.2",
        "consecutive_s_count": 0,
        "cumulative_churn_lines": 0,
        "merges": [],
        "updated_at_utc": _format_utc(_utc_now()),
    }
    with state_lock(Path(state_dir), "salami_ledger"):
        atomic_write_json(Path(state_dir) / "salami_ledger.json", doc, secret_policy="redact")


def append_telemetry_event(state_dir: Path, event: Dict[str, Any]) -> None:
    path = Path(state_dir) / "telemetry" / "events.json"
    with state_lock(Path(state_dir), "telemetry_events"):
        raw = read_json(path, default={"events": []})
        evs = list(raw.get("events", [])) if isinstance(raw, dict) and isinstance(raw.get("events"), list) else []
        rec = _redact_obj(dict(event))
        rec.setdefault("timestamp_utc", _format_utc(_utc_now()))
        evs.append(rec)
        atomic_write_json(path, {"schema_version": "2.2", "events": evs}, secret_policy="redact")


def has_active_fraud_locks(state_dir: Path) -> List[Dict[str, Any]]:
    bdir, locked = Path(state_dir) / "breakers", []
    for fp in sorted(bdir.glob("*.json")) if bdir.is_dir() else ():
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            locked.append({"task_id": fp.stem, "fraud_locked": True, "path": str(fp), "error": f"CORRUPT_BREAKER:{exc}"})
            continue
        err = (
            f"root must be JSON object, got {type(d).__name__}" if not isinstance(d, dict) else
            "missing or non-string task_id" if (not isinstance(d.get("task_id"), str) or not d["task_id"].strip()) else
            f"fraud_locked must be boolean, got {type(d.get('fraud_locked')).__name__}" if not isinstance(d.get("fraud_locked"), bool) else
            next((f"{k} must be non-negative integer" for k in ("infra_retries", "tech_retries", "logic_retries") if k in d and (not is_int(d[k]) or d[k] < 0)), None) or
            ("quarantine_records must be list" if ("quarantine_records" in d and not isinstance(d["quarantine_records"], list)) else None)
        )
        if err:
            locked.append({"task_id": fp.stem, "fraud_locked": True, "path": str(fp), "error": f"CORRUPT_BREAKER_SCHEMA:{err}"})
        elif d["fraud_locked"] is True:
            locked.append({
                "task_id": d["task_id"].strip(),
                "fraud_locked": True,
                "path": str(fp),
                "updated_at_utc": d.get("updated_at_utc"),
                "quarantine_count": len(d.get("quarantine_records") or []),
            })
    return locked


def _append_receipt(state_dir: Path, lock_name: str, rel_file: str, rec: Dict[str, Any]) -> Dict[str, Any]:
    path = Path(state_dir) / "telemetry" / rel_file
    with state_lock(Path(state_dir), lock_name):
        raw = read_json(path, default={"receipts": []})
        prev = list(raw.get("receipts", [])) if isinstance(raw, dict) and isinstance(raw.get("receipts"), list) else []
        recs = prev + [_redact_obj(rec)]
        atomic_write_json(path, {"schema_version": "2.2", "receipts": recs[-500:]}, secret_policy="redact")
    return rec


def _load_receipts(state_dir: Path, rel_file: str) -> List[Dict[str, Any]]:
    d = read_json(Path(state_dir) / "telemetry" / rel_file, default={"receipts": []})
    return [r for r in d["receipts"] if isinstance(r, dict)] if isinstance(d, dict) and isinstance(d.get("receipts"), list) else []


def record_layer5_skill_receipt(
    state_dir: Path,
    skill_id: str,
    asset_ref: str,
    exit_code: int,
    *,
    task_id: Optional[str] = None,
    stage_id: Optional[str] = None,
    workflow_id: Optional[str] = None,
    input_digest: Optional[str] = None,
    run_id: Optional[str] = None,
    commit_sha: Optional[str] = None,
) -> None:
    _append_receipt(
        state_dir,
        "skill_receipts",
        "skill_receipts.json",
        {
            "skill_id": str(skill_id).strip(),
            "asset_ref": str(asset_ref).strip(),
            "executed_by": "layer5",
            "exit_code": int(exit_code),
            "task_id": str(task_id).strip() if task_id else None,
            "stage_id": str(stage_id).strip() if stage_id else None,
            "workflow_id": str(workflow_id).strip() if workflow_id else None,
            "input_digest": str(input_digest).strip() if input_digest else None,
            "run_id": str(run_id).strip() if run_id else None,
            "commit_sha": str(commit_sha).strip() if commit_sha else None,
            "recorded_at_utc": _format_utc(_utc_now()),
        },
    )


def load_layer5_skill_receipts(state_dir: Path) -> List[Dict[str, Any]]:
    return _load_receipts(state_dir, "skill_receipts.json")


def record_gate_receipt(
    state_dir: Path, commit_sha: str, rigor: str, passed: bool, *,
    modules: Optional[List[str]] = None, details_digest: str = "", skipped: bool = False,
    phase: Optional[str] = None, backend: Optional[str] = None, metrics: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "commit_sha": str(commit_sha or "").strip(), "rigor": str(rigor).strip().upper(),
        "passed": bool(passed), "skipped": bool(skipped), "modules": list(modules or []),
        "details_digest": str(details_digest or ""), "recorded_at_utc": _format_utc(_utc_now()),
    }
    if phase is not None:
        rec["phase"] = str(phase).strip()
    if backend is not None:
        rec["backend"] = str(backend).strip()
    if isinstance(metrics, dict):
        rec["metrics"] = dict(metrics)
    return _append_receipt(state_dir, "gate_receipts", "gate_receipts.json", rec)


def load_gate_receipts(state_dir: Path) -> List[Dict[str, Any]]:
    return _load_receipts(state_dir, "gate_receipts.json")


def get_task_appeal_count(state_dir: Path, task_id: str) -> int:
    raw = read_json(Path(state_dir) / "telemetry" / "appeals.json", default={})
    tmap = raw.get("tasks") if isinstance(raw, dict) and isinstance(raw.get("tasks"), dict) else {}
    val = tmap.get(_validate_safe_id(task_id, "task_id"), 0)
    return int(val) if is_int(val) else 0


def record_task_appeal(state_dir: Path, task_id: str, handoff_id: str = "") -> Dict[str, Any]:
    stid = _validate_safe_id(task_id, "task_id")
    path = Path(state_dir) / "telemetry" / "appeals.json"
    with state_lock(Path(state_dir), "appeals"):
        raw = read_json(path, default={})
        tasks = dict(raw.get("tasks") or {}) if isinstance(raw, dict) and isinstance(raw.get("tasks"), dict) else {}
        cur = int(tasks.get(stid, 0)) if is_int(tasks.get(stid, 0)) else 0
        if cur >= 1:
            return {
                "passed": False,
                "task_id": stid,
                "task_appeal_count": cur,
                "error": f"APPEAL_LIMIT_EXCEEDED (LAW-15.3): task '{stid}' already used its 1 allowed scope appeal",
            }
        tasks[stid] = cur + 1
        prev_h = list(raw.get("history") or []) if isinstance(raw, dict) and isinstance(raw.get("history"), list) else []
        hist = prev_h + [{"task_id": stid, "handoff_id": handoff_id, "recorded_at_utc": _format_utc(_utc_now())}]
        doc = _redact_obj({"schema_version": "2.2", "tasks": tasks, "history": hist[-200:]})
        atomic_write_json(path, doc, secret_policy="redact")
    return {"passed": True, "task_id": stid, "task_appeal_count": cur + 1}


__all__ = [
    "state_lock", "resolve_state_dir", "atomic_write_json", "read_json",
    "save_checkpoint", "load_latest_checkpoint", "add_inbox_item", "list_inbox",
    "resolve_inbox_item", "add_waiver", "verify_waivers", "_check_clause_waivable",
    "_waiver_hmac", "_load_waiver_signing_key", "record_tier_s_merge",
    "reset_salami_ledger", "append_telemetry_event", "has_active_fraud_locks",
    "record_layer5_skill_receipt", "load_layer5_skill_receipts", "record_gate_receipt",
    "load_gate_receipts", "get_task_appeal_count", "record_task_appeal",
    "_is_agent_session", "_validate_safe_id", "_utc_now", "_format_utc", "_parse_utc",
]
