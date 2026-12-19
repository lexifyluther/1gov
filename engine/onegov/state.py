from __future__ import annotations

import json
import os
import re
import secrets
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov.budget_clock import close_pause_interval, open_pause_interval
from onegov.common import (
    atomic_write_json, canonical_sha256, format_utc as _format_utc, is_agent_session as _is_agent_session,
    is_int, parse_utc as _parse_utc, read_json, redact_obj as _redact_obj, resolve_state_dir, state_lock,
    utc_now as _utc_now, validate_safe_id as _validate_safe_id, write_exclusive_json as _write_exclusive_json,
)
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.state_waivers import (
    _check_clause_waivable, _load_waiver_signing_key, _waiver_hmac, add_waiver, archive_revoked_waivers, verify_waivers,
)


def _try_safe_tid(raw: Any) -> Optional[str]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return _validate_safe_id(raw.strip(), "task_id")
    except ValueError:
        return None


def _resolve_inbox_task_id(state_dir: Path, task_id: Optional[str], branch: str) -> Optional[str]:
    if task_id is not None and str(task_id).strip():
        return _validate_safe_id(str(task_id).strip(), "task_id")
    br = str(branch or "").strip()
    if br.startswith("1gov/"):
        if tid := _try_safe_tid(br[5:]):
            return tid
    if tid := _try_safe_tid(os.environ.get("ONEGOV_TASK_ID", "")):
        return tid
    bp = Path(state_dir) / "telemetry" / "budgets.json"
    if not bp.is_file():
        return None
    doc = read_json(bp, default=None)
    if not isinstance(doc, dict):
        return None
    res = doc.get("reservations") if isinstance(doc.get("reservations"), dict) else {}
    if len(res) == 1:
        return _try_safe_tid(next(iter(res)))
    tasks = doc.get("tasks") if isinstance(doc.get("tasks"), dict) else {}
    return _try_safe_tid(next(iter(tasks))) if (not res and len(tasks) == 1) else None


def _close_inbox_pause(state_dir: Path, sid: str, task_id: Optional[str], branch: str) -> None:
    sd = Path(state_dir)
    bp = sd / "telemetry" / "budgets.json"
    if not bp.is_file():
        return
    eff_tid = _resolve_inbox_task_id(sd, task_id, branch)
    if eff_tid:
        close_pause_interval(sd, eff_tid, reason="owner_inbox_wait", ref_id=sid)
        return
    doc = read_json(bp, default=None)
    tasks = doc.get("tasks") if isinstance(doc, dict) and isinstance(doc.get("tasks"), dict) else {}
    for k, rec in tasks.items():
        if not isinstance(rec, dict) or not isinstance(rec.get("pause_intervals"), list):
            continue
        if any(
            isinstance(iv, dict) and iv.get("resumed_at_utc") is None
            and iv.get("reason") == "owner_inbox_wait" and str(iv.get("ref_id") or "") == sid
            for iv in rec["pause_intervals"]
        ):
            if safe_k := _try_safe_tid(k):
                close_pause_interval(sd, safe_k, reason="owner_inbox_wait", ref_id=sid)


def save_checkpoint(state_dir: Path, stage_id: str, payload: Dict[str, Any], *, redact: bool = True) -> Path:
    s_stage = _validate_safe_id(stage_id, "stage_id")
    cp_dir, latest = Path(state_dir) / "checkpoints", Path(state_dir) / "checkpoints" / "latest.json"
    pol, safe = ("redact" if redact else "reject"), (_redact_obj(payload) if redact else payload)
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
            rec = {"schema_version": "2.4", "seq": seq, "stage_id": s_stage, "saved_at_utc": _format_utc(_utc_now()), "payload": safe}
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
    state_dir: Path, item_id: Optional[str], kind: str, summary: str, branch: str,
    options: List[str], recommended: str, *, redact: bool = True, task_id: Optional[str] = None,
) -> Path:
    raw_id = (item_id or "").strip() if isinstance(item_id, str) else ""
    sid = _validate_safe_id(raw_id, "item_id") if raw_id else f"INB-{_utc_now().strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(2)}"
    if not options:
        raise ValueError("INBOX_OPTIONS_EMPTY: at least one option is required")
    sd = Path(state_dir)
    eff_tid = _resolve_inbox_task_id(sd, task_id, branch)
    path = sd / "inbox" / f"{sid}.json"
    rec: Dict[str, Any] = {
        "schema_version": "2.4", "item_id": sid, "kind": kind, "summary": summary, "branch": branch,
        "options": list(options), "recommended": recommended, "status": "pending",
        "created_at_utc": _format_utc(_utc_now()), "resolved_at_utc": None, "decision": None, "owner_note": "",
    }
    if eff_tid:
        rec["task_id"] = eff_tid
    pol = "redact" if redact else "reject"
    with state_lock(sd, "inbox"):
        atomic_write_json(path, _redact_obj(rec) if redact else rec, secret_policy=pol)
    if eff_tid and (task_id is not None or (sd / "telemetry" / "budgets.json").is_file()):
        open_pause_interval(sd, eff_tid, "owner_inbox_wait", ref_id=sid)
    return path


def list_inbox(state_dir: Path, status: Optional[str] = None) -> List[Dict[str, Any]]:
    idir = Path(state_dir) / "inbox"
    files = sorted(idir.glob("*.json")) if idir.is_dir() else []
    items = [it for p in files for it in [read_json(p)] if isinstance(it, dict) and (status is None or it.get("status") == status)]
    return sorted(items, key=lambda x: (str(x.get("created_at_utc", "")), str(x.get("item_id", ""))))


def resolve_inbox_item(
    state_dir: Path, item_id: str, decision: str, owner_note: str = "",
    *, redact: bool = True, task_id: Optional[str] = None,
) -> Dict[str, Any]:
    if _is_agent_session():
        raise PermissionError("AGENT_SESSION_FORBIDDEN: agents cannot resolve Owner inbox items")
    sid = _validate_safe_id(item_id, "item_id")
    sd, path, pol = Path(state_dir), Path(state_dir) / "inbox" / f"{sid}.json", ("redact" if redact else "reject")
    with state_lock(sd, "inbox"):
        if not path.exists():
            raise FileNotFoundError(f"INBOX_ITEM_NOT_FOUND: {sid}")
        item = read_json(path)
        item.update({
            "status": "resolved", "decision": _redact_obj(decision) if redact else decision,
            "owner_note": _redact_obj(owner_note) if redact else owner_note, "resolved_at_utc": _format_utc(_utc_now()),
        })
        atomic_write_json(path, item, secret_policy=pol)
    _close_inbox_pause(sd, sid, task_id or item.get("task_id"), str(item.get("branch") or ""))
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
            "schema_version": "2.4", "consecutive_s_count": len(merges),
            "cumulative_churn_lines": sum(int(m.get("gross_churn", 0)) for m in merges if isinstance(m, dict)),
            "merges": merges, "duplicate_skipped": dup, "updated_at_utc": _format_utc(_utc_now()),
        }
        atomic_write_json(path, upd, secret_policy="redact")
    return upd


def reset_salami_ledger(state_dir: Path) -> None:
    doc = {"schema_version": "2.4", "consecutive_s_count": 0, "cumulative_churn_lines": 0, "merges": [], "updated_at_utc": _format_utc(_utc_now())}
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
        atomic_write_json(path, {"schema_version": "2.4", "events": evs}, secret_policy="redact")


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
                "task_id": d["task_id"].strip(), "fraud_locked": True, "path": str(fp),
                "updated_at_utc": d.get("updated_at_utc"), "quarantine_count": len(d.get("quarantine_records") or []),
            })
    return locked


def _sign_and_append_receipt(state_dir: Path, lock_name: str, rel_file: str, rec: Dict[str, Any]) -> Dict[str, Any]:
    clean = _redact_obj(rec)
    signed = {**clean, "hmac_signed": True, "receipt_hmac": sign_record(clean, Path(state_dir))}
    path = Path(state_dir) / "telemetry" / rel_file
    with state_lock(Path(state_dir), lock_name):
        raw = read_json(path, default={"receipts": []})
        prev = list(raw.get("receipts", [])) if isinstance(raw, dict) and isinstance(raw.get("receipts"), list) else []
        atomic_write_json(path, {"schema_version": "2.4", "receipts": (prev + [signed])[-500:]}, secret_policy="redact")
    return signed


def _load_receipts(state_dir: Path, rel_file: str) -> List[Dict[str, Any]]:
    d = read_json(Path(state_dir) / "telemetry" / rel_file, default={"receipts": []})
    return [r for r in d["receipts"] if isinstance(r, dict)] if isinstance(d, dict) and isinstance(d.get("receipts"), list) else []


def record_layer5_skill_receipt(
    state_dir: Path, skill_id: str, asset_ref: str, exit_code: int, *,
    task_id: Optional[str] = None, stage_id: Optional[str] = None, workflow_id: Optional[str] = None,
    input_digest: Optional[str] = None, run_id: Optional[str] = None, commit_sha: Optional[str] = None,
) -> Dict[str, Any]:
    sid, aref = str(skill_id).strip(), str(asset_ref).strip()
    tid, stg = (str(task_id).strip() if task_id else None), (str(stage_id).strip() if stage_id else None)
    wfid, csha = (str(workflow_id).strip() if workflow_id else None), (str(commit_sha).strip() if commit_sha else None)
    eff_dig = (str(input_digest).strip() if input_digest else "") or canonical_sha256({"skill_id": sid, "asset_ref": aref, "exit_code": int(exit_code), "task_id": tid, "stage_id": stg, "workflow_id": wfid, "commit_sha": csha})[:16]
    eff_run = (str(run_id).strip() if run_id else "") or uuid.uuid4().hex[:12]
    return _sign_and_append_receipt(
        state_dir, "skill_receipts", "skill_receipts.json",
        {
            "skill_id": sid, "asset_ref": aref, "executed_by": "layer5", "exit_code": int(exit_code),
            "task_id": tid, "stage_id": stg, "workflow_id": wfid, "input_digest": eff_dig,
            "run_id": eff_run, "commit_sha": csha, "recorded_at_utc": _format_utc(_utc_now()),
        },
    )


def verify_skill_receipt(rec: Any, state_dir: Path) -> Tuple[bool, Optional[str]]:
    if not isinstance(rec, dict):
        return False, "INVALID_RECEIPT_TYPE"
    if not str(rec.get("skill_id") or "").strip() or not str(rec.get("asset_ref") or "").strip():
        return False, "MISSING_RECEIPT_IDENTITY"
    if rec.get("executed_by") != "layer5":
        return False, "INVALID_EXECUTED_BY"
    for fld, err in (("input_digest", "MISSING_OR_NULL_INPUT_DIGEST"), ("run_id", "MISSING_OR_NULL_RUN_ID"), ("recorded_at_utc", "MISSING_RECORDED_AT_UTC")):
        if not isinstance(rec.get(fld), str) or not rec[fld].strip():
            return False, err
    return verify_record_hmac(rec, Path(state_dir), sig_field="receipt_hmac")


def load_layer5_skill_receipts(state_dir: Path) -> List[Dict[str, Any]]:
    return _load_receipts(state_dir, "skill_receipts.json")


def record_gate_receipt(
    state_dir: Path, commit_sha: str, rigor: str, passed: bool, *,
    modules: Optional[List[str]] = None, details_digest: str = "", skipped: bool = False,
    phase: Optional[str] = None, backend: Optional[str] = None, metrics: Optional[Dict[str, Any]] = None,
    run_id: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None,
) -> Dict[str, Any]:
    sha, rg, mods = str(commit_sha or "").strip(), str(rigor).strip().upper(), list(modules or [])
    tid = str(task_id).strip() if (task_id is not None and str(task_id).strip()) else None
    stg = str(stage_id).strip() if (stage_id is not None and str(stage_id).strip()) else None
    eff_dig = str(details_digest or "").strip() or canonical_sha256({"commit_sha": sha, "rigor": rg, "passed": bool(passed), "skipped": bool(skipped), "modules": mods, "phase": phase, "backend": backend, "task_id": tid, "stage_id": stg})[:16]
    eff_run = (str(run_id).strip() if run_id else "") or uuid.uuid4().hex[:12]
    rec: Dict[str, Any] = {
        "commit_sha": sha, "rigor": rg, "passed": bool(passed), "skipped": bool(skipped),
        "modules": mods, "details_digest": eff_dig, "run_id": eff_run, "recorded_at_utc": _format_utc(_utc_now()),
    }
    for k, v in (("phase", phase), ("backend", backend), ("task_id", tid), ("stage_id", stg)):
        if v is not None:
            rec[k] = str(v).strip()
    if isinstance(metrics, dict):
        rec["metrics"] = dict(metrics)
    return _sign_and_append_receipt(state_dir, "gate_receipts", "gate_receipts.json", rec)


def verify_gate_receipt(rec: Any, state_dir: Path) -> Tuple[bool, Optional[str]]:
    if not isinstance(rec, dict):
        return False, "INVALID_RECEIPT_TYPE"
    for fld, err in (
        ("commit_sha", "MISSING_COMMIT_SHA"), ("rigor", "MISSING_RIGOR"), ("details_digest", "MISSING_OR_NULL_DETAILS_DIGEST"),
        ("run_id", "MISSING_OR_NULL_RUN_ID"), ("recorded_at_utc", "MISSING_RECORDED_AT_UTC"),
    ):
        if not isinstance(rec.get(fld), str) or not rec[fld].strip():
            return False, err
    return verify_record_hmac(rec, Path(state_dir), sig_field="receipt_hmac")


def load_gate_receipts(state_dir: Path) -> List[Dict[str, Any]]:
    return _load_receipts(state_dir, "gate_receipts.json")


def load_stage1_spec_approval(state_dir: Path) -> Optional[Dict[str, Any]]:
    p = Path(state_dir) / "stage1_spec_approval.json"
    if p.is_symlink():
        return {"status": "tampered", "error": "STAGE1_SPEC_APPROVAL_SYMLINK_FORBIDDEN"}
    doc = read_json(p, default=None) if p.is_file() else None
    if not isinstance(doc, dict):
        return None
    status = str(doc.get("status") or "").strip().lower()
    must_verify = status in ("approved", "pending_review") or doc.get("schema_version") == "2.4" or doc.get("hmac_signed") is True or "receipt_hmac" in doc
    if must_verify and not verify_record_hmac(doc, Path(state_dir), sig_field="receipt_hmac")[0]:
        return {"status": "tampered", "error": "STAGE1_SPEC_APPROVAL_HMAC_INVALID"}
    return doc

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
            return {"passed": False, "task_id": stid, "task_appeal_count": cur, "error": f"APPEAL_LIMIT_EXCEEDED (LAW-15.3): task '{stid}' already used its 1 allowed scope appeal"}
        tasks[stid] = cur + 1
        prev_h = list(raw.get("history") or []) if isinstance(raw, dict) and isinstance(raw.get("history"), list) else []
        hist = prev_h + [{"task_id": stid, "handoff_id": handoff_id, "recorded_at_utc": _format_utc(_utc_now())}]
        atomic_write_json(path, _redact_obj({"schema_version": "2.4", "tasks": tasks, "history": hist[-200:]}), secret_policy="redact")
    return {"passed": True, "task_id": stid, "task_appeal_count": cur + 1}


__all__ = [
    "state_lock", "resolve_state_dir", "atomic_write_json", "read_json",
    "save_checkpoint", "load_latest_checkpoint", "add_inbox_item", "list_inbox",
    "resolve_inbox_item", "add_waiver", "verify_waivers", "_check_clause_waivable",
    "_waiver_hmac", "_load_waiver_signing_key", "record_tier_s_merge",
    "reset_salami_ledger", "append_telemetry_event", "has_active_fraud_locks",
    "record_layer5_skill_receipt", "verify_skill_receipt", "load_layer5_skill_receipts",
    "record_gate_receipt", "verify_gate_receipt", "load_gate_receipts", "load_stage1_spec_approval",
    "get_task_appeal_count", "record_task_appeal",
    "_is_agent_session", "_validate_safe_id", "_utc_now", "_format_utc", "_parse_utc",
]
