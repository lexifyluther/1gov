from __future__ import annotations

import datetime as dt
import hmac
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import (
    atomic_write_json, format_utc, hmac_sha256_hex, is_agent_session, is_int,
    load_signing_key, parse_utc, read_json, redact_secrets, state_lock, utc_now,
)
from onegov.platform_compat import safe_home_dir

_WAIVER_KEY_ENV, _WAIVER_KEY_FILE_ENV = "ONEGOV_WAIVER_SIGNING_KEY", "ONEGOV_WAIVER_KEY_FILE"
_WAIVER_SIGN_FIELDS = (
    "waiver_id", "clause_id", "reason", "compensating_control", "expires_at",
    "expires_milestone", "created_milestone", "owner_approved_by", "created_at_utc",
)


def _waiver_hmac(entry: Dict[str, Any], key: bytes) -> str:
    return hmac_sha256_hex({k: entry.get(k) for k in _WAIVER_SIGN_FIELDS}, key)


def _load_waiver_signing_key() -> Optional[bytes]:
    return load_signing_key((_WAIVER_KEY_ENV,), safe_home_dir() / ".config" / "1gov" / "waiver.key", _WAIVER_KEY_FILE_ENV)


def _lookup_clause_waiver_policy(clause_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    rp = PLUGIN_ROOT / "registry" / "laws.registry.json"
    if not rp.is_file():
        return None, f"WAIVER_REGISTRY_MISSING (LAW-05): {rp}"
    cid = clause_id.strip()
    for law in (read_json(rp, default={}) or {}).get("laws", []) or []:
        cls = law.get("clauses", []) or []
        if law.get("id") == cid:
            if not cls or any(c.get("waivable") is not True for c in cls):
                return None, f"WAIVER_NON_WAIVABLE_LAW (LAW-05): {cid} contains non-waivable clause(s)"
            wps = [c.get("waiver_policy") or {} for c in cls]
            return {
                "max_duration_days": min(int(w.get("max_duration_days", 30)) for w in wps),
                "max_duration_milestones": min(int(w.get("max_duration_milestones", 2)) for w in wps),
            }, None
        for cl in cls:
            if cl.get("clause_id") == cid:
                if cl.get("waivable") is not True:
                    return None, f"WAIVER_NON_WAIVABLE_CLAUSE (LAW-05): {cid} is non-waivable"
                wp = cl.get("waiver_policy") if isinstance(cl.get("waiver_policy"), dict) else {}
                return {"max_duration_days": int(wp.get("max_duration_days", 30)), "max_duration_milestones": int(wp.get("max_duration_milestones", 2))}, None
    return None, f"WAIVER_UNKNOWN_CLAUSE (LAW-05): '{cid}' not found in laws.registry.json"


def _check_clause_waivable(clause_id: str) -> Optional[str]:
    return _lookup_clause_waiver_policy(clause_id)[1]


def _validate_waiver_expiry(
    wp: Dict[str, Any], now: dt.datetime, expires_at: Optional[str], expires_milestone: Optional[int], current_milestone: int
) -> Optional[str]:
    if not is_int(current_milestone) or current_milestone < 0:
        raise ValueError("WAIVER_INVALID_CURRENT_MILESTONE: must be integer >= 0")
    if expires_at is None and expires_milestone is None:
        raise ValueError("WAIVER_MISSING_EXPIRY (LAW-05): require expires_at or expires_milestone")
    norm_exp: Optional[str] = None
    if expires_at is not None:
        exp_dt = parse_utc(expires_at)
        if exp_dt <= now:
            raise ValueError("WAIVER_ALREADY_EXPIRED (LAW-05): expires_at must be in the future")
        if (exp_dt - now) > dt.timedelta(days=wp["max_duration_days"]):
            raise ValueError(f"WAIVER_DURATION_EXCEEDS_CAP (LAW-05): expires_at exceeds max_duration_days={wp['max_duration_days']}")
        norm_exp = format_utc(exp_dt)
    if expires_milestone is not None:
        if not is_int(expires_milestone) or expires_milestone < 1:
            raise ValueError("WAIVER_INVALID_EXPIRES_MILESTONE: must be integer >= 1")
        span = expires_milestone - current_milestone
        if span < 1 or span > wp["max_duration_milestones"]:
            raise ValueError(f"WAIVER_DURATION_EXCEEDS_CAP (LAW-05): milestone span {span} outside [1, {wp['max_duration_milestones']}]")
    return norm_exp


def add_waiver(
    state_dir: Path, clause_id: str, reason: str, compensating_control: str,
    expires_at: Optional[str] = None, expires_milestone: Optional[int] = None,
    owner_approved_by: str = "owner", *, current_milestone: int = 0,
) -> Dict[str, Any]:
    if is_agent_session():
        raise PermissionError("AGENT_SESSION_FORBIDDEN (LAW-05): agents cannot self-approve waivers")
    for lbl, val in (("clause_id", clause_id), ("reason", reason), ("compensating_control", compensating_control), ("owner_approved_by", owner_approved_by)):
        if not str(val or "").strip():
            raise ValueError(f"WAIVER_MISSING_{lbl.upper()} (LAW-05)")
    wp, werr = _lookup_clause_waiver_policy(clause_id)
    if werr or wp is None:
        raise ValueError(werr or "WAIVER_POLICY_UNAVAILABLE")
    now = utc_now()
    norm_exp = _validate_waiver_expiry(wp, now, expires_at, expires_milestone, current_milestone)
    lp = Path(state_dir) / "waivers" / "waivers.json"
    if lp.parent.is_symlink() or lp.is_symlink():
        raise ValueError("WAIVER_LEDGER_SYMLINK_FORBIDDEN: waivers ledger cannot be a symlink")
    with state_lock(Path(state_dir), "waivers"):
        raw = read_json(lp, default={"waivers": []})
        waivers = list(raw.get("waivers", [])) if isinstance(raw, dict) and isinstance(raw.get("waivers"), list) else []
        entry: Dict[str, Any] = {
            "waiver_id": f"WVR-{len(waivers) + 1:04d}",
            "clause_id": clause_id.strip(),
            "reason": redact_secrets(reason.strip())[0],
            "compensating_control": redact_secrets(compensating_control.strip())[0],
            "expires_at": norm_exp,
            "expires_milestone": int(expires_milestone) if expires_milestone is not None else None,
            "created_milestone": int(current_milestone),
            "owner_approved_by": redact_secrets(owner_approved_by.strip())[0],
            "created_at_utc": format_utc(now),
            "status": "active", "closed_at_utc": None, "closed_reason": None,
        }
        key = _load_waiver_signing_key()
        entry.update(
            {"signature_alg": "hmac-sha256", "signature": _waiver_hmac(entry, key), "local_assurance": "hmac_signed", "requires_pre_merge_confirm": False}
            if key else
            {"signature_alg": None, "signature": None, "local_assurance": "pre_merge_confirm_only", "requires_pre_merge_confirm": True}
        )
        waivers.append(entry)
        atomic_write_json(lp, {"schema_version": "2.4", "waivers": waivers}, secret_policy="reject")
    return entry


def _evaluate_waiver(entry: Dict[str, Any], cur_ms: int, now_dt: dt.datetime, key: Optional[bytes]) -> Tuple[Optional[str], bool]:
    req_keys = ("waiver_id", "clause_id", "reason", "compensating_control", "owner_approved_by")
    if any(not isinstance(entry.get(k), str) or not entry[k].strip() for k in req_keys):
        return "revoked_invalid:missing_required_fields", False
    wp, werr = _lookup_clause_waiver_policy(str(entry["clause_id"]))
    if werr or wp is None:
        return "revoked_invalid:non_waivable_clause", False
    if entry.get("expires_at") is None and entry.get("expires_milestone") is None:
        return "revoked_invalid:missing_expiry", False
    alg, cok = entry.get("signature_alg"), False
    if key is not None and alg != "hmac-sha256":
        return "revoked_invalid:unsigned_when_key_required", False
    if alg == "hmac-sha256":
        if key is None:
            return "revoked_invalid:signing_key_unavailable", False
        sig = entry.get("signature")
        if not isinstance(sig, str) or not sig:
            return "revoked_invalid:missing_signature", False
        if not hmac.compare_digest(sig, _waiver_hmac(entry, key)):
            return "revoked_invalid:signature_mismatch", False
        cok = True
    elif alg is not None:
        return "revoked_invalid:unsupported_signature_alg", False
    raw_cr = entry.get("created_at_utc")
    if not isinstance(raw_cr, str) or not raw_cr.strip():
        return "revoked_invalid:missing_created_at_utc", False
    try:
        cr_dt = parse_utc(raw_cr)
    except ValueError:
        return "revoked_invalid:corrupt_created_at_utc", False
    if cr_dt > now_dt + dt.timedelta(minutes=5):
        return "revoked_invalid:future_created_at_utc", False
    cms = entry.get("created_milestone", 0)
    if not is_int(cms) or cms < 0:
        return "revoked_invalid:corrupt_created_milestone", False
    if cms > cur_ms:
        return "revoked_invalid:future_created_milestone", False
    if entry.get("expires_at") is not None:
        try:
            exp_dt = parse_utc(entry["expires_at"])
        except ValueError:
            return "revoked_invalid:corrupt_expires_at", False
        if (exp_dt - cr_dt) > dt.timedelta(days=wp["max_duration_days"]):
            return "revoked_invalid:duration_exceeds_max_days", False
        if (exp_dt - now_dt) > dt.timedelta(days=wp["max_duration_days"]):
            return "revoked_invalid:remaining_duration_exceeds_max_days", False
        if now_dt >= exp_dt:
            return "expired:expires_at_reached", cok
    if entry.get("expires_milestone") is not None:
        ems = entry["expires_milestone"]
        if not is_int(ems) or ems < 1:
            return "revoked_invalid:corrupt_expires_milestone", False
        if (ems - cms) > wp["max_duration_milestones"]:
            return "revoked_invalid:duration_exceeds_max_milestones", False
        if (ems - cur_ms) > wp["max_duration_milestones"]:
            return "revoked_invalid:remaining_milestones_exceeds_cap", False
        if cur_ms >= ems:
            return "expired:expires_milestone_reached", cok
    return None, cok


def archive_revoked_waivers(state_dir: Path) -> Dict[str, Any]:
    if is_agent_session():
        raise PermissionError("AGENT_SESSION_FORBIDDEN (LAW-05): only Owner may archive revoked waivers")
    lp = Path(state_dir) / "waivers" / "waivers.json"
    if lp.parent.is_symlink() or lp.is_symlink():
        raise ValueError("WAIVER_LEDGER_SYMLINK_FORBIDDEN: waivers ledger cannot be a symlink")
    archived_ids: List[str] = []
    with state_lock(Path(state_dir), "waivers"):
        if not lp.exists():
            return {"ok": True, "archived_count": 0, "archived_ids": []}
        raw = read_json(lp, default=None)
        if not isinstance(raw, dict) or not isinstance(raw.get("waivers"), list):
            raise ValueError("CORRUPT_WAIVER_LEDGER_SCHEMA")
        waivers = list(raw["waivers"])
        now_s = format_utc(utc_now())
        for e in waivers:
            if isinstance(e, dict) and e.get("status") == "revoked_invalid":
                e.update({"status": "archived_revoked", "archived_at_utc": now_s})
                archived_ids.append(str(e.get("waiver_id") or ""))
        if archived_ids:
            atomic_write_json(lp, {"schema_version": "2.4", "waivers": waivers}, secret_policy="redact")
    return {"ok": True, "archived_count": len(archived_ids), "archived_ids": archived_ids}


def verify_waivers(state_dir: Path, current_milestone: int = 0, now_utc: Optional[str] = None) -> Dict[str, Any]:
    now_dt = parse_utc(now_utc) if now_utc is not None else utc_now()
    lp, key = Path(state_dir) / "waivers" / "waivers.json", _load_waiver_signing_key()
    if lp.parent.is_symlink() or lp.is_symlink():
        return {"ok": False, "active": [], "expired": [], "archived": [], "invalid": [{"error": "WAIVER_LEDGER_SYMLINK_FORBIDDEN"}], "requires_pre_merge_confirm": [], "auto_closed_count": 0, "checked_at_utc": format_utc(now_dt), "current_milestone": current_milestone}
    auto_c, active, expired, archived, invalid = 0, [], [], [], []
    with state_lock(Path(state_dir), "waivers"):
        waivers: List[Any] = []
        if lp.exists():
            try:
                raw = read_json(lp, default=None)
            except (OSError, json.JSONDecodeError) as exc:
                return {"ok": False, "active": [], "expired": [], "archived": [], "invalid": [{"error": f"CORRUPT_WAIVER_LEDGER:{exc}"}], "requires_pre_merge_confirm": [], "auto_closed_count": 0, "checked_at_utc": format_utc(now_dt), "current_milestone": current_milestone}
            if not isinstance(raw, dict) or not isinstance(raw.get("waivers"), list):
                return {"ok": False, "active": [], "expired": [], "archived": [], "invalid": [{"error": "CORRUPT_WAIVER_LEDGER_SCHEMA"}], "requires_pre_merge_confirm": [], "auto_closed_count": 0, "checked_at_utc": format_utc(now_dt), "current_milestone": current_milestone}
            waivers = list(raw["waivers"])
        for idx, e in enumerate(waivers):
            if not isinstance(e, dict):
                invalid.append({"index": idx, "status": "revoked_invalid", "closed_reason": "corrupt_entry_type"})
                continue
            st = e.get("status")
            if st == "active":
                verd, cok = _evaluate_waiver(e, current_milestone, now_dt, key)
                e.update({"local_assurance": "hmac_signed" if cok else "pre_merge_confirm_only", "requires_pre_merge_confirm": not cok})
                if verd:
                    nst, rsn = verd.split(":", 1)
                    e.update({"status": nst, "closed_at_utc": format_utc(now_dt), "closed_reason": rsn})
                    auto_c += 1
            elif st not in ("expired", "revoked_invalid", "archived_revoked"):
                e.update({"status": "revoked_invalid", "closed_reason": f"invalid_status:{st!r}"})
                auto_c += 1
            est = e.get("status")
            (active if est == "active" else expired if est == "expired" else archived if est == "archived_revoked" else invalid).append(e)
        if auto_c:
            atomic_write_json(lp, {"schema_version": "2.4", "waivers": waivers}, secret_policy="redact")
    return {
        "ok": not invalid, "active": active, "expired": expired, "archived": archived, "invalid": invalid,
        "requires_pre_merge_confirm": [e for e in active if e.get("requires_pre_merge_confirm")],
        "auto_closed_count": auto_c, "checked_at_utc": format_utc(now_dt), "current_milestone": current_milestone,
    }
