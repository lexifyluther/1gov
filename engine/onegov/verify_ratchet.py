from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Union

from onegov.common import atomic_write_json, is_int, parse_utc, read_json, state_lock, utc_now_iso, validate_safe_id
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.state import load_layer5_skill_receipts, verify_skill_receipt

RATCHET_ASSET_REF = "skills/1gov-debug/scripts/ratchet-verify.py"
_HEX_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")


def _parse_utc_opt(val: Any) -> Optional[dt.datetime]:
    try:
        return parse_utc(val)
    except ValueError:
        return None


def record_ratchet_receipt(
    state_dir: Union[str, Path], *, defect_id: str, kind: str, artifact_ref: str,
    failed_before_exit_code: int, passed_after_exit_code: int,
    task_id: Optional[str] = None, stage_id: Optional[str] = None,
    pre_fix_sha: Optional[str] = None, commit_sha: Optional[str] = None,
) -> Path:
    if not is_int(failed_before_exit_code) or int(failed_before_exit_code) == 0:
        raise ValueError("RATCHET_RECEIPT_INVALID_BEFORE_EXIT: failed_before_exit_code must be non-zero int")
    if not is_int(passed_after_exit_code) or int(passed_after_exit_code) != 0:
        raise ValueError("RATCHET_RECEIPT_INVALID_AFTER_EXIT: passed_after_exit_code must be 0")
    sd = Path(state_dir)
    did = validate_safe_id(str(defect_id or "").strip(), "defect_id")
    rdir = sd / "ratchet"
    out_p = rdir / f"{did}.json"
    if rdir.is_symlink() or out_p.is_symlink():
        raise ValueError(f"RATCHET_RECEIPT_SYMLINK_FORBIDDEN: '{out_p}' cannot be a symlink")
    pfix = str(pre_fix_sha or "").strip()
    if pfix and not _HEX_SHA_RE.match(pfix):
        raise ValueError(f"RATCHET_RECEIPT_INVALID_PREFIX_SHA: '{pfix}' must be 7..64 hex chars")
    body: Dict[str, Any] = {
        "schema_version": "2.4",
        "defect_id": did,
        "task_id": str(task_id or "").strip(),
        "stage_id": str(stage_id or "").strip(),
        "pre_fix_sha": pfix,
        "commit_sha": str(commit_sha or "").strip(),
        "kind": str(kind or "regression_test").strip(),
        "artifact_ref": str(artifact_ref or "").strip(),
        "failed_before_exit_code": int(failed_before_exit_code),
        "passed_after_exit_code": int(passed_after_exit_code),
        "passed": True,
        "recorded_at_utc": utc_now_iso(),
    }
    signed = {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}
    with state_lock(sd, f"ratchet-{did}"):
        atomic_write_json(out_p, signed, secret_policy="redact")
    return out_p


def _validate_ratchet_file(fp: Path, sd: Path) -> Dict[str, Any]:
    if fp.is_symlink() or not fp.is_file():
        raise ValueError(f"VERIFY_ROUND_RATCHET_SYMLINK_FORBIDDEN: '{fp.name}' cannot be a symlink")
    doc = read_json(fp, default=None)
    if not isinstance(doc, dict):
        raise ValueError(f"VERIFY_ROUND_RATCHET_CORRUPT: '{fp.name}' must be a JSON object")
    ok, err = verify_record_hmac(doc, sd, sig_field="receipt_hmac")
    if not ok:
        raise ValueError(f"VERIFY_ROUND_RATCHET_HMAC_INVALID: '{fp.name}' ({err})")
    if doc.get("passed") is not True:
        raise ValueError(f"VERIFY_ROUND_RATCHET_NOT_PASSED: '{fp.name}' has passed != true")
    fb, pa = doc.get("failed_before_exit_code"), doc.get("passed_after_exit_code")
    if not is_int(fb) or int(fb) == 0 or not is_int(pa) or int(pa) != 0:
        raise ValueError(f"VERIFY_ROUND_RATCHET_EXIT_CODES_INVALID: '{fp.name}' failed fail-before/pass-after check")
    return doc


def _receipt_covers_defect(
    rec: Dict[str, Any], did: str, tsha: str, prev_dt: dt.datetime, prev_sha: str,
) -> Optional[str]:
    rec_dt = _parse_utc_opt(rec.get("recorded_at_utc"))
    if rec_dt is None or rec_dt < prev_dt:
        return f"VERIFY_ROUND_RATCHET_STALE (LAW-09.3): defect '{did}' ratchet receipt predates prior verify seal"
    pfix = str(rec.get("pre_fix_sha") or rec.get("pre_fix_commit_sha") or (rec.get("ratchet_proof") or {}).get("pre_fix_sha") or "").strip()
    if prev_sha:
        if not _HEX_SHA_RE.match(pfix):
            return f"VERIFY_ROUND_RATCHET_PREFIX_SHA_MISSING (LAW-09.3): defect '{did}' requires >=7-char hex pre_fix_sha matching '{prev_sha[:12]}'"
        if not prev_sha.lower().startswith(pfix.lower()) and not pfix.lower().startswith(prev_sha.lower()):
            return f"VERIFY_ROUND_RATCHET_PREFIX_SHA_MISMATCH (LAW-09.3): defect '{did}' pre_fix_sha '{pfix[:12]}' != prior round commit '{prev_sha[:12]}'"
    r_csha = str(rec.get("commit_sha") or "").strip()
    if tsha and r_csha and r_csha != tsha:
        return f"VERIFY_ROUND_RATCHET_HEAD_MISMATCH (LAW-09.3): defect '{did}' commit_sha '{r_csha[:12]}' != '{tsha[:12]}'"
    return None


def verify_escaped_defect_ratchets(
    state_dir: Union[str, Path], stage_id: str, tsha: str, prev_dt: dt.datetime, prev_sha: str, escaped_ids: Sequence[str],
) -> Optional[str]:
    if not escaped_ids:
        return None
    sd = Path(state_dir)
    rdir = sd / "ratchet"
    if rdir.is_symlink():
        return "VERIFY_ROUND_RATCHET_SYMLINK_FORBIDDEN: state_dir/ratchet cannot be a symlink"
    receipts: List[Dict[str, Any]] = []
    if rdir.is_dir():
        for fp in sorted(rdir.glob("*.json")):
            try:
                receipts.append(_validate_ratchet_file(fp, sd))
            except ValueError as exc:
                return str(exc)
    for rec in load_layer5_skill_receipts(sd):
        if verify_skill_receipt(rec, sd)[0] and rec.get("asset_ref") == RATCHET_ASSET_REF and rec.get("exit_code") == 0:
            if rec.get("defect_id") or isinstance(rec.get("ratchet_proof"), dict):
                receipts.append(rec)
    covered: Set[str] = set()
    first_err: Optional[str] = None
    for rec in receipts:
        did = str(rec.get("defect_id") or (rec.get("ratchet_proof") or {}).get("defect_id") or "").strip()
        if not did or did not in escaped_ids:
            continue
        if err := _receipt_covers_defect(rec, did, tsha, prev_dt, prev_sha):
            first_err = first_err or err
            continue
        covered.add(did)
    if missing := [d for d in escaped_ids if d not in covered]:
        return first_err or f"VERIFY_ROUND_ESCAPED_DEFECT_UNCOVERED (LAW-09.3): missing signed ratchet proof for prior escaped defect(s): {', '.join(missing)}"
    return None


__all__ = ["RATCHET_ASSET_REF", "record_ratchet_receipt", "verify_escaped_defect_ratchets"]
