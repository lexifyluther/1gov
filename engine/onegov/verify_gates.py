from __future__ import annotations

import datetime as dt, hmac, json, re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from onegov.common import atomic_write_json, canonical_sha256, is_int, parse_utc, read_json, state_lock, utc_now_iso, validate_safe_id
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.state import load_layer5_skill_receipts, verify_skill_receipt, verify_waivers

APPROVED_REVIEW_VERDICTS: Tuple[str, ...] = ("approved", "approved_with_residual_waiver")
RATCHET_ASSET_REF = "skills/1gov-debug/scripts/ratchet-verify.py"
_ROUND_DIR_RE = re.compile(r"\Around-(\d+)\Z")

def sign_sealed_debug_packet(
    state_dir: Union[str, Path], ho: Mapping[str, Any], *, head_sha: str, task_id: str, stage_id: str,
) -> Path:
    sd, tid = Path(state_dir), validate_safe_id(str(task_id or ho.get("task_id") or "").strip(), "task_id")
    raw_sid = str(stage_id or ho.get("stage_id") or "").strip()
    sid = validate_safe_id(raw_sid, "stage_id") if raw_sid else ""
    hdir, out_p = sd / "handoffs", sd / "handoffs" / f"debug_packet.{tid}.sealed.json"
    if hdir.is_symlink() or out_p.is_symlink():
        raise ValueError(f"DEBUG_PACKET_SEAL_SYMLINK_FORBIDDEN: '{out_p}' cannot be a symlink")
    pay = ho.get("payload") if isinstance(ho.get("payload"), Mapping) else {}
    proofs, exempts = pay.get("ratchet_proofs"), pay.get("ratchet_exemptions")
    body: Dict[str, Any] = {
        "schema_version": "2.3", "task_id": tid, "stage_id": sid, "status": str(ho.get("status") or "").strip(),
        "fix_delegated_to_builder": bool(pay.get("fix_delegated_to_builder")),
        "commit_sha": str(head_sha or "").strip(), "handoff_id": str(ho.get("handoff_id") or "").strip(),
        "handoff_sha256": canonical_sha256(ho), "error_class": pay.get("error_class"),
        "ratchet_proofs_count": len(proofs) if isinstance(proofs, list) else 0,
        "ratchet_exemptions_count": len(exempts) if isinstance(exempts, list) else 0,
        "sealed_at_utc": utc_now_iso(),
    }
    with state_lock(sd, f"debug-seal-{tid}"):
        atomic_write_json(out_p, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}, secret_policy="reject")
    return out_p

def _parse_utc_opt(val: Any) -> Optional[dt.datetime]:
    try:
        return parse_utc(val)
    except ValueError:
        return None

def _load_json_dict(fp: Path, err_prefix: str) -> Dict[str, Any]:
    if fp.is_symlink() or not fp.is_file():
        raise ValueError(f"{err_prefix}: '{fp}' is a symlink or non-regular file")
    try:
        doc = json.loads(fp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{err_prefix}: cannot parse '{fp}' ({exc})") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{err_prefix}: '{fp}' must be a JSON object")
    return doc

def _enumerate_seal_candidates(sd: Path, sid: str) -> List[Tuple[int, Path]]:
    found, seen = [], set()
    for root_name in ("evidence", "verify"):
        base, sroot, rdir = sd / root_name, sd / root_name / sid, sd / root_name / sid / "rounds"
        if any(p.is_symlink() for p in (base, sroot, rdir)):
            raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: symlinked seal directory under '{root_name}/{sid}'")
        if rdir.is_dir():
            for child in sorted(rdir.iterdir(), key=lambda p: p.name):
                if child.is_symlink():
                    raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: symlinked round directory '{child}'")
                if (m := _ROUND_DIR_RE.match(child.name)) and child.is_dir():
                    sp = child / "phase1-seal.json"
                    if (sp.exists() or sp.is_symlink()) and str(sp) not in seen:
                        seen.add(str(sp))
                        found.append((max(1, int(m.group(1))), sp))
        flat = sroot / "phase1-seal.json"
        if (flat.exists() or flat.is_symlink()) and str(flat) not in seen:
            seen.add(str(flat))
            found.append((1, flat))
    return found

def _verify_seal_file(sd: Path, sid: str, fp: Path, default_round: int) -> Dict[str, Any]:
    doc = _load_json_dict(fp, "VERIFY_PRIOR_SEAL_TAMPERED")
    body = {k: v for k, v in doc.items() if k not in ("seal_hash", "seal_hmac")}
    if "seal_hash" in doc and not ((sh := str(doc.get("seal_hash") or "").strip().lower()) and hmac.compare_digest(sh, canonical_sha256(body))):
        raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: seal_hash mismatch on '{fp}'")
    rok, rerr = verify_record_hmac(body, sd, sig_field="receipt_hmac")
    if not rok:
        raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: invalid HMAC on '{fp}' ({rerr})")
    if (doc_sid := str(doc.get("stage_id") or "").strip()) and doc_sid != sid:
        raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: stage_id mismatch '{doc_sid}' != '{sid}'")
    if (sealed_dt := _parse_utc_opt(doc.get("sealed_at_utc"))) is None:
        raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: unparseable sealed_at_utc on '{fp}'")
    pay = doc.get("payload") if isinstance(doc.get("payload"), Mapping) else {}
    verdict = str(pay.get("verdict") or doc.get("verdict") or "").strip()
    if not verdict:
        raise ValueError(f"VERIFY_PRIOR_SEAL_TAMPERED: missing verdict on '{fp}'")
    raw_r = doc.get("round")
    rnum = int(raw_r) if is_int(raw_r) and int(raw_r) >= 1 else default_round
    return {
        "round": rnum, "verdict": verdict, "sealed_at_utc": str(doc["sealed_at_utc"]).strip(),
        "commit_sha": str(doc.get("target_commit_sha") or doc.get("commit_sha") or "").strip(),
        "seal_hash": str(doc.get("seal_hash") or "").strip().lower(), "seal_path": str(fp), "_dt": sealed_dt,
    }

def latest_sealed_verify_round(state_dir: Union[str, Path], stage_id: str) -> Optional[Dict[str, Any]]:
    sd, sid = Path(state_dir), validate_safe_id(str(stage_id or "").strip(), "stage_id")
    if not (candidates := _enumerate_seal_candidates(sd, sid)):
        return None
    verified = [_verify_seal_file(sd, sid, fp, rnum) for rnum, fp in candidates]
    fraud_rounds = sorted({r["round"] for r in verified if r["verdict"] == "quarantined_fraud"})
    top = max(verified, key=lambda r: (r["round"], r["_dt"]))
    return {
        "round": top["round"], "verdict": top["verdict"], "sealed_at_utc": top["sealed_at_utc"],
        "commit_sha": top["commit_sha"], "seal_hash": top["seal_hash"], "seal_path": top["seal_path"],
        "any_prior_fraud": bool(fraud_rounds), "prior_fraud_rounds": fraud_rounds,
    }

def _check_approved_code_review(sd: Path, tsha: str) -> Optional[str]:
    if {str(w.get("clause_id", "")) for w in (verify_waivers(sd).get("active") or [])} & {"LAW-14", "LAW-14.1"}:
        return None
    hdir = sd / "handoffs"
    matched = hdir.is_dir() and any(
        not fp.is_symlink() and isinstance(sdoc := read_json(fp, default=None), dict)
        and verify_record_hmac(sdoc, sd, sig_field="receipt_hmac")[0]
        and sdoc.get("verdict") in APPROVED_REVIEW_VERDICTS and sdoc.get("review_subject") == "code"
        and str(sdoc.get("head_sha") or "").strip() == tsha
        for fp in sorted(hdir.glob("review_packet.*.code.sealed.json"))
    )
    return None if matched else f"VERIFY_REQUIRES_APPROVED_CODE_REVIEW (LAW-14.1): no HMAC-sealed approved code review_packet for commit {tsha[:12]}"

def _check_debug_packets(
    sd: Path, sid: str, prev_dt: dt.datetime, prev_sha: str, req_tid: Optional[str],
) -> Tuple[Set[str], Optional[str]]:
    files = sorted((sd / "handoffs").glob("debug_packet.*.sealed.json")) if (sd / "handoffs").is_dir() else []
    if not files:
        return set(), "VERIFY_ROUND_REQUIRES_DEBUG_PACKET (LAW-09.3): Round >=2 requires HMAC-sealed passing debug_packet"
    qualifying, diags = set(), set()
    for fp in files:
        try:
            doc = _load_json_dict(fp, "VERIFY_ROUND_DEBUG_PACKET_HMAC_INVALID")
        except ValueError as exc:
            return set(), str(exc)
        if not verify_record_hmac(doc, sd, sig_field="receipt_hmac")[0]:
            return set(), f"VERIFY_ROUND_DEBUG_PACKET_HMAC_INVALID: invalid HMAC on '{fp}'"
        doc_sid, doc_tid = str(doc.get("stage_id") or "").strip(), str(doc.get("task_id") or "").strip()
        if doc_sid != sid or (req_tid and doc_tid != req_tid) or not doc_tid:
            diags.add("scope")
            continue
        if str(doc.get("status") or "").strip() != "pass" or doc.get("fix_delegated_to_builder") is not False:
            diags.add("not_fixed")
            continue
        dbg_dt, dbg_sha = _parse_utc_opt(doc.get("sealed_at_utc")), str(doc.get("commit_sha") or "").strip()
        if dbg_dt is None or dbg_dt < prev_dt or (prev_sha and (not dbg_sha or dbg_sha == prev_sha)):
            diags.add("stale")
            continue
        qualifying.add(doc_tid)
    if qualifying:
        return qualifying, None
    if "not_fixed" in diags:
        return set(), "VERIFY_ROUND_DEBUG_PACKET_NOT_FIXED (LAW-09.3): debug_packet must have status='pass' and fix_delegated_to_builder=false"
    if "stale" in diags:
        return set(), "VERIFY_ROUND_DEBUG_PACKET_STALE (LAW-09.3): debug_packet must be sealed after prior verify seal on a new commit"
    return set(), f"VERIFY_ROUND_DEBUG_PACKET_SCOPE_MISMATCH (LAW-09.3): no qualifying debug_packet for stage '{sid}'"

def _check_ratchet_receipts(
    sd: Path, sid: str, tsha: str, prev_dt: dt.datetime, prev_sha: str, allowed_tids: Set[str],
) -> Optional[str]:
    passing = [r for r in load_layer5_skill_receipts(sd) if verify_skill_receipt(r, sd)[0] and r.get("asset_ref") == RATCHET_ASSET_REF and r.get("exit_code") == 0]
    if not passing:
        return "VERIFY_ROUND_REQUIRES_RATCHET_PROOF (LAW-09.3): Round >=2 requires verified HMAC ratchet-verify.py receipt"
    diags: Set[str] = set()
    for rec in passing:
        r_sid, r_tid, r_sha = str(rec.get("stage_id") or "").strip(), str(rec.get("task_id") or "").strip(), str(rec.get("commit_sha") or "").strip()
        r_dt = _parse_utc_opt(rec.get("recorded_at_utc"))
        fresh_ok, scope_ok = (r_dt is not None and r_dt >= prev_dt), ((r_sid == sid) and (r_tid in allowed_tids))
        head_ok = bool(r_sha) and (r_sha == tsha) and (not prev_sha or r_sha != prev_sha)
        if fresh_ok and scope_ok and head_ok:
            return None
        diags.add("stale" if (not fresh_ok and (scope_ok or (not r_sid and not r_tid))) else ("scope" if not scope_ok else "head"))
    if "head" in diags:
        return f"VERIFY_ROUND_RATCHET_HEAD_MISMATCH (LAW-09.3): ratchet receipt must bind target commit {tsha[:12]} distinct from prior seal"
    if "scope" in diags:
        return f"VERIFY_ROUND_RATCHET_SCOPE_MISMATCH (LAW-09.3): ratchet receipt must bind stage '{sid}' and qualifying task_id"
    return "VERIFY_ROUND_RATCHET_STALE (LAW-09.3): ratchet receipt must be recorded after prior verify seal"

def record_round_escaped_defects(state_dir: Union[str, Path], stage_id: str, rnum: Optional[int], escaped_defect_ids: Sequence[str]) -> Optional[Path]:
    clean = list(dict.fromkeys(str(x).strip() for x in (escaped_defect_ids or ()) if str(x).strip()))
    if not clean or not rnum or int(rnum) < 1:
        return None
    sd, sid = Path(state_dir), validate_safe_id(str(stage_id or "").strip(), "stage_id")
    rdir = sd / "verify" / sid / "rounds" / f"round-{int(rnum):03d}"
    out_p = rdir / "escaped-defects.json"
    if rdir.is_symlink() or out_p.is_symlink():
        raise ValueError("ESCAPED_DEFECTS_SYMLINK_FORBIDDEN")
    body = {"schema_version": "2.4", "stage_id": sid, "round": int(rnum), "escaped_defect_ids": clean, "recorded_at_utc": utc_now_iso()}
    atomic_write_json(out_p, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}, secret_policy="redact")
    return out_p

def _load_prior_escaped_defects(sd: Path, sid: str, prev_round: int) -> List[str]:
    ep = sd / "verify" / sid / "rounds" / f"round-{max(1, int(prev_round)):03d}" / "escaped-defects.json"
    if ep.is_file() and not ep.is_symlink() and isinstance(doc := read_json(ep, default=None), dict) and verify_record_hmac(doc, sd, sig_field="receipt_hmac")[0]:
        return [str(x).strip() for x in (doc.get("escaped_defect_ids") or []) if str(x).strip()]
    return []

def _check_escaped_defect_ratchets(sd: Path, sid: str, tsha: str, prev_dt: dt.datetime, prev_sha: str, escaped_ids: Sequence[str]) -> Optional[str]:
    if not escaped_ids:
        return None
    rdir = sd / "ratchet"
    receipts: List[Dict[str, Any]] = []
    if rdir.is_dir() and not rdir.is_symlink():
        for fp in sorted(rdir.glob("*.json")):
            if not fp.is_symlink() and isinstance(d := read_json(fp, default=None), dict):
                if "receipt_hmac" in d and not verify_record_hmac(d, sd, sig_field="receipt_hmac")[0]:
                    return f"VERIFY_ROUND_RATCHET_HMAC_INVALID: '{fp.name}'"
                receipts.append(d)
    for rec in load_layer5_skill_receipts(sd):
        if verify_skill_receipt(rec, sd)[0] and rec.get("asset_ref") == RATCHET_ASSET_REF and rec.get("exit_code") == 0:
            receipts.append(rec)
    covered: Set[str] = set()
    for rec in receipts:
        did = str(rec.get("defect_id") or (rec.get("ratchet_proof") or {}).get("defect_id") or "").strip()
        if not did or did not in escaped_ids:
            continue
        pfix = str(rec.get("pre_fix_sha") or rec.get("pre_fix_commit_sha") or (rec.get("ratchet_proof") or {}).get("pre_fix_sha") or "").strip()
        if prev_sha and pfix and not prev_sha.startswith(pfix) and not pfix.startswith(prev_sha):
            return f"VERIFY_ROUND_RATCHET_PREFIX_SHA_MISMATCH (LAW-09.3): defect '{did}' pre_fix_sha '{pfix[:12]}' != prior round commit '{prev_sha[:12]}'"
        covered.add(did)
    if missing := [d for d in escaped_ids if d not in covered]:
        return f"VERIFY_ROUND_ESCAPED_DEFECT_UNCOVERED (LAW-09.3): missing ratchet proof for prior escaped defect(s): {', '.join(missing)}"
    return None

def verify_tier_m_non_ui_fast_path(state_dir: Union[str, Path], stage_id: str, *, target_commit_sha: str = "") -> Dict[str, Any]:
    sd, sid = Path(state_dir), validate_safe_id(str(stage_id or "").strip(), "stage_id")
    v2p = sd / "gates" / "v2-test-summary.json"
    if not v2p.is_file() or v2p.is_symlink():
        return {"passed": False, "error": "TIER_M_MISSING_V2_TEST_SUMMARY: run V2 tests before Tier M fast-path"}
    doc = read_json(v2p, default=None)
    if not isinstance(doc, dict) or not verify_record_hmac(doc, sd, sig_field="receipt_hmac")[0]:
        return {"passed": False, "error": "TIER_M_V2_SUMMARY_HMAC_INVALID"}
    if not doc.get("passed") or int(doc.get("test_count_total") or 0) <= 0:
        return {"passed": False, "error": "TIER_M_V2_ZERO_OR_FAILED_TESTS"}
    if target_commit_sha and str(doc.get("commit_sha") or "").strip() and str(doc.get("commit_sha") or "").strip() != target_commit_sha.strip():
        return {"passed": False, "error": "TIER_M_V2_COMMIT_MISMATCH"}
    return {"passed": True, "stage_id": sid, "test_count_total": int(doc["test_count_total"]), "v2_summary_path": str(v2p)}

def check_verify_prerequisites(
    state_dir: Union[str, Path], stage_id: str, target_commit_sha: str, *,
    task_id: Optional[str] = None, prev_round_info: Optional[Mapping[str, Any]] = None,
) -> Tuple[int, Optional[str]]:
    sd, sid = Path(state_dir), validate_safe_id(str(stage_id or "").strip(), "stage_id")
    tsha, req_tid = str(target_commit_sha or "").strip(), (str(task_id or "").strip() or None)
    try:
        prev = prev_round_info if prev_round_info is not None else latest_sealed_verify_round(sd, sid)
    except ValueError as exc:
        return 1, str(exc)
    if prev is not None and (str(prev.get("verdict") or "").strip() == "quarantined_fraud" or prev.get("any_prior_fraud") is True):
        return 2, "VERIFY_ROUND_FRAUD_LOCKED (LAW-15.2): prior Phase 1 round was quarantined for confirmed_fraud"
    if rev_err := _check_approved_code_review(sd, tsha):
        return 1, rev_err
    if prev is None:
        return 0, None
    if (prev_dt := _parse_utc_opt(prev.get("sealed_at_utc"))) is None:
        return 1, "VERIFY_PRIOR_SEAL_TAMPERED: unparseable sealed_at_utc in prior round seal"
    prev_sha = str(prev.get("commit_sha") or prev.get("target_commit_sha") or "").strip()
    allowed_tids, dbg_err = _check_debug_packets(sd, sid, prev_dt, prev_sha, req_tid)
    if dbg_err:
        return 1, dbg_err
    if rat_err := _check_ratchet_receipts(sd, sid, tsha, prev_dt, prev_sha, allowed_tids):
        return 1, rat_err
    if esc_ids := _load_prior_escaped_defects(sd, sid, int(prev.get("round") or 1)):
        if eerr := _check_escaped_defect_ratchets(sd, sid, tsha, prev_dt, prev_sha, esc_ids):
            return 1, eerr
    return 0, None

def mark_round_finalized(state_dir: Union[str, Path], stage_id: str, rnum: Optional[int], payload: Dict[str, Any]) -> None:
    sd, sid = Path(state_dir), validate_safe_id(str(stage_id or "").strip(), "stage_id")
    if rnum and int(rnum) >= 1 and (rdir := sd / "verify" / sid / "rounds" / f"round-{int(rnum):03d}").is_dir():
        atomic_write_json(rdir / "phase2-finalized.json", {**payload, "round": int(rnum)}, secret_policy="redact")
        if (ip := sd / "verify" / sid / "rounds.json").is_file() and not ip.is_symlink():
            with state_lock(sd, f"verify-rounds-{sid}"):
                if isinstance(idx := read_json(ip, default=None), dict) and isinstance(idx.get("rounds"), list):
                    for row in idx["rounds"]:
                        if isinstance(row, dict) and int(row.get("round", 0)) == int(rnum):
                            row["status"] = "finalized"
                    idx["updated_at_utc"] = utc_now_iso()
                    atomic_write_json(ip, idx, secret_policy="redact")
    else:
        atomic_write_json(sd / "verify" / sid / "phase2-finalized.json", payload, secret_policy="redact")

__all__ = [
    "APPROVED_REVIEW_VERDICTS", "RATCHET_ASSET_REF", "check_verify_prerequisites",
    "latest_sealed_verify_round", "mark_round_finalized", "record_round_escaped_defects",
    "sign_sealed_debug_packet", "verify_tier_m_non_ui_fast_path",
]
