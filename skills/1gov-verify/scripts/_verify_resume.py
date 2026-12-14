from __future__ import annotations
import hmac, json, os, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
_PS = Path(__file__).resolve().parents
for _p in (*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if (_p / "onegov" / "common.py").is_file():
        str(_p) in sys.path or sys.path.insert(0, str(_p))
        break
from onegov.common import atomic_write_json, file_sha256, path_is_within, read_json, state_lock, utc_now_iso, validate_safe_id
from onegov.display_isolation import build_display_isolation, record_verify_progress, resume_unsealed_verify_round
from onegov.receipt_auth import verify_record_hmac
_VISUAL_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
def round_dir_name(round_num: int) -> str:
    return f"round-{max(1, int(round_num)):03d}"
def rounds_index_path(state_dir: Path, stage_id: str) -> Path:
    return Path(state_dir) / "verify" / validate_safe_id(stage_id, "stage_id") / "rounds.json"
def round_paths(state_dir: Path, stage_id: str, round_num: int) -> Dict[str, Path]:
    sid, rn = validate_safe_id(stage_id, "stage_id"), round_dir_name(round_num)
    vb, eb = Path(state_dir) / "verify" / sid / "rounds" / rn, Path(state_dir) / "evidence" / sid / "rounds" / rn
    return {"ctx": vb / "phase1-context.json", "progress": vb / "progress.json", "finalized": vb / "phase2-finalized.json", "seal": eb / "phase1-seal.json"}
def legacy_flat_paths(state_dir: Path, stage_id: str) -> Dict[str, Path]:
    vb, eb = Path(state_dir) / "verify" / validate_safe_id(stage_id, "stage_id"), Path(state_dir) / "evidence" / validate_safe_id(stage_id, "stage_id")
    return {"ctx": vb / "phase1-context.json", "finalized": vb / "phase2-finalized.json", "seal": eb / "phase1-seal.json"}
def _pick_paths(sd: Path, sid: str, row: Dict[str, Any]) -> Tuple[int, Dict[str, Path]]:
    return (1, legacy_flat_paths(sd, sid)) if row.get("legacy_flat") else (int(row.get("round", 1)), round_paths(sd, sid, int(row.get("round", 1))))
def _parse_json_obj(fp: Path) -> Optional[Dict[str, Any]]:
    try:
        return doc if (fp.is_file() and isinstance(doc := json.loads(fp.read_text(encoding="utf-8")), dict)) else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
def _synthesize_legacy_round1(sd: Path, sid: str) -> Optional[Dict[str, Any]]:
    lp = legacy_flat_paths(sd, sid)
    if not lp["ctx"].is_file() and not lp["seal"].is_file():
        return None
    sdoc, cdoc, fdoc = (_parse_json_obj(lp["seal"]) or {}), (_parse_json_obj(lp["ctx"]) or {}), (_parse_json_obj(lp["finalized"]) or {})
    v = str((sdoc.get("payload") or {}).get("verdict") or "")
    st = "finalized" if fdoc.get("passed") is True else ("quarantined_fraud" if v == "quarantined_fraud" else ("sealed" if sdoc.get("seal_hash") else "prepared"))
    return {"round": 1, "legacy_flat": True, "status": st, "verdict": v or None, "commit_sha": str(sdoc.get("target_commit_sha") or cdoc.get("target_commit_sha") or ""), "seal_hash": str(sdoc.get("seal_hash") or ""), "sealed_at_utc": str(sdoc.get("sealed_at_utc") or "") or None}
def load_rounds_index(state_dir: Path, stage_id: str) -> Dict[str, Any]:
    sid, ip = validate_safe_id(stage_id, "stage_id"), rounds_index_path(state_dir, stage_id)
    if ip.is_file() and not ip.is_symlink() and isinstance(doc := read_json(ip, default=None), dict) and isinstance(doc.get("rounds"), list):
        return doc
    leg = _synthesize_legacy_round1(state_dir, sid)
    return {"schema_version": "2.3", "stage_id": sid, "latest_round": 1 if leg else 0, "rounds": [leg] if leg else []}
def _rows(sd: Path, sid: str) -> List[Dict[str, Any]]:
    return [r for r in (load_rounds_index(sd, sid).get("rounds") or []) if isinstance(r, dict)]
def update_round_entry(state_dir: Path, stage_id: str, round_num: int, *, status: str, verdict: Optional[str] = None, commit_sha: str = "", seal_hash: str = "", sealed_at_utc: Optional[str] = None, display_isolation: Optional[Dict[str, Any]] = None, dossier_path: str = "", dossier_json_sha256: str = "", dossier_md_sha256: str = "") -> Dict[str, Any]:
    sid, rnum, ip = validate_safe_id(stage_id, "stage_id"), max(1, int(round_num)), rounds_index_path(state_dir, stage_id)
    with state_lock(Path(state_dir), f"verify-rounds-{sid}"):
        rows = [dict(r) for r in _rows(state_dir, sid)]
        if (cur := next((r for r in rows if int(r.get("round", 0)) == rnum), None)) is None:
            cur = {"round": rnum, "status": status, "verdict": verdict, "commit_sha": commit_sha, "seal_hash": seal_hash, "sealed_at_utc": sealed_at_utc}
            rows.append(cur)
        else:
            cur.update({"status": status, **{k: v for k, v in (("verdict", verdict), ("sealed_at_utc", sealed_at_utc)) if v is not None}, **{k: v for k, v in (("commit_sha", commit_sha), ("seal_hash", seal_hash)) if v}})
        if isinstance(display_isolation, dict):
            cur["display_isolation_mode"] = str(display_isolation.get("mode") or "")
        cur.update({dk: dv for dk, dv in (("dossier_path", dossier_path), ("dossier_json_sha256", dossier_json_sha256), ("dossier_md_sha256", dossier_md_sha256)) if dv})
        rows.sort(key=lambda r: int(r.get("round", 0)))
        out = {"schema_version": "2.4", "stage_id": sid, "latest_round": max((int(r.get("round", 0)) for r in rows), default=rnum), "rounds": rows, "updated_at_utc": utc_now_iso()}
        atomic_write_json(ip, out, secret_policy="redact")
    return out
def _round_is_sealed(sd: Path, sid: str, entry: Dict[str, Any]) -> bool:
    rnum = int(entry.get("round", 0))
    return legacy_flat_paths(sd, sid)["seal"].is_file() if entry.get("legacy_flat") else ((rnum >= 1 and round_paths(sd, sid, rnum)["seal"].is_file()) or str(entry.get("status") or "") in ("sealed", "finalized", "quarantined_fraud"))
def allocate_or_resume_round(state_dir: Path, stage_id: str, *, target_commit_sha: str, acc_sha: str) -> Tuple[int, Dict[str, Path], Optional[Dict[str, Any]]]:
    sid = validate_safe_id(stage_id, "stage_id")
    if not (rows := _rows(state_dir, sid)):
        return 1, round_paths(state_dir, sid, 1), None
    latest = max(rows, key=lambda r: int(r.get("round", 0)))
    rnum = int(latest.get("round", 1))
    if _round_is_sealed(state_dir, sid, latest):
        return rnum + 1, round_paths(state_dir, sid, rnum + 1), None
    return (1, legacy_flat_paths(state_dir, sid), None) if latest.get("legacy_flat") else (rnum, round_paths(state_dir, sid, rnum), resume_unsealed_verify_round(state_dir, sid, target_commit_sha, acc_sha))
def resolve_round_for_seal(state_dir: Path, stage_id: str, requested_round: Optional[int] = None) -> Tuple[int, Dict[str, Path]]:
    sid, rows = validate_safe_id(stage_id, "stage_id"), _rows(state_dir, stage_id)
    if requested_round and int(requested_round) >= 1:
        rnum = int(requested_round)
        return _pick_paths(state_dir, sid, hit) if (hit := next((r for r in rows if int(r.get("round", 0)) == rnum), None)) else (rnum, round_paths(state_dir, sid, rnum))
    if rows:
        return _pick_paths(state_dir, sid, max(rows, key=lambda r: int(r.get("round", 0))))
    lp = legacy_flat_paths(state_dir, sid)
    return (1, lp) if (lp["ctx"].is_file() or lp["seal"].is_file()) else (1, round_paths(state_dir, sid, 1))
def resolve_round_for_verify(state_dir: Path, stage_id: str, requested_round: Optional[int] = None, expected_seal_hash: str = "") -> Tuple[int, Dict[str, Path]]:
    sid, rows = validate_safe_id(stage_id, "stage_id"), _rows(state_dir, stage_id)
    if requested_round and int(requested_round) >= 1:
        rnum, rp = resolve_round_for_seal(state_dir, sid, requested_round)
        return (1, legacy_flat_paths(state_dir, sid)) if (rnum == 1 and not rp["seal"].is_file() and legacy_flat_paths(state_dir, sid)["seal"].is_file()) else (rnum, rp)
    if (exp := (expected_seal_hash or "").strip().lower()) and (hit := next((r for r in reversed(rows) if str(r.get("seal_hash") or "").strip().lower() == exp), None)):
        return _pick_paths(state_dir, sid, hit)
    return resolve_round_for_seal(state_dir, sid, None)
def record_prepared_progress(state_dir: Path, stage_id: str, round_num: int, *, commit_sha: str, acc_sha: str) -> Dict[str, Any]:
    iso = build_display_isolation()
    record_verify_progress(state_dir, stage_id, round_num, status="prepared", commit_sha=commit_sha, acc_sha=acc_sha, display_isolation=iso)
    return iso
def mark_progress_sealed(state_dir: Path, stage_id: str, round_num: int, *, verdict: str = "pass", commit_sha: str = "", acc_sha: str = "") -> Dict[str, Any]:
    return record_verify_progress(state_dir, stage_id, round_num, status=("quarantined_fraud" if verdict == "quarantined_fraud" else "sealed"), commit_sha=(commit_sha or None), acc_sha=(acc_sha or None))
def latest_sealed_round_info(state_dir: Path, stage_id: str) -> Optional[Dict[str, Any]]:
    sid = validate_safe_id(stage_id, "stage_id")
    if not (sealed := [r for r in _rows(state_dir, sid) if _round_is_sealed(state_dir, sid, r)]):
        return None
    top = max(sealed, key=lambda r: int(r.get("round", 0)))
    if not top.get("sealed_at_utc") and (sdoc := _parse_json_obj(_pick_paths(state_dir, sid, top)[1]["seal"])):
        return {**top, "sealed_at_utc": sdoc.get("sealed_at_utc"), "verdict": (sdoc.get("payload") or {}).get("verdict")}
    return top
def _visual_aux_paths(ev_real: Path) -> Set[str]:
    vp = ev_real / "visual-audit.json"
    if not vp.is_file() or vp.is_symlink():
        return set()
    allowed, doc = {"visual-audit.json"}, _parse_json_obj(vp)
    for ent in (doc.get("audits") or []) if (doc and isinstance(doc.get("audits"), list)) else ():
        for k in ("image_path", "reference_image_path"):
            if isinstance(raw := (ent.get(k) if isinstance(ent, dict) else None), str) and raw.strip() and not Path(raw).is_absolute() and ".." not in Path(raw).parts and (cand := ev_real / raw.strip()).is_file() and not cand.is_symlink() and cand.suffix.lower() in _VISUAL_EXTS and (res := path_is_within(Path(os.path.realpath(str(cand))), ev_real, strict_allow=True))[0] and res[1]:
                allowed.add(res[1])
    return allowed
def _verify_manifest_file(mpath: Path, ev_real: Path, state_dir: Path, sid: str, all_files: Dict[str, Path]) -> Optional[str]:
    mdoc = _parse_json_obj(mpath)
    if mdoc is None or not verify_record_hmac(mdoc, state_dir, sig_field="receipt_hmac")[0] or str(mdoc.get("stage_id") or "").strip() != sid or not isinstance(mdoc.get("artifacts"), dict):
        return "CAPTURE_MANIFEST_HMAC_INVALID: invalid HMAC, stage_id, or schema in capture-manifest.json"
    arts: Dict[str, Any] = mdoc["artifacts"]
    for rel_k, info in arts.items():
        if not isinstance(rel_k, str) or not rel_k.strip() or rel_k.startswith("/") or ".." in Path(rel_k).parts or not path_is_within(Path(os.path.realpath(str(ev_real / rel_k))), ev_real, strict_allow=True)[0]:
            return f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: manifest path escapes evidence_dir '{rel_k}'"
        ap, exp_sha = ev_real / rel_k, (str(info.get("sha256") or "").strip().lower() if isinstance(info, dict) else "")
        if not ap.is_file() or not exp_sha or not hmac.compare_digest(file_sha256(ap), exp_sha):
            return f"CAPTURE_MANIFEST_HASH_MISMATCH: '{rel_k}' missing or SHA-256 mismatch"
    vp_doc = _parse_json_obj(ev_real / "visual-audit.json")
    aux = {"capture-manifest.json", "phase1-seal.json", "visual-audit.json"} | (set() if (isinstance(vp_doc, dict) and vp_doc.get("schema_version") == "2.4") else _visual_aux_paths(ev_real))
    return next((f"UNINDEXED_STAGING_ARTIFACT: '{rel}' is not indexed in capture-manifest.json" for rel in sorted(all_files) if rel not in arts and rel not in aux), None)
def validate_staging_evidence_manifest(ev_dir: Path, state_dir: Path, stage_id: str, round_num: int, seal_p: Path) -> Optional[str]:
    sid = validate_safe_id(stage_id, "stage_id")
    if ev_dir.is_symlink():
        return f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: symlink evidence_dir '{ev_dir}'"
    ev_real, seal_real, all_files = Path(os.path.realpath(str(ev_dir))), Path(os.path.realpath(str(seal_p))), {}
    for dp_s, dnames, fnames in os.walk(ev_real, followlinks=False):
        for is_dir, name in [(True, n) for n in sorted(dnames)] + [(False, n) for n in sorted(fnames)]:
            fp, rel = Path(dp_s) / name, (Path(dp_s) / name).relative_to(ev_real).as_posix()
            if fp.is_symlink() or not path_is_within(fp_real := Path(os.path.realpath(str(fp))), ev_real, strict_allow=True)[0]:
                return f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN{' (CAPTURE_MANIFEST_SYMLINK_FORBIDDEN)' if rel == 'capture-manifest.json' else ''}: symlink or escape '{rel}'"
            if not is_dir and fp_real != seal_real:
                all_files[rel] = fp_real
    prog_p, prog = round_paths(state_dir, sid, round_num)["progress"], None
    if any(p.is_symlink() for p in (Path(state_dir) / "verify", Path(state_dir) / "verify" / sid, prog_p.parent.parent, prog_p.parent, prog_p)):
        return "STAGING_EVIDENCE_PROGRESS_TAMPER: progress.json path cannot be a symlink"
    if prog_p.is_file() and ((prog := _parse_json_obj(prog_p)) is None or ((prog.get("hmac_signed") is True or "receipt_hmac" in prog or prog.get("capture_manifest_required") is True or prog.get("schema_version") in ("2.3", "2.4")) and not verify_record_hmac(prog, state_dir, sig_field="receipt_hmac")[0])):
        return "STAGING_EVIDENCE_PROGRESS_TAMPER: progress.json malformed or HMAC invalid"
    if isinstance(prog, dict) and prog.get("capture_manifest_required") is True and not (ev_real / "capture-manifest.json").is_file():
        return "CAPTURE_MANIFEST_DELETED_TAMPER: capture-manifest.json required by round progress but missing from evidence_dir"
    if (mpath := ev_real / "capture-manifest.json").is_file() and (merr := _verify_manifest_file(mpath, ev_real, state_dir, sid, all_files)):
        return merr
    for aid, raw_info in sorted(((prog.get("evidence") or {}) if isinstance(prog, dict) and isinstance(prog.get("evidence"), dict) else {}).items()):
        entries = raw_info if isinstance(raw_info, list) else ([raw_info] if isinstance(raw_info, dict) else None)
        if entries is None or any(not isinstance(it, dict) for it in entries):
            return f"STAGING_EVIDENCE_PROGRESS_TAMPER: invalid progress entry for '{aid}'"
        for info in entries:
            if (fp_raw := str(info.get("file") or "").strip()) and (fp := Path(fp_raw)).is_symlink():
                return f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: symlink '{fp_raw}'"
            if fp_raw and path_is_within(Path(os.path.realpath(str(fp.parent))) / fp.name, ev_real, strict_allow=True)[0] and (not fp.is_file() or not (exp := str(info.get("sha256") or "").strip().lower()) or not hmac.compare_digest(file_sha256(fp), exp)):
                return f"STAGING_EVIDENCE_PROGRESS_TAMPER: recorded evidence '{aid}' missing or modified"
    return None
