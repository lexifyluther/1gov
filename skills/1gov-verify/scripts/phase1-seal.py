#!/usr/bin/env python3
from __future__ import annotations

import argparse, hmac, json, os, re, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PS = Path(__file__).resolve().parents
for _p in (*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import _verify_resume
import _visual_audit
from onegov.common import atomic_write_json, canonical_sha256, file_sha256, hmac_sha256_hex, load_signing_key, read_json, read_text_with_bom, redact_obj, redact_secrets, utc_now_iso, validate_state_dir, write_exclusive_json
from onegov.receipt_auth import compute_repo_snapshot_sha, sign_record, verify_record_hmac
from onegov.session_attest import evaluate_maker_checker_assurance
from onegov.verify_dossier import build_locked_design_refs, compile_acceptance_dossier, validate_per_acc_evidence_coverage, verify_acceptance_dossier

STAGE_ID_RE, ACC_ID_RE, SHA256_HEX_RE, COMMIT_SHA_RE = re.compile(r"\A[A-Za-z0-9._-]{2,32}\Z"), re.compile(r"\AACC-[A-Za-z0-9._-]+\Z"), re.compile(r"\A[0-9a-f]{64}\Z"), re.compile(r"\A[0-9a-fA-F]{7,64}\Z")
EXT_TO_KIND = {
    ".png": "screenshot_and_log", ".jpg": "screenshot_and_log", ".jpeg": "screenshot_and_log", ".webp": "screenshot_and_log",
    ".log": "screenshot_and_log", ".har": "api_trace", ".http": "api_trace", ".trace": "api_trace",
    ".out": "cli_output", ".err": "cli_output", ".txt": "cli_output", ".csv": "eval_metrics", ".metrics": "eval_metrics",
    ".tfplan": "infra_plan", ".plan": "infra_plan", ".mp4": "media_clip", ".webm": "media_clip", ".wav": "media_clip", ".mp3": "media_clip",
}

def _load_seal_key() -> Optional[bytes]:
    return load_signing_key(("ONEGOV_SEAL_SIGNING_KEY", "ONEGOV_WAIVER_SIGNING_KEY"))

def _validate_stage(sid: str) -> str:
    if not STAGE_ID_RE.match(sid) or ".." in sid:
        raise ValueError(f"INVALID_STAGE_ID: '{sid}'")
    return sid

def _scan_file_secrets(path: Path) -> List[str]:
    text = read_text_with_bom(path)
    return [] if text is None else sorted({h["kind"] for h in redact_secrets(text)[1]})

def _infer_kind(rel: Path) -> str:
    ln = rel.name.lower()
    for kws, kind in ((("eval", "metric"), "eval_metrics"), (("api", "http", "trace"), "api_trace"), (("plan", "dryrun", "policy"), "infra_plan"), (("console", "network", "screen", "visual"), "screenshot_and_log")):
        if any(k in ln for k in kws):
            return kind
    return EXT_TO_KIND.get(rel.suffix.lower(), "cli_output")

def _verify_repo_snapshot(ctx_doc: Dict[str, Any], args: argparse.Namespace) -> Optional[str]:
    exp = str(ctx_doc.get("repo_snapshot_sha") or "").strip().lower()
    if not exp:
        return None
    act = (getattr(args, "repo_snapshot_sha", "") or "").strip().lower()
    if not act and (raw_r := (getattr(args, "repo", "") or "").strip()):
        act = compute_repo_snapshot_sha(Path(raw_r).resolve())
    if not act:
        return "MISSING_REPO_SNAPSHOT_SHA: phase1-context requires --repo-snapshot-sha or --repo (LAW-02.4)"
    if not hmac.compare_digest(exp, act):
        return f"READ_ONLY_ROLE_MUTATION_DETECTED: repo changed during read-only verification ({exp[:12]} != {act[:12]})"
    return None

def _load_verified_context(ctx_p: Path, state_dir: Optional[Path] = None) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    if ctx_p.is_symlink():
        return None, None, "PHASE1_CONTEXT_TAMPERED: phase1-context.json cannot be a symlink"
    if not ctx_p.is_file():
        return None, None, f"PHASE1_NOT_PREPARED: missing {ctx_p}"
    try:
        ctx_doc = json.loads(ctx_p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, None, f"CORRUPT_PHASE1_CONTEXT: {exc}"
    if not isinstance(ctx_doc, dict):
        return None, None, "CORRUPT_PHASE1_CONTEXT: expected JSON object"
    st_ctx_h = str(ctx_doc.get("context_hash") or "")
    body = {k: v for k, v in ctx_doc.items() if k != "context_hash"}
    if not st_ctx_h or not hmac.compare_digest(st_ctx_h, canonical_sha256(body)):
        return None, None, "PHASE1_CONTEXT_TAMPERED: phase1-context.json hash mismatch"
    if state_dir is not None and (body.get("hmac_signed") is True or "receipt_hmac" in body or body.get("schema_version") in ("2.3", "2.4")):
        rok, rerr = verify_record_hmac(body, state_dir, sig_field="receipt_hmac")
        if not rok:
            return None, None, f"PHASE1_CONTEXT_HMAC_INVALID: {rerr}"
    return ctx_doc, st_ctx_h, None

def cmd_prepare(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sid, b, v = _validate_stage(args.stage_id), (args.builder_session or "").strip(), (args.verifier_session or "").strip()
    if not b or not v:
        return 1, {"error": "INVALID_SESSION_ID: --builder-session and --verifier-session are required"}
    if b == v:
        return 1, {"error": "MAKER_CHECKER_VIOLATION: builder_session and verifier_session must be distinct (LAW-14.1)", "builder_session": b, "verifier_session": v}
    tsha = (getattr(args, "target_commit_sha", "") or "").strip()
    if any(redact_secrets(val)[1] for val in (sid, b, v, args.target_ref.strip(), tsha)):
        return 1, {"error": "SECRET_LEAK_IN_METADATA: secrets detected in stage_id, session, ref, or commit sha"}
    if tsha and not COMMIT_SHA_RE.match(tsha):
        return 1, {"error": f"INVALID_TARGET_COMMIT_SHA: '{tsha}' must be 7-64 hex characters"}
    state_dir = Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"error": serr}
    mc = evaluate_maker_checker_assurance(state_dir, b, v, phase="prepare", min_tier_override=((getattr(args, "min_maker_checker_tier", "") or "").strip().upper() or None))
    if not mc["passed"]:
        return 1, {"error": mc["error"], "stage_id": sid, "maker_checker_assurance": mc}
    acc_p = Path(args.acc_file).resolve()
    if not acc_p.is_file():
        return 1, {"error": f"ACC_FILE_NOT_FOUND: {acc_p}"}
    if hits := _scan_file_secrets(acc_p):
        return 1, {"error": "SECRET_LEAK_IN_ACC_FILE", "kinds": hits, "acc_file": str(acc_p)}
    acc_text = read_text_with_bom(acc_p) or ""
    locked_acc = _visual_audit.extract_locked_acc_ids(acc_text)
    if not locked_acc:
        return 1, {"error": "NO_ACC_IDS_FOUND: acc-file must contain at least one locked ACC-* identifier"}
    visual_acc, visual_ref_acc, acc_sha = _visual_audit.extract_visual_acc_ids(acc_text), _visual_audit.extract_visual_reference_acc_ids(acc_text), file_sha256(acc_p)
    repo_p = Path(args.repo).resolve() if (getattr(args, "repo", "") or "").strip() else None
    locked_refs = build_locked_design_refs(repo_p, _visual_audit._parse_acc_blocks(acc_text))
    rnum, paths, resume_info = _verify_resume.allocate_or_resume_round(state_dir, sid, target_commit_sha=tsha, acc_sha=acc_sha)
    iso = _verify_resume.record_prepared_progress(state_dir, sid, rnum, commit_sha=tsha, acc_sha=acc_sha)
    staging_dir = state_dir / "staging_evidence" / sid / f"round-{rnum:03d}"
    body: Dict[str, Any] = {
        "schema_version": "2.4", "phase": "phase1_blind", "stage_id": sid, "round": rnum,
        "prepared_at_utc": utc_now_iso(), "maker_checker_verified": True, "builder_session": b, "verifier_session": v,
        "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"], "maker_checker_assurance": mc,
        "target_ref": args.target_ref.strip(), "acc_source_sha256": acc_sha, "locked_acc_content_sha256": canonical_sha256(acc_text),
        "locked_acc_ids": locked_acc, "visual_acc_ids": visual_acc, "visual_reference_acc_ids": visual_ref_acc,
        "locked_design_refs": locked_refs, "locked_acc_content": acc_text, "blind_isolation_verified": True,
        "display_isolation": iso, "withheld_artifacts": ["builder_logs", "build_handoff", "review_handoff", "builder_narrative"],
    }
    if tsha:
        body["target_commit_sha"] = tsha
    if rsnap := (getattr(args, "repo_snapshot_sha", "") or "").strip().lower():
        if not SHA256_HEX_RE.match(rsnap):
            return 1, {"error": f"INVALID_REPO_SNAPSHOT_SHA: '{rsnap}' must be 64 hex chars"}
        body["repo_snapshot_sha"] = rsnap
    signed_ctx = {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}
    ctx_h = canonical_sha256(signed_ctx)
    atomic_write_json(paths["ctx"], {**signed_ctx, "context_hash": ctx_h}, secret_policy="reject")
    _verify_resume.update_round_entry(state_dir, sid, rnum, status="prepared", commit_sha=tsha, display_isolation=iso)
    res: Dict[str, Any] = {
        "stage_id": sid, "round": rnum, "resumed": bool(resume_info), "blind_isolation_verified": True, "maker_checker_verified": True,
        "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"], "maker_checker_assurance": mc,
        "locked_acc_ids": locked_acc, "visual_acc_ids": visual_acc, "visual_reference_acc_ids": visual_ref_acc, "locked_design_refs": locked_refs,
        "display_isolation": iso, "staging_dir": str(staging_dir), "context_path": str(paths["ctx"]), "context_hash": ctx_h,
        **({"target_commit_sha": tsha} if tsha else {}),
        **({"valid_evidence": resume_info.get("valid_evidence", {}), "re_capture_required_acc_ids": resume_info.get("re_capture_required_acc_ids", [])} if resume_info else {}),
    }
    return 0, res

def _collect_seal_evidence(ev_dir: Path, seal_p: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    ev_files, leaks = [], []
    cands = sorted(p for p in ev_dir.rglob("*") if p.is_file() and not p.is_symlink() and p.resolve() != seal_p and p.relative_to(ev_dir).as_posix() != "capture-manifest.json")
    for fp in cands:
        rel = fp.relative_to(ev_dir)
        hits = list(dict.fromkeys(_scan_file_secrets(fp) + [h["kind"] for h in redact_secrets(rel.as_posix())[1]]))
        if hits:
            leaks.append({"file": redact_secrets(rel.as_posix())[0], "secret_kinds": hits})
            continue
        ev_files.append({"rel_path": rel.as_posix(), "size_bytes": fp.stat().st_size, "sha256": file_sha256(fp), "kind": _infer_kind(rel), "secret_scanned": True})
    return ev_files, leaks

def _write_phase1_seal(
    *, state_dir: Path, sid: str, rnum: int, seal_p: Path, ev_dir: Path, st_ctx_h: str, ctx_doc: Dict[str, Any],
    verdict: str, tested: List[str], ev_files: List[Dict[str, Any]], ev_refs: List[Dict[str, Any]],
    by_acc: Dict[str, List[Dict[str, Any]]], cap_attempts: List[Dict[str, Any]],
    vis_res: Optional[Dict[str, Any]], mc: Dict[str, Any], tsha: str, verifier_session: str = "",
) -> Tuple[int, Dict[str, Any]]:
    sealed_ts = utc_now_iso()
    body: Dict[str, Any] = {
        "schema_version": "2.4", "handoff_type": "verify_phase1_seal", "stage_id": sid, "round": rnum,
        "sealed_at_utc": sealed_ts, "phase1_context_hash": st_ctx_h, "evidence_dir": str(ev_dir),
        "evidence_files": ev_files, "evidence_refs": ev_refs,
        "payload": {"verdict": verdict, "tested_acc_ids": tested, "blind_isolation_verified": True},
    }
    if mc.get("passed"):
        body.update({"maker_checker_verified": True, "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"], "maker_checker_assurance": mc})
    if isinstance(ctx_doc.get("display_isolation"), dict):
        body["display_isolation"] = ctx_doc["display_isolation"]
    if vis_res is not None:
        body["payload"]["visual_audit"] = {"visual_acc_ids": vis_res["visual_acc_ids"], "visual_reference_acc_ids": vis_res.get("visual_reference_acc_ids", []), "audits_verified": vis_res["audits_verified"], "validated_images": len(vis_res["validated_images"]), "reference_parity_checked": int(vis_res.get("reference_parity_checked", 0))}
    if verifier_session:
        body["verifier_session"] = verifier_session
    if tsha:
        body["target_commit_sha"] = tsha
    r_hmac = sign_record(body, state_dir)
    signed_body = {**body, "hmac_signed": True, "receipt_hmac": r_hmac}
    s_hash, key = canonical_sha256(signed_body), _load_seal_key()
    s_hmac = hmac_sha256_hex(signed_body, key) if key else None
    if not write_exclusive_json(seal_p, {**signed_body, "seal_hash": s_hash, **({"seal_hmac": s_hmac} if s_hmac else {})}, secret_policy="reject"):
        return 1, {"error": f"SEAL_ALREADY_EXISTS: Phase 1 seal is immutable at {seal_p}", "round": rnum}
    dos = compile_acceptance_dossier(state_dir, sid, rnum, seal_doc=body, seal_hash=s_hash, by_acc=by_acc, capture_attempts_total=len(cap_attempts), capture_attempts_ingested=sum(1 for a in cap_attempts if a.get("ingested")), visual_audit=(vis_res.get("audit_doc") if vis_res else None))
    st_lbl = "quarantined_fraud" if verdict == "quarantined_fraud" else "sealed"
    _verify_resume.update_round_entry(state_dir, sid, rnum, status=st_lbl, verdict=verdict, commit_sha=tsha, seal_hash=s_hash, sealed_at_utc=sealed_ts, dossier_path=dos["dossier_path"], dossier_json_sha256=dos["dossier_json_sha256"], dossier_md_sha256=dos["dossier_md_sha256"])
    _verify_resume.mark_progress_sealed(state_dir, sid, rnum, verdict=verdict, commit_sha=tsha, acc_sha=str(ctx_doc.get("acc_source_sha256") or ""))
    out: Dict[str, Any] = {
        "stage_id": sid, "round": rnum, "verdict": verdict, "tested_acc_ids": tested, "evidence_count": len(ev_files),
        "seal_hash": s_hash, "hmac_signed": True, "receipt_hmac": r_hmac, "seal_path": str(seal_p),
        "dossier_path": dos["dossier_path"], "dossier_json_sha256": dos["dossier_json_sha256"], "dossier_md_sha256": dos["dossier_md_sha256"],
        **({"seal_hmac": s_hmac} if s_hmac else {}), **({"visual_audit": body["payload"]["visual_audit"]} if vis_res is not None else {}),
        **({"verifier_session": verifier_session} if verifier_session else {}),
        **({"maker_checker_verified": True, "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"], "maker_checker_assurance": mc} if mc.get("passed") else {}),
    }
    return (2 if verdict == "quarantined_fraud" else 0), out

def cmd_seal(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sid, tested = _validate_stage(args.stage_id), list(dict.fromkeys(x.strip() for x in (args.tested_acc or "").split(",") if x.strip()))
    if not tested or any(not ACC_ID_RE.match(a) for a in tested):
        raise ValueError("INVALID_OR_EMPTY_TESTED_ACC: require comma-separated ACC-* IDs")
    state_dir, raw_ev_dir = Path(args.state_dir).resolve(), Path(args.evidence_dir)
    if serr := validate_state_dir(state_dir):
        return 1, {"error": serr}
    ev_dir = raw_ev_dir.resolve()
    if any(redact_secrets(val)[1] for val in (sid, str(ev_dir))):
        return 1, {"error": "SECRET_LEAK_IN_METADATA: secrets detected in stage_id or evidence_dir path (LAW-03.1)"}
    rnum, paths = _verify_resume.resolve_round_for_seal(state_dir, sid, getattr(args, "round", 0) or None)
    seal_p = paths["seal"].resolve()
    if seal_p.exists():
        return 1, {"error": f"SEAL_ALREADY_EXISTS: Phase 1 seal is immutable at {seal_p}", "round": rnum}
    ctx_doc, st_ctx_h, cerr = _load_verified_context(paths["ctx"], state_dir)
    if cerr or ctx_doc is None or st_ctx_h is None:
        return 1, {"error": cerr or "PHASE1_NOT_PREPARED"}
    if serr := _verify_repo_snapshot(ctx_doc, args):
        return 1, {"error": serr, "stage_id": sid}
    checker_s = (getattr(args, "verifier_session", "") or "").strip() or str(ctx_doc.get("verifier_session") or "").strip()
    mc = evaluate_maker_checker_assurance(state_dir, str(ctx_doc.get("builder_session") or "").strip(), checker_s, phase="seal", min_tier_override=((getattr(args, "min_maker_checker_tier", "") or "").strip().upper() or None), prepared_assurance_tier=(str(ctx_doc.get("assurance_tier") or "").strip() or None))
    if args.verdict != "quarantined_fraud" and not mc["passed"]:
        return 1, {"error": mc["error"], "stage_id": sid, "maker_checker_assurance": mc}
    locked_acc = ctx_doc.get("locked_acc_ids")
    if not isinstance(locked_acc, list) or not locked_acc:
        return 1, {"error": "INVALID_PHASE1_CONTEXT: locked_acc_ids missing or empty"}
    if missing_acc := sorted(set(locked_acc) - set(tested)):
        return 1, {"error": "MISSING_LOCKED_ACC: --tested-acc must cover every locked ACC-* ID", "missing_acc_ids": missing_acc, "locked_acc_ids": sorted(set(locked_acc))}
    if raw_ev_dir.is_symlink():
        return 1, {"error": f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: symlink evidence_dir '{raw_ev_dir}'", "stage_id": sid, "round": rnum}
    if not ev_dir.is_dir():
        return 1, {"error": f"EVIDENCE_DIR_NOT_FOUND: {ev_dir}"}
    if merr := _verify_resume.validate_staging_evidence_manifest(raw_ev_dir, state_dir, sid, rnum, seal_p):
        return 1, {"error": merr, "stage_id": sid, "round": rnum}
    ev_files, leaks = _collect_seal_evidence(ev_dir, seal_p)
    if leaks:
        return 1, {"error": "SECRET_LEAK_BLOCKED: secrets detected in evidence directory (LAW-03.1)", "stage_id": sid, "leaks": leaks}
    if not ev_files:
        return 1, {"error": f"EMPTY_EVIDENCE_DIR: no evidence files found in {ev_dir}"}
    vis_acc, vis_ref_acc = (ctx_doc.get("visual_acc_ids") or []), (ctx_doc.get("visual_reference_acc_ids") or [])
    vis_res = _visual_audit.validate_visual_evidence(ev_dir, vis_acc, args.verdict, visual_reference_acc_ids=vis_ref_acc, locked_design_refs=ctx_doc.get("locked_design_refs")) if (args.verdict != "quarantined_fraud" and (vis_acc or vis_ref_acc)) else None
    if vis_res is not None and not vis_res["passed"]:
        return 1, {"stage_id": sid, **vis_res}
    mdoc = read_json(ev_dir / "capture-manifest.json", default=None) if (ev_dir / "capture-manifest.json").is_file() else None
    cap_doc = read_json(paths["ctx"].parent / "capture-attempts.json", default=None) if (paths["ctx"].parent / "capture-attempts.json").is_file() else None
    cap_attempts = cap_doc.get("attempts", []) if isinstance(cap_doc, dict) and isinstance(cap_doc.get("attempts"), list) else []
    cov = validate_per_acc_evidence_coverage(locked_acc, ev_dir, ev_files, manifest=(mdoc if isinstance(mdoc, dict) else None), visual_audit=(vis_res.get("audit_doc") if vis_res else None), acc_blocks=_visual_audit._parse_acc_blocks(str(ctx_doc.get("locked_acc_content") or "")), verdict=args.verdict, capture_attempts=cap_attempts)
    if args.verdict != "quarantined_fraud" and not cov["passed"]:
        return 1, {"error": cov["errors"][0], "coverage_errors": cov["errors"], "stage_id": sid, "round": rnum}
    tsha = str(ctx_doc.get("target_commit_sha") or "").strip()
    if tsha and not COMMIT_SHA_RE.match(tsha):
        return 1, {"error": f"INVALID_TARGET_COMMIT_SHA: '{tsha}' must be 7-64 hex characters"}
    return _write_phase1_seal(state_dir=state_dir, sid=sid, rnum=rnum, seal_p=seal_p, ev_dir=ev_dir, st_ctx_h=st_ctx_h, ctx_doc=ctx_doc, verdict=args.verdict, tested=tested, ev_files=ev_files, ev_refs=cov["evidence_refs"], by_acc=cov["by_acc"], cap_attempts=cap_attempts, vis_res=vis_res, mc=mc, tsha=tsha, verifier_session=checker_s)

def cmd_verify_seal(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sid, state_dir = _validate_stage(args.stage_id), Path(args.state_dir).resolve()
    rnum, paths = _verify_resume.resolve_round_for_verify(state_dir, sid, getattr(args, "round", 0) or None, args.expected_seal_hash or "")
    seal_p = paths["seal"].resolve()
    if not seal_p.is_file():
        return 1, {"verified": False, "error": f"SEAL_NOT_FOUND: {seal_p}"}
    try:
        doc = json.loads(seal_p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return 1, {"verified": False, "error": f"CORRUPT_SEAL_JSON: {exc}"}
    if not isinstance(doc, dict):
        return 1, {"verified": False, "error": "CORRUPT_SEAL_JSON: expected JSON object"}
    st_hash = str(doc.get("seal_hash") or "").strip().lower()
    body = {k: v for k, v in doc.items() if k not in ("seal_hash", "seal_hmac")}
    recomp = canonical_sha256(body)
    if not st_hash or not hmac.compare_digest(st_hash, recomp):
        return 1, {"verified": False, "error": "SEAL_HASH_MISMATCH", "expected_seal_hash": st_hash, "actual_seal_hash": recomp}
    if args.expected_seal_hash:
        exp = args.expected_seal_hash.strip().lower()
        if not SHA256_HEX_RE.match(exp) or not hmac.compare_digest(st_hash, exp):
            return 1, {"verified": False, "error": "EXPECTED_SEAL_HASH_MISMATCH", "expected_seal_hash": exp, "actual_seal_hash": st_hash}
    key, st_hmac = _load_seal_key(), str(doc.get("seal_hmac") or "").strip().lower()
    if key and not st_hmac:
        return 1, {"verified": False, "error": "SEAL_HMAC_MISSING"}
    if st_hmac and not key:
        return 1, {"verified": False, "error": "SEAL_SIGNING_KEY_MISSING"}
    if key and st_hmac and not hmac.compare_digest(st_hmac, hmac_sha256_hex(body, key)):
        return 1, {"verified": False, "error": "SEAL_HMAC_MISMATCH"}
    rok, rerr = verify_record_hmac(body, state_dir, sig_field="receipt_hmac")
    if not rok:
        return 1, {"verified": False, "error": f"SEAL_HMAC_MISSING_OR_INVALID: {rerr}"}
    ctx_doc, st_ctx_h, cerr = _load_verified_context(paths["ctx"], state_dir)
    if cerr or ctx_doc is None or st_ctx_h is None:
        return 1, {"verified": False, "error": cerr or f"PHASE1_CONTEXT_MISSING: {paths['ctx']}"}
    if not hmac.compare_digest(doc.get("phase1_context_hash", ""), st_ctx_h):
        return 1, {"verified": False, "error": "PHASE1_CONTEXT_HASH_MISMATCH"}
    ev_dir = Path(doc.get("evidence_dir", "")).resolve()
    if not ev_dir.is_dir():
        return 1, {"verified": False, "error": f"EVIDENCE_DIR_MISSING: {ev_dir}"}
    if any(p.is_symlink() for p in ev_dir.rglob("*")):
        return 1, {"verified": False, "error": "EVIDENCE_TAMPER_DETECTED: symlink found in evidence_dir (EVIDENCE_OUTSIDE_DIR_FORBIDDEN)"}
    rec = {x["rel_path"]: x for x in doc.get("evidence_files", [])}
    act = {
        p.relative_to(ev_dir).as_posix(): p for p in sorted(ev_dir.rglob("*"))
        if p.is_file() and not p.is_symlink() and p.resolve() != seal_p
        and (p.relative_to(ev_dir).as_posix() != "capture-manifest.json" or "capture-manifest.json" in rec)
    }
    miss, unexp = sorted(set(rec) - set(act)), sorted(set(act) - set(rec))
    tamp = sorted(r for r, it in rec.items() if r in act and (act[r].stat().st_size != it["size_bytes"] or not hmac.compare_digest(file_sha256(act[r]), it["sha256"])))
    if miss or unexp or tamp:
        return 1, {"verified": False, "error": "EVIDENCE_TAMPER_DETECTED", "missing_files": miss, "unexpected_files": unexp, "tampered_files": tamp}
    res: Dict[str, Any] = {
        "verified": True, "stage_id": sid, "round": rnum, "verdict": doc["payload"]["verdict"],
        "seal_hash": st_hash, "seal_path": str(seal_p), "hmac_verified": True, "evidence_files_verified": len(rec),
        **({"target_commit_sha": doc["target_commit_sha"]} if doc.get("target_commit_sha") else {}),
    }
    if doc.get("schema_version") == "2.4" or (paths["ctx"].parent / "acceptance-dossier.json").is_file():
        dres = verify_acceptance_dossier(state_dir, sid, rnum, expected_seal_hash=st_hash)
        if not dres["passed"]:
            return 1, {"verified": False, "error": dres["error"]}
        res.update({"dossier_path": dres["dossier_path"], "dossier_json_sha256": dres["dossier_json_sha256"], "dossier_md_sha256": dres["dossier_md_sha256"]})
    return 0, res

def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV Phase 1 Blind Verification & SHA-256 Sealer", allow_abbrev=False)
    sub = ap.add_subparsers(dest="command", required=True)
    jf = ("--json", {"action": "store_true", "dest": "as_json"})
    prep_req = tuple((f, {"required": True}) for f in ("--state-dir", "--stage-id", "--acc-file", "--target-ref", "--builder-session", "--verifier-session"))
    specs = {
        "prepare": (*prep_req, ("--target-commit-sha", {"default": ""}), ("--repo-snapshot-sha", {"default": ""}), ("--repo", {"default": ""}), ("--min-maker-checker-tier", {"default": ""}), jf),
        "seal": (
            ("--state-dir", {"required": True}), ("--stage-id", {"required": True}),
            ("--verdict", {"required": True, "choices": ("pass", "fail", "quarantined_fraud")}),
            ("--evidence-dir", {"required": True}), ("--tested-acc", {"required": True}),
            ("--round", {"type": int, "default": 0}), ("--repo-snapshot-sha", {"default": ""}), ("--repo", {"default": ""}),
            ("--min-maker-checker-tier", {"default": ""}), ("--verifier-session", {"default": ""}), jf,
        ),
        "verify-seal": (
            ("--state-dir", {"required": True}), ("--stage-id", {"required": True}),
            ("--round", {"type": int, "default": 0}), ("--expected-seal-hash", {"default": ""}), jf,
        ),
    }
    for name, fls in specs.items():
        sp = sub.add_parser(name, allow_abbrev=False)
        for fl, kw in fls:
            sp.add_argument(fl, **kw)
    args = ap.parse_args()
    try:
        code, payload = {"prepare": cmd_prepare, "seal": cmd_seal, "verify-seal": cmd_verify_seal}[args.command](args)
    except ValueError as exc:
        code, payload = 1, {"error": str(exc)}
    payload = redact_obj(payload)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(redact_secrets(f"[1gov-verify:{args.command}] stage={args.stage_id} {'PASS' if code == 0 else 'FAIL'}")[0])
    return code


if __name__ == "__main__":
    sys.exit(main())
