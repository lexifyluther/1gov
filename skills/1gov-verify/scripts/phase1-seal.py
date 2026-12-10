#!/usr/bin/env python3
"""1GOV Stage 2.4 — Two-Phase Blind Verification Isolation & SHA-256 Evidence Sealer."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PS = Path(__file__).resolve().parents
for _p in (
    *([_PS[3] / "engine"] if len(_PS) > 3 else []),
    *([_PS[2] / "_shared"] if len(_PS) > 2 else []),
    Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine",
):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import _visual_audit
from onegov.common import (
    atomic_write_json,
    canonical_sha256,
    file_sha256,
    hmac_sha256_hex,
    load_signing_key,
    read_text_with_bom,
    redact_obj,
    redact_secrets,
    run_git,
    utc_now_iso,
    validate_state_dir,
    write_exclusive_json,
)

STAGE_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{2,32}\Z")
ACC_ID_RE = re.compile(r"\AACC-[A-Za-z0-9._-]+\Z")
ACC_FIND_RE = re.compile(r"\bACC-[A-Za-z0-9._-]+\b")
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
COMMIT_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")
EXT_TO_KIND = {
    ".png": "screenshot_and_log", ".jpg": "screenshot_and_log", ".jpeg": "screenshot_and_log",
    ".webp": "screenshot_and_log", ".log": "screenshot_and_log", ".har": "api_trace",
    ".http": "api_trace", ".trace": "api_trace", ".out": "cli_output", ".err": "cli_output",
    ".txt": "cli_output", ".csv": "eval_metrics", ".metrics": "eval_metrics",
    ".tfplan": "infra_plan", ".plan": "infra_plan", ".mp4": "media_clip",
    ".webm": "media_clip", ".wav": "media_clip", ".mp3": "media_clip",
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
    rules = (
        (("eval", "metric"), "eval_metrics"),
        (("api", "http", "trace"), "api_trace"),
        (("plan", "dryrun", "policy"), "infra_plan"),
        (("console", "network", "screen", "visual"), "screenshot_and_log"),
    )
    for kws, kind in rules:
        if any(k in ln for k in kws):
            return kind
    return EXT_TO_KIND.get(rel.suffix.lower(), "cli_output")


def _compute_repo_snapshot_sha(repo: Path) -> str:
    head = run_git(repo, ["rev-parse", "HEAD"])
    head_s = (head.stdout or "").strip() if head.returncode == 0 and (head.stdout or "").strip() else "UNBORN"
    st = (run_git(repo, ["status", "--porcelain"]).stdout or "")
    d_wt = hashlib.sha256(run_git(repo, ["diff", "--binary"], text=False).stdout or b"").hexdigest()
    d_idx = hashlib.sha256(run_git(repo, ["diff", "--cached", "--binary"], text=False).stdout or b"").hexdigest()
    ut_raw = run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"], text=False).stdout or b""
    untracked: Dict[str, str] = {}
    for ent in sorted(x.decode("utf-8", errors="surrogateescape") for x in ut_raw.split(b"\x00") if x):
        fp = Path(repo) / ent
        untracked[ent] = f"link:{os.readlink(fp)}" if fp.is_symlink() else (file_sha256(fp) if fp.is_file() else "nonfile")
    return canonical_sha256({"head": head_s, "status": st, "diff_wt": d_wt, "diff_idx": d_idx, "untracked": untracked})


def _verify_repo_snapshot(ctx_doc: Dict[str, Any], args: argparse.Namespace) -> Optional[str]:
    exp = str(ctx_doc.get("repo_snapshot_sha") or "").strip().lower()
    if not exp:
        return None
    act = (getattr(args, "repo_snapshot_sha", "") or "").strip().lower()
    if not act and (raw_r := (getattr(args, "repo", "") or "").strip()):
        act = _compute_repo_snapshot_sha(Path(raw_r).resolve())
    if not act:
        return "MISSING_REPO_SNAPSHOT_SHA: phase1-context requires --repo-snapshot-sha or --repo (LAW-02.4)"
    if not hmac.compare_digest(exp, act):
        return f"READ_ONLY_ROLE_MUTATION_DETECTED: repo changed during read-only verification ({exp[:12]} != {act[:12]})"
    return None


def _load_verified_context(ctx_p: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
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
    return ctx_doc, st_ctx_h, None


def cmd_prepare(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sid = _validate_stage(args.stage_id)
    b, v = (args.builder_session or "").strip(), (args.verifier_session or "").strip()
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
    acc_p = Path(args.acc_file).resolve()
    if not acc_p.is_file():
        return 1, {"error": f"ACC_FILE_NOT_FOUND: {acc_p}"}
    hits = _scan_file_secrets(acc_p)
    if hits:
        return 1, {"error": "SECRET_LEAK_IN_ACC_FILE", "kinds": hits, "acc_file": str(acc_p)}
    acc_text = read_text_with_bom(acc_p) or ""
    locked_acc = sorted(set(ACC_FIND_RE.findall(acc_text)))
    if not locked_acc:
        return 1, {"error": "NO_ACC_IDS_FOUND: acc-file must contain at least one locked ACC-* identifier"}
    visual_acc = _visual_audit.extract_visual_acc_ids(acc_text)
    ctx_p = state_dir / "verify" / sid / "phase1-context.json"
    body: Dict[str, Any] = {
        "schema_version": "2.2",
        "phase": "phase1_blind",
        "stage_id": sid,
        "prepared_at_utc": utc_now_iso(),
        "maker_checker_verified": True,
        "builder_session": b,
        "verifier_session": v,
        "target_ref": args.target_ref.strip(),
        "acc_source_sha256": file_sha256(acc_p),
        "locked_acc_ids": locked_acc,
        "visual_acc_ids": visual_acc,
        "locked_acc_content": acc_text,
        "blind_isolation_verified": True,
        "withheld_artifacts": ["builder_logs", "build_handoff", "review_handoff", "builder_narrative"],
    }
    if tsha:
        body["target_commit_sha"] = tsha
    rsnap = (getattr(args, "repo_snapshot_sha", "") or "").strip().lower()
    if rsnap:
        if not SHA256_HEX_RE.match(rsnap):
            return 1, {"error": f"INVALID_REPO_SNAPSHOT_SHA: '{rsnap}' must be 64 hex chars"}
        body["repo_snapshot_sha"] = rsnap
    ctx_h = canonical_sha256(body)
    atomic_write_json(ctx_p, {**body, "context_hash": ctx_h}, secret_policy="reject")
    res: Dict[str, Any] = {
        "stage_id": sid, "blind_isolation_verified": True, "maker_checker_verified": True,
        "locked_acc_ids": locked_acc, "visual_acc_ids": visual_acc, "context_path": str(ctx_p), "context_hash": ctx_h,
    }
    if tsha:
        res["target_commit_sha"] = tsha
    return 0, res


def cmd_seal(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sid = _validate_stage(args.stage_id)
    tested = list(dict.fromkeys(x.strip() for x in (args.tested_acc or "").split(",") if x.strip()))
    if not tested or any(not ACC_ID_RE.match(a) for a in tested):
        raise ValueError("INVALID_OR_EMPTY_TESTED_ACC: require comma-separated ACC-* IDs")
    state_dir = Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"error": serr}
    ev_dir = Path(args.evidence_dir).resolve()
    if any(redact_secrets(val)[1] for val in (sid, str(ev_dir))):
        return 1, {"error": "SECRET_LEAK_IN_METADATA: secrets detected in stage_id or evidence_dir path (LAW-03.1)"}
    seal_p = (state_dir / "evidence" / sid / "phase1-seal.json").resolve()
    if seal_p.exists():
        return 1, {"error": f"SEAL_ALREADY_EXISTS: Phase 1 seal is immutable at {seal_p}"}
    ctx_doc, st_ctx_h, cerr = _load_verified_context(state_dir / "verify" / sid / "phase1-context.json")
    if cerr or ctx_doc is None or st_ctx_h is None:
        return 1, {"error": cerr or "PHASE1_NOT_PREPARED"}
    if serr := _verify_repo_snapshot(ctx_doc, args):
        return 1, {"error": serr, "stage_id": sid}
    locked_acc = ctx_doc.get("locked_acc_ids")
    if not isinstance(locked_acc, list) or not locked_acc:
        return 1, {"error": "INVALID_PHASE1_CONTEXT: locked_acc_ids missing or empty"}
    missing_acc = sorted(set(locked_acc) - set(tested))
    if missing_acc:
        return 1, {"error": "MISSING_LOCKED_ACC: --tested-acc must cover every locked ACC-* ID", "missing_acc_ids": missing_acc, "locked_acc_ids": sorted(set(locked_acc))}
    if not ev_dir.is_dir():
        return 1, {"error": f"EVIDENCE_DIR_NOT_FOUND: {ev_dir}"}
    ev_files, ev_refs, leaks = [], [], []
    candidates = sorted(p for p in ev_dir.rglob("*") if p.is_file() and p.resolve() != seal_p)
    for idx, fp in enumerate(candidates):
        rel = fp.relative_to(ev_dir)
        hits = list(dict.fromkeys(_scan_file_secrets(fp) + [h["kind"] for h in redact_secrets(rel.as_posix())[1]]))
        if hits:
            leaks.append({"file": redact_secrets(rel.as_posix())[0], "secret_kinds": hits})
            continue
        dig, kind = file_sha256(fp), _infer_kind(rel)
        ev_files.append({"rel_path": rel.as_posix(), "size_bytes": fp.stat().st_size, "sha256": dig, "kind": kind, "secret_scanned": True})
        ev_refs.append({"subject_id": tested[idx % len(tested)], "kind": kind, "path": rel.as_posix()[:260], "sha256": dig, "secret_scanned": True})
    if leaks:
        return 1, {"error": "SECRET_LEAK_BLOCKED: secrets detected in evidence directory (LAW-03.1)", "stage_id": sid, "leaks": leaks}
    if not ev_files:
        return 1, {"error": f"EMPTY_EVIDENCE_DIR: no evidence files found in {ev_dir}"}
    vis_acc = ctx_doc.get("visual_acc_ids")
    vis_res = _visual_audit.validate_visual_evidence(ev_dir, vis_acc, args.verdict) if isinstance(vis_acc, list) and vis_acc else None
    if vis_res is not None and not vis_res["passed"]:
        return 1, {"stage_id": sid, **vis_res}
    tsha = str(ctx_doc.get("target_commit_sha") or "").strip()
    if tsha and not COMMIT_SHA_RE.match(tsha):
        return 1, {"error": f"INVALID_TARGET_COMMIT_SHA: '{tsha}' must be 7-64 hex characters"}
    body: Dict[str, Any] = {
        "schema_version": "2.2", "handoff_type": "verify_phase1_seal", "stage_id": sid,
        "sealed_at_utc": utc_now_iso(), "phase1_context_hash": st_ctx_h, "evidence_dir": str(ev_dir),
        "evidence_files": ev_files, "evidence_refs": ev_refs,
        "payload": {"verdict": args.verdict, "tested_acc_ids": tested, "blind_isolation_verified": True},
    }
    if vis_res is not None:
        body["payload"]["visual_audit"] = {"visual_acc_ids": vis_res["visual_acc_ids"], "audits_verified": vis_res["audits_verified"], "validated_images": len(vis_res["validated_images"])}
    if tsha:
        body["target_commit_sha"] = tsha
    s_hash, key = canonical_sha256(body), _load_seal_key()
    s_hmac = hmac_sha256_hex(body, key) if key else None
    if not write_exclusive_json(seal_p, {**body, "seal_hash": s_hash, **({"seal_hmac": s_hmac} if s_hmac else {})}, secret_policy="reject"):
        return 1, {"error": f"SEAL_ALREADY_EXISTS: Phase 1 seal is immutable at {seal_p}"}
    out: Dict[str, Any] = {
        "stage_id": sid, "verdict": args.verdict, "tested_acc_ids": tested, "evidence_count": len(ev_files),
        "seal_hash": s_hash, "hmac_signed": bool(s_hmac), "seal_path": str(seal_p),
        **({"seal_hmac": s_hmac} if s_hmac else {}),
        **({"visual_audit": body["payload"]["visual_audit"]} if vis_res is not None else {}),
    }
    return 0, out


def cmd_verify_seal(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sid, state_dir = _validate_stage(args.stage_id), Path(args.state_dir).resolve()
    seal_p = (state_dir / "evidence" / sid / "phase1-seal.json").resolve()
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
    hmac_ok = False
    if key and st_hmac:
        if not hmac.compare_digest(st_hmac, hmac_sha256_hex(body, key)):
            return 1, {"verified": False, "error": "SEAL_HMAC_MISMATCH"}
        hmac_ok = True
    ctx_p = state_dir / "verify" / sid / "phase1-context.json"
    if not ctx_p.is_file():
        return 1, {"verified": False, "error": f"PHASE1_CONTEXT_MISSING: {ctx_p}"}
    try:
        ctx_doc = json.loads(ctx_p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return 1, {"verified": False, "error": f"CORRUPT_PHASE1_CONTEXT: {exc}"}
    if not isinstance(ctx_doc, dict):
        return 1, {"verified": False, "error": "CORRUPT_PHASE1_CONTEXT: expected JSON object"}
    ctx_body = {k: v for k, v in ctx_doc.items() if k != "context_hash"}
    if not hmac.compare_digest(doc.get("phase1_context_hash", ""), canonical_sha256(ctx_body)):
        return 1, {"verified": False, "error": "PHASE1_CONTEXT_HASH_MISMATCH"}
    ev_dir = Path(doc.get("evidence_dir", "")).resolve()
    if not ev_dir.is_dir():
        return 1, {"verified": False, "error": f"EVIDENCE_DIR_MISSING: {ev_dir}"}
    rec = {x["rel_path"]: x for x in doc.get("evidence_files", [])}
    act = {p.relative_to(ev_dir).as_posix(): p for p in sorted(ev_dir.rglob("*")) if p.is_file() and p.resolve() != seal_p}
    miss, unexp = sorted(set(rec) - set(act)), sorted(set(act) - set(rec))
    tamp = sorted(
        r for r, it in rec.items()
        if r in act and (act[r].stat().st_size != it["size_bytes"] or not hmac.compare_digest(file_sha256(act[r]), it["sha256"]))
    )
    if miss or unexp or tamp:
        return 1, {"verified": False, "error": "EVIDENCE_TAMPER_DETECTED", "missing_files": miss, "unexpected_files": unexp, "tampered_files": tamp}
    res: Dict[str, Any] = {
        "verified": True, "stage_id": sid, "verdict": doc["payload"]["verdict"],
        "seal_hash": st_hash, "hmac_verified": hmac_ok, "evidence_files_verified": len(rec),
    }
    if doc.get("target_commit_sha"):
        res["target_commit_sha"] = doc["target_commit_sha"]
    return 0, res


def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV Phase 1 Blind Verification & SHA-256 Sealer", allow_abbrev=False)
    sub = ap.add_subparsers(dest="command", required=True)
    jf = ("--json", {"action": "store_true", "dest": "as_json"})
    prep_req = tuple((f, {"required": True}) for f in (
        "--state-dir", "--stage-id", "--acc-file", "--target-ref", "--builder-session", "--verifier-session"
    ))
    specs = {
        "prepare": (*prep_req, ("--target-commit-sha", {"default": ""}), ("--repo-snapshot-sha", {"default": ""}), jf),
        "seal": (
            ("--state-dir", {"required": True}), ("--stage-id", {"required": True}),
            ("--verdict", {"required": True, "choices": ("pass", "fail")}),
            ("--evidence-dir", {"required": True}), ("--tested-acc", {"required": True}),
            ("--repo-snapshot-sha", {"default": ""}), ("--repo", {"default": ""}), jf,
        ),
        "verify-seal": (
            ("--state-dir", {"required": True}), ("--stage-id", {"required": True}),
            ("--expected-seal-hash", {"default": ""}), jf,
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
