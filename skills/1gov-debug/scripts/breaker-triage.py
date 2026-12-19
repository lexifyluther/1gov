#!/usr/bin/env python3
from __future__ import annotations

import argparse, hashlib, hmac, json, os, re, sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

_PS = Path(__file__).resolve().parents
for _p in (
    *([_PS[3] / "engine"] if len(_PS) > 3 else []),
    *([_PS[2] / "_shared"] if len(_PS) > 2 else []),
    Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine",
):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break

from _breaker_saturation import (
    evaluate_review_saturation, init_saturation_fields, lookup_idempotent_replay,
    record_idempotent_replay, reset_saturation_counters,
)
from onegov.common import (
    atomic_write_json, atomic_write_text, is_agent_session, redact_obj, redact_secrets,
    run_git, state_lock, utc_now, utc_now_iso, validate_safe_id, validate_state_dir,
)
from onegov.display_isolation import load_debug_progress, resume_debug_progress, save_debug_progress
from onegov.receipt_auth import verify_record_hmac

SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
OWNER_HASH_FILENAME = "owner-unlock.sha256"
ERROR_CLASSES = ("infra_transient", "honest_technical", "confirmed_fraud", "budget_exceeded")
FORBIDDEN_UNLOCK_TOKENS = {"agent", "auto", "bypass", "skip", "unlock", "true", "none"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_breaker(sf: Path, task_id: str) -> Dict[str, Any]:
    if sf.exists():
        data = json.loads(sf.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Corrupt breaker state in {sf}")
        return init_saturation_fields(data)
    return init_saturation_fields({
        "schema_version": "2.4", "task_id": task_id, "infra_retries": 0, "tech_retries": 0,
        "fraud_locked": False, "quarantine_records": [], "unlock_audit": [], "history": [],
        "updated_at_utc": utc_now_iso(),
    })


def capture_quarantine(
    state_dir: Path, task_id: str, repo_arg: Optional[str], branch_arg: Optional[str],
) -> Dict[str, Any]:
    ts = utc_now_iso()
    q_dir = state_dir / "quarantine" / f"{task_id}-{utc_now().strftime('%Y%m%dT%H%M%S%fZ')}"
    q_dir.mkdir(parents=True, exist_ok=True)
    git_rev, branch, diff_stat, git_status = "unavailable", branch_arg or "unknown", "", ""
    if repo_arg and Path(repo_arg).resolve().exists():
        rp = Path(repo_arg).resolve()
        pr = run_git(rp, ["rev-parse", "HEAD"], timeout=15)
        if pr.returncode == 0 and pr.stdout.strip():
            git_rev = pr.stdout.strip()
        if not branch_arg:
            pb = run_git(rp, ["rev-parse", "--abbrev-ref", "HEAD"], timeout=15)
            if pb.returncode == 0 and pb.stdout.strip():
                branch = pb.stdout.strip()
        pd = run_git(rp, ["diff", "--stat", *([branch_arg] if branch_arg else [])], timeout=15)
        if pd.returncode != 0 and branch_arg:
            pd = run_git(rp, ["diff", "--stat"], timeout=15)
        diff_stat = redact_secrets((pd.stdout or "").strip())[0]
        git_status = redact_secrets((run_git(rp, ["status", "--short"], timeout=15).stdout or "").strip())[0]
    df, sf = q_dir / "diff-stat.txt", q_dir / "git-status.txt"
    atomic_write_text(df, (diff_stat or "(no diff stat)") + "\n", secret_policy="redact")
    atomic_write_text(sf, (git_status or "(clean or non-git)") + "\n", secret_policy="redact")
    mf = q_dir / "manifest.json"
    manifest = {
        "schema_version": "2.4", "task_id": task_id, "error_class": "confirmed_fraud",
        "captured_at_utc": ts, "repo": str(Path(repo_arg).resolve()) if repo_arg else None,
        "branch": branch, "git_rev": git_rev,
        "artifacts": {"diff-stat.txt": _sha256(df.read_bytes()), "git-status.txt": _sha256(sf.read_bytes())},
    }
    atomic_write_json(mf, redact_obj(manifest), secret_policy="redact")
    return redact_obj({"quarantine_dir": str(q_dir), "manifest_path": str(mf), "git_rev": git_rev, "branch": branch, "captured_at_utc": ts})


def evaluate_error(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid, state_dir = validate_safe_id(args.task_id, "task_id"), Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "error": serr}
    with state_lock(state_dir, f"breaker-{tid}"):
        return _evaluate_error_locked(args, state_dir, tid)


def _attach_debug_replay(res: Dict[str, Any], prog: Optional[Dict[str, Any]], hid: str, st: Dict[str, Any]) -> Dict[str, Any]:
    res["resumed"] = True
    res["repro_spec_ref"] = str(prog.get("repro_spec_ref") or "") if isinstance(prog, dict) else ""
    res["active_round"] = max(1, int((prog or {}).get("active_round") or max(1, int(st.get("tech_retries", 0) or 1))))
    res["resumed_from_handoff_id"] = str((prog or {}).get("resumed_from_handoff_id") or hid)
    return res


def _persist_eval(
    st: Dict[str, Any], sf: Path, state_dir: Path, tid: str, now: str, handoff_id: str,
    code: int, res: Dict[str, Any], prog: Optional[Dict[str, Any]] = None, repo: Optional[Path] = None,
) -> Tuple[int, Dict[str, Any]]:
    record_idempotent_replay(st, handoff_id, code, res)
    st["updated_at_utc"] = now
    atomic_write_json(sf, redact_obj(st), secret_policy="redact")
    if res.get("error_class") == "honest_technical" or (handoff_id and res.get("error_class") != "confirmed_fraud"):
        phase = str(prog.get("phase") or "snapshot") if isinstance(prog, dict) else "snapshot"
        ar = max(1, int(st.get("tech_retries", 0) or 1), int((prog or {}).get("active_round") or 1))
        saved = save_debug_progress(state_dir, tid, phase=phase, active_round=ar, resumed_from_handoff_id=(handoff_id or None), repo=repo)
        res["active_round"], res["repro_spec_ref"] = saved["active_round"], saved["repro_spec_ref"]
        if saved.get("resumed_from_handoff_id"):
            res["resumed_from_handoff_id"] = saved["resumed_from_handoff_id"]
    return code, res


def _evaluate_error_locked(args: argparse.Namespace, state_dir: Path, tid: str) -> Tuple[int, Dict[str, Any]]:
    sf = state_dir / "breakers" / f"{tid}.json"
    st, now, hid = load_breaker(sf, tid), utc_now_iso(), str(getattr(args, "handoff_id", "") or "").strip()
    repo_p = Path(args.repo).resolve() if getattr(args, "repo", None) else None
    if st.get("fraud_locked"):
        return 2, {"task_id": tid, "error_class": args.error_class, "outcome": "fraud_locked", "next_action": "owner_unlock_required", "fraud_locked": True, "infra_retries": st["infra_retries"], "tech_retries": st["tech_retries"], "state_file": str(sf)}
    prog = load_debug_progress(state_dir, tid)
    if replay := lookup_idempotent_replay(st, hid, sf):
        return replay[0], _attach_debug_replay(replay[1], prog, hid, st)
    if hid and isinstance(prog, dict) and str(prog.get("resumed_from_handoff_id") or "").strip() == hid:
        return 0, _attach_debug_replay({
            "task_id": tid, "error_class": args.error_class, "outcome": "idempotent_replay", "idempotent_replay": True,
            "infra_retries": int(st.get("infra_retries", 0)), "tech_retries": int(st.get("tech_retries", 0)),
            "stage2_review_rejections": int(st.get("stage2_review_rejections", 0)),
            "review_rounds_total": int(st.get("review_rounds_total", 0)), "fraud_locked": False, "state_file": str(sf),
        }, prog, hid, st)
    if args.error_class == "budget_exceeded":
        st["resolved"] = False
        st["history"].append({"ts": now, "error_class": "budget_exceeded", "outcome": "budget_exceeded"})
        return _persist_eval(st, sf, state_dir, tid, now, hid, 1, {"task_id": tid, "error_class": "budget_exceeded", "outcome": "budget_exceeded", "next_action": "pause_checkpoint", "fraud_locked": False, "infra_retries": st["infra_retries"], "tech_retries": st["tech_retries"], "state_file": str(sf)}, prog, repo_p)
    if args.error_class == "infra_transient":
        st["resolved"] = False
        n = int(st.get("infra_retries", 0)) + 1
        wait, st["infra_retries"], exc = args.backoff_sec * (2 ** (n - 1)), n, (n > args.max_infra)
        out, act = ("infra_budget_exceeded", "pause_checkpoint") if exc else ("infra_transient", "retry_with_backoff")
        st["history"].append({"ts": now, "error_class": args.error_class, "outcome": out, "backoff_sec": wait})
        return _persist_eval(st, sf, state_dir, tid, now, hid, (1 if exc else 0), {"task_id": tid, "error_class": args.error_class, "outcome": out, "next_action": act, "infra_retries": n, "max_infra": args.max_infra, "tech_retries": st["tech_retries"], "backoff_wait_sec": wait, "fraud_locked": False, "state_file": str(sf)}, prog, repo_p)
    if args.error_class == "honest_technical":
        rscope, dkind = str(getattr(args, "review_scope", "") or "").strip(), str(getattr(args, "defect_kind", "") or "").strip()
        if rscope or dkind:
            code, res = evaluate_review_saturation(
                st, tid=tid, now=now, sf=sf, max_tech=int(args.max_tech),
                max_subsys_rounds=int(getattr(args, "max_subsystem_rounds", 4)),
                residual_threshold=int(getattr(args, "residual_threshold", 2)),
                review_scope=rscope or "stage2", defect_kind=dkind or "blocking",
                subsystems=str(getattr(args, "subsystems", "") or ""),
                core_contract_ok=bool(getattr(args, "core_contract_ok", False)),
                explicit_core_fail=bool(getattr(args, "explicit_core_fail", False)),
                waived_defect_ids=str(getattr(args, "waived_defect_ids", "") or ""), handoff_id=hid,
            )
            return _persist_eval(st, sf, state_dir, tid, now, hid, code, res, prog, repo_p)
        st["resolved"] = False
        n = int(st.get("tech_retries", 0)) + 1
        st["tech_retries"], exc = n, (n > args.max_tech)
        out, act = ("tech_budget_exceeded", "route_to_inbox") if exc else ("honest_technical", "continue")
        st["history"].append({"ts": now, "error_class": args.error_class, "outcome": out})
        return _persist_eval(st, sf, state_dir, tid, now, hid, (1 if exc else 0), {"task_id": tid, "error_class": args.error_class, "outcome": out, "next_action": act, "escalate_model_tier": "deep", "tech_retries": n, "max_tech": args.max_tech, "infra_retries": st["infra_retries"], "fraud_locked": False, "state_file": str(sf)}, prog, repo_p)
    if args.error_class != "confirmed_fraud":
        raise ValueError(f"Unsupported error_class: {args.error_class}")
    q = capture_quarantine(state_dir, tid, args.repo, args.branch)
    st["resolved"], st["fraud_locked"] = False, True
    st["quarantine_records"].append(q)
    st["history"].append({"ts": now, "error_class": "confirmed_fraud", "outcome": "confirmed_fraud"})
    return _persist_eval(st, sf, state_dir, tid, now, hid, 2, {"task_id": tid, "error_class": "confirmed_fraud", "outcome": "confirmed_fraud", "next_action": "quarantine_and_trip_breaker", "fraud_locked": True, "quarantine": q, "infra_retries": st["infra_retries"], "tech_retries": st["tech_retries"], "state_file": str(sf)}, prog, repo_p)


def set_owner_unlock_token(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if is_agent_session():
        return 1, {"configured": False, "error": "AGENT_SET_TOKEN_FORBIDDEN: only the Owner may configure owner-unlock.sha256"}
    sd = Path(args.state_dir).resolve()
    if serr := validate_state_dir(sd):
        return 1, {"configured": False, "error": serr}
    cleaned = (args.owner_token or "").strip()
    if not cleaned or len(cleaned) < 8 or cleaned.lower() in FORBIDDEN_UNLOCK_TOKENS:
        return 1, {"configured": False, "error": "WEAK_OR_INVALID_OWNER_TOKEN: provide a strong Owner token (>= 8 chars)"}
    hf, th = sd / OWNER_HASH_FILENAME, _sha256(cleaned.encode("utf-8"))
    atomic_write_text(hf, th + "\n", mode=0o600, secret_policy="reject")
    return 0, {"configured": True, "hash_file": str(hf), "owner_token_sha256": th}


def unlock_fraud(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid, state_dir, tok = validate_safe_id(args.task_id, "task_id"), Path(args.state_dir).resolve(), (args.owner_token or "").strip()
    if is_agent_session():
        return 1, {"task_id": tid, "unlocked": False, "error": "AGENT_SELF_UNLOCK_FORBIDDEN: only Owner may unlock fraud breaker"}
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "unlocked": False, "error": serr}
    if not tok or len(tok) < 8 or tok.lower() in FORBIDDEN_UNLOCK_TOKENS or tok == tid:
        return 1, {"task_id": tid, "unlocked": False, "error": "WEAK_OR_INVALID_OWNER_TOKEN: provide valid Owner token (>= 8 chars)"}
    env_h, hf = os.environ.get("ONEGOV_OWNER_UNLOCK_HASH", "").strip().lower(), state_dir / OWNER_HASH_FILENAME
    file_h = hf.read_text(encoding="utf-8").strip().lower() if hf.is_file() else ""
    if not env_h and not file_h:
        return 1, {"task_id": tid, "unlocked": False, "error": "MISSING_OWNER_UNLOCK_HASH: configure owner-unlock.sha256 or ONEGOV_OWNER_UNLOCK_HASH"}
    for lbl, dig in (("ONEGOV_OWNER_UNLOCK_HASH", env_h), (OWNER_HASH_FILENAME, file_h)):
        if dig and not SHA256_HEX_RE.match(dig):
            return 1, {"task_id": tid, "unlocked": False, "error": f"INVALID_OWNER_UNLOCK_HASH: {lbl}"}
    prov_h = _sha256(tok.encode("utf-8"))
    if (env_h and not hmac.compare_digest(prov_h, env_h)) or (file_h and not hmac.compare_digest(prov_h, file_h)):
        return 1, {"task_id": tid, "unlocked": False, "error": "OWNER_TOKEN_MISMATCH"}
    sf = state_dir / "breakers" / f"{tid}.json"
    with state_lock(state_dir, f"breaker-{tid}"):
        if not sf.exists():
            return 1, {"task_id": tid, "unlocked": False, "error": f"Breaker state not found: {sf}"}
        st = load_breaker(sf, tid)
        if not st.get("fraud_locked"):
            return 0, {"task_id": tid, "unlocked": True, "status": "already_unlocked", "fraud_locked": False}
        st["fraud_locked"] = False
        st["unlock_audit"].append({"unlocked_at_utc": utc_now_iso(), "owner_token_sha256": prov_h})
        st["updated_at_utc"] = utc_now_iso()
        atomic_write_json(sf, redact_obj(st), secret_policy="redact")
        return 0, {"task_id": tid, "unlocked": True, "fraud_locked": False, "owner_token_sha256": prov_h, "quarantine_preserved": len(st.get("quarantine_records", [])), "state_file": str(sf)}


def reset_breaker(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid = validate_safe_id(args.task_id, "task_id")
    if is_agent_session():
        return 1, {"task_id": tid, "reset": False, "error": "AGENT_BREAKER_RESET_FORBIDDEN: only Owner may run 'breaker reset' (LAW-15.2)"}
    state_dir = Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "reset": False, "error": serr}
    sf = state_dir / "breakers" / f"{tid}.json"
    with state_lock(state_dir, f"breaker-{tid}"):
        if not sf.exists():
            return 1, {"task_id": tid, "reset": False, "error": f"BREAKER_NOT_FOUND: {sf}"}
        st = load_breaker(sf, tid)
        if st.get("fraud_locked") is True:
            return 2, {"task_id": tid, "reset": False, "fraud_locked": True, "error": "FRAUD_LOCK_REQUIRES_UNLOCK_FRAUD: use Owner 'unlock-fraud' token"}
        prev_infra, prev_tech = int(st.get("infra_retries", 0)), int(st.get("tech_retries", 0))
        now, reason = utc_now_iso(), str(getattr(args, "reason", "") or "").strip()
        reset_saturation_counters(st, clear_infra=True, mark_resolved=False, now=now)
        st["resolved"] = False
        st.setdefault("reset_audit", []).append({"reset_at_utc": now, "prev_infra_retries": prev_infra, "prev_tech_retries": prev_tech, "reason": reason})
        st.setdefault("history", []).append({"ts": now, "action": "owner_reset", "outcome": "reset"})
        st["updated_at_utc"] = now
        atomic_write_json(sf, redact_obj(st), secret_policy="redact")
        if load_debug_progress(state_dir, tid) is not None:
            save_debug_progress(state_dir, tid, phase="owner_reset")
        return 0, {"task_id": tid, "reset": True, "fraud_locked": False, "infra_retries": 0, "tech_retries": 0, "stage2_review_rejections": 0, "review_rounds_total": 0, "prev_infra_retries": prev_infra, "prev_tech_retries": prev_tech, "reason": reason, "state_file": str(sf)}


def list_breakers(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    state_dir = Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"passed": False, "error": serr, "breakers": []}
    bdir, items = state_dir / "breakers", []
    for fp in sorted(bdir.glob("*.json")) if bdir.is_dir() else ():
        try:
            st = json.loads(fp.read_text(encoding="utf-8"))
            if not isinstance(st, dict):
                raise ValueError("breaker state must be JSON object")
            btid = str(st.get("task_id") or fp.stem)
            prog = load_debug_progress(state_dir, btid)
            items.append({
                "task_id": btid, "infra_retries": st.get("infra_retries", 0), "tech_retries": st.get("tech_retries", 0),
                "stage2_review_rejections": st.get("stage2_review_rejections", 0), "review_rounds_total": st.get("review_rounds_total", 0),
                "resolved": bool(st.get("resolved", False)), "fraud_locked": bool(st.get("fraud_locked", False)),
                "quarantine_count": len(st.get("quarantine_records") or []), "updated_at_utc": st.get("updated_at_utc"),
                **({"debug_phase": prog.get("phase")} if isinstance(prog, dict) and prog.get("phase") else {}), "state_file": str(fp),
            })
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            items.append({"task_id": fp.stem, "fraud_locked": True, "corrupt": True, "error": str(exc), "state_file": str(fp)})
    return 0, {"passed": True, "count": len(items), "fraud_locked_count": sum(1 for x in items if x.get("fraud_locked")), "breakers": items}


def _has_valid_approved_review_seal(state_dir: Path, tid: str, seal_arg: str) -> bool:
    if not seal_arg:
        return False
    sp = Path(seal_arg)
    hdir = (state_dir / "handoffs").resolve()
    if sp.is_symlink() or not sp.is_file() or hdir not in sp.resolve().parents:
        return False
    try:
        doc = json.loads(sp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(doc, dict) or not verify_record_hmac(doc, state_dir, sig_field="receipt_hmac")[0]:
        return False
    return doc.get("verdict") in ("approved", "approved_with_residual_waiver") and tid in (str(doc.get("task_id") or "").strip(), str(doc.get("stage_id") or "").strip())


def reset_tech_retries(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid, state_dir = validate_safe_id(args.task_id, "task_id"), Path(args.state_dir).resolve()
    if is_agent_session() and not _has_valid_approved_review_seal(state_dir, tid, str(getattr(args, "approved_review_seal", "") or "").strip()):
        return 1, {"task_id": tid, "reset_tech": False, "error": "AGENT_BREAKER_RESET_FORBIDDEN: only Owner or HMAC-verified approved review may run 'breaker reset-tech' (LAW-15.2)"}
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "reset_tech": False, "error": serr}
    clear_infra, mark_resolved = bool(getattr(args, "clear_infra", False)), bool(getattr(args, "mark_resolved", False))
    sf = state_dir / "breakers" / f"{tid}.json"
    with state_lock(state_dir, f"breaker-{tid}"):
        if not sf.exists():
            return 0, {"task_id": tid, "reset_tech": True, "existed": False, "tech_retries": 0, "stage2_review_rejections": 0, "infra_retries": 0, "resolved": mark_resolved, "fraud_locked": False}
        st = load_breaker(sf, tid)
        if st.get("fraud_locked") is True:
            return 2, {"task_id": tid, "reset_tech": False, "fraud_locked": True, "error": "FRAUD_LOCK_REQUIRES_UNLOCK_FRAUD"}
        prev_tech, prev_infra, now = int(st.get("tech_retries", 0)), int(st.get("infra_retries", 0)), utc_now_iso()
        reset_saturation_counters(st, clear_infra=clear_infra, mark_resolved=mark_resolved, now=now)
        st.setdefault("history", []).append({"ts": now, "action": "reset_tech", "prev_tech_retries": prev_tech, "prev_infra_retries": prev_infra, "clear_infra": clear_infra, "mark_resolved": mark_resolved, "outcome": "tech_retries_reset"})
        st["updated_at_utc"] = now
        atomic_write_json(sf, redact_obj(st), secret_policy="redact")
        if load_debug_progress(state_dir, tid) is not None:
            save_debug_progress(state_dir, tid, phase="tech_retries_reset")
        return 0, {"task_id": tid, "reset_tech": True, "existed": True, "prev_tech_retries": prev_tech, "prev_infra_retries": prev_infra, "tech_retries": 0, "stage2_review_rejections": 0, "infra_retries": int(st.get("infra_retries", 0)), "resolved": bool(st.get("resolved", False)), "fraud_locked": False, "state_file": str(sf)}


def resume_debug(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid, state_dir = validate_safe_id(args.task_id, "task_id"), Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "resumed": False, "error": serr}
    repo_p = Path(args.repo).resolve() if getattr(args, "repo", None) else None
    hid = str(getattr(args, "handoff_id", "") or "").strip() or None
    try:
        info = resume_debug_progress(state_dir, tid, repo=repo_p, handoff_id=hid)
    except ValueError as exc:
        return 1, {"task_id": tid, "resumed": False, "error": str(exc)}
    if info.get("fraud_locked") is True:
        return 2, {**info, "outcome": "fraud_locked", "next_action": "owner_unlock_required"}
    return 0, info


def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV 3-class error triage & circuit breaker", allow_abbrev=False)
    sub = ap.add_subparsers(dest="command", required=True)
    jf = ("--json", {"action": "store_true", "dest": "as_json"})
    specs = {
        "evaluate": (
            ("--state-dir", {"required": True}), ("--task-id", {"required": True}),
            ("--error-class", {"required": True, "choices": ERROR_CLASSES}),
            ("--branch", {"default": None}), ("--repo", {"default": None}),
            ("--max-infra", {"type": int, "default": 3}), ("--max-tech", {"type": int, "default": 2}),
            ("--backoff-sec", {"type": int, "default": 5}), ("--handoff-id", {"default": ""}),
            ("--subsystems", {"default": ""}), ("--defect-kind", {"default": "", "choices": ("", "blocking", "residual_only")}),
            ("--review-scope", {"default": "", "choices": ("", "stage1", "stage2")}),
            ("--max-subsystem-rounds", {"type": int, "default": 4}), ("--residual-threshold", {"type": int, "default": 2}),
            ("--core-contract-ok", {"action": "store_true"}), ("--explicit-core-fail", {"action": "store_true"}),
            ("--waived-defect-ids", {"default": ""}), jf,
        ),
        "unlock-fraud": (("--state-dir", {"required": True}), ("--task-id", {"required": True}), ("--owner-token", {"default": ""}), jf),
        "set-owner-unlock-token": (("--state-dir", {"required": True}), ("--owner-token", {"required": True}), jf),
        "reset": (("--state-dir", {"required": True}), ("--task-id", {"required": True}), ("--reason", {"default": ""}), jf),
        "list": (("--state-dir", {"required": True}), jf),
        "reset-tech": (("--state-dir", {"required": True}), ("--task-id", {"required": True}), ("--clear-infra", {"action": "store_true"}), ("--mark-resolved", {"action": "store_true"}), ("--approved-review-seal", {"default": ""}), jf),
        "resume": (("--state-dir", {"required": True}), ("--task-id", {"required": True}), ("--repo", {"default": None}), ("--handoff-id", {"default": ""}), jf),
    }
    for name, fls in specs.items():
        sp = sub.add_parser(name, allow_abbrev=False)
        for fl, kw in fls:
            sp.add_argument(fl, **kw)
    args = ap.parse_args()
    handlers = {
        "evaluate": evaluate_error, "unlock-fraud": unlock_fraud, "set-owner-unlock-token": set_owner_unlock_token,
        "reset": reset_breaker, "list": list_breakers, "reset-tech": reset_tech_retries, "resume": resume_debug,
    }
    try:
        code, payload = handlers[args.command](args)
    except ValueError as exc:
        code, payload = 1, {"error": str(exc)}
    payload = redact_obj(payload)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"[1gov-debug:breaker] task={payload.get('task_id', '-')} status={payload.get('outcome') or payload.get('error') or 'done'} exit={code}")
    return code


if __name__ == "__main__":
    sys.exit(main())
