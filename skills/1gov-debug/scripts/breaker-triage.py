#!/usr/bin/env python3
"""1GOV Stage 2.2 — 3-Class Error Triage, Circuit Breaker & Forensic Quarantine (LAW-15.2)."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_PS = Path(__file__).resolve().parents
for _p in (
    *([_PS[3] / "engine"] if len(_PS) > 3 else []),
    *([_PS[2] / "_shared"] if len(_PS) > 2 else []),
    Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine",
):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break

from onegov.common import (
    atomic_write_json,
    atomic_write_text,
    is_agent_session,
    redact_obj,
    redact_secrets,
    run_git,
    state_lock,
    utc_now,
    utc_now_iso,
    validate_safe_id,
    validate_state_dir,
)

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
        return data
    return {
        "schema_version": "2.2",
        "task_id": task_id,
        "infra_retries": 0,
        "tech_retries": 0,
        "fraud_locked": False,
        "quarantine_records": [],
        "unlock_audit": [],
        "history": [],
        "updated_at_utc": utc_now_iso(),
    }


def capture_quarantine(
    state_dir: Path,
    task_id: str,
    repo_arg: Optional[str],
    branch_arg: Optional[str],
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
        "schema_version": "2.2",
        "task_id": task_id,
        "error_class": "confirmed_fraud",
        "captured_at_utc": ts,
        "repo": str(Path(repo_arg).resolve()) if repo_arg else None,
        "branch": branch,
        "git_rev": git_rev,
        "artifacts": {"diff-stat.txt": _sha256(df.read_bytes()), "git-status.txt": _sha256(sf.read_bytes())},
    }
    atomic_write_json(mf, redact_obj(manifest), secret_policy="redact")
    return redact_obj({"quarantine_dir": str(q_dir), "manifest_path": str(mf), "git_rev": git_rev, "branch": branch, "captured_at_utc": ts})


def evaluate_error(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid = validate_safe_id(args.task_id, "task_id")
    state_dir = Path(args.state_dir).resolve()
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "error": serr}
    with state_lock(state_dir, f"breaker-{tid}"):
        return _evaluate_error_locked(args, state_dir, tid)


def _evaluate_error_locked(args: argparse.Namespace, state_dir: Path, tid: str) -> Tuple[int, Dict[str, Any]]:
    sf = state_dir / "breakers" / f"{tid}.json"
    st, now = load_breaker(sf, tid), utc_now_iso()
    if st.get("fraud_locked"):
        return 2, {
            "task_id": tid, "error_class": args.error_class, "outcome": "fraud_locked",
            "next_action": "owner_unlock_required", "fraud_locked": True,
            "infra_retries": st["infra_retries"], "tech_retries": st["tech_retries"], "state_file": str(sf),
        }
    if args.error_class == "budget_exceeded":
        st["history"].append({"ts": now, "error_class": "budget_exceeded", "outcome": "budget_exceeded"})
        st["updated_at_utc"] = now
        atomic_write_json(sf, redact_obj(st), secret_policy="redact")
        return 1, {
            "task_id": tid, "error_class": "budget_exceeded", "outcome": "budget_exceeded",
            "next_action": "pause_checkpoint", "fraud_locked": False,
            "infra_retries": st["infra_retries"], "tech_retries": st["tech_retries"], "state_file": str(sf),
        }
    if args.error_class == "infra_transient":
        n = int(st.get("infra_retries", 0)) + 1
        wait = args.backoff_sec * (2 ** (n - 1))
        st["infra_retries"] = n
        exc = n > args.max_infra
        out, act = ("infra_budget_exceeded", "pause_checkpoint") if exc else ("infra_transient", "retry_with_backoff")
        st["history"].append({"ts": now, "error_class": args.error_class, "outcome": out, "backoff_sec": wait})
        st["updated_at_utc"] = now
        atomic_write_json(sf, redact_obj(st), secret_policy="redact")
        return (1 if exc else 0), {
            "task_id": tid, "error_class": args.error_class, "outcome": out, "next_action": act,
            "infra_retries": n, "max_infra": args.max_infra, "tech_retries": st["tech_retries"],
            "backoff_wait_sec": wait, "fraud_locked": False, "state_file": str(sf),
        }
    if args.error_class == "honest_technical":
        n = int(st.get("tech_retries", 0)) + 1
        st["tech_retries"] = n
        exc = n > args.max_tech
        out, act = ("tech_budget_exceeded", "route_to_inbox") if exc else ("honest_technical", "continue")
        st["history"].append({"ts": now, "error_class": args.error_class, "outcome": out})
        st["updated_at_utc"] = now
        atomic_write_json(sf, redact_obj(st), secret_policy="redact")
        return (1 if exc else 0), {
            "task_id": tid, "error_class": args.error_class, "outcome": out, "next_action": act,
            "escalate_model_tier": "deep", "tech_retries": n, "max_tech": args.max_tech,
            "infra_retries": st["infra_retries"], "fraud_locked": False, "state_file": str(sf),
        }
    if args.error_class != "confirmed_fraud":
        raise ValueError(f"Unsupported error_class: {args.error_class}")
    q = capture_quarantine(state_dir, tid, args.repo, args.branch)
    st["fraud_locked"] = True
    st["quarantine_records"].append(q)
    st["history"].append({"ts": now, "error_class": "confirmed_fraud", "outcome": "confirmed_fraud"})
    st["updated_at_utc"] = now
    atomic_write_json(sf, redact_obj(st), secret_policy="redact")
    return 2, {
        "task_id": tid, "error_class": "confirmed_fraud", "outcome": "confirmed_fraud",
        "next_action": "quarantine_and_trip_breaker", "fraud_locked": True, "quarantine": q,
        "infra_retries": st["infra_retries"], "tech_retries": st["tech_retries"], "state_file": str(sf),
    }


def set_owner_unlock_token(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if is_agent_session():
        return 1, {"configured": False, "error": "AGENT_SET_TOKEN_FORBIDDEN: only the Owner may configure owner-unlock.sha256"}
    sd = Path(args.state_dir).resolve()
    if serr := validate_state_dir(sd):
        return 1, {"configured": False, "error": serr}
    cleaned = (args.owner_token or "").strip()
    if not cleaned or len(cleaned) < 8 or cleaned.lower() in FORBIDDEN_UNLOCK_TOKENS:
        return 1, {"configured": False, "error": "WEAK_OR_INVALID_OWNER_TOKEN: provide a strong Owner token (>= 8 chars)"}
    hf = sd / OWNER_HASH_FILENAME
    th = _sha256(cleaned.encode("utf-8"))
    atomic_write_text(hf, th + "\n", mode=0o600, secret_policy="reject")
    return 0, {"configured": True, "hash_file": str(hf), "owner_token_sha256": th}


def unlock_fraud(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    tid = validate_safe_id(args.task_id, "task_id")
    state_dir, tok = Path(args.state_dir).resolve(), (args.owner_token or "").strip()
    if is_agent_session():
        return 1, {"task_id": tid, "unlocked": False, "error": "AGENT_SELF_UNLOCK_FORBIDDEN: only Owner may unlock fraud breaker"}
    if serr := validate_state_dir(state_dir):
        return 1, {"task_id": tid, "unlocked": False, "error": serr}
    if not tok or len(tok) < 8 or tok.lower() in FORBIDDEN_UNLOCK_TOKENS or tok == tid:
        return 1, {"task_id": tid, "unlocked": False, "error": "WEAK_OR_INVALID_OWNER_TOKEN: provide valid Owner token (>= 8 chars)"}
    env_h = os.environ.get("ONEGOV_OWNER_UNLOCK_HASH", "").strip().lower()
    hf = state_dir / OWNER_HASH_FILENAME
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
        return 0, {
            "task_id": tid, "unlocked": True, "fraud_locked": False,
            "owner_token_sha256": prov_h, "quarantine_preserved": len(st.get("quarantine_records", [])),
            "state_file": str(sf),
        }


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
            ("--backoff-sec", {"type": int, "default": 5}), jf,
        ),
        "unlock-fraud": (
            ("--state-dir", {"required": True}), ("--task-id", {"required": True}),
            ("--owner-token", {"default": ""}), jf,
        ),
        "set-owner-unlock-token": (
            ("--state-dir", {"required": True}), ("--owner-token", {"required": True}), jf,
        ),
    }
    for name, fls in specs.items():
        sp = sub.add_parser(name, allow_abbrev=False)
        for fl, kw in fls:
            sp.add_argument(fl, **kw)
    args = ap.parse_args()
    try:
        handlers = {
            "evaluate": evaluate_error,
            "unlock-fraud": unlock_fraud,
            "set-owner-unlock-token": set_owner_unlock_token,
        }
        code, payload = handlers[args.command](args)
    except ValueError as exc:
        code, payload = 1, {"error": str(exc)}
    payload = redact_obj(payload)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        st_lbl = payload.get("outcome") or payload.get("error") or "done"
        print(f"[1gov-debug:breaker] task={payload.get('task_id', '-')} status={st_lbl} exit={code}")
    return code


if __name__ == "__main__":
    sys.exit(main())
