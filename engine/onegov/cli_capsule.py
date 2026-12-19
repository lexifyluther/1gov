from __future__ import annotations

import argparse, json, os, sys, uuid
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.capsule import assemble_capsule, extract_traps
from onegov.cli_capabilities import discover_cli_capabilities
from onegov.common import atomic_write_text, check_agent_out_path, is_agent_session, run_git, utc_now, validate_safe_id
from onegov.display_isolation import load_debug_progress, resume_debug_progress, save_debug_progress
from onegov.gates import run_bundled_script
from onegov.roles_flow import record_debug_snapshot, resolve_runtime_session_role
from onegov.roles_project import resolve_effective_role
from onegov.roles_session import normalize_role_id
from onegov.router import route_workflow_outcome
from onegov.spec_converge import assess_convergence
from onegov.spec_v0 import _extract_spec_stage_id
from onegov.state import load_stage1_spec_approval
from onegov.verify_evidence import ingest_verify_evidence, record_visual_audit, register_browser_brief

_REVIEW_CAPSULE_STEP: Dict[str, Tuple[str, str]] = {
    "vision_prd": ("stage1-discover.yaml", "assemble_discover_review_capsule"), "sdd_spec": ("stage1-plan.yaml", "assemble_spec_review_capsule"), "code": ("stage2-review.yaml", "assemble_clean_review_capsule"),
}
_VALID_BREAKER_CLASSES = frozenset({"infra_transient", "honest_technical", "confirmed_fraud"})

def _resolve_repo_path(raw: str, repo: Path) -> Path:
    p = Path(raw)
    return p.resolve() if p.is_absolute() else (repo / p).resolve()

def maybe_create_restore_tag(repo: Path, policy: Dict[str, Any], label: str) -> Optional[str]:
    if not bool((policy.get("autonomy") or {}).get("auto_restore_tag_on_boundary", True)) or not _head_sha(repo):
        return None
    safe = "".join(c if c.isalnum() or c in "._-" else "-" for c in label).strip("-")[:32] or "boundary"
    tag = f"1gov-restore/{safe}-{utc_now().strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
    return tag if run_git(repo, ["tag", tag, "HEAD"]).returncode == 0 else None

def handoff_route_outcome(ho: Dict[str, Any], htype: str, wf_n: str, policy: Dict[str, Any]) -> str:
    pay = ho.get("payload") if isinstance(ho.get("payload"), dict) else {}
    if htype == "appeal_packet" and Path(wf_n).name != "stage2-converge.yaml":
        if pay.get("action") == "rejected_ineligible" or ho.get("status") not in ("appealed", "pass", "overturned_temporary"):
            return "ineligible"
        mode = str((policy.get("autonomy") or {}).get("mode") or "A2").strip().upper()
        return "A1_A2" if mode in ("A1", "A2") else ("A3" if mode == "A3" else "A4")
    if htype == "review_packet":
        return str(pay.get("verdict") or ("approved" if ho.get("status") == "pass" else "rejected_technical"))
    return str(ho.get("status") or "pass")

def _head_sha(repo: Path) -> str:
    p = run_git(repo, ["rev-parse", "HEAD"])
    return (p.stdout or "").rstrip("\r\n") if p.returncode == 0 else ""

def _resolve_debug_resume(repo: Path, state_dir: Path, base_id: str, tid: Optional[str]) -> Optional[Dict[str, Any]]:
    eff_tid = tid or ("TASK-DEBUG" if base_id == "debugger" else None)
    if base_id not in ("debugger", "builder") or not eff_tid:
        return None
    prior = load_debug_progress(state_dir, eff_tid)
    if base_id == "debugger" and (prior is None or not (state_dir / "debug" / f"{validate_safe_id(eff_tid, 'task_id')}-snapshot.json").is_file()):
        record_debug_snapshot(repo, state_dir, eff_tid)
        if isinstance(prior, dict) and prior.get("phase") and prior.get("phase") != "snapshot":
            save_debug_progress(state_dir, eff_tid, phase=str(prior["phase"]), repo=repo)
    if base_id == "debugger" or prior is not None:
        info = resume_debug_progress(state_dir, eff_tid, repo=repo)
        return info if info.get("resumed") else None
    return None

def _build_review_capsule(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path, tid: Optional[str], sid: Optional[str], eff_tok: int) -> Tuple[int, Dict[str, Any]]:
    bs = (getattr(args, "author_session", None) or os.environ.get("ONEGOV_AUTHOR_SESSION", "") or args.builder_session or os.environ.get("ONEGOV_BUILDER_SESSION", "")).strip()
    rs = (args.reviewer_session or os.environ.get("ONEGOV_REVIEWER_SESSION", "")).strip()
    if not bs or not rs:
        return 1, {"command": "capsule", "passed": False, "error": "MISSING_SESSION_ID: provide explicit --builder-session/--author-session and --reviewer-session"}
    if bs == rs:
        return 1, {"command": "capsule", "passed": False, "error": "MAKER_CHECKER_VIOLATION: author/builder and reviewer sessions must be distinct (LAW-14.1)"}
    subj = (getattr(args, "subject", None) or "code").strip()
    cap_wf = {"vision_prd": "stage1/discover", "sdd_spec": "stage1/plan", "code": "stage2/review"}[subj]
    od, eff_contract = (_resolve_repo_path(args.out, repo) if args.out else (state_dir / "capsules" / "review")), args.contract
    if subj in ("sdd_spec", "vision_prd"):
        app = load_stage1_spec_approval(state_dir) or {}
        if subj == "sdd_spec" and not eff_contract and (pfiles := [str(x).strip() for x in (app.get("pending_spec_files") or []) if str(x).strip()]):
            eff_contract = ",".join(pfiles)
        extracted = _extract_spec_stage_id([(Path(c.strip()) if Path(c.strip()).is_absolute() else (repo / c.strip())) for c in eff_contract.split(",") if c.strip()]) if eff_contract else None
        sid = sid or (str(app.get("stage_id") or "").strip() or extracted if subj == "sdd_spec" else (extracted or str(app.get("stage_id") or "").strip() or "STAGE-DISCOVER"))
    da = ["--repo", str(repo), "--base", args.base or "HEAD", "--subject", subj, "--builder-session", bs, "--reviewer-session", rs, "--out", str(od), "--state-dir", str(state_dir), "--max-tokens", str(eff_tok), "--min-maker-checker-tier", str((policy.get("security") or {}).get("min_maker_checker_tier") or "MC-3").strip().upper(), "--json"] + (["--verify-maker-checker"] if args.verify_maker_checker else []) + (["--contract", eff_contract] if eff_contract else []) + (["--logs-dir", args.logs_dir] if args.logs_dir else [])
    res = run_bundled_script("skills/1gov-review/scripts/diff-capsule.py", da, state_dir=state_dir, task_id=tid, stage_id=sid, workflow_id=cap_wf, commit_sha=_head_sha(repo) or None)
    code = 0 if res["passed"] else 1
    body = {"command": "capsule", "passed": code == 0, **(res["parsed"] if isinstance(res.get("parsed"), dict) else {"stderr": res.get("stderr", "")})}
    if sid:
        body.setdefault("stage_id", sid)
    if code == 0 and (cap_step := _REVIEW_CAPSULE_STEP.get(subj)):
        body["routing"] = route_workflow_outcome(state_dir, cap_step[0], "pass", step_id=cap_step[1], require_receipt=False, task_id=tid, stage_id=sid)
        if not body["routing"].get("passed"):
            return 1, {**body, "passed": False, "error": str(body["routing"].get("error") or "WORKFLOW_ROUTING_FAILED")}
    return code, body

def handle_capsule(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    role_id = normalize_role_id(args.role) or "builder"
    try:
        rprof = resolve_effective_role(repo, state_dir, role_id, PLUGIN_ROOT, policy=policy)
    except (ValueError, FileNotFoundError) as exc:
        return 1, {"command": "capsule", "passed": False, "error": f"UNKNOWN_ROLE_FORBIDDEN: {exc}"}
    base_id, tid = str(rprof.get("base_role_id") or role_id), (getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None)
    sid = (getattr(args, "stage_id", None) or "").strip() or None
    eff_tok = args.max_tokens if args.max_tokens is not None else int(policy.get("size_caps", {}).get("context_capsule_max_tokens", 16000))
    if args.out and (oerr := check_agent_out_path(_resolve_repo_path(args.out, repo), repo)):
        return 1, {"command": "capsule", "passed": False, "error": oerr}
    try:
        dbg_resume = _resolve_debug_resume(repo, state_dir, base_id, tid)
    except ValueError as exc:
        return 1, {"command": "capsule", "passed": False, "error": str(exc)}
    if base_id == "reviewer" or args.strip_narrative or args.verify_maker_checker:
        return _build_review_capsule(args, repo, policy, state_dir, tid, sid, eff_tok)
    traps = extract_traps(repo / policy.get("docs", {}).get("decisions_traps_path", "docs/DECISIONS-AND-TRAPS.md"), [t.strip() for t in (args.subsystem or "").split(",") if t.strip()], int(policy.get("size_caps", {}).get("trap_memory_max_injected", 5)))
    c_items = [{"name": Path(args.contract).name, "path": str(_resolve_repo_path(args.contract, repo))}] if args.contract else []
    cap = assemble_capsule(role_id, PLUGIN_ROOT / "prompts" / f"{base_id}.core.md", c_items, traps, max_tokens=eff_tok)
    if args.out and cap.get("ok"):
        atomic_write_text(_resolve_repo_path(args.out, repo), cap["markdown"], secret_policy="redact")
    return (0 if cap.get("ok") else 1), {"command": "capsule", "passed": bool(cap.get("ok")), **({"error": cap.get("error")} if not cap.get("ok") else {}), "max_tokens": eff_tok, "estimated_tokens": cap.get("estimated_tokens"), "truncated": cap.get("truncated"), "traps_injected": len(traps), "manifest": cap.get("manifest"), **({"debug_resume": dbg_resume} if dbg_resume is not None else {})}

def _read_json_input(spec: Optional[str]) -> Tuple[Optional[Any], Optional[str]]:
    if not spec:
        return None, None
    try:
        raw = sys.stdin.read() if spec.strip() == "-" else Path(spec).read_text(encoding="utf-8")
        return json.loads(raw), None
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return None, f"INVALID_JSON_INPUT: {exc}"


def _read_text_input(spec: Optional[str]) -> Tuple[str, Optional[str]]:
    if not spec:
        return "", "MISSING_INPUT: provide --input - or file path"
    try:
        return (sys.stdin.read() if spec.strip() == "-" else Path(spec).read_text(encoding="utf-8")), None
    except OSError as exc:
        return "", f"UNREADABLE_INPUT: {exc}"


def handle_ecosystem_discover(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    res = discover_cli_capabilities(repo, state_dir, policy, cli_override=(getattr(args, "cli", "") or "").strip() or None, role_filter=(getattr(args, "role", "") or "").strip() or None)
    return (0 if res.get("passed", True) else 1), {"command": "ecosystem", "action": "discover", **res}


def handle_verify_v24(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    sid = validate_safe_id(args.stage_id, "stage_id")
    eff_role = resolve_runtime_session_role(state_dir, repo=repo, policy=policy, explicit=None) or "verifier"
    if args.action == "register-brief":
        txt, err = _read_text_input(getattr(args, "input", None))
        if err:
            return 1, {"command": "verify", "action": args.action, "passed": False, "error": err}
        accs = [a.strip() for a in str(getattr(args, "acc_ids", "") or "").split(",") if a.strip()]
        res = register_browser_brief(repo, state_dir, sid, str(getattr(args, "target_url", "") or ""), accs, txt, policy=policy, role_id=eff_role, verifier_session=getattr(args, "verifier_session", None))
        return (0 if res.get("passed") else 1), {"command": "verify", "action": args.action, **res}
    if args.action == "record-visual-audit":
        doc, err = _read_json_input(getattr(args, "input", None))
        if err or not isinstance(doc, dict):
            return 1, {"command": "verify", "action": args.action, "passed": False, "error": err or "INVALID_VISUAL_AUDIT_JSON"}
        res = record_visual_audit(repo, state_dir, sid, doc, policy=policy, role_id=eff_role)
        return (0 if res.get("passed") else 1), {"command": "verify", "action": args.action, **res}
    batch_spec = getattr(args, "batch_manifest", None)
    if batch_spec:
        bdoc, err = _read_json_input(batch_spec)
        if err or not isinstance(bdoc, dict):
            return 1, {"command": "verify", "action": args.action, "passed": False, "error": err or "INVALID_BATCH_MANIFEST_JSON"}
        res = ingest_verify_evidence(repo, state_dir, sid, policy=policy, role_id=eff_role, batch_manifest=bdoc)
    else:
        res = ingest_verify_evidence(repo, state_dir, sid, policy=policy, role_id=eff_role, acc_id=str(getattr(args, "acc_id", "") or ""), artifact_role=str(getattr(args, "artifact_role", "") or ""), channel=str(getattr(args, "channel", "") or ""), source=str(getattr(args, "source", "") or ""), out_name=str(getattr(args, "out_name", "") or ""), viewport=(getattr(args, "viewport", None) or None), ui_state=str(getattr(args, "ui_state", "default") or "default"))
    return (0 if res.get("passed") else 1), {"command": "verify", "action": args.action, **res}


def handle_converge_assess(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    sid = validate_safe_id(str(getattr(args, "stage_id", "") or "MS-01"), "stage_id")
    fdoc, err = _read_json_input(getattr(args, "findings_json", None))
    if err:
        return 1, {"command": "converge", "action": "assess", "passed": False, "error": err}
    res = assess_convergence(repo, state_dir, sid, policy, cognitive_findings=fdoc, apply_append=bool(getattr(args, "apply_append", False)), fmt=str(getattr(args, "format", "1gov") or "1gov"), doc_override=getattr(args, "doc", None))
    return (0 if res.get("passed") else 1), {"command": "converge", "action": "assess", **res}


def handle_breaker(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    def _sresp(r: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        b = r["parsed"] if isinstance(r.get("parsed"), dict) else {"stderr": r.get("stderr", "")}
        return int(r["exit_code"]), {"command": "breaker", "passed": int(r["exit_code"]) == 0, **b}
    if args.action == "list":
        return _sresp(run_bundled_script("skills/1gov-debug/scripts/breaker-triage.py", ["list", "--state-dir", str(state_dir), "--json"], state_dir=state_dir))
    if args.action == "set-owner-unlock-token":
        if is_agent_session():
            return 1, {"command": "breaker", "passed": False, "error": "AGENT_SET_TOKEN_FORBIDDEN: only Owner may configure owner-unlock.sha256 (LAW-15.2)"}
        ba = ["set-owner-unlock-token", "--state-dir", str(state_dir), "--owner-token", args.owner_token or "", "--json"]
        return _sresp(run_bundled_script("skills/1gov-debug/scripts/breaker-triage.py", ba, state_dir=state_dir))
    tid = (getattr(args, "task_id", None) or "").strip()
    if not tid:
        return 1, {"command": "breaker", "passed": False, "error": f"MISSING_TASK_ID: '1gov breaker {args.action}' requires --task-id"}
    b = policy.get("budgets", {})
    if args.action == "evaluate":
        ec = str(getattr(args, "error_class", "") or "").strip()
        if ec not in _VALID_BREAKER_CLASSES:
            return 1, {"command": "breaker", "passed": False, "error": f"INVALID_ERROR_CLASS: '{ec}' must be one of {sorted(_VALID_BREAKER_CLASSES)}"}
        hid = (getattr(args, "handoff_id", "") or "").strip()
        ba = ["evaluate", "--state-dir", str(state_dir), "--task-id", tid, "--error-class", ec, "--max-infra", str(b.get("max_infra_retries", 3)), "--max-tech", str(b.get("max_tech_retries", 2)), "--backoff-sec", str(b.get("infra_backoff_initial_sec", 5)), "--repo", str(repo), "--json"] + (["--branch", args.branch] if args.branch else []) + (["--handoff-id", hid] if hid else [])
    elif args.action == "reset-tech":
        if is_agent_session():
            return 1, {"command": "breaker", "passed": False, "error": "AGENT_BREAKER_RESET_FORBIDDEN: only Owner may run '1gov breaker reset-tech' (LAW-15.2)"}
        ba = ["reset-tech", "--state-dir", str(state_dir), "--task-id", tid, "--json"] + (["--clear-infra"] if getattr(args, "clear_infra", False) else []) + (["--mark-resolved"] if getattr(args, "mark_resolved", False) else [])
    elif args.action == "reset":
        ba = ["reset", "--state-dir", str(state_dir), "--task-id", tid, "--reason", getattr(args, "reason", "") or "", "--json"]
    elif args.action == "resume":
        hid = (getattr(args, "handoff_id", "") or "").strip()
        ba = ["resume", "--state-dir", str(state_dir), "--task-id", tid, "--repo", str(repo), "--json"] + (["--handoff-id", hid] if hid else [])
    else:
        ba = ["unlock-fraud", "--state-dir", str(state_dir), "--task-id", tid, "--owner-token", args.owner_token or "", "--json"]
    code, body = _sresp(run_bundled_script("skills/1gov-debug/scripts/breaker-triage.py", ba, state_dir=state_dir, task_id=tid, workflow_id="stage2/debug", commit_sha=(_head_sha(repo) or None)))
    if args.action == "evaluate" and getattr(args, "classify_error", False):
        body["classified_error_class"] = args.error_class
    if args.action == "evaluate" and args.error_class == "honest_technical" and not body.get("idempotent_replay"):
        record_debug_snapshot(repo, state_dir, tid)
    if args.action == "evaluate" and args.quarantine_on_fraud and args.error_class == "confirmed_fraud" and not body.get("fraud_locked"):
        return 2, {**body, "passed": False, "error": "FRAUD_QUARANTINE_NOT_LOCKED"}
    return code, body


__all__ = ["handle_breaker", "handle_capsule", "handle_converge_assess", "handle_ecosystem_discover", "handle_verify_v24", "handoff_route_outcome", "maybe_create_restore_tag"]
