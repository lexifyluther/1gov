"""1GOV Layer 5 Runtime Flow Helpers: Direct-CLI Agent Boundary, RO Probes, Stage 1 Approval & Review Dispatch."""
from __future__ import annotations

import hashlib, os, re, tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import (
    atomic_write_json, atomic_write_text, canonical_sha256, effective_session_role, file_sha256,
    is_agent_session, normalize_spec_key, read_json, redact_secrets, run_git, utc_now_iso, validate_safe_id,
)
from onegov.guard_cmd import check_destructive_command, exec_guarded_command
from onegov.roles_data import (
    ROLE_ORDER, check_1gov_out_target, check_1gov_role_rbac, load_policy_docs_safe, load_role_profile,
)
from onegov.roles_project import resolve_effective_role
from onegov.router import load_workflow_state, route_workflow_outcome

_ACC_ID_RE = re.compile(r"\AACC-[A-Za-z0-9._-]+\Z")
_SAFE_FNAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_WF_ALIAS_MAP: Dict[str, Tuple[str, str, str, str]] = {
    "stage1-discover.yaml": ("stage1-discover.yaml", "stage1/discover", "dispatch_discover_review_verdict", "vision_prd"),
    "stage1/discover": ("stage1-discover.yaml", "stage1/discover", "dispatch_discover_review_verdict", "vision_prd"),
    "stage1-plan.yaml": ("stage1-plan.yaml", "stage1/plan", "dispatch_spec_review_verdict", "sdd_spec"),
    "stage1/plan": ("stage1-plan.yaml", "stage1/plan", "dispatch_spec_review_verdict", "sdd_spec"),
    "stage2-review.yaml": ("stage2-review.yaml", "stage2/review", "dispatch_review_verdict", "code"),
    "stage2/review": ("stage2-review.yaml", "stage2/review", "dispatch_review_verdict", "code"),
}


def compute_repo_snapshot_sha(repo: Path) -> str:
    """Canonical SHA-256 of HEAD, porcelain status, working/staged binary diffs & untracked digests."""
    head = run_git(repo, ["rev-parse", "HEAD"])
    head_s = (head.stdout or "").strip() if head.returncode == 0 and (head.stdout or "").strip() else "UNBORN"
    st = run_git(repo, ["status", "--porcelain"]).stdout or ""
    d_wt = hashlib.sha256(run_git(repo, ["diff", "--binary"], text=False).stdout or b"").hexdigest()
    d_idx = hashlib.sha256(run_git(repo, ["diff", "--cached", "--binary"], text=False).stdout or b"").hexdigest()
    ut_raw = run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"], text=False).stdout or b""
    untracked: Dict[str, str] = {}
    for ent in sorted(x.decode("utf-8", errors="surrogateescape") for x in ut_raw.split(b"\x00") if x):
        fp = Path(repo) / ent
        untracked[ent] = f"link:{os.readlink(fp)}" if fp.is_symlink() else (file_sha256(fp) if fp.is_file() else "nonfile")
    return canonical_sha256({"head": head_s, "status": st, "diff_wt": d_wt, "diff_idx": d_idx, "untracked": untracked})


def record_debug_snapshot(repo: Path, state_dir: Path, task_id: str) -> Path:
    safe_tid = validate_safe_id(task_id.strip() or "TASK-DEBUG", "task_id")
    sp = Path(state_dir) / "debug" / f"{safe_tid}-snapshot.json"
    atomic_write_json(sp, {"task_id": safe_tid, "repo_snapshot_sha": compute_repo_snapshot_sha(repo), "recorded_at_utc": utc_now_iso()}, secret_policy="redact")
    return sp


def verify_repo_unchanged(repo: Path, state_dir: Path, task_id: str = "") -> Dict[str, Any]:
    actual = compute_repo_snapshot_sha(repo)
    snap_p = (Path(state_dir) / "debug" / f"{validate_safe_id(task_id.strip(), 'task_id')}-snapshot.json") if task_id.strip() else None
    if snap_p is not None and snap_p.is_file() and not snap_p.is_symlink():
        doc = read_json(snap_p, default=None)
        exp = str(doc.get("repo_snapshot_sha") or "") if isinstance(doc, dict) else ""
        if exp and exp != actual:
            return {"passed": False, "error": f"READ_ONLY_ROLE_MUTATION_DETECTED: repo mutated during read-only debug ({exp[:12]} != {actual[:12]})", "expected_sha": exp, "actual_sha": actual}
        return {"passed": True, "expected_sha": exp, "actual_sha": actual}
    dirty = (run_git(repo, ["status", "--porcelain"]).stdout or "").strip()
    if dirty:
        return {"passed": False, "error": "READ_ONLY_ROLE_MUTATION_DETECTED: working tree dirty without pre-debug baseline snapshot", "actual_sha": actual}
    return {"passed": True, "actual_sha": actual}


def mark_stage1_plan_pending_review(
    state_dir: Path, stage_id: str, *,
    spec_files: Sequence[str] = (), primary_tasks_path: str = "",
    has_visual_acc: bool = False, visual_acc_ids: Sequence[str] = (),
) -> Path:
    p = Path(state_dir) / "stage1_spec_approval.json"
    norm_files = list(dict.fromkeys(str(x).strip() for x in spec_files if str(x).strip()))
    norm_vis = sorted({str(x).strip() for x in visual_acc_ids if str(x).strip()})
    doc = {
        "schema_version": "2.2", "status": "pending_review", "stage_id": stage_id,
        "pending_spec_files": norm_files, "primary_tasks_path": str(primary_tasks_path or "").strip(),
        "has_visual_acc": bool(has_visual_acc or norm_vis), "visual_acc_ids": norm_vis,
        "updated_at_utc": utc_now_iso(),
    }
    atomic_write_json(p, doc, secret_policy="redact")
    return p


def load_stage1_spec_approval(state_dir: Path) -> Optional[Dict[str, Any]]:
    p = Path(state_dir) / "stage1_spec_approval.json"
    doc = read_json(p, default=None) if p.is_file() and not p.is_symlink() else None
    return doc if isinstance(doc, dict) else None


def record_stage1_spec_approved(
    state_dir: Path, stage_id: str, spec_doc_path: str, spec_doc_sha256: str, *,
    spec_files_sha256: Optional[Dict[str, str]] = None,
    pending_spec_files: Optional[Sequence[str]] = None,
    primary_tasks_path: Optional[str] = None,
    has_visual_acc: Optional[bool] = None,
    visual_acc_ids: Optional[Sequence[str]] = None,
) -> Path:
    p = Path(state_dir) / "stage1_spec_approval.json"
    prev = load_stage1_spec_approval(state_dir) or {}
    if spec_files_sha256 is not None:
        sf_map = {str(k).strip(): str(v).strip().lower() for k, v in spec_files_sha256.items() if str(k).strip() and str(v).strip()}
    else:
        sf_map = {str(spec_doc_path).strip(): str(spec_doc_sha256).strip().lower()} if (spec_doc_path and spec_doc_sha256) else {}
    eff_pending = list(dict.fromkeys(str(x).strip() for x in (prev.get("pending_spec_files") or []) if str(x).strip())) if pending_spec_files is None else list(dict.fromkeys(str(x).strip() for x in pending_spec_files if str(x).strip()))
    eff_tasks = str(prev.get("primary_tasks_path") or "").strip() if primary_tasks_path is None else str(primary_tasks_path).strip()
    eff_vis_ids = sorted({str(x).strip() for x in (prev.get("visual_acc_ids") or []) if str(x).strip()}) if visual_acc_ids is None else sorted({str(x).strip() for x in visual_acc_ids if str(x).strip()})
    eff_has_vis = (bool(prev.get("has_visual_acc", False)) or bool(eff_vis_ids)) if has_visual_acc is None else bool(has_visual_acc)
    now = utc_now_iso()
    doc = {
        "schema_version": "2.2", "status": "approved", "stage_id": stage_id,
        "pending_spec_files": eff_pending, "primary_tasks_path": eff_tasks,
        "spec_doc_path": spec_doc_path, "spec_doc_sha256": str(spec_doc_sha256).strip().lower(),
        "spec_files_sha256": sf_map, "has_visual_acc": eff_has_vis, "visual_acc_ids": eff_vis_ids,
        "approved_at_utc": now, "updated_at_utc": now,
    }
    atomic_write_json(p, doc, secret_policy="redact")
    return p


def verify_stage1_spec_approved_for_worktree(repo: Path, state_dir: Path, policy: Dict[str, Any], *, stage_id: str = "", contract_arg: str = "") -> Optional[str]:
    app = load_stage1_spec_approval(state_dir)
    wf = load_workflow_state(state_dir)
    wf_id = str((wf or {}).get("workflow_id") or "")
    if app is None and not wf_id.startswith("stage1/"):
        return None
    if app is None or app.get("status") != "approved":
        return "STAGE1_SPEC_REVIEW_REQUIRED: Stage 1 SDD Spec must be independently approved by reviewer before Stage 2 worktree prepare (LAW-14.1)"
    req_sid = stage_id.strip() or str(app.get("stage_id") or "").strip()
    if req_sid and str(app.get("stage_id") or "").strip() != req_sid:
        return f"STAGE1_SPEC_STAGE_MISMATCH: approved stage '{app.get('stage_id')}' != '{req_sid}'"
    raw_sf = app.get("spec_files_sha256")
    if isinstance(raw_sf, dict) and raw_sf:
        sf_map = {normalize_spec_key(Path(str(k).strip()), repo): str(v).strip().lower() for k, v in raw_sf.items() if str(k).strip()}
    else:
        raw_doc = str(app.get("spec_doc_path") or "").strip() or load_policy_docs_safe(repo, policy)["current_stage_path"]
        sf_map = {normalize_spec_key(Path(raw_doc), repo): str(app.get("spec_doc_sha256") or "").strip().lower()}
    if contract_arg.strip():
        for ca in (x.strip() for x in contract_arg.split(",") if x.strip()):
            if normalize_spec_key(Path(ca), repo) not in sf_map:
                return f"STAGE1_SPEC_CONTRACT_NOT_APPROVED: contract '{ca}' not in approved Stage 1 spec set"
    for spec_key, exp_sha in sorted(sf_map.items()):
        doc_p = Path(spec_key) if Path(spec_key).is_absolute() else (repo / spec_key)
        if not doc_p.is_file():
            return f"STAGE1_SPEC_DOC_MISSING: spec file '{doc_p}' not found"
        act_sha = file_sha256(doc_p)
        if not exp_sha or exp_sha != act_sha:
            return f"STAGE1_SPEC_HASH_DRIFT: spec '{doc_p.name}' modified after reviewer approval ({exp_sha[:12]} != {act_sha[:12]})"
    return None


def _args_to_sub_pos(args: Any) -> List[str]:
    cmd = str(getattr(args, "cmd", "") or "").strip()
    act = str(getattr(args, "action", "") or "").strip()
    return [cmd, act] if act else ([cmd] if cmd else [])


def enforce_cli_agent_boundary(
    args: Any, *, repo: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None,
    state_dir: Optional[Path] = None, raw_argv: Optional[Sequence[str]] = None,
) -> Optional[str]:
    """Direct-CLI agent boundary for hookless CLIs; exempts guard-tool IDE hooks."""
    if not is_agent_session():
        return None
    cmd = str(getattr(args, "cmd", "") or "").strip()
    if cmd == "guard-tool":
        return None
    sub_pos = _args_to_sub_pos(args)
    if cmd in ("install", "uninstall", "bind", "init", "unlock-fraud", "set-owner-unlock-token"):
        return f"FORBIDDEN_OWNER_ONLY_COMMAND: '1gov {cmd}' is restricted to Owner (LAW-13.1/15)"
    if sub_pos[:2] == ["workflow", "next"] and effective_session_role() != "orchestrator":
        return "FORBIDDEN_WORKFLOW_NEXT_ROLE: only orchestrator or Owner may advance workflow state (LAW-02.4)"
    raw_role = os.environ.get("ONEGOV_ROLE", "").strip()
    if raw_role:
        try:
            if raw_role in ROLE_ORDER:
                base_id = str(load_role_profile(raw_role, PLUGIN_ROOT).get("role_id") or raw_role)
            elif repo is not None and state_dir is not None:
                base_id = str(resolve_effective_role(repo, state_dir, raw_role, PLUGIN_ROOT, policy=policy).get("base_role_id") or raw_role)
            else:
                return f"UNKNOWN_ROLE_FORBIDDEN: untrusted or unknown ONEGOV_ROLE '{raw_role}'"
        except (ValueError, FileNotFoundError) as exc:
            return f"UNKNOWN_ROLE_FORBIDDEN: {exc}"
        if rerr := check_1gov_role_rbac(base_id, sub_pos, list(raw_argv or ())):
            return rerr
    if repo is not None and state_dir is not None:
        repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
        for attr, is_doc in (("out", False), ("worktree_root", False), ("doc", True)):
            val = getattr(args, attr, None)
            if isinstance(val, str) and val.strip():
                out_p = Path(val.strip()) if Path(val.strip()).is_absolute() else (Path.cwd() / val.strip())
                if oerr := check_1gov_out_target(sub_pos, out_p, repo_real, state_real, policy, is_doc_flag=is_doc):
                    return oerr
    return None


def capture_verify_evidence(
    repo: Path, state_dir: Path, policy: Dict[str, Any], *,
    stage_id: str, acc_id: str, out_name: str, cmd: str, role: str = "verifier",
) -> Tuple[int, Dict[str, Any]]:
    """Run runtime_probe-guarded verification command with isolated temp caches and write redacted evidence."""
    sid = validate_safe_id(stage_id, "stage_id")
    if not _ACC_ID_RE.match(acc_id.strip()):
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"INVALID_ACC_ID: '{acc_id}'"}
    if not _SAFE_FNAME_RE.match(out_name.strip()) or "/" in out_name or "\\" in out_name or ".." in out_name:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"INVALID_OUT_NAME: '{out_name}'"}
    guard = check_destructive_command(cmd, repo, state_dir, role=role, policy=policy, stage_id=sid)
    if not guard["passed"]:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": "; ".join(guard["violations"]), "guard": guard}
    pre_sha = compute_repo_snapshot_sha(repo)
    with tempfile.TemporaryDirectory(prefix="1gov-probe-cache-") as tmp_c:
        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "MYPY_CACHE_DIR": os.path.join(tmp_c, "mypy"),
            "RUFF_CACHE_DIR": os.path.join(tmp_c, "ruff"),
            "PYTEST_ADDOPTS": "-p no:cacheprovider",
        }
        proc = exec_guarded_command(cmd, repo, timeout=180, env=env)
    post_sha = compute_repo_snapshot_sha(repo)
    if post_sha != pre_sha:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"READ_ONLY_ROLE_MUTATION_DETECTED: probe command mutated repo ({pre_sha[:12]} != {post_sha[:12]})"}
    out_dir = Path(state_dir) / "staging_evidence" / sid
    out_path = out_dir / out_name.strip()
    body = f"# ACC: {acc_id.strip()}\n# EXIT_CODE: {proc.returncode}\n\n## STDOUT\n{proc.stdout or ''}\n\n## STDERR\n{proc.stderr or ''}\n"
    red_body, _ = redact_secrets(body)
    atomic_write_text(out_path, red_body, secret_policy="redact")
    return 0, {
        "command": "verify", "action": "capture", "passed": True, "stage_id": sid, "acc_id": acc_id.strip(),
        "cmd_exit_code": proc.returncode, "evidence_path": str(out_path), "sha256": file_sha256(out_path),
        "repo_snapshot_sha": post_sha,
    }


def _resolve_wf_review_meta(raw_wf: Optional[str]) -> Tuple[Optional[Tuple[str, str, str, str]], Optional[str]]:
    key = (raw_wf or "stage2-review.yaml").strip()
    return (_WF_ALIAS_MAP[key], None) if key in _WF_ALIAS_MAP else (None, f"INVALID_REVIEW_WORKFLOW: '{key}'")


def _stage1_spec_capsule_info(repo: Path, state_dir: Path, policy: Dict[str, Any], stage_id: str) -> Tuple[Optional[Tuple[str, str, Dict[str, str]]], Optional[str]]:
    cap_p = Path(state_dir) / "capsules" / "review" / "review-capsule.json"
    cap = read_json(cap_p, default=None) if cap_p.is_file() and not cap_p.is_symlink() else None
    if not isinstance(cap, dict) or cap.get("review_subject") != "sdd_spec":
        return None, "STAGE1_SPEC_CAPSULE_MISMATCH: missing verified sdd_spec review-capsule.json"
    sf_map: Dict[str, str] = {}
    if isinstance(cap.get("spec_files_sha256"), dict):
        for k, v in cap["spec_files_sha256"].items():
            if str(k).strip() and str(v).strip():
                sf_map[normalize_spec_key(Path(str(k).strip()), repo)] = str(v).strip().lower()
    cpath = str(cap.get("contract_path") or "").strip()
    csha = str(cap.get("contract_sha256") or "").strip().lower()
    if not sf_map and cpath and csha:
        sf_map[normalize_spec_key(Path(cpath), repo)] = csha
    if not sf_map:
        return None, "STAGE1_SPEC_CAPSULE_INCOMPLETE: sdd_spec review-capsule.json contains no contract hashes"
    if not cpath or not csha:
        cpath, csha = next(iter(sf_map.items()))
    app = load_stage1_spec_approval(state_dir) or {}
    pending = [normalize_spec_key(Path(str(x).strip()), repo) for x in (app.get("pending_spec_files") or []) if str(x).strip()]
    missing = [x for x in pending if x not in sf_map]
    if missing:
        return None, f"STAGE1_SPEC_CAPSULE_INCOMPLETE: review-capsule.json missing pending spec file(s): {', '.join(missing)}"
    return (cpath, csha, sf_map), None


def _validate_five_whys(payload: Dict[str, Any], verdict: str) -> Optional[str]:
    rca = payload.get("root_cause_audit")
    if not isinstance(rca, dict) or (set(rca) - {"why_chain", "root_problem_confirmed", "dropped_intent_check"}):
        return "REVIEW_FIVE_WHYS_REQUIRED: payload.root_cause_audit object required with --require-five-whys"
    wc = rca.get("why_chain")
    rpc, dic = rca.get("root_problem_confirmed"), rca.get("dropped_intent_check")
    if (not isinstance(wc, list) or not (3 <= len(wc) <= 5)
            or any(not isinstance(s, str) or not (5 <= len(s.strip()) <= 160) for s in wc)
            or not isinstance(rpc, bool) or dic not in ("aligned", "drift_detected")):
        return "REVIEW_FIVE_WHYS_REQUIRED: root_cause_audit requires why_chain (3..5 items, 5..160 chars), boolean root_problem_confirmed, and dropped_intent_check in ('aligned','drift_detected')"
    if verdict == "approved":
        if rpc is not True:
            return "REVIEW_FIVE_WHYS_UNCONFIRMED: approved verdict requires root_problem_confirmed=true"
        if dic == "drift_detected":
            return "REVIEW_INTENT_DRIFT_BLOCKS_APPROVAL: dropped_intent_check='drift_detected' blocks approval"
    return None


def dispatch_review_handoff(
    *, ho: Dict[str, Any], repo: Path, policy: Dict[str, Any], state_dir: Path, workflow_arg: Optional[str],
    ctx_json: Dict[str, Any], env_check: Dict[str, Any], run_mandatory_fn: Callable[..., Dict[str, Any]],
    lock_fraud_fn: Callable[[Path, Path, str], Dict[str, Any]], run_script_fn: Callable[..., Dict[str, Any]],
    require_five_whys: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Unified Stage 1 (vision_prd/sdd_spec) & Stage 2 (code) review verdict dispatcher."""
    meta, werr = _resolve_wf_review_meta(workflow_arg)
    if werr or meta is None:
        return 1, {"command": "review", "passed": False, "error": werr}
    wf_file, wf_id, step_id, exp_subj = meta
    from_role = str(ho.get("from_role") or "").strip()
    try:
        rprof = resolve_effective_role(repo, state_dir, from_role, PLUGIN_ROOT, policy=policy)
    except (ValueError, FileNotFoundError) as exc:
        return 1, {"command": "review", "passed": False, "error": f"INVALID_REVIEWER_ROLE: {exc}"}
    if rprof.get("base_role_id") != "reviewer":
        return 1, {"command": "review", "passed": False, "error": f"FORBIDDEN_REVIEW_DISPATCH_ROLE: from_role '{from_role}' is not reviewer"}
    payload = ho.get("payload") if isinstance(ho.get("payload"), dict) else {}
    subj = payload.get("review_subject")
    subj_ok = (subj in (None, "code")) if exp_subj == "code" else (subj == exp_subj)
    if not subj_ok:
        return 1, {"command": "review", "passed": False, "error": f"REVIEW_SUBJECT_MISMATCH: workflow '{wf_id}' requires review_subject='{exp_subj}', got '{subj}'"}
    verdict = str(payload.get("verdict") or ho.get("status") or "")
    has_fraud = any(isinstance(d, dict) and d.get("error_class") == "confirmed_fraud" for d in (ho.get("defects") or []))
    tid, sid = str(ho.get("task_id") or "TASK-REVIEW").strip(), str(ho.get("stage_id") or "").strip()
    if verdict == "quarantined_fraud" or ho.get("status") == "quarantined_fraud" or has_fraud:
        q = lock_fraud_fn(state_dir, repo, tid)
        route_workflow_outcome(state_dir, wf_file, "confirmed_fraud", step_id=step_id)
        return 2, {"command": "review", "passed": False, "verdict": "quarantined_fraud", "workflow": wf_id, "quarantine": q}
    if require_five_whys and (ferr := _validate_five_whys(payload, verdict)):
        return 1, {"command": "review", "passed": False, "error": ferr, "workflow": wf_id, "verdict": verdict}
    ms = run_mandatory_fn(wf_file, ho, state_dir, ctx_json)
    ok = bool(env_check["passed"] and ms["passed"] and verdict == "approved")
    if ok and wf_id == "stage1/plan":
        sinfo, serr = _stage1_spec_capsule_info(repo, state_dir, policy, sid)
        if serr or sinfo is None:
            return 1, {"command": "review", "passed": False, "error": serr, "workflow": wf_id}
        record_stage1_spec_approved(state_dir, sid, sinfo[0], sinfo[1], spec_files_sha256=sinfo[2])
    if ok:
        out_key = "approved"
    elif ho.get("status") == "appealed" and wf_file == "stage2-review.yaml":
        out_key = "builder_disputes_scope"
    elif wf_file != "stage2-review.yaml":
        mode = str((policy.get("autonomy") or {}).get("mode") or "A2").strip().upper()
        max_tr = str(int((policy.get("budgets") or {}).get("max_tech_retries", 2)))
        br = run_script_fn("skills/1gov-debug/scripts/breaker-triage.py", ["evaluate", "--state-dir", str(state_dir), "--task-id", tid, "--error-class", "honest_technical", "--max-tech", max_tr, "--json"], state_dir=state_dir, task_id=tid, stage_id=sid or None)
        br_p = br.get("parsed") or {}
        if br.get("exit_code") == 2 or br_p.get("fraud_locked") is True:
            routing = route_workflow_outcome(state_dir, wf_file, "confirmed_fraud", step_id=step_id)
            return 2, {"command": "review", "passed": False, "verdict": "quarantined_fraud", "workflow": wf_id, "outcome": "confirmed_fraud", "breaker": br_p, "routing": routing}
        tripped = br_p.get("outcome") == "tech_budget_exceeded"
        out_key = {"A1": "ask_owner", "A2": "ask_owner", "A3": "route_to_inbox", "A4": "pause_checkpoint"}.get(mode, "ask_owner") if tripped else "rejected_technical"
    else:
        out_key = "rejected_technical"
    routing = route_workflow_outcome(state_dir, wf_file, out_key, step_id=step_id)
    return (0 if ok else 1), {"command": "review", "passed": ok, "workflow": wf_id, "verdict": verdict, "outcome": out_key, "envelope": env_check, "mandatory_skills": ms, "routing": routing}
