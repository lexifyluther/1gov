from __future__ import annotations

import hashlib, hmac, os, re, tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.budget_clock import open_pause_interval
from onegov.common import atomic_write_json, atomic_write_text, file_sha256, normalize_spec_key, read_json, redact_secrets, run_git, utc_now_iso, validate_safe_id
from onegov.display_isolation import build_display_isolation, load_capture_manifest, load_debug_progress, record_capture_manifest_entry, record_debug_progress, record_verify_progress, resume_debug_progress, save_debug_progress
from onegov.guard_cmd import check_destructive_command, exec_guarded_command
from onegov.receipt_auth import compute_repo_snapshot_sha, sign_record
from onegov.review_dispatch import dispatch_review_handoff as _dispatch_review_handoff
from onegov.roles_data import ROLE_ORDER, check_1gov_out_target, check_1gov_role_rbac, load_policy_docs_safe, load_role_profile
from onegov.roles_lease import resolve_session_role_lease
from onegov.roles_project import resolve_effective_role
from onegov.roles_session import FORBIDDEN_SUBAGENT_ROLES, SessionKind, classify_session, extract_session_identity, normalize_role_id
from onegov.router import load_workflow_state
from onegov.state import load_stage1_spec_approval

_ACC_ID_RE = re.compile(r"\AACC-[A-Za-z0-9._-]+\Z")
_SAFE_FNAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")

def record_debug_snapshot(repo: Path, state_dir: Path, task_id: str) -> Path:
    safe_tid = validate_safe_id(task_id.strip() or "TASK-DEBUG", "task_id")
    snap_sha = compute_repo_snapshot_sha(repo)
    sp = Path(state_dir) / "debug" / f"{safe_tid}-snapshot.json"
    atomic_write_json(sp, {"task_id": safe_tid, "repo_snapshot_sha": snap_sha, "recorded_at_utc": utc_now_iso()}, secret_policy="redact")
    record_debug_progress(state_dir, safe_tid, phase="snapshot", repo_snapshot_sha=snap_sha, repo=repo)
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
    body = {
        "schema_version": "2.4", "status": "pending_review", "stage_id": stage_id,
        "pending_spec_files": norm_files, "primary_tasks_path": str(primary_tasks_path or "").strip(),
        "has_visual_acc": bool(has_visual_acc or norm_vis), "visual_acc_ids": norm_vis,
        "updated_at_utc": utc_now_iso(),
    }
    atomic_write_json(p, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="redact")
    return p

def record_stage1_spec_approved(
    state_dir: Path, stage_id: str, spec_doc_path: str, spec_doc_sha256: str, *,
    spec_files_sha256: Optional[Dict[str, str]] = None,
    spec_files_byte_len: Optional[Dict[str, int]] = None,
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
    bl_map = {str(k).strip(): int(v) for k, v in spec_files_byte_len.items() if str(k).strip()} if isinstance(spec_files_byte_len, dict) else {k: fp.stat().st_size for k in sf_map if (fp := Path(k)).is_file() and not fp.is_symlink()}
    eff_pending = list(dict.fromkeys(str(x).strip() for x in (prev.get("pending_spec_files") or []) if str(x).strip())) if pending_spec_files is None else list(dict.fromkeys(str(x).strip() for x in pending_spec_files if str(x).strip()))
    eff_tasks = str(prev.get("primary_tasks_path") or "").strip() if primary_tasks_path is None else str(primary_tasks_path).strip()
    eff_vis_ids = sorted({str(x).strip() for x in (prev.get("visual_acc_ids") or []) if str(x).strip()}) if visual_acc_ids is None else sorted({str(x).strip() for x in visual_acc_ids if str(x).strip()})
    eff_has_vis = (bool(prev.get("has_visual_acc", False)) or bool(eff_vis_ids)) if has_visual_acc is None else bool(has_visual_acc)
    now = utc_now_iso()
    body: Dict[str, Any] = {
        "schema_version": "2.4", "status": "approved", "stage_id": stage_id,
        "pending_spec_files": eff_pending, "primary_tasks_path": eff_tasks,
        "spec_doc_path": spec_doc_path, "spec_doc_sha256": str(spec_doc_sha256).strip().lower(),
        "spec_files_sha256": sf_map, "stage1_prefix_sha256": dict(sf_map),
        "stage1_prefix_byte_len": bl_map, "convergence_round": 0,
        "has_visual_acc": eff_has_vis, "visual_acc_ids": eff_vis_ids,
        "approved_at_utc": now, "updated_at_utc": now,
    }
    atomic_write_json(p, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="redact")
    return p

def verify_stage1_spec_approved_for_worktree(repo: Path, state_dir: Path, policy: Dict[str, Any], *, stage_id: str = "", contract_arg: str = "") -> Optional[str]:
    app = load_stage1_spec_approval(state_dir)
    wf = load_workflow_state(state_dir)
    wf_id = str((wf or {}).get("workflow_id") or "")
    if app is None and not wf_id.startswith("stage1/"):
        return None
    if isinstance(app, dict) and app.get("status") == "tampered":
        return str(app.get("error") or "STAGE1_SPEC_APPROVAL_HMAC_INVALID")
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
    p_shas = {normalize_spec_key(Path(str(k).strip()), repo): str(v).strip().lower() for k, v in (app.get("stage1_prefix_sha256") or {}).items() if str(k).strip()} if isinstance(app.get("stage1_prefix_sha256"), dict) else {}
    p_lens = {normalize_spec_key(Path(str(k).strip()), repo): int(v) for k, v in (app.get("stage1_prefix_byte_len") or {}).items() if str(k).strip()} if isinstance(app.get("stage1_prefix_byte_len"), dict) else {}
    if contract_arg.strip():
        for ca in (x.strip() for x in contract_arg.split(",") if x.strip()):
            if normalize_spec_key(Path(ca), repo) not in sf_map:
                return f"STAGE1_SPEC_CONTRACT_NOT_APPROVED: contract '{ca}' not in approved Stage 1 spec set"
    for spec_key, exp_sha in sorted(sf_map.items()):
        doc_p = Path(spec_key) if Path(spec_key).is_absolute() else (repo / spec_key)
        if not doc_p.is_file():
            return f"STAGE1_SPEC_DOC_MISSING: spec file '{doc_p}' not found"
        if spec_key in p_shas and spec_key in p_lens:
            raw_b = doc_p.read_bytes()
            plen, psha = p_lens[spec_key], p_shas[spec_key]
            if len(raw_b) < plen or not hmac.compare_digest(hashlib.sha256(raw_b[:plen]).hexdigest(), psha):
                return f"STAGE1_PREFIX_TAMPERED: locked Stage 1 prefix of '{doc_p.name}' was mutated"
        act_sha = file_sha256(doc_p)
        if not exp_sha or exp_sha != act_sha:
            return f"STAGE1_SPEC_HASH_DRIFT: spec '{doc_p.name}' modified after reviewer approval ({exp_sha[:12]} != {act_sha[:12]})"
    return None

def _args_to_sub_pos(args: Any) -> List[str]:
    cmd, act = str(getattr(args, "cmd", "") or "").strip(), str(getattr(args, "action", "") or "").strip()
    return [cmd, act] if act else ([cmd] if cmd else [])

def _resolve_base_role_id(
    eff_role: str, repo: Optional[Path], policy: Optional[Dict[str, Any]], state_dir: Optional[Path],
) -> Tuple[str, Optional[str]]:
    try:
        if eff_role in ROLE_ORDER:
            return str(load_role_profile(eff_role, PLUGIN_ROOT).get("role_id") or eff_role), None
        if repo is not None and state_dir is not None:
            return str(resolve_effective_role(repo, state_dir, eff_role, PLUGIN_ROOT, policy=policy).get("base_role_id") or eff_role), None
        return "", f"UNKNOWN_ROLE_FORBIDDEN: untrusted or unknown ONEGOV_ROLE '{eff_role}'"
    except (ValueError, FileNotFoundError) as exc:
        return "", f"UNKNOWN_ROLE_FORBIDDEN: {exc}"

def _resolve_cli_agent_role(
    kind: SessionKind, eff_role: Optional[str], repo: Optional[Path],
    policy: Optional[Dict[str, Any]], state_dir: Optional[Path],
) -> Tuple[SessionKind, str, bool, Optional[str]]:
    conv_id, root_id, is_sub = extract_session_identity()
    env_role = normalize_role_id(os.environ.get("ONEGOV_ROLE"))
    if is_sub:
        if env_role in FORBIDDEN_SUBAGENT_ROLES:
            return kind, "scout", True, f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent cannot assume role '{env_role}'"
        if env_role:
            _, verr = _resolve_base_role_id(env_role, repo, policy, state_dir)
            if verr:
                return kind, "", True, verr
        if state_dir is not None:
            lres = resolve_session_role_lease(
                state_dir, conv_id=conv_id, root_conv_id=root_id, is_subagent=True, l1_role=env_role or None,
            )
            if not lres["passed"]:
                return kind, "scout", True, str(lres.get("error") or "ROLE_LEASE_HMAC_INVALID")
            eff_role = str(lres.get("role_id") or "scout")
            kind = SessionKind.DELEGATED_ROLE if lres.get("leased") else SessionKind.EXPLICIT_UNLABELED_AGENT
    if kind == SessionKind.DELEGATED_ROLE and eff_role:
        base_id, berr = _resolve_base_role_id(eff_role, repo, policy, state_dir)
        if berr:
            return kind, "", is_sub, berr
    else:
        base_id = "scout" if kind == SessionKind.EXPLICIT_UNLABELED_AGENT else "orchestrator"
    if is_sub and base_id in FORBIDDEN_SUBAGENT_ROLES:
        return kind, "scout", True, f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent cannot assume role '{base_id}'"
    return kind, base_id, is_sub, None

def resolve_runtime_session_role(
    state_dir: Optional[Path] = None, *, repo: Optional[Path] = None,
    policy: Optional[Dict[str, Any]] = None, explicit: Optional[str] = None,
) -> Optional[str]:
    kind, eff_role, _ = classify_session(explicit_role=explicit)
    if kind == SessionKind.HUMAN_OWNER:
        return None
    conv_id, root_id, is_sub = extract_session_identity()
    if not is_sub:
        return eff_role
    env_role, exp_role = normalize_role_id(os.environ.get("ONEGOV_ROLE")), normalize_role_id(explicit)
    if env_role in FORBIDDEN_SUBAGENT_ROLES or exp_role in FORBIDDEN_SUBAGENT_ROLES:
        return "scout"
    l1_role = env_role or exp_role or None
    if state_dir is not None:
        lres = resolve_session_role_lease(
            state_dir, conv_id=conv_id, root_conv_id=root_id, is_subagent=True, l1_role=l1_role,
        )
        if not lres["passed"]:
            return "scout"
        leased = normalize_role_id(lres.get("role_id"))
        if not leased or leased in FORBIDDEN_SUBAGENT_ROLES:
            return "scout"
        if leased not in ROLE_ORDER:
            base_id, berr = _resolve_base_role_id(leased, repo, policy, state_dir)
            if berr or base_id in FORBIDDEN_SUBAGENT_ROLES:
                return "scout"
        return leased
    return eff_role

resolve_effective_cli_role = resolve_runtime_session_role

def enforce_cli_agent_boundary(
    args: Any, *, repo: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None,
    state_dir: Optional[Path] = None, raw_argv: Optional[Sequence[str]] = None,
) -> Optional[str]:
    kind, eff_role, _ = classify_session()
    if kind == SessionKind.HUMAN_OWNER:
        return None
    cmd = str(getattr(args, "cmd", "") or "").strip()
    if cmd == "guard-tool":
        return None
    sub_pos = _args_to_sub_pos(args)
    if cmd in ("install", "uninstall", "bind", "init", "unlock-fraud", "set-owner-unlock-token"):
        return f"FORBIDDEN_OWNER_ONLY_COMMAND: '1gov {cmd}' is restricted to Owner (LAW-13.1/15)"
    if tuple(sub_pos[:2]) in (("breaker", "unlock-fraud"), ("breaker", "set-owner-unlock-token"), ("breaker", "reset-tech"), ("waiver", "add"), ("waiver", "archive-revoked")):
        return f"FORBIDDEN_OWNER_ONLY_COMMAND: '1gov {' '.join(sub_pos[:2])}' is restricted to Owner (LAW-13.1/15)"
    kind, base_id, is_sub, rerr_role = _resolve_cli_agent_role(kind, eff_role, repo, policy, state_dir)
    if rerr_role:
        return rerr_role
    if sub_pos[:2] == ["workflow", "next"] and base_id != "orchestrator":
        return "FORBIDDEN_WORKFLOW_NEXT_ROLE: only orchestrator or Owner may advance workflow state (LAW-02.4)"
    if sub_pos[:2] == ["session", "bind-role"]:
        if is_sub or base_id != "orchestrator":
            return f"FORBIDDEN_ROLE_1GOV_SUBCMD: role '{base_id}' cannot run '1gov session bind-role' (Owner or root orchestrator only)"
        if (target_r := normalize_role_id(getattr(args, "role", None))) in FORBIDDEN_SUBAGENT_ROLES:
            return f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent lease cannot target role '{target_r}'"
    if not (kind == SessionKind.NATIVE_CLI_TOP_LEVEL_AGENT and tuple(sub_pos[:2]) in (("ratchet", "verify"), ("verify", "capture"))):
        if rerr := check_1gov_role_rbac(base_id, sub_pos, list(raw_argv or ())):
            return rerr
    if repo is not None and state_dir is not None:
        repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
        for attr, is_doc in (("out", False), ("worktree_root", False), ("doc", True)):
            val = getattr(args, attr, None)
            if isinstance(val, str) and val.strip():
                out_p = Path(val.strip()) if Path(val.strip()).is_absolute() else (repo_real / val.strip())
                if oerr := check_1gov_out_target(sub_pos, out_p, repo_real, state_real, policy, is_doc_flag=is_doc):
                    return oerr
    return None

def capture_verify_evidence(
    repo: Path, state_dir: Path, policy: Dict[str, Any], *,
    stage_id: str, acc_id: str, out_name: str, cmd: str, role: str = "verifier",
) -> Tuple[int, Dict[str, Any]]:
    sid = validate_safe_id(stage_id, "stage_id")
    if not _ACC_ID_RE.match(acc_id.strip()):
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"INVALID_ACC_ID: '{acc_id}'"}
    if not _SAFE_FNAME_RE.match(out_name.strip()) or "/" in out_name or "\\" in out_name or ".." in out_name:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"INVALID_OUT_NAME: '{out_name}'"}
    guard = check_destructive_command(cmd, repo, state_dir, role=role, policy=policy, stage_id=sid)
    if not guard["passed"]:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": "; ".join(guard["violations"]), "guard": guard}
    pre_sha, iso = compute_repo_snapshot_sha(repo), build_display_isolation(cmd=cmd)
    try:
        with tempfile.TemporaryDirectory(prefix="1gov-probe-cache-") as tmp_c:
            env = {**os.environ, **iso["injected_env"], "PYTHONDONTWRITEBYTECODE": "1", "MYPY_CACHE_DIR": os.path.join(tmp_c, "mypy"), "RUFF_CACHE_DIR": os.path.join(tmp_c, "ruff"), "PYTEST_ADDOPTS": "-p no:cacheprovider"}
            proc = exec_guarded_command(cmd, repo, timeout=180, env=env, wrapper_prefix=iso["wrapper_prefix"])
    except ValueError as exc:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": str(exc), "display_isolation": iso}
    post_sha = compute_repo_snapshot_sha(repo)
    if post_sha != pre_sha:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"READ_ONLY_ROLE_MUTATION_DETECTED: probe command mutated repo ({pre_sha[:12]} != {post_sha[:12]})"}
    idx_doc = read_json(Path(state_dir) / "verify" / sid / "rounds.json", default=None)
    rnum = int(idx_doc.get("latest_round", 1)) if isinstance(idx_doc, dict) else 1
    stg_root = Path(state_dir) / "staging_evidence"
    r_stg = stg_root / sid / f"round-{rnum:03d}"
    use_round = r_stg.is_dir() and not r_stg.is_symlink()
    out_path = (r_stg if use_round else (stg_root / sid)) / out_name.strip()
    if any(p.is_symlink() for p in (stg_root, stg_root / sid, out_path.parent, out_path)):
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: symlink '{out_path}'"}
    body = f"# ACC: {acc_id.strip()}\n# EXIT_CODE: {proc.returncode}\n\n## STDOUT\n{proc.stdout or ''}\n\n## STDERR\n{proc.stderr or ''}\n"
    atomic_write_text(out_path, redact_secrets(body)[0], secret_policy="redact")
    ev_sha, ev_size = file_sha256(out_path), out_path.stat().st_size
    try:
        manifest_p = record_capture_manifest_entry(state_dir, sid, rnum, acc_id=acc_id.strip(), evidence_file=out_path, sha256=ev_sha, size_bytes=ev_size, channel="shell_capture", provenance_tier="EP-1", host_facts_verified=True, exit_code=proc.returncode, round_scoped=use_round)
        record_verify_progress(state_dir, sid, rnum, status="capturing", acc_id=acc_id.strip(), evidence_file=str(out_path), sha256=ev_sha, display_isolation=iso, capture_manifest_required=True, provenance_tier="EP-1")
    except ValueError as exc:
        return 1, {"command": "verify", "action": "capture", "passed": False, "error": str(exc), "display_isolation": iso}
    return 0, {"command": "verify", "action": "capture", "passed": True, "stage_id": sid, "acc_id": acc_id.strip(), "cmd_exit_code": proc.returncode, "evidence_path": str(out_path), "capture_manifest_path": str(manifest_p), "sha256": ev_sha, "repo_snapshot_sha": post_sha, "display_isolation": iso, "round": rnum, "provenance_tier": "EP-1"}

def dispatch_review_handoff(
    *, ho: Dict[str, Any], repo: Path, policy: Dict[str, Any], state_dir: Path, workflow_arg: Optional[str],
    ctx_json: Dict[str, Any], env_check: Dict[str, Any], run_mandatory_fn: Callable[..., Dict[str, Any]],
    lock_fraud_fn: Callable[[Path, Path, str], Dict[str, Any]], run_script_fn: Callable[..., Dict[str, Any]],
    require_five_whys: bool = False,
    open_pause_fn: Optional[Callable[..., Any]] = None,
    record_spec_approved_fn: Optional[Callable[..., Any]] = None,
    forbid_fresh_skip: bool = True,
    reviewer_session: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    return _dispatch_review_handoff(
        ho=ho, repo=repo, policy=policy, state_dir=state_dir, workflow_arg=workflow_arg,
        ctx_json=ctx_json, env_check=env_check, run_mandatory_fn=run_mandatory_fn,
        lock_fraud_fn=lock_fraud_fn, run_script_fn=run_script_fn, require_five_whys=require_five_whys,
        open_pause_fn=(open_pause_interval if open_pause_fn is None else open_pause_fn),
        record_spec_approved_fn=(record_stage1_spec_approved if record_spec_approved_fn is None else record_spec_approved_fn),
        forbid_fresh_skip=forbid_fresh_skip, reviewer_session=reviewer_session,
    )
