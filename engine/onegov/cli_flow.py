from __future__ import annotations

import argparse, hashlib, hmac, json, os, shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.budget import check_budget_limits, check_spike_expiry, release_task_budget
from onegov.capsule import build_index
from onegov.cli_capsule import handoff_route_outcome as _handoff_route_outcome, maybe_create_restore_tag as _maybe_create_restore_tag
from onegov.cli_ops import TYPE_TO_WF, collect_git_changed_blobs, evaluate_checks, load_context_json, load_structured, reap_children, repo_head_sha, resolve_merge_base, resolve_structured_arg, resolve_task_scope, run_honesty_check, run_mandatory_check, run_scope_check, script_resp
from onegov.common import atomic_write_json, bounded_checkpoint_id, check_agent_out_path, is_agent_session, is_int, is_protected_governance_rel, read_json, redact_secrets, run_git, utc_now_iso, validate_safe_id
from onegov.display_isolation import save_debug_progress
from onegov.gates import check_cli_root_hygiene, check_destructive_command, check_handoff_envelope, classify_risk_tier, run_bundled_script, run_v0_sync_governance, scan_secrets_in_blobs, validate_project_policy
from onegov.gates_v1 import run_v1_arch_and_comment_lint, run_v1_public_hygiene
from onegov.guard_runners import resolve_runner_extra_roots
from onegov.integrity import verify_runtime_integrity
from onegov.merge_gates import check_merge_review_verify, check_merge_tier_evidence, load_integrated_source_tasks, record_merge_clearance
from onegov.owner_profile import archive_closed_stage_state
from onegov.receipt_auth import compute_repo_snapshot_sha
from onegov.roles_flow import capture_verify_evidence, dispatch_review_handoff, resolve_runtime_session_role, verify_repo_unchanged
from onegov.roles_project import resolve_effective_role
from onegov.roles_session import normalize_role_id
from onegov.router import load_workflow_state, route_workflow_outcome
from onegov.router_receipts import sign_sealed_handoff_receipt
from onegov.state import append_telemetry_event, get_task_appeal_count, has_active_fraud_locks, load_stage1_spec_approval, record_task_appeal, record_tier_s_merge, reset_salami_ledger, save_checkpoint, verify_waivers
from onegov.targets import validate_repo_cwd
from onegov.verify_gates import check_verify_prerequisites, latest_sealed_verify_round, mark_round_finalized, record_ratchet_receipt, record_round_escaped_defects, sign_sealed_debug_packet

def _eff_tid(args: argparse.Namespace) -> Optional[str]:
    return getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None
def _repo_rel(raw: Optional[str], repo: Path) -> str:
    s = (raw or "").strip()
    return str(repo / s) if (s and s != "-" and not Path(s).is_absolute() and not Path(s).exists() and not Path(s).is_symlink() and ((repo / s).exists() or (repo / s).is_symlink())) else s
def _load_structured_input(cmd: str, path_arg: Optional[str], use_stdin: bool) -> Tuple[Any, Optional[Dict[str, Any]]]:
    try:
        return load_structured(resolve_structured_arg(path_arg, use_stdin=use_stdin)), None
    except ValueError as exc:
        return None, {"command": cmd, "passed": False, "error": str(exc)}
def _infer_appeal_wf(state_dir: Path) -> str:
    wf_id = str(load_workflow_state(state_dir).get("workflow_id") or "").strip()
    return {"stage2/verify": "stage2-verify.yaml", "stage2/converge": "stage2-converge.yaml"}.get(wf_id, "stage2-review.yaml")

def handle_handoff(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    ho, ierr = _load_structured_input("handoff", _repo_rel(getattr(args, "input", None), repo), bool(getattr(args, "stdin", False)))
    if ierr is not None:
        return 1, ierr
    ho_type, arg_type = str(ho.get("handoff_type", "") if isinstance(ho, dict) else "").strip(), str(args.type or "").strip()
    if arg_type and ho_type and arg_type != ho_type:
        return 1, {"command": "handoff", "passed": False, "error": f"HANDOFF_TYPE_ARG_MISMATCH: --type '{arg_type}' != handoff_type '{ho_type}'"}
    htype_raw = ho_type or arg_type
    if isinstance(ho, dict):
        for rk in ("from_role", "to_role"):
            if isinstance(ho.get(rk), str) and ho[rk].strip().lower().startswith("1gov-"):
                ho[rk] = normalize_role_id(ho[rk])
    env, (_, sec_hits) = check_handoff_envelope(ho, policy), redact_secrets(json.dumps(ho, ensure_ascii=False))
    wf_n = args.workflow or (_infer_appeal_wf(state_dir) if htype_raw == "appeal_packet" else TYPE_TO_WF.get(htype_raw, ""))
    tid = (getattr(args, "task_id", None) or (str(ho.get("task_id") or "") if isinstance(ho, dict) else "")).strip() or None
    ctx = dict(load_context_json(args) or {})
    ctx.setdefault("commit_sha", repo_head_sha(repo))
    if tid and "task_appeal_count" not in ctx:
        ctx["task_appeal_count"] = get_task_appeal_count(state_dir, tid)
    ms = run_mandatory_check(wf_n, ho, state_dir, ctx) if wf_n else {"passed": False, "error": "UNKNOWN_WORKFLOW_FOR_HANDOFF: pass --workflow"}
    bud, spk, ro_chk = check_budget_limits(state_dir, tid, policy), check_spike_expiry(state_dir, tid), {"passed": True}
    if htype_raw == "debug_packet" and isinstance(ho, dict) and (fr := normalize_role_id(str(ho.get("from_role") or ""))):
        try:
            if resolve_effective_role(repo, state_dir, fr, PLUGIN_ROOT, policy=policy).get("base_role_id") == "debugger":
                ro_chk = verify_repo_unchanged(repo, state_dir, tid or "")
        except (ValueError, FileNotFoundError) as exc:
            ro_chk = {"passed": False, "error": f"INVALID_DEBUG_ROLE: {exc}"}
    pre_ok = bool(env["passed"] and ms["passed"] and not sec_hits and bud["passed"] and spk["passed"] and ro_chk["passed"])
    appeal = (record_task_appeal(state_dir, tid, str(ho.get("handoff_id") or "")) if pre_ok else {"passed": get_task_appeal_count(state_dir, tid) == 0}) if (ho_type == "appeal_packet" and tid) else {"passed": True}
    ok, sealed_path, sealed_rcpt, cleaned, indexes, route_res = bool(pre_ok and appeal.get("passed", True)), None, None, None, [], None
    if ok:
        htype = validate_safe_id(htype_raw or "handoff", "handoff_type")
        sid = (str(ho.get("stage_id") or "") if isinstance(ho, dict) else "").strip() or None
        if args.cleanup_spike_scratch and tid and (t_sc := state_dir / "scratch" / validate_safe_id(tid, "task_id")).is_dir():
            shutil.rmtree(t_sc, ignore_errors=True)
            cleaned = str(t_sc)
        if args.build_index:
            min_l, pay = int(policy.get("size_caps", {}).get("index_sharding_min_lines", 250)), ho.get("payload") if isinstance(ho.get("payload"), dict) else {}
            for rk in ("overview_doc_ref", "spike_summary_ref", "parallel_contracts_ref", "repro_spec_ref"):
                if isinstance(rv := pay.get(rk), str) and rv.strip() and (fp := Path(rv.strip()) if Path(rv.strip()).is_absolute() else (repo / rv.strip())).is_file():
                    indexes.append(build_index(fp, min_lines=min_l))
        if wf_n:
            route_res = route_workflow_outcome(state_dir, wf_n, _handoff_route_outcome(ho, htype, wf_n, policy), handoff_type=htype, task_id=tid, stage_id=sid)
            ok = bool(route_res.get("passed"))
        if ok:
            sealed_path, head_sha = state_dir / "handoffs" / f"{htype}.json", repo_head_sha(repo) or ""
            atomic_write_json(sealed_path, ho, secret_policy="reject")
            wf_id_str = (str(route_res.get("workflow_id") or "").strip() if isinstance(route_res, dict) else "") or None
            if htype == "debug_packet" and (dbg_tid := tid or str(ho.get("task_id") or "").strip()):
                sealed_rcpt = sign_sealed_debug_packet(state_dir, ho, head_sha=head_sha, task_id=dbg_tid, stage_id=sid or "")
                pay = ho.get("payload") if isinstance(ho.get("payload"), dict) else {}
                save_debug_progress(state_dir, dbg_tid, phase=("diagnosed" if bool(pay.get("fix_delegated_to_builder")) else "sealed"), repro_spec_ref=(str(pay.get("repro_spec_ref") or "").strip() or None), repo=repo)
            else:
                sealed_rcpt = sign_sealed_handoff_receipt(state_dir, ho, head_sha=head_sha, task_id=tid, stage_id=sid, workflow_id=wf_id_str)
            save_checkpoint(state_dir, bounded_checkpoint_id("handoff", htype), {"handoff_id": ho.get("handoff_id"), "path": str(sealed_path)})
            if tid:
                release_task_budget(state_dir, tid)
    ft_err = (env.get("four_tier_prevention") or {}).get("error") if isinstance(env.get("four_tier_prevention"), dict) else None
    rt_err = str(route_res.get("error")) if (isinstance(route_res, dict) and not route_res.get("passed") and route_res.get("error")) else None
    top_err = (ro_chk.get("error") if not ro_chk.get("passed") else None) or (ft_err if not env.get("passed") else None) or rt_err
    return (0 if ok else 1), {"command": "handoff", "passed": ok, **({"error": top_err} if top_err else {}), "envelope": env, "mandatory_skills": ms, "budget": bud, "spike": spk, "repo_unchanged": ro_chk, "appeal": appeal, "secret_findings": sec_hits, "routing": route_res, "sealed_path": str(sealed_path) if sealed_path else None, "sealed_receipt_path": str(sealed_rcpt) if sealed_rcpt else None, "cleaned_scratch": cleaned, "indexes": indexes}
def _lock_confirmed_fraud(state_dir: Path, repo: Path, raw_tid: str, stage_id: Optional[str] = None) -> Dict[str, Any]:
    try:
        tid = validate_safe_id(raw_tid, "task_id")
    except ValueError:
        tid = f"FRAUD-{hashlib.sha256((raw_tid or stage_id or 'fraud').encode('utf-8')).hexdigest()[:12]}"
    br = run_bundled_script("skills/1gov-debug/scripts/breaker-triage.py", ["evaluate", "--state-dir", str(state_dir), "--task-id", tid, "--error-class", "confirmed_fraud", "--repo", str(repo), "--json"], state_dir=state_dir, stage_id=stage_id, task_id=tid, workflow_id="stage2/debug", commit_sha=(repo_head_sha(repo) or None))
    parsed = br.get("parsed") if isinstance(br.get("parsed"), dict) else {}
    if br.get("exit_code") != 2 or parsed.get("fraud_locked") is not True:
        fb = {"schema_version": "2.4", "task_id": tid, "fraud_locked": True, "error_class": "confirmed_fraud", "infra_retries": 0, "tech_retries": 0, "locked_reason": "fail_closed_fallback"}
        atomic_write_json(state_dir / "breakers" / f"{tid}.json", fb, secret_policy="redact")
        return fb
    return parsed
def handle_ratchet(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    erole, eff_cwd = resolve_runtime_session_role(state_dir, repo=repo, policy=policy), (Path(args.cwd).resolve() if args.cwd else repo.resolve())
    guard_role = "builder" if erole == "orchestrator" else erole
    if cerr := validate_repo_cwd(str(eff_cwd), repo, require_exists=False)[1]:
        return 1, {"command": "ratchet", "passed": False, "error": f"{'INVALID_RATCHET_CWD_PROTECTED' if 'PROTECTED' in cerr else 'INVALID_RATCHET_CWD_OUTSIDE_REPO'}: {eff_cwd}"}
    tid = _eff_tid(args)
    sid = (getattr(args, "stage_id", None) or os.environ.get("ONEGOV_STAGE_ID") or "").strip() or None
    eff_sc, eff_fb = resolve_task_scope(state_dir, tid, getattr(args, "effective_scope", None), "")
    tsc, tfb = [x.strip() for x in eff_sc.split(",") if x.strip()] or None, [x.strip() for x in eff_fb.split(",") if x.strip()] or None
    r_roots, herr = resolve_runner_extra_roots(policy, repo)
    if herr:
        return 1, {"command": "ratchet", "passed": False, "error": herr}
    for lbl, cmd in (("--before-cmd", getattr(args, "before_cmd", "")), ("--after-cmd", getattr(args, "after_cmd", "")), ("--test-cmd", getattr(args, "test_cmd", ""))):
        if (cmd or "").strip() and not (g := check_destructive_command(cmd, repo, state_dir, role=guard_role, task_scope=tsc, task_forbidden=tfb, init_cwd=eff_cwd, policy=policy, runner_extra_roots=r_roots))["passed"]:
            return 1, {"command": "ratchet", "passed": False, "error": f"DESTRUCTIVE_RATCHET_CMD_BLOCKED ({lbl})", "violations": g["violations"]}
    use_ref = bool((getattr(args, "pre_fix_ref", "") or "").strip() or (getattr(args, "test_cmd", "") or "").strip())
    ra = ["--defect-id", args.defect_id, "--proof-kind", args.proof_kind, "--artifact", _repo_rel(args.artifact, repo), "--state-dir", str(state_dir), "--repo", str(repo), "--timeout", str(args.timeout), "--cwd", str(eff_cwd), "--json"] + (["--pre-fix-ref", getattr(args, "pre_fix_ref", "") or "", "--test-cmd", getattr(args, "test_cmd", "") or ""] if use_ref else ["--before-cmd", getattr(args, "before_cmd", "") or "", "--after-cmd", getattr(args, "after_cmd", "") or ""])
    code, body = script_resp("ratchet", run_bundled_script("skills/1gov-debug/scripts/ratchet-verify.py", ra, state_dir=state_dir, task_id=tid, stage_id=sid, workflow_id="stage2/debug", commit_sha=repo_head_sha(repo) or None))
    if code == 0 and args.require_fail_before_pass:
        rp = body.get("ratchet_proof") if isinstance(body.get("ratchet_proof"), dict) else body
        if not is_int(rp.get("failed_before_exit_code")) or not is_int(rp.get("passed_after_exit_code")) or rp["failed_before_exit_code"] == 0 or rp["passed_after_exit_code"] != 0:
            return 1, {**body, "passed": False, "error": "RATCHET_FAIL_BEFORE_PASS_NOT_PROVEN"}
    if code == 0 and args.verify_write_scope:
        body["write_scope"] = run_scope_check(repo, state_dir, args.base or "HEAD", tid, getattr(args, "effective_scope", None))
        if not body["write_scope"]["passed"]:
            return 1, {**body, "passed": False}
    if code == 0 and args.verify_mandatory_skills:
        if not args.handoff:
            return 1, {**body, "passed": False, "error": "MISSING_HANDOFF_FOR_MANDATORY_SKILLS"}
        body["mandatory_skills"] = run_mandatory_check("stage2-debug.yaml", load_structured(_repo_rel(args.handoff, repo)), state_dir, load_context_json(args))
        if not body["mandatory_skills"]["passed"]:
            return 1, {**body, "passed": False}
    if code == 0 and args.rerun_gates:
        col = collect_git_changed_blobs(repo, args.base or "HEAD", False)
        hg, sec = run_honesty_check(repo, state_dir, base=args.base or "HEAD", task_id=tid), scan_secrets_in_blobs(col["blobs"], repo_root=repo, scope_error=col["error"])
        body["rerun_gates"] = {"honesty": hg, "secrets_spdx": sec}
        if not (hg.get("passed") and sec["passed"]):
            return 1, {**body, "passed": False}
    if code == 0:
        rp = body.get("ratchet_proof") if isinstance(body.get("ratchet_proof"), dict) else body
        fb_rc, pa_rc = rp.get("failed_before_exit_code"), rp.get("passed_after_exit_code")
        if is_int(fb_rc) and int(fb_rc) != 0 and is_int(pa_rc) and int(pa_rc) == 0:
            rrec_p = record_ratchet_receipt(state_dir, defect_id=args.defect_id, kind=str(rp.get("proof_kind") or args.proof_kind), artifact_ref=str(rp.get("artifact_ref") or args.artifact), failed_before_exit_code=int(fb_rc), passed_after_exit_code=int(pa_rc), task_id=tid, stage_id=sid, pre_fix_sha=(str(body.get("pre_fix_sha") or "").strip() or None), commit_sha=(repo_head_sha(repo) or None))
            body["ratchet_receipt_path"] = str(rrec_p)
        if tid:
            save_debug_progress(state_dir, tid, phase="ratchet_verified", repo=repo)
    return code, body
def handle_review(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    ho, ierr = _load_structured_input("review", _repo_rel(getattr(args, "handoff", None), repo), bool(getattr(args, "stdin", False)))
    if ierr is not None:
        return 1, ierr
    env = check_handoff_envelope(ho, policy)
    if not isinstance(ho, dict):
        return 1, {"command": "review", "passed": False, "error": "INVALID_REVIEW_HANDOFF", "envelope": env}
    return dispatch_review_handoff(ho=ho, repo=repo, policy=policy, state_dir=state_dir, workflow_arg=getattr(args, "workflow", None), ctx_json=load_context_json(args) or {}, env_check=env, run_mandatory_fn=run_mandatory_check, lock_fraud_fn=_lock_confirmed_fraud, run_script_fn=run_bundled_script, require_five_whys=bool(getattr(args, "require_five_whys", False)), reviewer_session=((getattr(args, "reviewer_session", None) or "").strip() or None))
def _verify_finalize(args: argparse.Namespace, repo: Path, stage_id: str, policy: Dict[str, Any], state_dir: Path, seal_res: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    if locks := has_active_fraud_locks(state_dir):
        return 2, {"command": "verify", "passed": False, "error": "ACTIVE_FRAUD_LOCK_BLOCKS_VERIFY_FINALIZE (LAW-15.2)", "fraud_locks": locks}
    sp_parsed = seal_res.get("parsed") if isinstance(seal_res.get("parsed"), dict) else None
    seal_p = Path(str(sp_parsed.get("seal_path") or "")) if (sp_parsed and sp_parsed.get("seal_path")) else (state_dir / "evidence" / stage_id / "phase1-seal.json")
    seal_doc = read_json(seal_p, default=None) if seal_p.is_file() else None
    if not seal_res["passed"] or not isinstance(seal_doc, dict) or sp_parsed is None:
        return 1, {"command": "verify", "passed": False, "error": "PHASE1_SEAL_VERIFICATION_FAILED", "seal": sp_parsed or seal_res.get("stderr")}
    if not args.handoff:
        return 1, {"command": "verify", "passed": False, "error": "MISSING_PHASE2_HANDOFF: pass --handoff for verify finalize", "seal": sp_parsed}
    ho = load_structured(_repo_rel(args.handoff, repo))
    if not isinstance(ho, dict):
        return 1, {"command": "verify", "passed": False, "error": "INVALID_PHASE2_HANDOFF_TYPE", "seal": sp_parsed}
    if ho.get("status") == "quarantined_fraud" or any(isinstance(d, dict) and d.get("error_class") == "confirmed_fraud" for d in (ho.get("defects") or [])):
        q = _lock_confirmed_fraud(state_dir, repo, str(ho.get("task_id") or getattr(args, "task_id", None) or stage_id).strip(), stage_id=stage_id)
        return 2, {"command": "verify", "passed": False, "outcome": "confirmed_fraud", "error": "VERIFY_CONFIRMED_FRAUD_LOCKED", "quarantine": q, "routing": route_workflow_outcome(state_dir, "stage2-verify.yaml", "confirmed_fraud", step_id="finalize_verify_and_reap", task_id=(str(ho.get("task_id") or getattr(args, "task_id", None) or "").strip() or None), stage_id=stage_id), "seal": sp_parsed}
    sv = str((seal_doc.get("payload") or {}).get("verdict") or "")
    if sv == "quarantined_fraud":
        return 2, {"command": "verify", "passed": False, "error": "VERIFY_PHASE1_FRAUD_LOCKED (LAW-15.2)", "verdict": sv, "seal": sp_parsed}
    rt = verify_runtime_integrity(repo, state_dir)
    if not rt["passed"]:
        return 1, {"command": "verify", "passed": False, "error": "; ".join(rt.get("violations") or ["RUNTIME_INTEGRITY_TAMPER_DETECTED"]), "runtime_integrity": rt, "seal": sp_parsed}
    env, ms = check_handoff_envelope(ho, policy), run_mandatory_check("stage2-verify.yaml", ho, state_dir, load_context_json(args))
    exp_h, ho_h = str(seal_doc.get("seal_hash") or ""), str((ho.get("payload") or {}).get("phase1_seal_hash") or "")
    p1_ok = (sv == "pass" and str(sp_parsed.get("verdict") or "") == "pass")
    h_ok, t_ok, s_ok, st_ok = bool(exp_h) and hmac.compare_digest(ho_h, exp_h), ho.get("handoff_type") == "verify_phase2_report", str(ho.get("stage_id") or "") == stage_id, ho.get("status") == "pass"
    pay = ho.get("payload") if isinstance(ho.get("payload"), dict) else {}
    dj_ok = not pay.get("dossier_json_sha256") or hmac.compare_digest(str(pay["dossier_json_sha256"]).lower(), str(sp_parsed.get("dossier_json_sha256") or "").lower())
    dm_ok = not pay.get("dossier_md_sha256") or hmac.compare_digest(str(pay["dossier_md_sha256"]).lower(), str(sp_parsed.get("dossier_md_sha256") or "").lower())
    escaped = list(pay.get("escaped_defect_ids") or [])
    ok, first_err = evaluate_checks([("phase1_verdict", {"passed": p1_ok, "error": "PHASE1_VERDICT_NOT_PASS"}), ("type", {"passed": t_ok, "error": "WRONG_PHASE2_HANDOFF_TYPE"}), ("stage", {"passed": s_ok, "error": "STAGE_ID_MISMATCH"}), ("status", {"passed": st_ok, "error": f"PHASE2_STATUS_NOT_PASS:{ho.get('status')}"}), ("seal_hash", {"passed": h_ok, "error": "SEAL_HASH_MISMATCH"}), ("dossier_hash", {"passed": dj_ok and dm_ok, "error": "DOSSIER_HASH_MISMATCH"}), ("escaped", {"passed": not escaped, "error": "VERIFY_FINALIZE_FAILED"}), ("envelope", env), ("mandatory_skills", ms)])
    out = "pass" if ok else ("builder_disputes_scope" if ho.get("status") == "appealed" else "escaped_defects")
    routing, reaped = route_workflow_outcome(state_dir, "stage2-verify.yaml", out, step_id="finalize_verify_and_reap", task_id=(str(ho.get("task_id") or getattr(args, "task_id", None) or "").strip() or None), stage_id=stage_id), (reap_children() if args.reap_children else [])
    if not routing.get("passed"):
        ok, first_err = False, (first_err or str(routing.get("error") or "WORKFLOW_ROUTING_FAILED"))
    csha, rnum = str(seal_doc.get("target_commit_sha") or repo_head_sha(repo) or "").strip(), (seal_doc.get("round") or sp_parsed.get("round"))
    if escaped and h_ok and t_ok and s_ok:
        record_round_escaped_defects(state_dir, stage_id, rnum, escaped)
    if ok:
        save_checkpoint(state_dir, bounded_checkpoint_id("verify", stage_id), {"passed": True, "stage_id": stage_id, "round": rnum, "task_id": ho.get("task_id"), "seal_hash": exp_h, "commit_sha": csha, "dossier_json_sha256": sp_parsed.get("dossier_json_sha256"), "dossier_md_sha256": sp_parsed.get("dossier_md_sha256")})
        mark_round_finalized(state_dir, stage_id, rnum, {"stage_id": stage_id, "task_id": ho.get("task_id"), "seal_hash": exp_h, "commit_sha": csha, "passed": True, "dossier_path": sp_parsed.get("dossier_path"), "dossier_json_sha256": sp_parsed.get("dossier_json_sha256"), "dossier_md_sha256": sp_parsed.get("dossier_md_sha256")})
    return (0 if ok else 1), {"command": "verify", "passed": ok, "outcome": out, "verdict": sv, **({"error": first_err or "VERIFY_FINALIZE_FAILED"} if not ok else {}), "runtime_integrity": rt, "seal_hash_matched": h_ok, "stage_matched": s_ok, "status_passed": st_ok, "escaped_defect_ids": escaped, "envelope": env, "mandatory_skills": ms, "routing": routing, "seal": sp_parsed, **({"reaped_pids": reaped} if args.reap_children else {})}
def handle_verify(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    stage_id, tid = validate_safe_id(args.stage_id, "stage_id"), _eff_tid(args)
    if args.action == "capture":
        erole = resolve_runtime_session_role(state_dir, repo=repo, policy=policy)
        return capture_verify_evidence(repo, state_dir, policy, stage_id=stage_id, acc_id=args.acc_id, out_name=args.out_name, cmd=args.probe_cmd, role=("verifier" if erole in (None, "orchestrator") else erole))
    mc_tier = str((policy.get("security") or {}).get("min_maker_checker_tier") or "MC-3").strip().upper()
    if args.action == "prepare-phase1":
        if locks := has_active_fraud_locks(state_dir):
            try:
                pr = latest_sealed_verify_round(state_dir, stage_id)
            except ValueError:
                pr = None
            frd_r = pr is not None and (str(pr.get("verdict") or "").strip() == "quarantined_fraud" or pr.get("any_prior_fraud") is True)
            ferr = "ACTIVE_FRAUD_LOCK_BLOCKS_VERIFY / VERIFY_ROUND_FRAUD_LOCKED (LAW-15.2)" if frd_r else "ACTIVE_FRAUD_LOCK_BLOCKS_VERIFY (LAW-15.2)"
            return 2, {"command": "verify", "passed": False, "error": ferr, "fraud_locks": locks}
        bs, vs = (args.builder_session or os.environ.get("ONEGOV_BUILDER_SESSION", "")).strip(), (args.verifier_session or os.environ.get("ONEGOV_VERIFIER_SESSION", "")).strip()
        if not bs or not vs or bs == vs:
            return 1, {"command": "verify", "passed": False, "error": ("MAKER_CHECKER_VIOLATION: builder and verifier sessions must be distinct (LAW-14.1)" if bs and bs == vs else "MISSING_SESSION_ID: provide explicit --builder-session and --verifier-session")}
        tp = run_git(repo, ["rev-parse", "--verify", f"{args.target_ref}^{{commit}}"])
        if tp.returncode != 0:
            return 1, {"command": "verify", "passed": False, "error": f"INVALID_TARGET_REF: '{args.target_ref}' is not a valid Git commit (LAW-14.2)"}
        tsha = (tp.stdout or "").rstrip("\r\n")
        rc_pre, perr = check_verify_prerequisites(state_dir, stage_id, tsha, task_id=tid)
        if rc_pre != 0:
            return rc_pre, {"command": "verify", "passed": False, "error": perr or "VERIFY_PREREQUISITES_FAILED"}
        pa = ["prepare", "--state-dir", str(state_dir), "--stage-id", stage_id, "--acc-file", _repo_rel(args.acc_file, repo), "--target-ref", args.target_ref, "--builder-session", bs, "--verifier-session", vs, "--repo", str(repo), "--repo-snapshot-sha", compute_repo_snapshot_sha(repo), "--min-maker-checker-tier", mc_tier, "--json"] + (["--target-commit-sha", tsha] if tsha else [])
        code, body = script_resp("verify", run_bundled_script("skills/1gov-verify/scripts/phase1-seal.py", pa, state_dir=state_dir, stage_id=stage_id, task_id=tid, workflow_id="stage2/verify", commit_sha=tsha or None))
        if code == 0 and ((args.blind_to_builder_logs and body.get("blind_isolation_verified") is not True) or (args.verify_maker_checker and body.get("maker_checker_verified") is not True)):
            return 1, {**body, "passed": False, "error": ("BLIND_ISOLATION_NOT_VERIFIED" if args.blind_to_builder_logs and body.get("blind_isolation_verified") is not True else "MAKER_CHECKER_NOT_VERIFIED")}
        if code == 0:
            body["routing"] = route_workflow_outcome(state_dir, "stage2-verify.yaml", "pass", step_id="prepare_blind_phase1_capsule", task_id=tid, stage_id=stage_id)
            if not body["routing"].get("passed"):
                return 1, {**body, "passed": False, "error": str(body["routing"].get("error") or "WORKFLOW_ROUTING_FAILED")}
        return code, body
    if args.action == "seal-phase1":
        ho_doc = load_structured(_repo_rel(args.handoff, repo)) if getattr(args, "handoff", None) else None
        ho_pay = ho_doc.get("payload") if isinstance(ho_doc, dict) and isinstance(ho_doc.get("payload"), dict) else {}
        ho_fraud = isinstance(ho_doc, dict) and (ho_doc.get("status") == "quarantined_fraud" or ho_pay.get("verdict") == "quarantined_fraud" or any(isinstance(d, dict) and d.get("error_class") == "confirmed_fraud" for d in (ho_doc.get("defects") or [])))
        eff_verdict, pre_ms = ("quarantined_fraud" if (args.verdict == "quarantined_fraud" or ho_fraud) else args.verdict), None
        if args.verify_mandatory_skills and eff_verdict != "quarantined_fraud":
            if not args.handoff:
                return 1, {"command": "verify", "passed": False, "error": "MISSING_HANDOFF_FOR_MANDATORY_SKILLS"}
            pre_ms = run_mandatory_check("stage2-verify.yaml", ho_doc, state_dir, load_context_json(args))
            if not pre_ms["passed"]:
                return 1, {"command": "verify", "passed": False, "error": "MANDATORY_SKILLS_NOT_SATISFIED", "mandatory_skills": pre_ms}
        sa = ["seal", "--state-dir", str(state_dir), "--stage-id", stage_id, "--verdict", eff_verdict, "--evidence-dir", _repo_rel(args.evidence_dir, repo), "--tested-acc", args.tested_acc, "--repo-snapshot-sha", compute_repo_snapshot_sha(repo), "--min-maker-checker-tier", mc_tier, "--json"] + (["--round", str(args.round)] if getattr(args, "round", 0) else []) + (["--verifier-session", vs] if (vs := (getattr(args, "verifier_session", None) or "").strip()) else [])
        code, body = script_resp("verify", run_bundled_script("skills/1gov-verify/scripts/phase1-seal.py", sa, state_dir=state_dir, stage_id=stage_id, task_id=tid, workflow_id="stage2/verify", commit_sha=repo_head_sha(repo) or None), keep_code=True)
        if pre_ms is not None:
            body["mandatory_skills"] = pre_ms
        if eff_verdict == "quarantined_fraud" or code == 2:
            q = _lock_confirmed_fraud(state_dir, repo, str((ho_doc.get("task_id") if isinstance(ho_doc, dict) else None) or tid or stage_id).strip(), stage_id=stage_id)
            routing = route_workflow_outcome(state_dir, "stage2-verify.yaml", "confirmed_fraud", step_id="seal_phase1_verdict_and_evidence", task_id=(str((ho_doc.get("task_id") if isinstance(ho_doc, dict) else None) or tid or "").strip() or None), stage_id=stage_id)
            return 2, {**body, "command": "verify", "passed": False, "verdict": "quarantined_fraud", "outcome": "confirmed_fraud", "error": "VERIFY_PHASE1_FRAUD_LOCKED (LAW-15.2)", "quarantine": q, "routing": routing}
        if code == 0 and (args.scan_secrets or args.hash_evidence) and (not body.get("seal_hash") or int(body.get("evidence_count") or 0) <= 0):
            return 1, {**body, "passed": False, "error": "SEAL_EVIDENCE_INCOMPLETE"}
        if code == 0:
            body["routing"] = route_workflow_outcome(state_dir, "stage2-verify.yaml", ("pass" if eff_verdict == "pass" else "fail"), step_id="seal_phase1_verdict_and_evidence", task_id=tid, stage_id=stage_id)
            if not body["routing"].get("passed"):
                return 1, {**body, "passed": False, "error": str(body["routing"].get("error") or "WORKFLOW_ROUTING_FAILED")}
        return code, body
    va = ["verify-seal", "--state-dir", str(state_dir), "--stage-id", stage_id, "--json"] + (["--round", str(args.round)] if getattr(args, "round", 0) else [])
    r = run_bundled_script("skills/1gov-verify/scripts/phase1-seal.py", va, state_dir=state_dir, stage_id=stage_id, task_id=tid, workflow_id="stage2/verify", commit_sha=repo_head_sha(repo) or None)
    return script_resp("verify", r) if args.action == "verify-seal" else _verify_finalize(args, repo, stage_id, policy, state_dir, r)
def _merge_base_and_gov_checks(action: str, enforce_full: bool, is_clean: bool, sha: str, base: str, base_sha: str, base_err: Optional[str], risk: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    if base_err:
        base_chk: Dict[str, Any] = {"passed": False, "base_ref": base, "error": base_err}
    elif enforce_full and is_clean and sha and base_sha == sha:
        base_chk = {"passed": False, "base_ref": base, "base_sha": base_sha, "error": "EMPTY_MERGE_DIFF_BASE_EQUALS_HEAD: base resolves to HEAD on clean working tree; pass explicit --base <ref> or prepare a task worktree (LAW-10.1/LAW-14.1)"}
    elif action == "complete" and is_clean and risk.get("passed") and int(risk.get("files_changed") or 0) == 0:
        base_chk = {"passed": False, "base_ref": base, "base_sha": base_sha, "error": "EMPTY_MERGE_DIFF_NO_CHANGES: merge complete diff has 0 changed files on clean working tree (LAW-10.1/LAW-14.1)"}
    else:
        base_chk = {"passed": True, "base_ref": base, "base_sha": base_sha}
    gov_hits = [p for p in risk.get("changed_files", []) if is_protected_governance_rel(p)]
    gov_chk: Dict[str, Any] = {"passed": False, "paths": gov_hits, "error": f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent session modified protected governance paths {gov_hits} (LAW-13.1)"} if (is_agent_session() and gov_hits) else {"passed": True, "paths": gov_hits}
    return base_chk, gov_chk
def handle_merge(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    if locks := has_active_fraud_locks(state_dir):
        return 2, {"command": "merge", "passed": False, "error": "ACTIVE_FRAUD_LOCK_BLOCKS_MERGE (LAW-15.2)", "fraud_locks": locks}
    if args.confirm_unsigned_waivers and is_agent_session():
        return 1, {"command": "merge", "passed": False, "error": "AGENT_SESSION_FORBIDDEN (LAW-05): agents cannot pass --confirm-unsigned-waivers"}
    waivers = verify_waivers(state_dir, current_milestone=args.milestone)
    need_c = list(waivers.get("requires_pre_merge_confirm") or [])
    un_blk = bool(need_c and not args.confirm_unsigned_waivers)
    waived, rt = {str(w.get("clause_id", "")) for w in (waivers.get("active") or []) if not un_blk}, verify_runtime_integrity(repo, state_dir)
    v0, ppol, hyg = run_v0_sync_governance(PLUGIN_ROOT, repo_root=repo, state_dir=state_dir), validate_project_policy(repo, require_initialized=True), check_cli_root_hygiene(repo, policy)
    sha, raw_tid = repo_head_sha(repo), _eff_tid(args)
    base, base_sha, auto_tid, base_err = resolve_merge_base(repo, state_dir, args.base, raw_tid, args.action)
    tid, enforce_full = (raw_tid or auto_tid), (bool(args.verify_all_gates) or args.action == "complete")
    dp = run_git(repo, ["status", "--porcelain", "--untracked-files=normal"])
    d_lines = [ln for ln in (dp.stdout or "").splitlines() if ln.strip()] if dp.returncode == 0 else ["GIT_STATUS_FAILED"]
    is_clean = dp.returncode == 0 and not d_lines
    dirty: Dict[str, Any] = {"passed": is_clean, "checked": True, "entries": d_lines[:20], **({"error": "DIRTY_WORKING_TREE_BLOCKS_MERGE_COMPLETE: commit or stash uncommitted changes before '1gov merge complete' (LAW-12.1/LAW-14.1)"} if not is_clean else {})} if args.action == "complete" else {"passed": True, "checked": False, "entries": []}
    risk, col = ({"gate_id": "v1-risk-tier-and-salami", "passed": False, "error": base_err, "tier": "L", "changed_files": [], "gross_churn": 0, "v3_hits": [], "v4_hits": [], "anti_salami_triggered": False}, {"ok": False, "error": base_err, "blobs": []}) if base_err else (classify_risk_tier(repo, base, policy, state_dir), collect_git_changed_blobs(repo, base, False))
    bud, (base_chk, gov_chk) = check_budget_limits(state_dir, tid, policy), _merge_base_and_gov_checks(args.action, enforce_full, is_clean, sha, base, base_sha, base_err, risk)
    sec, pub_hyg = scan_secrets_in_blobs(col["blobs"], repo_root=repo, scope_error=col["error"]), run_v1_public_hygiene(repo, policy, base_ref=(None if base_err else base))
    arch_lint = run_v1_arch_and_comment_lint(repo, policy, base_ref=(None if base_err else base))
    honesty = {"passed": False, "error": base_err} if base_err else (run_honesty_check(repo, state_dir, base=base, baseline=getattr(args, "baseline", None), task_id=tid) if enforce_full else {"passed": True, "skipped": True})
    scope = {"passed": False, "error": base_err} if (base_err and (tid or getattr(args, "effective_scope", None))) else (run_scope_check(repo, state_dir, base, tid, getattr(args, "effective_scope", None)) if (tid or getattr(args, "effective_scope", None)) else {"passed": True, "skipped": True})
    tier = str(risk.get("tier", "S"))
    tev = check_merge_tier_evidence(state_dir, sha, tier, enforce_full, risk, policy)
    rev, ver = check_merge_review_verify(args, repo, tier, bool(risk.get("anti_salami_triggered")), policy, state_dir, waived, sha, tid, load_struct_fn=load_structured, load_ctx_fn=load_context_json, run_mandatory_fn=run_mandatory_check)
    ho_chk: Dict[str, Any] = {"passed": True, "skipped": True}
    if args.verify_mandatory_skills and not args.handoff:
        ho_chk = {"passed": False, "error": "MISSING_HANDOFF_FOR_MANDATORY_SKILLS: pass --handoff"}
    elif args.handoff:
        ho = load_structured(_repo_rel(args.handoff, repo))
        env, ms = check_handoff_envelope(ho, policy), run_mandatory_check(TYPE_TO_WF.get(str(ho.get("handoff_type", "")), "stage2-converge.yaml"), ho, state_dir, load_context_json(args))
        ho_chk = {"passed": bool(env["passed"] and ms["passed"]), "envelope": env, "mandatory_skills": ms}
    ok, err = evaluate_checks([("unsigned_waivers", {"passed": not un_blk, "error": "UNSIGNED_WAIVERS_REQUIRE_OWNER_CONFIRM: pass --confirm-unsigned-waivers as Owner"}), ("dirty_tree", dirty), ("runtime_integrity", rt), ("base_check", base_chk), ("governance_write_lock", gov_chk), ("anti_salami_check", rev), ("tier_verify_check", ver), ("tier_evidence", tev), ("waivers", waivers), ("project_policy", ppol), ("risk", risk), ("v0_sync", v0), ("cli_hygiene", hyg), ("secrets_spdx", sec), ("public_hygiene", pub_hyg), ("arch_and_comment_lint", arch_lint), ("budget", bud), ("honesty", honesty), ("write_scope", scope), ("handoff", ho_chk)])
    srec, rtag, clearance, m_route = None, None, None, None
    if ok and (args.action == "complete" or args.record_s_merge):
        srec = record_tier_s_merge(state_dir, sha or "HEAD", risk["gross_churn"]) if tier == "S" else (reset_salami_ledger(state_dir) or {"reset": True, "tier": tier})
        if args.action == "complete":
            rtag, clearance = _maybe_create_restore_tag(repo, policy, f"merge-{tier}"), record_merge_clearance(state_dir, repo, sha, tier, tid)
            m_route = route_workflow_outcome(state_dir, "stage2-converge.yaml", "pass", step_id="pre_merge_recheck_and_waiver_audit", task_id=tid)
            if not m_route.get("passed"):
                ok, err = False, str(m_route.get("error") or "WORKFLOW_ROUTING_FAILED")
            if ok and tid:
                release_task_budget(state_dir, tid)
                for src_tid in load_integrated_source_tasks(state_dir, tid):
                    release_task_budget(state_dir, src_tid)
    return (0 if ok else 1), {"command": "merge", "action": args.action, "passed": ok, **({"error": err} if err and not ok else {}), "runtime_integrity": rt, "waivers": waivers, "unsigned_waivers_pending_confirm": [w.get("waiver_id") for w in need_c], "base_check": base_chk, "governance_write_lock": gov_chk, "risk": risk, "dirty_tree": dirty, "anti_salami_check": rev, "tier_verify_check": ver, "salami_record": srec, "restore_tag": rtag, "merge_clearance": clearance, "routing": m_route, "v0_sync": v0, "project_policy": ppol, "cli_hygiene": hyg, "secrets_spdx": sec, "public_hygiene": pub_hyg, "arch_and_comment_lint": arch_lint, "budget": bud, "honesty": honesty, "write_scope": scope, "tier_evidence": tev, "handoff": ho_chk}
def handle_converge(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    tid, is_dry, out = _eff_tid(args), bool(getattr(args, "dry_run", False)), {}
    if args.sync_progress:
        if not args.doc or not args.status_json:
            return 1, {"command": "converge", "passed": False, "error": "MISSING_SYNC_PROGRESS_ARGS: --sync-progress requires --doc and --status-json"}
        doc_p = Path(args.doc) if Path(args.doc).is_absolute() else (repo / args.doc)
        if oerr := check_agent_out_path(doc_p.resolve(), repo):
            return 1, {"command": "converge", "passed": False, "error": oerr}
        out["sync_progress"] = {"passed": True, "parsed": {"dry_run": True, "skipped": True, "doc": str(doc_p)}} if is_dry else run_bundled_script("skills/1gov-converge/scripts/roi-and-gc.py", ["sync-progress", "--doc", str(doc_p), "--status-json", _repo_rel(args.status_json, repo), "--json"], state_dir=state_dir, task_id=tid)
    if args.emit_roi:
        tp = (_repo_rel(args.telemetry, repo) if args.telemetry else None) or (str(state_dir / "telemetry" / "events.json") if (state_dir / "telemetry" / "events.json").is_file() else None)
        if not tp:
            return 1, {"command": "converge", "passed": False, "error": "MISSING_TELEMETRY_FILE: pass --telemetry or record events in state_dir/telemetry/events.json"}
        roi_out = (Path(args.out) if Path(args.out).is_absolute() else (repo / args.out)).resolve() if args.out else (state_dir / "telemetry" / "roi.md")
        if args.out and (oerr := check_agent_out_path(roi_out, repo)):
            return 1, {"command": "converge", "passed": False, "error": oerr}
        tel = policy.get("telemetry", {})
        out["emit_roi"] = {"passed": True, "parsed": {"dry_run": True, "skipped": True, "roi_report": str(roi_out)}} if is_dry else run_bundled_script("skills/1gov-converge/scripts/roi-and-gc.py", ["emit-roi", "--registry", str(PLUGIN_ROOT / "registry" / "laws.registry.json"), "--telemetry", tp, "--out", str(roi_out), "--window-milestones", str(tel.get("zero_tax_eval_window_milestones", 2)), "--max-overhead", str(tel.get("max_governance_overhead_ratio", 0.20)), "--json"], state_dir=state_dir, task_id=tid)
    if args.safe_gc:
        out["safe_gc"] = run_bundled_script("skills/1gov-converge/scripts/roi-and-gc.py", ["safe-gc", "--state-dir", str(state_dir), "--max-mb", str(float(policy.get("hardware", {}).get("temp_worktree_retention_mb", 1024))), "--active-ids", args.active_ids or "", "--json"] + (["--dry-run"] if is_dry else []), state_dir=(None if is_dry else state_dir), task_id=tid)
    base, _, _, base_err = resolve_merge_base(repo, state_dir, None, tid, "precheck")
    pub_hyg = run_v1_public_hygiene(repo, policy, base_ref=(None if base_err else base))
    ok = bool(pub_hyg.get("passed", False)) and (all(r["passed"] for r in out.values()) if out else True)
    rtag = _maybe_create_restore_tag(repo, policy, "converge") if (ok and not is_dry) else None
    c_route = route_workflow_outcome(state_dir, "stage2-converge.yaml", "pass", step_id="sync_docs_telemetry_and_safe_gc", task_id=tid) if (ok and not is_dry) else None
    if c_route is not None and not c_route.get("passed"):
        ok = False
    conv_sid = (getattr(args, "stage_id", None) or os.environ.get("ONEGOV_STAGE_ID") or "").strip() or None
    if not conv_sid and isinstance(app_doc := load_stage1_spec_approval(state_dir), dict) and app_doc.get("status") != "tampered":
        conv_sid = str(app_doc.get("stage_id") or "").strip() or None
    arch = archive_closed_stage_state(state_dir, repo, stage_id=conv_sid) if (ok and not is_dry) else None
    if not is_dry:
        cp_doc: Dict[str, Any] = {"passed": ok, "restore_tag": rtag}
        if ok:
            cp_doc.update({"last_converged_stage_id": conv_sid or "stage", "last_converged_at_utc": utc_now_iso(), "archived": arch})
        append_telemetry_event(state_dir, {"event": "converge_finalize", "passed": ok})
        save_checkpoint(state_dir, "converge", cp_doc)
    ph_err = (f"{pub_hyg['violations'][0]['code']}: {pub_hyg['violations'][0]['location']}" if pub_hyg.get("violations") else "PUBLIC_HYGIENE_FAILED") if not pub_hyg.get("passed") else (str(c_route.get("error") or "WORKFLOW_ROUTING_FAILED") if (isinstance(c_route, dict) and not c_route.get("passed")) else None)
    return (0 if ok else 1), {"command": "converge", "passed": ok, "dry_run": is_dry, **({"error": ph_err} if ph_err else {}), "public_hygiene": pub_hyg, "restore_tag": rtag, "routing": c_route, "archived": arch, "steps": {k: (v["parsed"] or v) for k, v in out.items()}}
