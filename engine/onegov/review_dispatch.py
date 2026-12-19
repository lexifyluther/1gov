from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import atomic_write_json, canonical_sha256, normalize_spec_key, read_json, run_git, utc_now_iso, validate_safe_id
from onegov.handoff import check_defect_taxonomy, check_four_tier_prevention
from onegov.receipt_auth import sign_record, verify_capsule_hmac
from onegov.roles_project import resolve_effective_role
from onegov.roles_session import normalize_role_id
from onegov.router import route_workflow_outcome, validate_workflow_transition
from onegov.router_receipts import invalidate_verified_five_whys, load_verified_five_whys, record_verified_five_whys
from onegov.session_attest import evaluate_maker_checker_assurance
from onegov.spec_audit import validate_stage1_cognitive_audits
from onegov.state import load_stage1_spec_approval

_WF_ALIAS_MAP: Dict[str, Tuple[str, str, str, str]] = {
    "stage1-discover.yaml": ("stage1-discover.yaml", "stage1/discover", "dispatch_discover_review_verdict", "vision_prd"), "stage1/discover": ("stage1-discover.yaml", "stage1/discover", "dispatch_discover_review_verdict", "vision_prd"),
    "stage1-plan.yaml": ("stage1-plan.yaml", "stage1/plan", "dispatch_spec_review_verdict", "sdd_spec"), "stage1/plan": ("stage1-plan.yaml", "stage1/plan", "dispatch_spec_review_verdict", "sdd_spec"),
    "stage2-review.yaml": ("stage2-review.yaml", "stage2/review", "dispatch_review_verdict", "code"), "stage2/review": ("stage2-review.yaml", "stage2/review", "dispatch_review_verdict", "code"),
}
_LOC_TRAIL_RE, _WIN_DRIVE_RE = re.compile(r"\s+(?:\(L?\d+[^)]*\)|lines?\s+\d+.*)\Z", re.I), re.compile(r"\A[A-Za-z]:[\\/]")
_ESCALATION_MAP, _FIVE_WHYS_STAGE1, _RCA_KEYS = {"A1": "ask_owner", "A2": "ask_owner", "A3": "route_to_inbox", "A4": "pause_checkpoint"}, frozenset({"vision_prd", "sdd_spec"}), frozenset({"why_chain", "root_problem_confirmed", "dropped_intent_check"})
def _resolve_wf_review_meta(raw_wf: Optional[str]) -> Tuple[Optional[Tuple[str, str, str, str]], Optional[str]]:
    key = (raw_wf or "stage2-review.yaml").strip()
    return (_WF_ALIAS_MAP[key], None) if key in _WF_ALIAS_MAP else (None, f"INVALID_REVIEW_WORKFLOW: '{key}'")

def _load_verified_review_capsule(state_dir: Path, exp_subj: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    cap_p = Path(state_dir) / "capsules" / "review" / "review-capsule.json"
    if not cap_p.is_file() or cap_p.is_symlink():
        return None, f"REVIEW_CAPSULE_MISSING: required HMAC-signed review-capsule.json missing at {cap_p}"
    cap = read_json(cap_p, default=None)
    if not isinstance(cap, dict):
        return None, "REVIEW_CAPSULE_CORRUPT: review-capsule.json is not a JSON object"
    ok_h, herr = verify_capsule_hmac(cap, state_dir)
    if not ok_h:
        return None, f"REVIEW_CAPSULE_HMAC_INVALID ({herr}): review-capsule.json failed HMAC verification (LAW-14.1)"
    cap_subj = str(cap.get("review_subject") or "").strip()
    if exp_subj and cap_subj != exp_subj:
        return None, f"REVIEW_CAPSULE_SUBJECT_MISMATCH: expected review_subject='{exp_subj}', got '{cap_subj}'"
    cap_sha = str(cap.get("capsule_sha256") or "").strip()
    auth_s = str(cap.get("author_session") or cap.get("builder_session") or "").strip()
    rev_s = str(cap.get("reviewer_session") or "").strip()
    if not cap_sha or not auth_s or not rev_s:
        return None, "REVIEW_CAPSULE_INCOMPLETE: review-capsule.json requires non-empty capsule_sha256, author_session, and reviewer_session"
    if auth_s == rev_s:
        return None, "REVIEW_CAPSULE_MAKER_CHECKER_VIOLATION: author_session and reviewer_session must be distinct (LAW-14.1)"
    return cap, None

def _stage1_spec_capsule_info(repo: Path, state_dir: Path, policy: Dict[str, Any], stage_id: str, *, cap: Optional[Dict[str, Any]] = None) -> Tuple[Optional[Tuple[str, str, Dict[str, str], str]], Optional[str]]:
    if cap is None:
        cap, cerr = _load_verified_review_capsule(state_dir, "sdd_spec")
        if cerr:
            return None, cerr
    if not isinstance(cap, dict) or cap.get("review_subject") != "sdd_spec":
        return None, "STAGE1_SPEC_CAPSULE_MISMATCH: missing verified sdd_spec review-capsule.json"
    sf_map: Dict[str, str] = {}
    if isinstance(cap.get("spec_files_sha256"), dict):
        for k, v in cap["spec_files_sha256"].items():
            if str(k).strip() and str(v).strip():
                sf_map[normalize_spec_key(Path(str(k).strip()), repo)] = str(v).strip().lower()
    cpath, csha = str(cap.get("contract_path") or "").strip(), str(cap.get("contract_sha256") or "").strip().lower()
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
    return (cpath, csha, sf_map, str(cap.get("capsule_sha256") or "")), None

def _is_valid_rca_body(rca: Any) -> bool:
    if not isinstance(rca, dict) or (set(rca) - _RCA_KEYS):
        return False
    wc, rpc, dic = rca.get("why_chain"), rca.get("root_problem_confirmed"), rca.get("dropped_intent_check")
    return isinstance(wc, list) and (3 <= len(wc) <= 5) and all(isinstance(s, str) and (5 <= len(s.strip()) <= 160) for s in wc) and isinstance(rpc, bool) and dic in ("aligned", "drift_detected")

def _stage_matches_active(state_dir: Path, sid: str) -> bool:
    wsp = Path(state_dir) / "workflow_state.json"
    if wsp.is_symlink():
        return False
    ws = read_json(wsp, default=None) if wsp.is_file() else None
    active_sid = str(ws.get("active_stage_id") or "").strip() if isinstance(ws, dict) else ""
    return not active_sid or active_sid == sid

def _rca_is_negative(rca: Any) -> bool:
    return isinstance(rca, dict) and (rca.get("root_problem_confirmed") is False or str(rca.get("dropped_intent_check") or "").strip() == "drift_detected")

def _maybe_invalidate_five_whys(state_dir: Path, sid: str, subj: str) -> None:
    if _stage_matches_active(state_dir, sid):
        try:
            safe_sid = validate_safe_id(sid, "stage_id")
        except ValueError:
            return
        mp = Path(state_dir) / "handoffs" / f"five_whys.{safe_sid}.{subj}.verified.json"
        if mp.is_file() or mp.is_symlink():
            invalidate_verified_five_whys(state_dir, safe_sid, subj)

def _sync_five_whys_marker(state_dir: Path, sid: str, subj: str, payload: Dict[str, Any], handoff_id: str, verdict: str) -> Optional[str]:
    rca, clean_sid = payload.get("root_cause_audit"), str(sid or "").strip()
    if subj not in _FIVE_WHYS_STAGE1 or verdict == "quarantined_fraud" or not isinstance(rca, dict) or not clean_sid:
        return None
    if _rca_is_negative(rca):
        _maybe_invalidate_five_whys(state_dir, clean_sid, subj)
        return None
    if _is_valid_rca_body(rca) and rca.get("root_problem_confirmed") is True and rca.get("dropped_intent_check") == "aligned":
        try:
            record_verified_five_whys(state_dir, clean_sid, subj, rca, handoff_id, verdict=verdict)
        except ValueError as exc:
            return str(exc)
    return None

def _validate_five_whys(payload: Dict[str, Any], verdict: str, *, review_subject: str = "code", defects: Sequence[Any] = (), state_dir: Optional[Path] = None, stage_id: str = "") -> Tuple[Optional[str], Optional[str]]:
    if review_subject == "code" and verdict == "approved" and len(defects) == 0:
        return None, None
    rca, clean_sid = payload.get("root_cause_audit"), str(stage_id or "").strip()
    if review_subject in _FIVE_WHYS_STAGE1 and verdict == "approved" and len(defects) == 0 and rca is None and state_dir is not None and clean_sid:
        mp, merr = load_verified_five_whys(state_dir, clean_sid, review_subject)
        if merr or mp is not None:
            return merr, (str(mp) if mp is not None else None)
    if not isinstance(rca, dict) or (set(rca) - _RCA_KEYS):
        return "REVIEW_FIVE_WHYS_REQUIRED (MISSING_FIVE_WHYS_AUDIT): payload.root_cause_audit object required with --require-five-whys", None
    if not _is_valid_rca_body(rca):
        return "REVIEW_FIVE_WHYS_REQUIRED (MISSING_FIVE_WHYS_AUDIT): root_cause_audit requires why_chain (3..5 items, 5..160 chars), boolean root_problem_confirmed, and dropped_intent_check in ('aligned','drift_detected')", None
    if verdict in ("approved", "approved_with_residual_waiver"):
        if rca.get("root_problem_confirmed") is not True:
            return "REVIEW_FIVE_WHYS_UNCONFIRMED: approved verdict requires root_problem_confirmed=true", None
        if rca.get("dropped_intent_check") == "drift_detected":
            return "REVIEW_INTENT_DRIFT_BLOCKS_APPROVAL: dropped_intent_check='drift_detected' blocks approval", None
    return None, None

def _has_explicit_negative_core_signal(payload: Dict[str, Any], exp_subj: str) -> bool:
    if payload.get("core_contract_passed") is False:
        return True
    if exp_subj == "code" and (payload.get("tier_m_acc_verified") is False or payload.get("characterization_verified") is False):
        return True
    return _rca_is_negative(payload.get("root_cause_audit"))

def _core_contract_passed(payload: Dict[str, Any], exp_subj: str) -> bool:
    if _has_explicit_negative_core_signal(payload, exp_subj):
        return False
    if "core_contract_passed" in payload:
        return payload.get("core_contract_passed") is True
    if exp_subj == "code":
        return payload.get("tier_m_acc_verified") is True and payload.get("characterization_verified") in (True, None)
    if exp_subj in _FIVE_WHYS_STAGE1:
        rca = payload.get("root_cause_audit")
        return isinstance(rca, dict) and rca.get("root_problem_confirmed") is True and rca.get("dropped_intent_check") == "aligned"
    return False

def _extract_subsystems(defects: Sequence[Any], payload: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for df in defects:
        if not isinstance(df, dict):
            continue
        sub = df.get("subsystem")
        if isinstance(sub, str) and sub.strip():
            tok = sub.strip().replace(",", ";")
            if tok not in out:
                out.append(tok)
            continue
        loc = df.get("location")
        if isinstance(loc, str) and loc.strip():
            for piece in loc.split(","):
                s = piece.strip().split("#", 1)[0].strip()
                if not s:
                    continue
                s = (s[:2] + s[2:].split(":", 1)[0]) if _WIN_DRIVE_RE.match(s) else s.split(":", 1)[0]
                s = _LOC_TRAIL_RE.sub("", s).strip().replace("\\", "/").replace(",", ";")
                if s and s not in out:
                    out.append(s)
    if not out and isinstance(payload.get("subsystem"), str) and payload["subsystem"].strip():
        out.append(payload["subsystem"].strip().replace(",", ";"))
    return out or ["default"]

def _persist_sealed_review(state_dir: Path, repo: Path, ho: Dict[str, Any], *, tid: str, sid: str, wf_id: str, subj: str, from_role: str, cap: Dict[str, Any], eff_verdict: str = "approved", auto_waived_from_rejected: bool = False, waived_ids: Sequence[str] = (), assurance: Optional[Dict[str, Any]] = None, reviewer_session: str = "") -> Path:
    safe_tid, hp = validate_safe_id(tid, "task_id"), run_git(repo, ["rev-parse", "HEAD"])
    head_sha = str(cap.get("head_rev") or "").strip() or ((hp.stdout or "").rstrip("\r\n") if hp.returncode == 0 else "")
    body = {
        "schema_version": "2.4", "task_id": safe_tid, "stage_id": sid, "workflow_id": wf_id, "review_subject": subj, "verdict": eff_verdict,
        "auto_waived_from_rejected": bool(auto_waived_from_rejected), "waived_residual_defect_ids": list(waived_ids), "head_sha": head_sha,
        "capsule_sha256": str(cap.get("capsule_sha256") or "").strip(), "author_session": str(cap.get("author_session") or cap.get("builder_session") or "").strip(),
        "reviewer_session": (reviewer_session.strip() or str(cap.get("reviewer_session") or "").strip()), "handoff_sha256": canonical_sha256(ho),
        "handoff_id": str(ho.get("handoff_id") or ""), "from_role": from_role, "sealed_at_utc": utc_now_iso(),
        **({"assurance_tier": assurance.get("assurance_tier"), "assurance_label": assurance.get("assurance_label")} if isinstance(assurance, dict) else {}),
    }
    out_p = Path(state_dir) / "handoffs" / f"review_packet.{safe_tid}.{subj}.sealed.json"
    atomic_write_json(out_p, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="redact")
    return out_p

def _check_breaker_fraud_locks(state_dir: Path, tid: str, sid: str) -> Optional[str]:
    for rid in list(dict.fromkeys(x for x in (tid, sid) if x)):
        try:
            sf = Path(state_dir) / "breakers" / f"{validate_safe_id(rid, 'task_id')}.json"
        except ValueError:
            continue
        if sf.is_file() and not sf.is_symlink():
            bdoc = read_json(sf, default=None)
            if isinstance(bdoc, dict) and bdoc.get("fraud_locked") is True:
                return f"FRAUD_LOCK_REQUIRES_UNLOCK_FRAUD: breaker '{rid}' is fraud_locked"
    return None

def _dual_reset_breakers(state_dir: Path, tid: str, sid: str, run_script_fn: Callable[..., Dict[str, Any]], *, approved_review_seal: Optional[Path] = None) -> Optional[str]:
    if ferr := _check_breaker_fraud_locks(state_dir, tid, sid):
        return ferr
    seal_args = ["--approved-review-seal", str(approved_review_seal)] if approved_review_seal is not None else []
    for rid in list(dict.fromkeys(x for x in (tid, sid) if x)):
        res = run_script_fn("skills/1gov-debug/scripts/breaker-triage.py", ["reset-tech", "--state-dir", str(state_dir), "--task-id", rid, "--clear-infra", "--mark-resolved", *seal_args, "--json"], state_dir=state_dir, task_id=tid, stage_id=sid or None)
        parsed = res.get("parsed") if isinstance(res.get("parsed"), dict) else {}
        if res.get("exit_code") == 2 or parsed.get("fraud_locked") is True:
            return f"FRAUD_LOCK_REQUIRES_UNLOCK_FRAUD: breaker '{rid}' is fraud_locked"
    return None

def _finalize_approved_review(ctx: Dict[str, Any], *, eff_verdict: str, auto_waived_from_rejected: bool, waived_ids: Sequence[str], breaker_info: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, Any]]:
    wf_id, state_dir, repo, tid, sid = ctx["wf_id"], ctx["state_dir"], ctx["repo"], ctx["tid"], ctx["sid"]
    reused_from = ctx.get("five_whys_reused_from")
    if ctx["require_five_whys"]:
        ferr, r_path = _validate_five_whys(ctx["payload"], eff_verdict, review_subject=ctx["exp_subj"], defects=ctx["defects"], state_dir=state_dir, stage_id=sid)
        if ferr:
            return 1, {"command": "review", "passed": False, "error": ferr, "workflow": wf_id, "verdict": eff_verdict}
        reused_from = r_path or reused_from
    cap, cerr = _load_verified_review_capsule(state_dir, ctx["exp_subj"])
    if cerr or cap is None:
        return 1, {"command": "review", "passed": False, "error": cerr or "REVIEW_CAPSULE_MISSING", "workflow": wf_id}
    maker_s = str(cap.get("author_session") or cap.get("builder_session") or "").strip()
    cli_rs, ho_rs, pay_rs = str(ctx.get("reviewer_session_arg") or "").strip(), str(ctx["ho"].get("reviewer_session") or "").strip(), str(ctx["payload"].get("reviewer_session") or "").strip()
    if len({x for x in (cli_rs, ho_rs, pay_rs) if x}) > 1:
        return 1, {"command": "review", "passed": False, "error": "REVIEWER_SESSION_MISMATCH: conflicting reviewer_session values", "workflow": wf_id}
    checker_s = cli_rs or ho_rs or pay_rs or str(cap.get("reviewer_session") or "").strip()
    if not checker_s or checker_s == maker_s:
        return 1, {"command": "review", "passed": False, "error": "REVIEW_CAPSULE_MAKER_CHECKER_VIOLATION: author_session and reviewer_session must be non-empty and distinct (LAW-14.1)", "workflow": wf_id}
    mc = evaluate_maker_checker_assurance(state_dir, maker_s, checker_s, policy=ctx["policy"], phase="seal", prepared_assurance_tier=(str(cap.get("assurance_tier") or "").strip() or None))
    if not mc["passed"]:
        return 1, {"command": "review", "passed": False, "error": mc["error"], "workflow": wf_id, "maker_checker_assurance": mc}
    sinfo = None
    if wf_id == "stage1/plan":
        sinfo, serr = _stage1_spec_capsule_info(repo, state_dir, ctx["policy"], sid, cap=cap)
        if serr or sinfo is None:
            return 1, {"command": "review", "passed": False, "error": serr, "workflow": wf_id}
        s1_chk = validate_stage1_cognitive_audits(ctx["ho"], ctx["policy"], require_domain_checks=(str(ctx["ho"].get("risk_tier") or "") == "L" or bool((load_stage1_spec_approval(state_dir) or {}).get("has_visual_acc"))))
        if not s1_chk["passed"]:
            return 1, {"command": "review", "passed": False, "workflow": wf_id, "verdict": eff_verdict, "outcome": "invalid_review_envelope", "error": s1_chk["error"], "spec_cognitive_audit": s1_chk}
    if ferr_brk := _check_breaker_fraud_locks(state_dir, tid, sid):
        return 2, {"command": "review", "passed": False, "error": ferr_brk, "workflow": wf_id, "verdict": "quarantined_fraud", "fraud_locked": True}
    if merr := _sync_five_whys_marker(state_dir, sid, ctx["exp_subj"], ctx["payload"], str(ctx["ho"].get("handoff_id") or ""), eff_verdict):
        return 1, {"command": "review", "passed": False, "error": merr, "workflow": wf_id, "verdict": eff_verdict}
    if wf_id == "stage1/plan" and sinfo is not None and ctx["record_spec_approved_fn"] is not None:
        fn = ctx["record_spec_approved_fn"]
        blens = {k: (repo / k).stat().st_size for k in sinfo[2] if (repo / k).is_file() and not (repo / k).is_symlink()}
        kw = {"spec_files_sha256": sinfo[2], **({"spec_files_byte_len": blens} if "spec_files_byte_len" in getattr(getattr(fn, "__code__", None), "co_varnames", ()) else {})}
        fn(state_dir, sid, sinfo[0], sinfo[1], **kw)
    sealed_p = _persist_sealed_review(state_dir, repo, ctx["ho"], tid=tid, sid=sid, wf_id=wf_id, subj=ctx["exp_subj"], from_role=ctx["from_role"], cap=cap, eff_verdict=eff_verdict, auto_waived_from_rejected=auto_waived_from_rejected, waived_ids=waived_ids, assurance=mc, reviewer_session=checker_s)
    if ferr_brk := _dual_reset_breakers(state_dir, tid, sid, ctx["run_script_fn"], approved_review_seal=sealed_p):
        return 2, {"command": "review", "passed": False, "error": ferr_brk, "workflow": wf_id, "verdict": "quarantined_fraud", "fraud_locked": True}
    routing = route_workflow_outcome(state_dir, ctx["wf_file"], eff_verdict, step_id=ctx["step_id"], task_id=tid, stage_id=sid)
    if not routing.get("passed"):
        return 1, {"command": "review", "passed": False, "error": str(routing.get("error") or "WORKFLOW_ROUTING_FAILED"), "workflow": wf_id, "verdict": eff_verdict, "sealed_review_path": str(sealed_p), "routing": routing}
    extra: Dict[str, Any] = {**({"waived_residual_defect_ids": list(waived_ids)} if waived_ids else {}), **({"five_whys_reused_from": reused_from} if reused_from else {})}
    if breaker_info is not None:
        extra["breaker"] = breaker_info
        if breaker_info.get("idempotent_replay"):
            extra["idempotent_replay"] = True
    return 0, {"command": "review", "passed": True, "workflow": wf_id, "verdict": eff_verdict, "outcome": eff_verdict, "auto_waived_from_rejected": bool(auto_waived_from_rejected), "sealed_review_path": str(sealed_p), "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"], "maker_checker_assurance": mc, "envelope": ctx["env_check"], "mandatory_skills": ctx["ms"], "routing": routing, **extra}

def _dispatch_technical_rejection(ctx: Dict[str, Any], tax: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    policy, state_dir, wf_file, wf_id = ctx["policy"], ctx["state_dir"], ctx["wf_file"], ctx["wf_id"]
    tid, sid, payload, defects = ctx["tid"], ctx["sid"], ctx["payload"], ctx["defects"]
    mode = str((policy.get("autonomy") or {}).get("mode") or "A2").strip().upper()
    bud = policy.get("budgets") if isinstance(policy.get("budgets"), dict) else {}
    max_tr, max_sub = int(bud.get("max_tech_retries", 2)), int(bud.get("max_review_rounds_per_subsystem", 4))
    res_thr, scope = int(bud.get("saturation_residual_round_threshold", 2)), ("stage2" if wf_file == "stage2-review.yaml" else "stage1")
    neg_core, pos_core = _has_explicit_negative_core_signal(payload, ctx["exp_subj"]), _core_contract_passed(payload, ctx["exp_subj"])
    res_ids, blk_ids = list(tax.get("residual_defects") or []), list(tax.get("blocking_defects") or [])
    is_res_only, ho_id = (len(blk_ids) == 0 and len(res_ids) >= 1 and not neg_core), str(ctx["ho"].get("handoff_id") or "").strip()
    eval_args = ["evaluate", "--state-dir", str(state_dir), "--task-id", tid, "--error-class", "honest_technical", "--max-tech", str(max_tr), "--review-scope", scope, "--defect-kind", ("residual_only" if is_res_only else "blocking"), "--max-subsystem-rounds", str(max_sub), "--residual-threshold", str(res_thr), "--subsystems", ",".join(_extract_subsystems(defects, payload)), "--json"]
    if ho_id:
        eval_args.extend(["--handoff-id", ho_id])
    if pos_core:
        eval_args.append("--core-contract-ok")
    if neg_core:
        eval_args.append("--explicit-core-fail")
    if res_ids:
        eval_args.extend(["--waived-defect-ids", ",".join(res_ids)])
    br = ctx["run_script_fn"]("skills/1gov-debug/scripts/breaker-triage.py", eval_args, state_dir=state_dir, task_id=tid, stage_id=sid or None)
    br_p = br.get("parsed") if isinstance(br.get("parsed"), dict) else {}
    if br.get("exit_code") == 2 or br_p.get("fraud_locked") is True:
        routing = route_workflow_outcome(state_dir, wf_file, "confirmed_fraud", step_id=ctx["step_id"], task_id=tid, stage_id=sid)
        return 2, {"command": "review", "passed": False, "verdict": "quarantined_fraud", "workflow": wf_id, "outcome": "confirmed_fraud", "breaker": br_p, "routing": routing}
    br_out = str(br_p.get("outcome") or "")
    if br_out == "approved_with_residual_waiver" and is_res_only:
        return _finalize_approved_review(ctx, eff_verdict="approved_with_residual_waiver", auto_waived_from_rejected=True, waived_ids=res_ids, breaker_info=br_p)
    if merr := _sync_five_whys_marker(state_dir, sid, ctx["exp_subj"], payload, ho_id, ctx["verdict"]):
        return 1, {"command": "review", "passed": False, "error": merr, "workflow": wf_id, "verdict": ctx["verdict"]}
    if br_out in ("tech_budget_exceeded", "review_saturation_exceeded"):
        out_key = _ESCALATION_MAP.get(mode, "ask_owner")
        if out_key == "pause_checkpoint" and ctx["open_pause_fn"] is not None:
            ctx["open_pause_fn"](state_dir, tid, "paused_checkpoint", ref_id=ho_id)
    else:
        out_key = "rejected_technical"
    routing = route_workflow_outcome(state_dir, wf_file, out_key, step_id=ctx["step_id"], task_id=tid, stage_id=sid)
    rerr = {"error": str(routing.get("error") or "WORKFLOW_ROUTING_FAILED")} if not routing.get("passed") else {}
    return 1, {"command": "review", "passed": False, **rerr, "workflow": wf_id, "verdict": ctx["verdict"], "outcome": out_key, "breaker": br_p, "envelope": ctx["env_check"], "mandatory_skills": ctx["ms"], "routing": routing, **({"idempotent_replay": True} if br_p.get("idempotent_replay") else {})}

def dispatch_review_handoff(
    *, ho: Dict[str, Any], repo: Path, policy: Dict[str, Any], state_dir: Path,
    workflow_arg: Optional[str], ctx_json: Dict[str, Any], env_check: Dict[str, Any],
    run_mandatory_fn: Callable[..., Dict[str, Any]], lock_fraud_fn: Callable[[Path, Path, str], Dict[str, Any]],
    run_script_fn: Callable[..., Dict[str, Any]], require_five_whys: bool = False,
    open_pause_fn: Optional[Callable[..., Any]] = None, record_spec_approved_fn: Optional[Callable[..., Any]] = None,
    forbid_fresh_skip: bool = True, reviewer_session: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    meta, werr = _resolve_wf_review_meta(workflow_arg)
    if werr or meta is None:
        return 1, {"command": "review", "passed": False, "error": werr}
    wf_file, wf_id, step_id, exp_subj = meta
    from_role = normalize_role_id(str(ho.get("from_role") or ""))
    try:
        rprof = resolve_effective_role(repo, state_dir, from_role, PLUGIN_ROOT, policy=policy)
    except (ValueError, FileNotFoundError) as exc:
        return 1, {"command": "review", "passed": False, "error": f"INVALID_REVIEWER_ROLE: {exc}"}
    if rprof.get("base_role_id") != "reviewer":
        return 1, {"command": "review", "passed": False, "error": f"FORBIDDEN_REVIEW_DISPATCH_ROLE: from_role '{from_role}' is not reviewer"}
    payload = ho.get("payload") if isinstance(ho.get("payload"), dict) else {}
    subj = payload.get("review_subject")
    if not ((subj in (None, "code")) if exp_subj == "code" else (subj == exp_subj)):
        return 1, {"command": "review", "passed": False, "error": f"REVIEW_SUBJECT_MISMATCH: workflow '{wf_id}' requires review_subject='{exp_subj}', got '{subj}'"}
    verdict = str(payload.get("verdict") or ho.get("status") or "").strip()
    defects = ho.get("defects") if isinstance(ho.get("defects"), list) else []
    tid, sid = str(ho.get("task_id") or "TASK-REVIEW").strip(), str(ho.get("stage_id") or "").strip()
    if verdict == "quarantined_fraud" or ho.get("status") == "quarantined_fraud" or any(isinstance(d, dict) and d.get("error_class") == "confirmed_fraud" for d in defects):
        q = lock_fraud_fn(state_dir, repo, tid)
        routing = route_workflow_outcome(state_dir, wf_file, "confirmed_fraud", step_id=step_id, task_id=tid, stage_id=sid)
        return 2, {"command": "review", "passed": False, "verdict": "quarantined_fraud", "workflow": wf_id, "outcome": "confirmed_fraud", "quarantine": q, "routing": routing}
    tax = check_defect_taxonomy(ho)
    if not tax["passed"]:
        return 1, {"command": "review", "passed": False, "workflow": wf_id, "verdict": verdict, "outcome": "invalid_review_envelope", "error": tax["error"], "defect_taxonomy": tax}
    ft = check_four_tier_prevention(ho, policy)
    if not ft.get("passed") or not env_check.get("passed"):
        err_msg = ft.get("error") if not ft.get("passed") else "INVALID_REVIEW_ENVELOPE_OR_SKILLS"
        return 1, {"command": "review", "passed": False, "workflow": wf_id, "verdict": verdict, "outcome": "invalid_review_envelope", "error": err_msg, "defect_taxonomy": tax, "four_tier_prevention": ft, "envelope": env_check}
    pre_out = verdict if verdict in ("approved", "approved_with_residual_waiver") else ("builder_disputes_scope" if (ho.get("status") == "appealed" and wf_file == "stage2-review.yaml") else "rejected_technical")
    pre_route = validate_workflow_transition(state_dir, wf_file, pre_out, step_id=step_id, forbid_fresh_skip=forbid_fresh_skip)
    if not pre_route.get("passed"):
        return 1, {"command": "review", "passed": False, "workflow": wf_id, "verdict": verdict, "error": str(pre_route.get("error") or "INVALID_WORKFLOW_TRANSITION"), "routing": pre_route}
    ms = run_mandatory_fn(wf_file, ho, state_dir, ctx_json)
    if not ms.get("passed"):
        return 1, {"command": "review", "passed": False, "workflow": wf_id, "verdict": verdict, "outcome": "invalid_review_envelope", "error": "INVALID_REVIEW_ENVELOPE_OR_SKILLS", "defect_taxonomy": tax, "four_tier_prevention": ft, "envelope": env_check, "mandatory_skills": ms}
    reused_from: Optional[str] = None
    if require_five_whys:
        ferr, reused_from = _validate_five_whys(payload, verdict, review_subject=exp_subj, defects=defects, state_dir=state_dir, stage_id=sid)
        if ferr:
            if exp_subj in _FIVE_WHYS_STAGE1 and sid and _rca_is_negative(payload.get("root_cause_audit")):
                _maybe_invalidate_five_whys(state_dir, sid, exp_subj)
            return 1, {"command": "review", "passed": False, "error": ferr, "workflow": wf_id, "verdict": verdict}
    if exp_subj in _FIVE_WHYS_STAGE1 and sid and isinstance(payload.get("root_cause_audit"), dict) and payload["root_cause_audit"].get("root_problem_confirmed") is True and not _stage_matches_active(state_dir, sid):
        return 1, {"command": "review", "passed": False, "error": f"FIVE_WHYS_STAGE_MISMATCH: stage_id '{sid}' does not match active_stage_id", "workflow": wf_id, "verdict": verdict}
    if exp_subj == "sdd_spec" and verdict not in ("approved", "approved_with_residual_waiver"):
        s1_chk = validate_stage1_cognitive_audits(ho, policy, require_domain_checks=False)
        if not s1_chk["passed"]:
            return 1, {"command": "review", "passed": False, "workflow": wf_id, "verdict": verdict, "outcome": "invalid_review_envelope", "error": s1_chk["error"], "spec_cognitive_audit": s1_chk}
    ctx = {"ho": ho, "payload": payload, "defects": defects, "repo": repo, "policy": policy, "state_dir": state_dir, "wf_file": wf_file, "wf_id": wf_id, "step_id": step_id, "exp_subj": exp_subj, "tid": tid, "sid": sid, "from_role": from_role, "verdict": verdict, "require_five_whys": require_five_whys, "five_whys_reused_from": reused_from, "env_check": env_check, "ms": ms, "run_script_fn": run_script_fn, "open_pause_fn": open_pause_fn, "record_spec_approved_fn": record_spec_approved_fn, "reviewer_session_arg": (reviewer_session or "").strip()}
    if verdict in ("approved", "approved_with_residual_waiver"):
        waived = list(payload.get("waived_residual_defect_ids") or tax.get("residual_defects") or []) if verdict == "approved_with_residual_waiver" else []
        return _finalize_approved_review(ctx, eff_verdict=verdict, auto_waived_from_rejected=False, waived_ids=waived)
    if ho.get("status") == "appealed" and wf_file == "stage2-review.yaml":
        routing = route_workflow_outcome(state_dir, wf_file, "builder_disputes_scope", step_id=step_id, task_id=tid, stage_id=sid)
        rerr = {"error": str(routing.get("error") or "WORKFLOW_ROUTING_FAILED")} if not routing.get("passed") else {}
        return 1, {"command": "review", "passed": False, **rerr, "workflow": wf_id, "verdict": verdict, "outcome": "builder_disputes_scope", "envelope": env_check, "mandatory_skills": ms, "routing": routing}
    return _dispatch_technical_rejection(ctx, tax)
