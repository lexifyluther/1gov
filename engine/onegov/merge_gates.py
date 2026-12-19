from __future__ import annotations

import argparse, json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import atomic_write_json, canonical_sha256, glob_match, read_json, run_git, state_lock, utc_now_iso, validate_safe_id
from onegov.gates import check_handoff_envelope, check_mandatory_skill_usage, run_bundled_script
from onegov.gates_v1 import resolve_formal_modules_union
from onegov.handoff import check_defect_taxonomy
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.roles_project import resolve_effective_role
from onegov.roles_session import normalize_role_id
from onegov.state import load_gate_receipts, load_layer5_skill_receipts, load_stage1_spec_approval, verify_gate_receipt, verify_skill_receipt
from onegov.yamlish import load_yaml_file

_BUILTIN_FORMAL_BACKENDS = {"V3": "builtin_python_bmc", "V4": "builtin_python_exhaustive"}
_APPROVED_REVIEW_VERDICTS = ("approved", "approved_with_residual_waiver")


def _default_load_structured(path_str: str) -> Any:
    p = Path(path_str).resolve()
    return json.loads(p.read_text(encoding="utf-8")) if p.suffix.lower() == ".json" else load_yaml_file(p)


def _default_run_mandatory(wf_ref: str, ho: Dict[str, Any], state_dir: Path, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    wf_dir = (PLUGIN_ROOT / "workflows").resolve()
    cand = (Path(wf_ref) if Path(wf_ref).is_file() else (wf_dir / wf_ref)).resolve()
    if not cand.is_file() or (cand.parent != wf_dir and wf_dir not in cand.parents):
        return {"passed": False, "error": f"UNTRUSTED_WORKFLOW_PATH: '{wf_ref}' must reside inside bundled workflows/"}
    return check_mandatory_skill_usage(load_yaml_file(cand), ho, context=context, state_dir=state_dir)


def stage1_has_visual_acc(state_dir: Path) -> bool:
    app = load_stage1_spec_approval(state_dir)
    return bool(isinstance(app, dict) and (app.get("has_visual_acc") is True or bool(app.get("visual_acc_ids"))))


def load_plan_formal_modules(state_dir: Path, rigor: str) -> List[str]:
    plan_ho = read_json(Path(state_dir) / "handoffs" / "plan_packet.json", default=None)
    if not isinstance(plan_ho, dict):
        return []
    pay = plan_ho.get("payload") if isinstance(plan_ho.get("payload"), dict) else {}
    key = "v3_modules" if rigor.strip().upper() == "V3" else "v4_modules"
    return list(dict.fromkeys(str(m).strip() for m in (pay.get(key) or []) if str(m or "").strip()))


def _load_task_meta(state_dir: Path, task_id: Optional[str]) -> Optional[Dict[str, Any]]:
    tid = str(task_id or "").strip()
    if not tid:
        return None
    try:
        tp = Path(state_dir) / "tasks" / f"{validate_safe_id(tid, 'task_id')}.json"
    except ValueError:
        return None
    if not tp.is_file() or tp.is_symlink():
        return None
    doc = read_json(tp, default=None)
    return doc if isinstance(doc, dict) else None


def _load_wave_meta(state_dir: Path, task_id: Optional[str]) -> Tuple[Optional[Dict[str, Any]], List[str], Optional[str]]:
    tid = str(task_id or "").strip()
    td = _load_task_meta(state_dir, tid)
    if not isinstance(td, dict) or str(td.get("mode") or "").strip() != "integrated_wave":
        return td, [], None
    raw = td.get("integrated_source_tasks")
    if not isinstance(raw, list):
        return td, [], "INVALID_INTEGRATED_WAVE_METADATA: integrated_source_tasks must be a list of >= 2 valid task IDs"
    srcs: List[str] = []
    for item in raw:
        s = str(item or "").strip()
        try:
            clean = validate_safe_id(s, "task_id") if s else ""
        except ValueError:
            return td, [], f"INVALID_INTEGRATED_WAVE_METADATA: invalid source task_id '{s}'"
        if clean and clean != tid and clean not in srcs:
            srcs.append(clean)
    if len(srcs) < 2:
        return td, [], "INVALID_INTEGRATED_WAVE_METADATA: integrated_wave requires >= 2 distinct valid integrated_source_tasks"
    return td, srcs, None


def load_integrated_source_tasks(state_dir: Path, task_id: Optional[str]) -> List[str]:
    _, srcs, err = _load_wave_meta(state_dir, task_id)
    return [] if err else srcs


def _collect_finalized_verify_docs(state_dir: Path, sid: str) -> List[Dict[str, Any]]:
    vdir = Path(state_dir) / "verify"
    if not vdir.is_dir():
        return []
    paths: List[Path] = []
    if sid:
        sdir = vdir / validate_safe_id(sid, "stage_id")
        paths.extend(sorted(sdir.glob("rounds/round-*/phase2-finalized.json")))
        if (flat := sdir / "phase2-finalized.json").is_file():
            paths.append(flat)
    else:
        paths.extend(sorted(vdir.glob("*/rounds/round-*/phase2-finalized.json")))
        paths.extend(sorted(vdir.glob("*/phase2-finalized.json")))
    out: List[Dict[str, Any]] = []
    for fp in reversed(paths):
        if fp.is_file() and not fp.is_symlink():
            d = read_json(fp, default=None)
            if isinstance(d, dict) and d.get("passed") is True and d.get("stage_id"):
                out.append(d)
    return out


def _check_two_phase_verify(
    args: argparse.Namespace, state_dir: Path, head_sha: str, task_id: Optional[str], *, tier: str, has_visual_acc: bool,
) -> Dict[str, Any]:
    sid = (getattr(args, "verify_stage", None) or "").strip()
    docs = _collect_finalized_verify_docs(state_dir, sid)
    vis_trig = bool(tier == "M" and has_visual_acc)
    if not docs:
        err = (
            "TIER_M_UI_TWO_PHASE_VERIFY_REQUIRED (LAW-10.1/LAW-14.2): Tier M UI change with visual ACC-* requires completing `1gov verify finalize` first"
            if vis_trig
            else "TIER_L_TWO_PHASE_VERIFY_REQUIRED (LAW-10.1/LAW-14.2): complete `1gov verify finalize` first"
        )
        return {"passed": False, "required": True, "visual_acc_triggered": vis_trig, "error": err}
    sha_docs = [d for d in docs if (not head_sha) or str(d.get("commit_sha") or "").strip() == head_sha]
    if not sha_docs:
        return {"passed": False, "required": True, "visual_acc_triggered": vis_trig, "error": f"TIER_L_VERIFY_STALE_COMMIT_SHA: no finalized Phase-2 verification matches commit {head_sha[:12]} (LAW-14.2)"}
    app = load_stage1_spec_approval(state_dir) or {}
    active_sid = str(app.get("stage_id") or "").strip() if app.get("status") == "approved" else ""
    w_meta, w_srcs, _ = _load_wave_meta(state_dir, task_id)
    w_sid = str(w_meta.get("stage_id") or "").strip() if (isinstance(w_meta, dict) and w_srcs) else ""
    def _matches_task(d: Dict[str, Any]) -> bool:
        if not task_id:
            return True
        dt, ds = str(d.get("task_id") or "").strip(), str(d.get("stage_id") or "").strip()
        return dt == task_id or dt == ds or (not dt) or (bool(active_sid) and ds == active_sid) or (bool(w_sid) and ds == w_sid)
    match = next((d for d in sha_docs if _matches_task(d)), None)
    if match is None:
        return {"passed": False, "required": True, "visual_acc_triggered": vis_trig, "error": f"TIER_L_VERIFY_TASK_ID_MISMATCH: finalized verification does not match task '{task_id}' (LAW-14.2)"}
    vs = str(match["stage_id"])
    va = ["verify-seal", "--state-dir", str(state_dir), "--stage-id", vs, "--expected-seal-hash", str(match.get("seal_hash") or ""), "--json"]
    if match.get("round"):
        va.extend(["--round", str(match["round"])])
    sr = run_bundled_script("skills/1gov-verify/scripts/phase1-seal.py", va, state_dir=state_dir, stage_id=vs)
    sp = sr.get("parsed") if isinstance(sr.get("parsed"), dict) else {}
    vok = bool(sr["passed"] and sp.get("verdict") == "pass" and (not head_sha or str(sp.get("target_commit_sha") or "").strip() == head_sha))
    return {"passed": vok, "required": True, "visual_acc_triggered": vis_trig, "stage_id": vs, "round": match.get("round"), "commit_sha": match.get("commit_sha"), "seal": sp, **({} if vok else {"error": "TIER_L_PHASE1_SEAL_INVALID"})}


def _load_verified_sealed_code_review(
    state_dir: Path, rho: Dict[str, Any], head_sha: str, rtid: str, task_id: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    cand_tid = rtid or (task_id or "").strip()
    if not cand_tid:
        return None, "REVIEW_SEAL_MISSING_TASK_ID: review_packet missing task_id for sealed review lookup"
    sp = Path(state_dir) / "handoffs" / f"review_packet.{validate_safe_id(cand_tid, 'task_id')}.code.sealed.json"
    if not sp.is_file() or sp.is_symlink():
        return None, f"REVIEW_NOT_DISPATCHED_OR_UNSEALED (LAW-14.1): missing sealed review verdict '{sp.name}'"
    sdoc = read_json(sp, default=None)
    if not isinstance(sdoc, dict) or not verify_record_hmac(sdoc, state_dir, sig_field="receipt_hmac")[0]:
        return None, "REVIEW_SEAL_HMAC_INVALID (LAW-14.1): persisted review seal failed HMAC verification"
    if sdoc.get("verdict") not in _APPROVED_REVIEW_VERDICTS or sdoc.get("review_subject") != "code":
        return None, "REVIEW_SEAL_NOT_APPROVED (LAW-14.1): persisted review seal is not an approved code review"
    if str(sdoc.get("handoff_sha256") or "") != canonical_sha256(rho):
        return None, "REVIEW_HANDOFF_TAMPERED_POST_DISPATCH (LAW-14.1): --review-handoff content does not match dispatched sealed review_packet"
    if head_sha and str(sdoc.get("head_sha") or "").strip() != head_sha:
        return None, f"REVIEW_SEAL_COMMIT_MISMATCH (LAW-14.1): sealed review head_sha != {head_sha[:12]}"
    cap_p = Path(state_dir) / "capsules" / "review" / "review-capsule.json"
    if cap_p.is_file() and sdoc.get("capsule_sha256"):
        cap = read_json(cap_p, default=None)
        if isinstance(cap, dict) and str(cap.get("head_rev") or "").strip() == head_sha:
            if str(cap.get("capsule_sha256") or "") != str(sdoc.get("capsule_sha256") or ""):
                return None, "REVIEW_SEAL_CAPSULE_MISMATCH (LAW-14.1): review capsule digest drifted from sealed review"
    return sdoc, None


def _verify_sealed_code_review(state_dir: Path, rho: Dict[str, Any], head_sha: str, rtid: str, task_id: Optional[str]) -> Optional[str]:
    return _load_verified_sealed_code_review(state_dir, rho, head_sha, rtid, task_id)[1]


def _review_verdict_accepted(rho: Dict[str, Any], sdoc: Optional[Dict[str, Any]]) -> bool:
    if sdoc is None or rho.get("handoff_type") != "review_packet":
        return False
    pay = rho.get("payload") if isinstance(rho.get("payload"), dict) else {}
    rstat, rver = rho.get("status"), pay.get("verdict")
    sver = sdoc.get("verdict")
    if rstat == "pass" and rver in _APPROVED_REVIEW_VERDICTS:
        if rver == "approved":
            return sver == "approved"
        tax = check_defect_taxonomy(rho)
        return sver == "approved_with_residual_waiver" and tax["passed"] and len(tax["blocking_defects"]) == 0
    if rstat == "fail" and rver == "rejected_technical":
        if sver != "approved_with_residual_waiver" or sdoc.get("auto_waived_from_rejected") is not True:
            return False
        if pay.get("core_contract_passed") is False or pay.get("tier_m_acc_verified") is False or pay.get("characterization_verified") is False:
            return False
        tax = check_defect_taxonomy(rho)
        return bool(tax["passed"] and len(tax["blocking_defects"]) == 0 and len(tax["residual_defects"]) >= 1)
    return False


def check_merge_review_verify(
    args: argparse.Namespace, repo: Path, tier: str, anti_salami: bool, policy: Dict[str, Any],
    state_dir: Path, waived: Set[str], head_sha: str, task_id: Optional[str], *,
    load_struct_fn: Optional[Callable[[str], Any]] = None,
    load_ctx_fn: Optional[Callable[[argparse.Namespace], Optional[Dict[str, Any]]]] = None,
    run_mandatory_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    load_s = load_struct_fn or _default_load_structured
    run_ms = run_mandatory_fn or _default_run_mandatory
    ctx_val = load_ctx_fn(args) if load_ctx_fn is not None else None
    need_rev = tier in ("M", "L") and (bool(getattr(args, "verify_all_gates", False)) or getattr(args, "action", "") == "complete" or anti_salami)
    rev_w = bool(waived & ({"LAW-10", "LAW-10.2", "LAW-14", "LAW-14.1"} if anti_salami else {"LAW-10", "LAW-10.1", "LAW-14", "LAW-14.1"}))
    rev: Dict[str, Any] = {"passed": True, "triggered": anti_salami, "required": need_rev, "waived": rev_w}
    if (need_rev and not rev_w) or getattr(args, "review_handoff", None):
        if not getattr(args, "review_handoff", None):
            rev = {"passed": False, "triggered": anti_salami, "required": True, "error": f"{'ANTI_SALAMI_REVIEW_REQUIRED (LAW-10.2)' if anti_salami else f'TIER_{tier}_REVIEW_REQUIRED (LAW-10.1/LAW-14.1)'}: pass approved --review-handoff"}
        else:
            rho = load_s(args.review_handoff)
            renv = check_handoff_envelope(rho, policy)
            rms = run_ms("stage2-review.yaml", rho, state_dir, ctx_val) if isinstance(rho, dict) else {"passed": False, "error": "INVALID_REVIEW_HANDOFF"}
            role_ok = False
            if isinstance(rho, dict) and (rfr := normalize_role_id(str(rho.get("from_role") or ""))):
                try:
                    role_ok = resolve_effective_role(repo, state_dir, rfr, PLUGIN_ROOT, policy=policy).get("base_role_id") == "reviewer"
                except (ValueError, FileNotFoundError):
                    role_ok = False
            subj_ok = isinstance(rho, dict) and (rho.get("payload") or {}).get("review_subject") in (None, "code")
            rtid = str(rho.get("task_id") or "").strip() if isinstance(rho, dict) else ""
            tid_ok = (not task_id) or (rtid == task_id)
            cap_recs = [r for r in load_layer5_skill_receipts(state_dir) if verify_skill_receipt(r, state_dir)[0] and r.get("skill_id") == "1gov-review" and r.get("asset_ref") == "skills/1gov-review/scripts/diff-capsule.py" and r.get("exit_code") == 0 and str(r.get("workflow_id") or "").strip() not in ("stage1/discover", "stage1/plan")]
            sha_ok = (not head_sha) or any(str(r.get("commit_sha") or "").strip() == head_sha and (not rtid or str(r.get("task_id") or "").strip() == rtid) for r in cap_recs)
            sdoc, seal_err = _load_verified_sealed_code_review(state_dir, rho, head_sha, rtid, task_id) if isinstance(rho, dict) else (None, "INVALID_REVIEW_HANDOFF")
            ver_ok = isinstance(rho, dict) and _review_verdict_accepted(rho, sdoc)
            rok = bool(renv["passed"] and rms["passed"] and role_ok and subj_ok and tid_ok and sha_ok and seal_err is None and ver_ok)
            rerr = None if rok else ("REVIEW_ROLE_NOT_REVIEWER" if not role_ok else "REVIEW_SUBJECT_NOT_CODE" if not subj_ok else "REVIEW_TASK_ID_MISMATCH" if not tid_ok else "REVIEW_DIFF_CAPSULE_STALE_OR_MISSING_COMMIT_RECEIPT" if not sha_ok else (seal_err or ("REVIEW_MANDATORY_SKILLS_UNVERIFIED" if not rms["passed"] else "REVIEW_HANDOFF_NOT_APPROVED")))
            rev = {"passed": rok, "triggered": anti_salami, "required": True, "review_envelope": renv, "mandatory_skills": rms, "commit_bound": sha_ok, "sealed_verified": seal_err is None, "error": rerr}
    _, w_srcs, w_err = _load_wave_meta(state_dir, task_id)
    if w_err:
        rev = {**rev, "passed": False, "error": w_err}
    elif w_srcs:
        rev = {**rev, "integrated_wave": True, "integrated_source_tasks": w_srcs}
    has_vis = stage1_has_visual_acc(state_dir)
    need_ver = (tier == "L" or (tier == "M" and has_vis)) and (bool(getattr(args, "verify_all_gates", False)) or getattr(args, "action", "") == "complete")
    ver_w = bool(waived & {"LAW-14", "LAW-14.2"})
    ver = _check_two_phase_verify(args, state_dir, head_sha, task_id, tier=tier, has_visual_acc=has_vis) if (need_ver and not ver_w) else {"passed": True, "required": need_ver, "waived": ver_w, "visual_acc_triggered": bool(tier == "M" and has_vis)}
    return rev, ver


def _formal_receipt_valid(rec: Dict[str, Any], rigor: str, req_mods: Set[str], hits: List[str]) -> Tuple[bool, Optional[str]]:
    if rec.get("skipped") is True:
        return False, "skipped"
    rphase = str(rec.get("phase") or "").strip().lower()
    if rphase == "spec" or (rphase and rphase != "impl"):
        return False, "spec_phase_rejected"
    rmods = {str(x).strip() for x in (rec.get("modules") or []) if str(x).strip()}
    if not rmods or not req_mods.issubset(rmods) or any(h not in rmods and not any(glob_match(h, p) for p in rmods) for h in hits):
        return False, "module_coverage_incomplete"
    backend = str(rec.get("backend") or "").strip()
    if backend in ("builtin_python_bmc", "builtin_python_exhaustive"):
        if backend != _BUILTIN_FORMAL_BACKENDS[rigor] or rphase != "impl":
            return False, "builtin_phase_or_backend_mismatch"
        metrics = rec.get("metrics") if isinstance(rec.get("metrics"), dict) else {}
        if int(metrics.get("targets_traced") or 0) < 1:
            return False, "builtin_targets_untraced"
        if backend == "builtin_python_bmc" and (int(metrics.get("states_explored") or 0) < 2 or int(metrics.get("changed_transitions") or 0) < 1):
            return False, "builtin_v3_metrics_insufficient"
        if backend == "builtin_python_exhaustive" and int(metrics.get("domain_points_checked") or 0) < 4:
            return False, "builtin_v4_metrics_insufficient"
    return True, None


def check_merge_tier_evidence(
    state_dir: Path, sha: str, tier: str, enforce_full: bool, risk: Dict[str, Any], policy: Dict[str, Any],
) -> Dict[str, Any]:
    plan_ho = read_json(Path(state_dir) / "handoffs" / "plan_packet.json", default=None)
    eff_ho = plan_ho if isinstance(plan_ho, dict) else None
    v3_mods = resolve_formal_modules_union("V3", policy, handoff=eff_ho) if tier in ("M", "L") else []
    v4_mods = resolve_formal_modules_union("V4", policy, handoff=eff_ho) if tier in ("M", "L") else []
    v3_hits, v4_hits = list(risk.get("v3_hits") or []), list(risk.get("v4_hits") or [])
    req_g = (["V2"] + (["V3"] if (v3_mods or v3_hits) else []) + (["V4"] if (v4_mods or v4_hits) else [])) if (enforce_full and tier in ("M", "L")) else []
    ok_r: Set[str] = set()
    rej_reasons: Dict[str, List[str]] = {}
    if sha:
        for r in load_gate_receipts(state_dir):
            if not verify_gate_receipt(r, state_dir)[0]:
                continue
            if r.get("passed") is not True or str(r.get("commit_sha", "")).strip() != sha:
                continue
            rg = str(r.get("rigor", "")).upper()
            if rg in ("V3", "V4"):
                valid, reason = _formal_receipt_valid(r, rg, set(v3_mods if rg == "V3" else v4_mods), v3_hits if rg == "V3" else v4_hits)
                if not valid:
                    if reason:
                        rej_reasons.setdefault(rg, []).append(reason)
                    continue
            ok_r.add(rg)
    miss_g = [g for g in req_g if g not in ok_r]
    detail = ""
    if miss_g:
        notes = [f"{g}:{','.join(dict.fromkeys(rej_reasons[g]))}" for g in miss_g if rej_reasons.get(g)]
        detail = f" ({'; '.join(notes)})" if notes else ""
    return {
        "passed": not miss_g, "commit_sha": sha, "required_rigors": ["V0", "V1", *req_g],
        "verified_rigors": sorted({"V0", "V1"} | (ok_r & set(req_g))), "missing_rigors": miss_g,
        **({"rejected_receipts": {k: list(dict.fromkeys(v)) for k, v in rej_reasons.items()}} if rej_reasons else {}),
        **({"error": f"MISSING_COMMIT_BOUND_TIER_EVIDENCE: tier {tier} requires passing {', '.join(miss_g)} for commit {sha[:12]}{detail}"} if miss_g else {}),
    }


def _resolve_source_clearance(state_dir: Path, repo: Path, wave_meta: Dict[str, Any], src_tid: str, eff_tier: str, wave_tid: Optional[str], wave_sha: str, now_iso: str) -> Dict[str, Any]:
    std = _load_task_meta(state_dir, src_tid)
    raw_br = str(std.get("branch") or "").strip() if isinstance(std, dict) else ""
    s_br = (raw_br[11:] if raw_br.startswith("refs/heads/") else raw_br) or f"1gov/{src_tid}"
    shas = wave_meta.get("source_head_shas") if isinstance(wave_meta.get("source_head_shas"), dict) else {}
    s_sha = str(shas.get(src_tid) or "").strip()
    if not s_sha:
        rp = run_git(repo, ["rev-parse", "--verify", f"refs/heads/{s_br}"])
        s_sha = (rp.stdout or "").rstrip("\r\n") if rp.returncode == 0 else ""
    if not s_sha and isinstance(std, dict):
        s_sha = str(std.get("head_sha") or "").strip()
    return {"branch": s_br, "tip_sha": s_sha or wave_sha, "tier": eff_tier, "task_id": src_tid, "mode": "integrated_wave_source", "integrated_wave_task_id": wave_tid, "issued_at_utc": now_iso}


def record_merge_clearance(state_dir: Path, repo: Path, tip_sha: str, tier: str, task_id: Optional[str]) -> Dict[str, Any]:
    td, src_tasks, w_err = _load_wave_meta(state_dir, task_id)
    bp = run_git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    br = (bp.stdout or "").strip() if bp.returncode == 0 else ""
    if not br and isinstance(td, dict):
        br = str(td.get("branch") or "").strip()
    br_clean = br[11:] if br.startswith("refs/heads/") else br
    eff_sha = (tip_sha or "").strip()
    if not eff_sha:
        hp = run_git(repo, ["rev-parse", "HEAD"])
        eff_sha = (hp.stdout or "").rstrip("\r\n") if hp.returncode == 0 else ""
    eff_tier, now_iso = str(tier or "S").strip().upper(), utc_now_iso()
    rec: Dict[str, Any] = {"branch": br_clean, "tip_sha": eff_sha, "tier": eff_tier, "task_id": task_id, "issued_at_utc": now_iso}
    src_recs: List[Dict[str, Any]] = []
    if not w_err and src_tasks and isinstance(td, dict):
        rec["mode"] = "integrated_wave"
        rec["integrated_source_tasks"] = list(src_tasks)
        src_recs = [_resolve_source_clearance(state_dir, repo, td, stid, eff_tier, task_id, eff_sha, now_iso) for stid in src_tasks]
    path = Path(state_dir) / "telemetry" / "merge_clearances.json"
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("MERGE_CLEARANCES_SYMLINK_FORBIDDEN")
    with state_lock(Path(state_dir), "merge_clearances"):
        raw = read_json(path, default=None) if path.is_file() else None
        if raw is not None and (not isinstance(raw, dict) or not verify_record_hmac(raw, Path(state_dir), sig_field="receipt_hmac")[0]):
            raise ValueError("MERGE_CLEARANCES_HMAC_INVALID: existing merge_clearances.json failed HMAC verification")
        kept = [c for c in (raw.get("clearances") or []) if isinstance(c, dict)] if isinstance(raw, dict) else []
        for entry in (rec, *src_recs):
            eb, es, et = str(entry.get("branch") or ""), str(entry.get("tip_sha") or "").strip().lower(), str(entry.get("task_id") or "")
            kept = [c for c in kept if not (str(c.get("branch") or "") == eb and str(c.get("tip_sha") or "").strip().lower() == es and (bool(eb) or str(c.get("task_id") or "") == et))]
            kept.append(entry)
        body = {"schema_version": "2.4", "clearances": kept[-200:]}
        atomic_write_json(path, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, Path(state_dir))}, secret_policy="redact")
    return {**rec, "source_clearances": src_recs} if src_recs else rec
