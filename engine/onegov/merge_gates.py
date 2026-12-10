"""1GOV Layer 5 Merge Review/Verify Gate, Tier M/L V3/V4 Evidence Validator & Merge Clearances."""
from __future__ import annotations

import argparse, json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import atomic_write_json, glob_match, read_json, run_git, state_lock, utc_now_iso, validate_safe_id
from onegov.gates import check_handoff_envelope, check_mandatory_skill_usage, run_bundled_script
from onegov.gates_v1 import resolve_formal_modules_union
from onegov.roles_flow import load_stage1_spec_approval
from onegov.roles_project import resolve_effective_role
from onegov.state import load_gate_receipts, load_layer5_skill_receipts
from onegov.yamlish import load_yaml_file

_BUILTIN_FORMAL_BACKENDS = {"V3": "builtin_python_bmc", "V4": "builtin_python_exhaustive"}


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
    """Return True iff Stage 1 spec approval metadata declares visual screenshot_and_log ACCs."""
    app = load_stage1_spec_approval(state_dir)
    return bool(isinstance(app, dict) and (app.get("has_visual_acc") is True or bool(app.get("visual_acc_ids"))))


def load_plan_formal_modules(state_dir: Path, rigor: str) -> List[str]:
    """Load V3/V4 module declarations from sealed external plan_packet.json (if present)."""
    plan_ho = read_json(Path(state_dir) / "handoffs" / "plan_packet.json", default=None)
    if not isinstance(plan_ho, dict):
        return []
    pay = plan_ho.get("payload") if isinstance(plan_ho.get("payload"), dict) else {}
    key = "v3_modules" if rigor.strip().upper() == "V3" else "v4_modules"
    return list(dict.fromkeys(str(m).strip() for m in (pay.get(key) or []) if str(m or "").strip()))


def _check_two_phase_verify(
    args: argparse.Namespace, state_dir: Path, head_sha: str, task_id: Optional[str], *, tier: str, has_visual_acc: bool,
) -> Dict[str, Any]:
    sid = (getattr(args, "verify_stage", None) or "").strip()
    fins = [state_dir / "verify" / validate_safe_id(sid, "stage_id") / "phase2-finalized.json"] if sid else (sorted((state_dir / "verify").glob("*/phase2-finalized.json")) if (state_dir / "verify").is_dir() else [])
    docs = [d for fp in reversed(fins) if fp.is_file() for d in (read_json(fp, default=None),) if isinstance(d, dict) and d.get("passed") is True and d.get("stage_id")]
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
    match = next((d for d in sha_docs if (not task_id) or str(d.get("task_id") or "").strip() == task_id), None)
    if match is None:
        return {"passed": False, "required": True, "visual_acc_triggered": vis_trig, "error": f"TIER_L_VERIFY_TASK_ID_MISMATCH: finalized verification does not match task '{task_id}' (LAW-14.2)"}
    vs = str(match["stage_id"])
    sr = run_bundled_script("skills/1gov-verify/scripts/phase1-seal.py", ["verify-seal", "--state-dir", str(state_dir), "--stage-id", vs, "--expected-seal-hash", str(match.get("seal_hash") or ""), "--json"], state_dir=state_dir, stage_id=vs)
    sp = sr.get("parsed") if isinstance(sr.get("parsed"), dict) else {}
    vok = bool(sr["passed"] and sp.get("verdict") == "pass" and (not head_sha or str(sp.get("target_commit_sha") or "").strip() == head_sha))
    return {"passed": vok, "required": True, "visual_acc_triggered": vis_trig, "stage_id": vs, "commit_sha": match.get("commit_sha"), "seal": sp, **({} if vok else {"error": "TIER_L_PHASE1_SEAL_INVALID"})}


def check_merge_review_verify(
    args: argparse.Namespace, repo: Path, tier: str, anti_salami: bool, policy: Dict[str, Any],
    state_dir: Path, waived: Set[str], head_sha: str, task_id: Optional[str], *,
    load_struct_fn: Optional[Callable[[str], Any]] = None,
    load_ctx_fn: Optional[Callable[[argparse.Namespace], Optional[Dict[str, Any]]]] = None,
    run_mandatory_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Enforce maker-checker code review (M/L/anti-salami) and two-phase verification (L or M with visual ACC-*)."""
    load_s = load_struct_fn or _default_load_structured
    run_ms = run_mandatory_fn or _default_run_mandatory
    ctx_val = load_ctx_fn(args) if load_ctx_fn is not None else None
    need_rev = tier in ("M", "L") and (bool(getattr(args, "verify_all_gates", False)) or getattr(args, "action", "") == "complete" or anti_salami)
    rev_w = bool(waived & ({"LAW-10", "LAW-10.2", "LAW-14", "LAW-14.1"} if anti_salami else {"LAW-10", "LAW-10.1", "LAW-14", "LAW-14.1"}))
    rev: Dict[str, Any] = {"passed": True, "triggered": anti_salami, "required": need_rev, "waived": rev_w}
    if need_rev and not rev_w:
        if not getattr(args, "review_handoff", None):
            rev = {"passed": False, "triggered": anti_salami, "required": True, "error": f"{'ANTI_SALAMI_REVIEW_REQUIRED (LAW-10.2)' if anti_salami else f'TIER_{tier}_REVIEW_REQUIRED (LAW-10.1/LAW-14.1)'}: pass approved --review-handoff"}
        else:
            rho = load_s(args.review_handoff)
            renv = check_handoff_envelope(rho, policy)
            rms = run_ms("stage2-review.yaml", rho, state_dir, ctx_val) if isinstance(rho, dict) else {"passed": False, "error": "INVALID_REVIEW_HANDOFF"}
            role_ok = False
            if isinstance(rho, dict) and (rfr := str(rho.get("from_role") or "").strip()):
                try:
                    role_ok = resolve_effective_role(repo, state_dir, rfr, PLUGIN_ROOT, policy=policy).get("base_role_id") == "reviewer"
                except (ValueError, FileNotFoundError):
                    role_ok = False
            subj_ok = isinstance(rho, dict) and (rho.get("payload") or {}).get("review_subject") in (None, "code")
            rtid = str(rho.get("task_id") or "").strip() if isinstance(rho, dict) else ""
            tid_ok = (not task_id) or (rtid == task_id)
            cap_recs = [r for r in load_layer5_skill_receipts(state_dir) if r.get("skill_id") == "1gov-review" and r.get("asset_ref") == "skills/1gov-review/scripts/diff-capsule.py" and r.get("executed_by") == "layer5" and r.get("exit_code") == 0 and str(r.get("workflow_id") or "").strip() not in ("stage1/discover", "stage1/plan")]
            sha_ok = (not head_sha) or any(str(r.get("commit_sha") or "").strip() == head_sha and (not rtid or str(r.get("task_id") or "").strip() == rtid) for r in cap_recs)
            rok = bool(renv["passed"] and rms["passed"] and role_ok and subj_ok and tid_ok and sha_ok and isinstance(rho, dict) and rho.get("handoff_type") == "review_packet" and rho.get("status") == "pass" and (rho.get("payload") or {}).get("verdict") == "approved")
            rerr = None if rok else ("REVIEW_ROLE_NOT_REVIEWER" if not role_ok else "REVIEW_SUBJECT_NOT_CODE" if not subj_ok else "REVIEW_TASK_ID_MISMATCH" if not tid_ok else "REVIEW_DIFF_CAPSULE_STALE_OR_MISSING_COMMIT_RECEIPT" if not sha_ok else "REVIEW_MANDATORY_SKILLS_UNVERIFIED" if not rms["passed"] else "REVIEW_HANDOFF_NOT_APPROVED")
            rev = {"passed": rok, "triggered": anti_salami, "required": True, "review_envelope": renv, "mandatory_skills": rms, "commit_bound": sha_ok, "error": rerr}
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
    """Validate commit-bound V2 and Tier M/L V3/V4 impl-phase receipts against policy + plan_packet union."""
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


def record_merge_clearance(state_dir: Path, repo: Path, tip_sha: str, tier: str, task_id: Optional[str]) -> Dict[str, Any]:
    """Persist exact (branch, tip_sha) merge clearance upon successful `1gov merge complete`."""
    bp = run_git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    br = (bp.stdout or "").strip() if bp.returncode == 0 else ""
    if not br and task_id:
        try:
            td = read_json(Path(state_dir) / "tasks" / f"{validate_safe_id(task_id.strip(), 'task_id')}.json", default=None)
            br = str(td.get("branch") or "").strip() if isinstance(td, dict) else ""
        except ValueError:
            br = ""
    br_clean = br[11:] if br.startswith("refs/heads/") else br
    eff_sha = (tip_sha or "").strip()
    if not eff_sha:
        hp = run_git(repo, ["rev-parse", "HEAD"])
        eff_sha = (hp.stdout or "").strip() if hp.returncode == 0 else ""
    rec = {
        "branch": br_clean, "tip_sha": eff_sha, "tier": str(tier or "S").strip().upper(),
        "task_id": task_id, "issued_at_utc": utc_now_iso(),
    }
    path = Path(state_dir) / "telemetry" / "merge_clearances.json"
    with state_lock(Path(state_dir), "merge_clearances"):
        raw = read_json(path, default={"schema_version": "2.2", "clearances": []})
        prev = [c for c in (raw.get("clearances") or []) if isinstance(c, dict)] if isinstance(raw, dict) else []
        kept = [c for c in prev if not (str(c.get("branch") or "") == br_clean and str(c.get("tip_sha") or "").strip().lower() == eff_sha.lower())]
        kept.append(rec)
        atomic_write_json(path, {"schema_version": "2.2", "clearances": kept[-200:]}, secret_policy="redact")
    return rec
