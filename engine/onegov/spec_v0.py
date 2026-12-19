from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.capsule import build_index
from onegov.common import normalize_spec_key, resolve_worktree_anchor
from onegov.gates import check_cli_root_hygiene, check_four_tier_prevention, check_handoff_envelope, classify_risk_tier, run_bundled_script, run_v0_sync_governance, validate_project_policy
from onegov.gates_v1 import resolve_formal_modules_union
from onegov.roles_data import load_policy_docs_safe
from onegov.roles_flow import mark_stage1_plan_pending_review
from onegov.roles_session import is_agent_session
from onegov.router import route_workflow_outcome
from onegov.spec_audit import run_layer_a_spec_audit
from onegov.spec_v0_checks import (
    _EMPTY_METRIC_VALS, _ID_CORE, _ID_RES, _cell, _cell_invalid, _col_idx,
    _extract_clause_ledger, _extract_milestone_refs, _extract_spec_stage_id,
    _find_ids, _fold_text, _parse_req_blocks, _parse_tables, _resolve_doc_path,
    _strip_comments, _strip_non_body, check_design_ssot_and_ui,
    check_req_overview_alignment, run_discover_v0,
)
from onegov.state import record_gate_receipt

_V0_PHASE_STEP: Dict[str, str] = {
    "requirements": "gate_v0_requirements", "design": "gate_v0_design_and_formal_labels", "tasks": "gate_v0_tasks_and_contracts",
}
_TYPE_TO_WF: Dict[str, str] = {
    "discover_packet": "stage1-discover.yaml", "explore_packet": "stage1-explore.yaml", "plan_packet": "stage1-plan.yaml",
    "build_packet": "stage2-build.yaml", "debug_packet": "stage2-debug.yaml", "review_packet": "stage2-review.yaml",
    "appeal_packet": "stage2-review.yaml", "verify_phase1_seal": "stage2-verify.yaml",
    "verify_phase2_report": "stage2-verify.yaml", "converge_packet": "stage2-converge.yaml",
}


def resolve_overview_path(args: Any, repo: Path, policy: Dict[str, Any], phase: str) -> Tuple[Optional[Path], Optional[str]]:
    if ov_raw := str(getattr(args, "overview", None) or "").strip():
        p = _resolve_doc_path(ov_raw, repo)
        return (p, None) if p.is_file() else (None, f"OVERVIEW_FILE_NOT_FOUND: '{ov_raw}' not found")
    if phase == "discover" and (sp_raw := str(getattr(args, "spec", None) or "").strip()):
        p = _resolve_doc_path(sp_raw, repo)
        return (p, None) if p.is_file() else (None, f"OVERVIEW_FILE_NOT_FOUND: '{sp_raw}' not found")
    default_rel = load_policy_docs_safe(repo, policy)["overview_roadmap_path"]
    dp = Path(default_rel)
    p = dp if dp.is_absolute() else (repo / dp)
    if p.is_file():
        return p, None
    return (None, f"OVERVIEW_FILE_NOT_FOUND: '{default_rel}' not found") if phase == "discover" else (None, None)


def _validate_policy_for_v0(repo: Path, *, allow_default: bool) -> Dict[str, Any]:
    main_root, _ = resolve_worktree_anchor(Path(repo))
    gov_dir, proj_p = main_root / ".1gov", main_root / ".1gov" / "policy.yaml"
    if gov_dir.is_symlink() or proj_p.is_symlink():
        err = f"POLICY_SYMLINK_FORBIDDEN: symlinked .1gov or policy.yaml is forbidden ('{proj_p}')"
        return {
            "gate_id": "v0-project-policy-schema", "passed": False, "initialized": False,
            "policy": {}, "policy_path": str(proj_p), "policy_anchor_root": str(main_root),
            "error": err, "errors": [err],
        }
    pp = validate_project_policy(repo, require_initialized=not allow_default)
    if not pp.get("passed") and not pp.get("error") and pp.get("errors"):
        pp["error"] = pp["errors"][0]
    return pp


def _run_phase_checks(
    args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path,
    spec_docs: Sequence[str], sid: Optional[str], resolve_pol_fn: Callable[..., Tuple[Path, Optional[Path]]], sub: Dict[str, Any],
) -> Optional[Path]:
    phase = str(getattr(args, "phase", None) or "").strip().lower()
    if phase == "discover":
        ov_p, ov_err = resolve_overview_path(args, repo, policy, "discover")
        sub["discover_v0"] = {"gate_id": "v0-discover-quality", "passed": False, "error": ov_err, "errors": [ov_err]} if (ov_err or ov_p is None) else run_discover_v0(ov_p)
        return ov_p
    if not (phase or getattr(args, "check_traceability", False) or getattr(args, "check_parallel_contracts", False)):
        return None
    if phase not in ("requirements", "design", "tasks") or not spec_docs:
        sub["sdd_trace"] = {"passed": False, "error": "MISSING_SDD_TRACE_INPUTS: require --phase (discover|requirements|design|tasks) and spec inputs"}
        return None
    no_strict = bool(getattr(args, "no_strict_quality", False))
    if no_strict and is_agent_session(explicit_role=getattr(args, "role", None)):
        err = "FORBIDDEN_OWNER_ONLY_FLAG: --no-strict-quality requires Owner session"
        sub["sdd_trace"] = {"passed": False, "error": err, "errors": [err]}
        return None
    eff_sid = sid or _extract_spec_stage_id([_resolve_doc_path(str(d), repo) for d in spec_docs])
    pol_p, _ = resolve_pol_fn(repo, state_dir, None)
    fpairs = (("--spec", getattr(args, "spec", None)), ("--req", getattr(args, "req", None)), ("--des", getattr(args, "des", None)), ("--tasks", getattr(args, "tasks", None)), ("--constitution", getattr(args, "constitution", None)), ("--data-model", getattr(args, "data_model", None)), ("--feature-dir", getattr(args, "feature_dir", None)))
    sa = (
        ["--phase", phase, "--policy", str(pol_p), "--repo", str(repo), "--json"]
        + (["--check-parallel-contracts"] if getattr(args, "check_parallel_contracts", False) else [])
        + (["--strict-quality"] if not no_strict else [])
        + [x for fl, v in fpairs if v for x in (fl, str(_resolve_doc_path(str(v), repo)))]
    )
    sr = run_bundled_script("skills/1gov-plan/scripts/sdd-trace-check.py", sa, state_dir=state_dir, task_id=getattr(args, "task_id", None), stage_id=eff_sid, workflow_id="stage1/plan")
    sub["sdd_trace"] = sr["parsed"] or {"passed": sr["passed"], "stderr": sr["stderr"]}
    if phase == "requirements" or (phase in ("design", "tasks") and getattr(args, "overview", None)):
        ov_p, ov_err = resolve_overview_path(args, repo, policy, phase)
        req_raw = getattr(args, "req", None) or getattr(args, "spec", None)
        if ov_err:
            sub["req_overview_alignment"] = {"gate_id": "v0-req-overview-alignment", "passed": False, "error": ov_err, "errors": [ov_err]}
        elif ov_p is not None and req_raw:
            sub["req_overview_alignment"] = check_req_overview_alignment(_resolve_doc_path(str(req_raw), repo), ov_p, policy=policy)
    if phase in ("design", "tasks") and (des_raw := getattr(args, "des", None) or getattr(args, "spec", None)):
        tsk_raw = getattr(args, "tasks", None) or (getattr(args, "spec", None) if phase == "tasks" else None)
        sub["design_ssot_ui"] = check_design_ssot_and_ui(_resolve_doc_path(str(des_raw), repo), tasks_path=_resolve_doc_path(str(tsk_raw), repo) if tsk_raw else None)
    if phase == "tasks" and all(bool(sub[k].get("passed")) for k in ("project_policy", "sdd_trace", "design_ssot_ui", "req_overview_alignment") if k in sub):
        sdd_r = sub["sdd_trace"]
        norm_specs = list(dict.fromkeys(normalize_spec_key(_resolve_doc_path(str(d), repo), repo) for d in spec_docs))
        raw_t = getattr(args, "tasks", None) or getattr(args, "spec", None) or spec_docs[-1]
        mark_stage1_plan_pending_review(state_dir, eff_sid or str(sdd_r.get("stage_id") or "").strip() or "STAGE-ACTIVE", spec_files=norm_specs, primary_tasks_path=normalize_spec_key(_resolve_doc_path(str(raw_t), repo), repo), has_visual_acc=bool(sdd_r.get("has_visual_acc", False)), visual_acc_ids=list(sdd_r.get("visual_acc_ids") or []))
    return None


def run_v0_gate(
    args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path, *,
    resolve_pol_fn: Callable[[Path, Path, Optional[str]], Tuple[Path, Optional[Path]]],
    load_struct_fn: Callable[[str], Any], load_ctx_fn: Callable[[argparse.Namespace], Optional[Dict[str, Any]]],
    run_mandatory_fn: Callable[[str, Dict[str, Any], Path, Optional[Dict[str, Any]]], Dict[str, Any]],
    evaluate_fn: Callable[[Sequence[Tuple[str, Dict[str, Any]]]], Tuple[bool, Optional[str]]],
    head_sha_fn: Callable[[Path], str],
    use_default_policy: Optional[bool] = None,
) -> Dict[str, Any]:
    allow_def = bool(getattr(args, "use_default_policy", False)) if use_default_policy is None else bool(use_default_policy)
    pp = _validate_policy_for_v0(repo, allow_default=allow_def)
    sub: Dict[str, Any] = {
        "sync": run_v0_sync_governance(PLUGIN_ROOT, repo_root=repo, state_dir=state_dir),
        "project_policy": {k: v for k, v in pp.items() if k != "policy"},
        "cli_hygiene": check_cli_root_hygiene(repo, policy),
    }
    spec_docs = [v for v in (getattr(args, "spec", None), getattr(args, "req", None), getattr(args, "des", None), getattr(args, "tasks", None)) if v]
    sid = (getattr(args, "stage_id", None) or os.environ.get("ONEGOV_STAGE_ID") or "").strip() or None
    ov_resolved = _run_phase_checks(args, repo, policy, state_dir, spec_docs, sid, resolve_pol_fn, sub)
    if "sdd_trace" not in sub and any(getattr(args, k, None) for k in ("constitution", "data_model", "feature_dir")):
        sub["spec_audit"] = run_layer_a_spec_audit(repo, [], {"REQ": {}, "DES": {}, "TASK": {}, "ACC": {}}, policy=policy, constitution_path=getattr(args, "constitution", None), data_model_path=getattr(args, "data_model", None), feature_dir=getattr(args, "feature_dir", None), strict_v24=True)
    if getattr(args, "no_strict_quality", False) and is_agent_session(explicit_role=getattr(args, "role", None)) and "sdd_trace" not in sub:
        err = "FORBIDDEN_OWNER_ONLY_FLAG: --no-strict-quality requires Owner session"
        sub["strict_quality_rbac"] = {"passed": False, "error": err, "errors": [err]}
    if getattr(args, "verify_mandatory_skills", False) and not getattr(args, "handoff", None):
        sub["mandatory_skills"] = {"passed": False, "error": "MISSING_HANDOFF_FOR_MANDATORY_SKILLS: pass --handoff"}
    ho: Optional[Dict[str, Any]] = None
    if getattr(args, "handoff", None):
        ho = load_struct_fn(args.handoff)
        sub["handoff"] = check_handoff_envelope(ho, policy)
        sub["four_tier_prevention"] = check_four_tier_prevention(ho, policy)
        if getattr(args, "verify_mandatory_skills", False):
            wf_n = getattr(args, "workflow", None) or _TYPE_TO_WF.get(str(ho.get("handoff_type", "")), "")
            sub["mandatory_skills"] = run_mandatory_fn(wf_n, ho, state_dir, load_ctx_fn(args)) if wf_n else {"passed": False, "error": "UNKNOWN_WORKFLOW_FOR_HANDOFF: pass --workflow"}
    if getattr(args, "classify_risk", False):
        sub["risk_tier"] = classify_risk_tier(repo, getattr(args, "base", None) or "HEAD", policy, state_dir)
    if getattr(args, "resolve_formal_labels", False):
        sub["formal_labels"] = {"passed": True, "v3_modules": resolve_formal_modules_union("V3", policy, handoff=ho), "v4_modules": resolve_formal_modules_union("V4", policy, handoff=ho)}
    if getattr(args, "build_index", False):
        idx_docs = list(spec_docs) or ([str(ov_resolved)] if ov_resolved is not None else [])
        miss = [str(d) for d in idx_docs if not _resolve_doc_path(str(d), repo).is_file()]
        min_l = int(policy.get("size_caps", {}).get("index_sharding_min_lines", 250))
        sub["indexes"] = {"passed": False, "error": "MISSING_INDEX_INPUT", "missing": miss, "files": []} if (not idx_docs or miss) else {"passed": True, "files": [build_index(_resolve_doc_path(str(d), repo).resolve(), min_lines=min_l) for d in idx_docs]}
    ok, _ = evaluate_fn(list(sub.items()))
    sha = (head_sha_fn(repo) or "").strip() or "UNBORN"
    rec_phase = str(getattr(args, "phase", None) or "").strip().lower() or "sync"
    rec_tid = (getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or (str(ho.get("task_id") or "") if isinstance(ho, dict) else "")).strip() or None
    sdd_sid = str(sub["sdd_trace"].get("stage_id") or "").strip() if isinstance(sub.get("sdd_trace"), dict) else ""
    rec_sid = sid or (str(ho.get("stage_id") or "").strip() if isinstance(ho, dict) else "") or sdd_sid or None
    if ok and rec_phase in _V0_PHASE_STEP:
        v0_route = route_workflow_outcome(state_dir, "stage1-plan.yaml", "pass", step_id=_V0_PHASE_STEP[rec_phase], require_receipt=False, forbid_fresh_skip=False, task_id=rec_tid, stage_id=rec_sid)
        sub["routing"] = v0_route
        if not v0_route.get("passed"):
            ok = False
    res: Dict[str, Any] = {"rigor": "V0", "passed": ok, "checks": sub}
    dig = hashlib.sha256(json.dumps(res, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
    record_gate_receipt(state_dir, sha, "V0", ok, details_digest=dig, skipped=False, phase=rec_phase, backend="builtin_v0", task_id=rec_tid, stage_id=rec_sid)
    return res
