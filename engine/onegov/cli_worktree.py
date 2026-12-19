from __future__ import annotations

import argparse, os, re
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.budget import release_task_budget, reserve_task_budget
from onegov.budget_telemetry import reconcile_orphan_reservations
from onegov.capsule import assemble_capsule, extract_traps
from onegov.common import (
    DEFAULT_FORBIDDEN_SCOPE, atomic_write_text, resolve_effective_task_scope,
    resolve_worktree_anchor, run_git, validate_safe_id,
)
from onegov.gates import run_bundled_script
from onegov.gates_v1 import run_v1_arch_and_comment_lint
from onegov.glob_algebra import glob_is_subset
from onegov.hardware import evaluate_headroom
from onegov.roles_flow import verify_stage1_spec_approved_for_worktree
from onegov.roles_project import build_capability_from_profile, resolve_effective_role
from onegov.roles_session import normalize_role_id
from onegov.state import load_stage1_spec_approval, record_layer5_skill_receipt


def _head_sha(repo: Path) -> str:
    p = run_git(repo, ["rev-parse", "HEAD"])
    return (p.stdout or "").rstrip("\r\n") if p.returncode == 0 else ""


def _merge_csv(first: str, second: str) -> str:
    return ",".join(dict.fromkeys(tok.strip() for raw in (first, second) for tok in (raw or "").split(",") if tok.strip()))


def _script_resp(cmd_name: str, res: Dict[str, Any], keep_code: bool = False) -> Tuple[int, Dict[str, Any]]:
    code = res["exit_code"] if keep_code else (0 if res["passed"] else 1)
    body = res["parsed"] if isinstance(res.get("parsed"), dict) else {"stderr": res.get("stderr", "")}
    return code, {"command": cmd_name, "passed": code == 0, **body}


def _anchored_policy_path(repo: Path) -> Path:
    main_root, _ = resolve_worktree_anchor(repo)
    pol_p = main_root / ".1gov" / "policy.yaml"
    return pol_p if pol_p.is_file() else (PLUGIN_ROOT / "config" / "policy.default.yaml")


def _pair_sibling_specs(tasks_arg: str, repo: Path, state_dir: Path) -> Tuple[Optional[str], Optional[str]]:
    raw_p = Path(tasks_arg)
    tp = (repo / raw_p).resolve() if (not raw_p.is_absolute() and (repo / raw_p).is_file()) else raw_p.resolve()
    t_real, txt = os.path.realpath(str(tp)), (tp.read_text(encoding="utf-8", errors="replace") if tp.is_file() else "")
    need_req, need_des = not re.search(r"(?m)^(?:#{1,6}\s+|-\s+)(?:\*\*)?REQ-", txt), not re.search(r"(?m)^(?:#{1,6}\s+|-\s+)(?:\*\*)?DES-", txt)
    def _sib(names: Tuple[str, ...], pat: str) -> Optional[str]:
        if not tp.parent.is_dir():
            return None
        for nm in names:
            if (c := tp.parent / nm).is_file() and os.path.realpath(str(c)) != t_real:
                return str(c)
        cands = [c for c in sorted(tp.parent.glob(pat)) if c.is_file() and os.path.realpath(str(c)) != t_real]
        return str(cands[0]) if len(cands) == 1 else None
    req_p = _sib(("requirements.md", "01-requirements.md", "req.md"), "*requirements*.md") if need_req else None
    des_p = _sib(("design.md", "02-design.md", "des.md"), "*design*.md") if need_des else None
    if ((need_req and req_p is None) or (need_des and des_p is None)) and isinstance(app := load_stage1_spec_approval(state_dir), dict):
        for k in list((app.get("spec_files_sha256") or {}).keys()) or list(app.get("pending_spec_files") or []):
            cp = Path(str(k)) if Path(str(k)).is_absolute() else (repo / str(k))
            if cp.is_file() and os.path.realpath(str(cp)) != t_real:
                sl = cp.stem.lower()
                if need_req and req_p is None and "req" in sl:
                    req_p = str(cp.resolve())
                elif need_des and des_p is None and "des" in sl:
                    des_p = str(cp.resolve())
    return req_p, des_p


def _maybe_build_worktree_capsule(
    args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path, body: Dict[str, Any], base_role_id: str, tid: str, role_id: str,
) -> Optional[Tuple[int, Dict[str, Any]]]:
    traps = extract_traps(repo / policy.get("docs", {}).get("decisions_traps_path", "docs/DECISIONS-AND-TRAPS.md"), [t.strip() for t in (args.subsystem or "").split(",") if t.strip()], int(policy.get("size_caps", {}).get("trap_memory_max_injected", 5))) if args.inject_traps else []
    c_path = (Path(args.contract) if Path(args.contract).is_absolute() else (repo / args.contract)).resolve() if args.contract else None
    cap = assemble_capsule(role_id, PLUGIN_ROOT / "prompts" / f"{base_role_id}.core.md", ([{"name": c_path.name, "path": str(c_path)}] if c_path is not None else []), traps, max_tokens=int(policy.get("size_caps", {}).get("context_capsule_max_tokens", 16000)))
    cout = state_dir / "capsules" / f"{validate_safe_id(tid, 'task_id')}-{role_id}.md"
    if cap.get("ok"):
        atomic_write_text(cout, cap["markdown"], secret_policy="redact")
    body["capsule"] = {"ok": bool(cap.get("ok")), "path": str(cout), "traps_injected": len(traps), "estimated_tokens": cap.get("estimated_tokens")}
    return None if cap.get("ok") else (1, {**body, "passed": False, "error": cap.get("error", "CAPSULE_BUILD_FAILED")})


def _intersect_scope_csv(role_csv: str, task_csv: str) -> str:
    r_globs = [x.strip().replace("\\", "/") for x in role_csv.split(",") if x.strip()]
    t_globs = [x.strip().replace("\\", "/") for x in task_csv.split(",") if x.strip()]
    out = [t for t in t_globs if any(glob_is_subset(t, r) for r in r_globs)]
    out.extend(r for r in r_globs if r not in out and any(glob_is_subset(r, t) for t in t_globs))
    return ",".join(dict.fromkeys(out))


def _prepare_worktree(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    tid = (getattr(args, "task_id", None) or "").strip() or "TASK-1"
    eff_role = normalize_role_id(getattr(args, "role", None)) or "builder"
    hw = evaluate_headroom(policy, repo, requested_workers=2 if args.parallel else 1)
    if not hw["ok"]:
        return 1, {"command": "worktree", "passed": False, "error": "HARDWARE_HEADROOM_PAUSED", "hardware": hw}
    try:
        rprof = resolve_effective_role(repo, state_dir, eff_role, PLUGIN_ROOT, policy=policy)
        cap = build_capability_from_profile(rprof, policy, repo)
    except (ValueError, FileNotFoundError) as exc:
        return 1, {"command": "worktree", "passed": False, "error": f"UNKNOWN_ROLE_FORBIDDEN: {exc}"}
    if cap.read_only or not cap.write_scope:
        return 1, {"command": "worktree", "passed": False, "error": f"READ_ONLY_ROLE_FORBIDDEN: role '{eff_role}' has empty write_scope"}
    if args.tier in ("M", "L") and (serr := verify_stage1_spec_approved_for_worktree(repo, state_dir, policy, stage_id=getattr(args, "stage_id", None) or "", contract_arg=args.contract or args.tasks or "")):
        return 1, {"command": "worktree", "passed": False, "error": serr}
    reg_rs, forb = ",".join(cap.write_scope), _merge_csv(_merge_csv(DEFAULT_FORBIDDEN_SCOPE, args.forbidden or ""), ",".join(cap.extra_forbidden))
    cts = args.task_scope or args.role_scope or reg_rs
    if args.role_scope and args.task_scope:
        cts = _intersect_scope_csv(args.role_scope, args.task_scope)
        if not cts:
            return 1, {"command": "worktree", "passed": False, "error": "EMPTY_EFFECTIVE_WRITE_SCOPE: --role-scope and --task-scope have empty intersection"}
    sa = [
        "prepare", "--repo", str(repo), "--task-id", tid, "--tier", args.tier,
        "--target-role", eff_role, "--role-scope", reg_rs, "--task-scope", cts,
        "--state-dir", str(state_dir), "--forbidden", forb, "--json",
        *(["--parallel"] if args.parallel else []), *(["--base", args.base] if args.base else []),
        *(["--worktree-root", args.worktree_root] if getattr(args, "worktree_root", None) else []),
        *(["--allow-default-branch"] if args.allow_default_branch else []),
    ]
    sid = (getattr(args, "stage_id", None) or "").strip() or None
    code, body = _script_resp("worktree", run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", sa, state_dir=state_dir, task_id=tid, stage_id=sid, commit_sha=(_head_sha(repo) or None)))
    if code != 0:
        return code, body
    body["budget_reconciliation"] = reconcile_orphan_reservations(state_dir, repo, exclude_task_id=tid)
    w_ov = float((rprof.get("budgets") or {}).get("weight", 1.0)) if rprof.get("is_specialist") else None
    has_wt = str(body.get("mode") or "") == "isolated_worktree"
    rsv = reserve_task_budget(state_dir, tid, eff_role, args.tier, policy, base_role_id=cap.base_role_id, weight_override=w_ov, repo_root=repo, plugin_root=PLUGIN_ROOT, has_worktree=has_wt)
    body["budget_reservation"] = rsv
    if not rsv.get("reserved"):
        _rollback_wave_on_budget_fail(repo, body, state_dir, tid)
        return 1, {**body, "passed": False, "rolled_back": True, "error": rsv.get("error", "SESSION_BUDGET_INSUFFICIENT")}
    try:
        if (args.build_capsule or args.inject_traps) and (fail := _maybe_build_worktree_capsule(args, repo, policy, state_dir, body, cap.base_role_id, tid, eff_role)):
            release_task_budget(state_dir, tid)
            _rollback_wave_on_budget_fail(repo, body, state_dir, tid)
            return fail[0], {**fail[1], "rolled_back": True}
        if args.check_parallel_contracts:
            if not args.tasks:
                release_task_budget(state_dir, tid)
                _rollback_wave_on_budget_fail(repo, body, state_dir, tid)
                return 1, {**body, "passed": False, "rolled_back": True, "error": "MISSING_TASKS_FOR_PARALLEL_CONTRACTS: pass --tasks"}
            req_s, des_s = _pair_sibling_specs(args.tasks, repo, state_dir)
            tasks_abs = (Path(args.tasks) if Path(args.tasks).is_absolute() else (repo / args.tasks)).resolve()
            targs = ["--phase", "tasks", *(["--req", req_s] if req_s else []), *(["--des", des_s] if des_s else []), "--tasks", str(tasks_abs), "--policy", str(_anchored_policy_path(repo)), "--check-parallel-contracts", "--json"]
            pr = run_bundled_script("skills/1gov-plan/scripts/sdd-trace-check.py", targs, state_dir=state_dir, task_id=tid)
            body["parallel_contracts"] = pr["parsed"] or {"passed": pr["passed"], "stderr": pr["stderr"]}
            if not pr["passed"]:
                release_task_budget(state_dir, tid)
                _rollback_wave_on_budget_fail(repo, body, state_dir, tid)
                return 1, {**body, "passed": False, "rolled_back": True}
    except Exception:
        release_task_budget(state_dir, tid)
        _rollback_wave_on_budget_fail(repo, body, state_dir, tid)
        raise
    return 0, body


def _rollback_wave_on_budget_fail(repo: Path, body: Dict[str, Any], state_dir: Path, tid: str) -> None:
    wt = str(body.get("worktree_path") or "").rstrip("\r\n")
    br = str(body.get("branch") or "").strip()
    if wt and Path(wt).exists():
        run_git(repo, ["worktree", "remove", "--force", wt], timeout=30)
    run_git(repo, ["worktree", "prune"], timeout=30)
    if br.startswith("1gov/") and run_git(repo, ["show-ref", "--verify", "--quiet", f"refs/heads/{br}"]).returncode == 0:
        run_git(repo, ["branch", "-D", br], timeout=30)
    (state_dir / "tasks" / f"{validate_safe_id(tid, 'task_id')}.json").unlink(missing_ok=True)


def _integrate_worktree(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    tid = (getattr(args, "task_id", None) or "").strip()
    if not tid:
        return 1, {"command": "worktree", "passed": False, "error": "MISSING_TASK_ID: pass --task-id for worktree integrate"}
    stage_id = (getattr(args, "stage_id", None) or "").strip()
    if not stage_id:
        return 1, {"command": "worktree", "passed": False, "error": "MISSING_STAGE_ID: pass --stage-id for worktree integrate"}
    try:
        tid, stage_id = validate_safe_id(tid, "task_id"), validate_safe_id(stage_id, "stage_id")
    except ValueError as exc:
        return 1, {"command": "worktree", "passed": False, "error": str(exc)}
    raw_tasks, raw_src = (getattr(args, "tasks", None) or "").strip(), (getattr(args, "source_tasks", None) or "").strip()
    toks_a = [t.strip() for t in raw_tasks.split(",") if t.strip()]
    toks_b = [t.strip() for t in raw_src.split(",") if t.strip()]
    if toks_a and toks_b and toks_a != toks_b:
        return 1, {"command": "worktree", "passed": False, "error": "CONFLICTING_SOURCE_TASKS_FLAGS: --tasks and --source-tasks differ"}
    src_raw = raw_src or raw_tasks
    if not src_raw:
        return 1, {"command": "worktree", "passed": False, "error": "INSUFFICIENT_WAVE_SOURCE_TASKS: pass --tasks <T1,T2,...>"}
    tier, dry_run = (getattr(args, "tier", None) or "L").strip().upper(), bool(getattr(args, "dry_run", False))
    recon = None if dry_run else reconcile_orphan_reservations(state_dir, repo, exclude_task_id=tid)
    tb, base_ref = (getattr(args, "target_branch", None) or "").strip(), (getattr(args, "base", None) or "").strip()
    sa = [
        "integrate", "--repo", str(repo), "--task-id", tid, "--tasks", src_raw,
        "--stage-id", stage_id, "--tier", tier, "--state-dir", str(state_dir), "--json",
        *(["--target-branch", tb] if tb else []), *(["--base", base_ref] if base_ref else []),
        *(["--verify-scopes"] if getattr(args, "verify_scopes", False) else []),
        *(["--dry-run"] if dry_run else []),
    ]
    csha = None if dry_run else (_head_sha(repo) or None)
    code, body = _script_resp("worktree", run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", sa, state_dir=(None if dry_run else state_dir), task_id=tid, stage_id=stage_id, commit_sha=csha))
    if recon is not None:
        body["budget_reconciliation"] = recon
    if code != 0 or dry_run:
        return code, body
    src_ids = [str(x).strip() for x in (body.get("source_tasks") or body.get("integrated_source_tasks") or (toks_b or toks_a)) if str(x).strip()]
    rsv = reserve_task_budget(state_dir, tid, "orchestrator", tier, policy, base_role_id="orchestrator", repo_root=repo, plugin_root=PLUGIN_ROOT, has_worktree=True, replace_task_ids=src_ids)
    body["budget_reservation"] = rsv
    if not rsv.get("reserved"):
        _rollback_wave_on_budget_fail(repo, body, state_dir, tid)
        return 1, {**body, "passed": False, "rolled_back": True, "error": rsv.get("error", "SESSION_BUDGET_INSUFFICIENT")}
    return 0, body


def handle_worktree(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    sub = "stack-status" if args.action == "status" else args.action
    if sub == "prepare":
        return _prepare_worktree(args, repo, policy, state_dir)
    if sub == "integrate":
        return _integrate_worktree(args, repo, policy, state_dir)
    if sub == "verify-scope":
        err, eff_list, forb_list = resolve_effective_task_scope(state_dir, getattr(args, "task_id", None) or "", getattr(args, "effective_scope", None) or "", use_env=False)
        if err:
            raise ValueError(err)
        eff, forb = ",".join(eff_list), _merge_csv(_merge_csv(DEFAULT_FORBIDDEN_SCOPE, getattr(args, "forbidden", "") or ""), ",".join(forb_list))
        if not eff:
            return 1, {"command": "worktree", "passed": False, "error": "MISSING_EFFECTIVE_SCOPE: pass --effective-scope or a prepared --task-id"}
        sid = (getattr(args, "stage_id", None) or "").strip() or None
        ws = run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", ["verify-scope", "--repo", str(repo), "--base", args.base or "HEAD", "--effective-scope", eff, "--forbidden", forb, "--json"], state_dir=state_dir, task_id=getattr(args, "task_id", None), stage_id=sid, commit_sha=(_head_sha(repo) or None))
        res = ws["parsed"] or {"passed": ws["passed"], "stderr": ws["stderr"]}
        return (0 if res.get("passed") else 1), {"command": "worktree", **res}
    if sub == "rebase":
        tid = (getattr(args, "task_id", None) or "").strip()
        if not tid:
            return 1, {"command": "worktree", "passed": False, "error": "MISSING_TASK_ID: pass --task-id for worktree rebase"}
        sid = (getattr(args, "stage_id", None) or "").strip() or None
        ra = ["rebase", "--repo", str(repo), "--task-id", tid, "--state-dir", str(state_dir), "--json", *(["--onto", args.onto] if getattr(args, "onto", None) else [])]
        res = run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", ra, state_dir=None, task_id=tid, stage_id=sid)
        code, body = _script_resp("worktree", res)
        wt_raw = str(body.get("worktree_path") or "").rstrip("\r\n")
        post_sha = str(body.get("head_sha") or "").strip() or (_head_sha(Path(wt_raw)) if wt_raw and Path(wt_raw).is_dir() else "") or _head_sha(repo) or None
        record_layer5_skill_receipt(state_dir, "1gov-build", "skills/1gov-build/scripts/stack-worktree.py", int(res["exit_code"]), task_id=tid, stage_id=sid, commit_sha=post_sha)
        return code, body
    if sub == "stack-status":
        sa = [sub, "--repo", str(repo), "--state-dir", str(state_dir), "--json"]
    else:
        raw_wt = (getattr(args, "worktree", None) or "").rstrip("\r\n")
        tid_arg = (getattr(args, "task_id", None) or "").strip()
        if not raw_wt.strip() and not tid_arg:
            return 1, {"command": "worktree", "passed": False, "error": "MISSING_TEARDOWN_TARGET: pass --worktree <path> or --task-id <tid>"}
        sa = [
            sub, "--repo", str(repo), "--state-dir", str(state_dir), "--json",
            *(["--worktree", raw_wt] if raw_wt.strip() else []),
            *(["--task-id", tid_arg] if tid_arg else []),
            *(["--force-clean"] if getattr(args, "force_clean", False) else []),
        ]
    code, body = _script_resp("worktree", run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", sa, state_dir=state_dir, task_id=getattr(args, "task_id", None)))
    if sub == "teardown" and code == 0:
        for rtid in dict.fromkeys(x.strip() for x in (body.get("released_task_id"), getattr(args, "task_id", None)) if isinstance(x, str) and x.strip()):
            release_task_budget(state_dir, rtid)
    return code, body


def handle_lint(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], _state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    res = run_v1_arch_and_comment_lint(
        repo, policy,
        base_ref=getattr(args, "base", None),
        staged=bool(getattr(args, "staged", False)),
        full_repo=bool(getattr(args, "full_repo", False)),
        files=getattr(args, "files", None),
    )
    return (0 if res["passed"] else 1), {"command": "lint", "action": "check", **res}


__all__ = ["handle_lint", "handle_worktree"]
