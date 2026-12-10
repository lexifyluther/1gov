"""1GOV Layer 5 CLI Core Helpers, CheckPipeline & Gate / Worktree / Capsule Operations."""
from __future__ import annotations

import argparse, hashlib, json, os, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.budget import release_task_budget, reserve_task_budget
from onegov.capsule import assemble_capsule, extract_traps
from onegov.common import DEFAULT_FORBIDDEN_SCOPE, atomic_write_text, check_agent_out_path, is_agent_session, is_protected_governance_rel, read_json, resolve_effective_task_scope, resolve_repo_root, resolve_state_dir, run_git, validate_safe_id
from onegov.gates import check_mandatory_skill_usage, classify_risk_tier, load_project_policy, run_bundled_script, run_formal_gate, run_v2_tests, scan_secrets_in_blobs
from onegov.gates_v1 import resolve_formal_modules_union
from onegov.hardware import evaluate_headroom
from onegov.integrity import verify_runtime_integrity
from onegov.roles_flow import load_stage1_spec_approval, record_debug_snapshot, verify_stage1_spec_approved_for_worktree
from onegov.roles_project import build_capability_from_profile, resolve_effective_role
from onegov.spec_v0 import _extract_spec_stage_id, run_v0_gate
from onegov.state import record_gate_receipt
from onegov.yamlish import load_yaml_file

TYPE_TO_WF = {
    "discover_packet": "stage1-discover.yaml", "explore_packet": "stage1-explore.yaml",
    "plan_packet": "stage1-plan.yaml", "build_packet": "stage2-build.yaml",
    "debug_packet": "stage2-debug.yaml", "review_packet": "stage2-review.yaml", "appeal_packet": "stage2-review.yaml",
    "verify_phase1_seal": "stage2-verify.yaml", "verify_phase2_report": "stage2-verify.yaml", "converge_packet": "stage2-converge.yaml",
}
SKILL_TO_WF = {
    "1gov-discover": "stage1-discover.yaml", "1gov-explore": "stage1-explore.yaml",
    "1gov-plan": "stage1-plan.yaml", "1gov-build": "stage2-build.yaml",
    "1gov-debug": "stage2-debug.yaml", "1gov-review": "stage2-review.yaml",
    "1gov-verify": "stage2-verify.yaml", "1gov-converge": "stage2-converge.yaml",
}


def evaluate_checks(ordered: Sequence[Tuple[str, Dict[str, Any]]]) -> Tuple[bool, Optional[str]]:
    first_err, all_ok = None, True
    for _, chk in ordered:
        if not bool(chk["passed"] if "passed" in chk else chk.get("ok", False)):
            all_ok = False
            if first_err is None:
                first_err = str(chk["error"]) if chk.get("error") else ("; ".join(str(v) for v in chk["violations"]) if chk.get("violations") else None)
    return all_ok, first_err

def repo_head_sha(repo: Path) -> str:
    p = run_git(repo, ["rev-parse", "HEAD"])
    return (p.stdout or "").strip() if p.returncode == 0 else ""

def ctx_from_args(args: argparse.Namespace) -> Tuple[Path, Dict[str, Any], Path]:
    repo = resolve_repo_root(getattr(args, "repo", "."))
    return repo, load_project_policy(repo), resolve_state_dir(repo, getattr(args, "state_dir", None))

def load_structured(path_str: str) -> Any:
    p = Path(path_str).resolve()
    return json.loads(p.read_text(encoding="utf-8")) if p.suffix.lower() == ".json" else load_yaml_file(p)

def load_context_json(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    raw = getattr(args, "context_json", None)
    if not raw:
        return None
    s = str(raw).strip()
    parsed = json.loads(s) if s.startswith("{") else load_structured(s)
    if not isinstance(parsed, dict):
        raise ValueError("INVALID_CONTEXT_JSON: expected JSON/YAML object")
    return parsed


def collect_git_changed_blobs(repo: Path, base: str, staged: bool) -> Dict[str, Any]:
    proc = run_git(repo, ["diff", "--name-only", "-z", "--diff-filter=ACMRTUXB", *(["--cached"] if staged else [base])])
    if proc.returncode != 0:
        return {"ok": False, "error": f"GIT_SCOPE_QUERY_FAILED: {(proc.stderr or '').strip() or proc.returncode}", "blobs": []}
    rels = [p for p in (proc.stdout or "").split("\x00") if p]
    if not staged:
        up = run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"])
        if up.returncode != 0:
            return {"ok": False, "error": f"GIT_UNTRACKED_QUERY_FAILED: {(up.stderr or '').strip()}", "blobs": []}
        rels.extend(p for p in (up.stdout or "").split("\x00") if p and p not in rels)
    blobs = []
    for rel in rels:
        if staged:
            sp = run_git(repo, ["show", f":{rel}"], text=False)
            blobs.append({"path": rel, "bytes": sp.stdout} if sp.returncode == 0 else {"path": rel, "error": f"GIT_INDEX_READ_ERROR: exit={sp.returncode}"})
        else:
            fp = repo / rel
            if fp.is_file():
                try:
                    blobs.append({"path": str(fp), "bytes": fp.read_bytes()})
                except OSError as exc:
                    blobs.append({"path": str(fp), "error": f"FILE_READ_ERROR: {exc}"})
            elif not fp.is_dir():
                blobs.append({"path": str(fp), "error": "FILE_MISSING_OR_UNREADABLE"})
    return {"ok": True, "error": None, "blobs": blobs}


def reap_children() -> List[int]:
    reaped: List[int] = []
    while hasattr(os, "waitpid"):
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid <= 0:
            break
        reaped.append(pid)
    return reaped


def resolve_policy_and_baseline(repo: Path, state_dir: Path, baseline_arg: Optional[str]) -> Tuple[Path, Optional[Path]]:
    pol_p = repo / ".1gov" / "policy.yaml"
    eff_pol = pol_p if pol_p.is_file() else (PLUGIN_ROOT / "config" / "policy.default.yaml")
    if baseline_arg and str(baseline_arg).strip():
        bp = Path(baseline_arg).resolve()
        if not bp.is_file():
            raise FileNotFoundError(f"EXPLICIT_BASELINE_NOT_FOUND: {baseline_arg}")
        try:
            parsed = json.loads(bp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"EXPLICIT_BASELINE_UNREADABLE: {baseline_arg}: {exc}")
        if not isinstance(parsed, dict):
            raise ValueError(f"EXPLICIT_BASELINE_INVALID_SCHEMA: {baseline_arg} must be JSON object")
        return eff_pol, bp
    return eff_pol, next((c for c in (state_dir / "codemap" / "baseline.json", state_dir / "baseline.json") if c.is_file()), None)


def merge_csv(first: str, second: str) -> str:
    return ",".join(dict.fromkeys(tok.strip() for raw in (first, second) for tok in (raw or "").split(",") if tok.strip()))


def resolve_task_scope(state_dir: Path, task_id: Optional[str], effective_scope: Optional[str], forbidden: Optional[str]) -> Tuple[str, str]:
    err, eff_list, forb_list = resolve_effective_task_scope(state_dir, task_id or "", effective_scope or "", use_env=False)
    if err:
        raise ValueError(err)
    forb = merge_csv(merge_csv(DEFAULT_FORBIDDEN_SCOPE, forbidden or ""), ",".join(forb_list))
    return ",".join(eff_list), forb


def resolve_merge_base(repo: Path, state_dir: Path, base_arg: Optional[str], task_id: Optional[str], action: str) -> Tuple[str, str, Optional[str], Optional[str]]:
    """Resolve authoritative merge base ref/SHA from CLI, prepared task metadata, or branch merge-base."""
    tmeta, res_tid = None, task_id
    br_p = run_git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    cur_br = (br_p.stdout or "").strip() if br_p.returncode == 0 else ""
    if task_id:
        tmeta = read_json(state_dir / "tasks" / f"{validate_safe_id(task_id.strip(), 'task_id')}.json", default=None)
    elif (state_dir / "tasks").is_dir():
        repo_real, cands = os.path.realpath(str(repo)), []
        for fp in sorted((state_dir / "tasks").glob("*.json")):
            d = read_json(fp, default=None)
            if not isinstance(d, dict) or os.path.realpath(str(d.get("worktree_path") or "")) != repo_real:
                continue
            tb = str(d.get("base_sha") or "").strip()
            if (cur_br and d.get("branch") and d.get("branch") != cur_br) or not tb:
                continue
            if run_git(repo, ["merge-base", "--is-ancestor", tb, "HEAD"]).returncode == 0:
                cands.append((str(d.get("updated_at_utc") or ""), d))
        if cands:
            cands.sort(key=lambda x: x[0])
            tmeta = cands[-1][1]
            res_tid = str(tmeta.get("task_id") or "") or None
    if base_arg and str(base_arg).strip():
        bref = str(base_arg).strip()
        rp = run_git(repo, ["rev-parse", "--verify", f"{bref}^{{commit}}"])
        if rp.returncode != 0:
            return bref, "", res_tid, f"INVALID_BASE_REF: '{bref}' is not a valid Git commit"
        rsha = (rp.stdout or "").strip()
        if action in ("complete", "precheck"):
            if run_git(repo, ["merge-base", "--is-ancestor", rsha, "HEAD"]).returncode != 0:
                return bref, rsha, res_tid, f"INVALID_MERGE_BASE_NOT_ANCESTOR: '{bref}' is not an ancestor of HEAD (LAW-10.1/LAW-14.1)"
            if res_tid and isinstance(tmeta, dict) and (tb := str(tmeta.get("base_sha") or "").strip()):
                if tb != rsha and run_git(repo, ["merge-base", "--is-ancestor", rsha, tb]).returncode != 0:
                    return bref, rsha, res_tid, f"MERGE_BASE_NARROWED_BELOW_TASK_BASE: '{bref}' hides earlier task commits since {tb[:12]}"
        return bref, rsha, res_tid, None
    if isinstance(tmeta, dict) and (tb := str(tmeta.get("base_sha") or "").strip()):
        if run_git(repo, ["rev-parse", "--verify", f"{tb}^{{commit}}"]).returncode == 0:
            return tb, tb, res_tid, None
    if cur_br and cur_br not in ("main", "master", "trunk"):
        for ref in ("origin/HEAD", "main", "master", "trunk"):
            if ref != cur_br and run_git(repo, ["rev-parse", "--verify", "--quiet", ref]).returncode == 0:
                mb = run_git(repo, ["merge-base", "HEAD", ref])
                if mb.returncode == 0 and (mb.stdout or "").strip():
                    msha = (mb.stdout or "").strip()
                    return msha, msha, res_tid, None
    return "HEAD", repo_head_sha(repo), res_tid, None


def script_resp(cmd_name: str, res: Dict[str, Any], keep_code: bool = False) -> Tuple[int, Dict[str, Any]]:
    code = res["exit_code"] if keep_code else (0 if res["passed"] else 1)
    body = res["parsed"] if isinstance(res.get("parsed"), dict) else {"stderr": res.get("stderr", "")}
    return code, {"command": cmd_name, "passed": code == 0, **body}


def run_honesty_check(repo: Path, state_dir: Path, *, base: Optional[str] = None, staged: bool = False, baseline: Optional[str] = None, task_id: Optional[str] = None) -> Dict[str, Any]:
    try:
        pol_p, bl_p = resolve_policy_and_baseline(repo, state_dir, baseline)
        ha = ["--repo", str(repo), "--policy", str(pol_p), "--json"] + (["--staged", "--base", "HEAD"] if staged else (["--base", base] if base else [])) + (["--baseline", str(bl_p)] if bl_p else [])
        r = run_bundled_script("skills/1gov-build/scripts/honesty-gate.py", ha, state_dir=state_dir, task_id=task_id)
        return r["parsed"] or {"passed": r["passed"], "stderr": r["stderr"]}
    except (FileNotFoundError, ValueError) as exc:
        return {"passed": False, "error": str(exc)}


def run_scope_check(repo: Path, state_dir: Path, base: str, task_id: Optional[str], effective_scope: Optional[str], forbidden: str = "") -> Dict[str, Any]:
    eff, forb = resolve_task_scope(state_dir, task_id, effective_scope, forbidden)
    if not eff:
        return {"passed": False, "error": "MISSING_EFFECTIVE_SCOPE: pass --effective-scope or a prepared --task-id"}
    ws = run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", ["verify-scope", "--repo", str(repo), "--base", base, "--effective-scope", eff, "--forbidden", forb, "--json"], state_dir=state_dir, task_id=task_id)
    return ws["parsed"] or {"passed": ws["passed"], "stderr": ws["stderr"]}


def run_mandatory_check(wf_ref: str, ho: Dict[str, Any], state_dir: Path, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    wf_dir = (PLUGIN_ROOT / "workflows").resolve()
    ref_n = f"{wf_ref.replace('/', '-')}.yaml" if ("/" in wf_ref and not wf_ref.endswith(".yaml") and not Path(wf_ref).is_file()) else wf_ref
    cand = (Path(ref_n) if Path(ref_n).is_file() else (wf_dir / ref_n)).resolve()
    if not cand.is_file() or (cand.parent != wf_dir and wf_dir not in cand.parents):
        return {"passed": False, "error": f"UNTRUSTED_WORKFLOW_PATH: '{wf_ref}' must reside inside bundled workflows/"}
    return check_mandatory_skill_usage(load_yaml_file(cand), ho, context=context, state_dir=state_dir)


def _run_v0(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Dict[str, Any]:
    return run_v0_gate(args, repo, policy, state_dir, resolve_pol_fn=resolve_policy_and_baseline, load_struct_fn=load_structured, load_ctx_fn=load_context_json, run_mandatory_fn=run_mandatory_check, evaluate_fn=evaluate_checks, head_sha_fn=repo_head_sha)

def run_rigor(rigor: str, args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Dict[str, Any]:
    if rigor == "V0":
        return _run_v0(args, repo, policy, state_dir)
    tid, sha = getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None, repo_head_sha(repo)
    if rigor == "V1":
        base = "--cached" if args.staged else (args.base or "HEAD")
        col = collect_git_changed_blobs(repo, base, args.staged)
        checks: Dict[str, Any] = {
            "runtime_integrity": verify_runtime_integrity(repo, state_dir),
            "secrets_spdx": scan_secrets_in_blobs(col["blobs"], repo_root=repo, check_spdx=bool(policy.get("security", {}).get("spdx_license_check", True)), scope_error=col["error"]),
            "risk_tier": classify_risk_tier(repo, base, policy, state_dir),
            "honesty": run_honesty_check(repo, state_dir, base=args.base, staged=args.staged, baseline=getattr(args, "baseline", None), task_id=tid),
        }
        if args.verify_write_scope:
            checks["write_scope"] = run_scope_check(repo, state_dir, args.base or "HEAD", tid, args.effective_scope, getattr(args, "forbidden", ""))
        gov_hits = [p for p in checks["risk_tier"].get("changed_files", []) if is_protected_governance_rel(p)]
        if is_agent_session() and gov_hits:
            checks["governance_write_lock"] = {"passed": False, "paths": gov_hits, "error": f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent session modified protected governance paths {gov_hits} (LAW-13.1)"}
        ok, _ = evaluate_checks(list(checks.items()))
        res: Dict[str, Any] = {"rigor": "V1", "passed": ok, "checks": checks, **({"reaped_pids": reap_children()} if args.reap_children else {})}
    elif rigor == "V2":
        if getattr(args, "check_counter_metrics", False) and not (args.counter_metric_cmd or "").strip():
            return {"rigor": "V2", "gate_id": "v2-unit-integration-acc", "passed": False, "error": "MISSING_COUNTER_METRIC_CMD: pass --counter-metric-cmd"}
        res = {"rigor": "V2", **run_v2_tests(repo, args.test_cmd, args.counter_metric_cmd, timeout=int(policy.get("verification", {}).get("gate_timeouts_sec", {}).get("v2", 300)), state_dir=state_dir, pythonpath=getattr(args, "pythonpath", None))}
    else:
        plan_ho = read_json(state_dir / "handoffs" / "plan_packet.json", default=None)
        eff_ho = plan_ho if isinstance(plan_ho, dict) else None
        mods = resolve_formal_modules_union(rigor, policy, handoff=eff_ho, caller_modules=[m.strip() for m in (args.modules or "").split(",") if m.strip()])
        eff_phase = "spec" if getattr(args, "spec_phase", False) else "impl"
        res = run_formal_gate(rigor, mods, policy, repo, formal_cmd=getattr(args, "formal_cmd", None), state_dir=state_dir, timeout=int(policy.get("verification", {}).get("gate_timeouts_sec", {}).get("v3" if rigor == "V3" else "v4", 600)), phase=eff_phase, formal_spec=getattr(args, "formal_spec", None))
    if sha:
        record_gate_receipt(state_dir, sha, rigor, bool(res.get("passed", False)), modules=list(res.get("modules") or []) if rigor in ("V3", "V4") else [], details_digest=hashlib.sha256(json.dumps(res, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16], skipped=bool(res.get("skipped", False)), phase=res.get("phase"), backend=res.get("backend"), metrics=res.get("metrics") if isinstance(res.get("metrics"), dict) else None)
    return res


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

def _maybe_build_worktree_capsule(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path, body: Dict[str, Any], base_role_id: str) -> Optional[Tuple[int, Dict[str, Any]]]:
    traps = extract_traps(repo / policy.get("docs", {}).get("decisions_traps_path", "docs/DECISIONS-AND-TRAPS.md"), [t.strip() for t in (args.subsystem or "").split(",") if t.strip()], int(policy.get("size_caps", {}).get("trap_memory_max_injected", 5))) if args.inject_traps else []
    cap = assemble_capsule(args.role, PLUGIN_ROOT / "prompts" / f"{base_role_id}.core.md", ([{"name": Path(args.contract).name, "path": str(Path(args.contract).resolve())}] if args.contract else []), traps, max_tokens=int(policy.get("size_caps", {}).get("context_capsule_max_tokens", 16000)))
    cout = state_dir / "capsules" / f"{validate_safe_id(args.task_id, 'task_id')}-{args.role}.md"
    if cap.get("ok"):
        atomic_write_text(cout, cap["markdown"], secret_policy="redact")
    body["capsule"] = {"ok": bool(cap.get("ok")), "path": str(cout), "traps_injected": len(traps), "estimated_tokens": cap.get("estimated_tokens")}
    return None if cap.get("ok") else (1, {**body, "passed": False, "error": cap.get("error", "CAPSULE_BUILD_FAILED")})


def handle_worktree(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    sub = "stack-status" if args.action == "status" else args.action
    sa = [sub, "--repo", str(repo), "--json"]
    if sub == "prepare":
        hw = evaluate_headroom(policy, repo, requested_workers=2 if args.parallel else 1)
        if not hw["ok"]:
            return 1, {"command": "worktree", "passed": False, "error": "HARDWARE_HEADROOM_PAUSED", "hardware": hw}
        try:
            rprof = resolve_effective_role(repo, state_dir, args.role, PLUGIN_ROOT, policy=policy)
            cap = build_capability_from_profile(rprof, policy, repo)
        except (ValueError, FileNotFoundError) as exc:
            return 1, {"command": "worktree", "passed": False, "error": f"UNKNOWN_ROLE_FORBIDDEN: {exc}"}
        if cap.read_only or not cap.write_scope:
            return 1, {"command": "worktree", "passed": False, "error": f"READ_ONLY_ROLE_FORBIDDEN: role '{args.role}' has empty write_scope"}
        if args.tier in ("M", "L") and (serr := verify_stage1_spec_approved_for_worktree(repo, state_dir, policy, stage_id=getattr(args, "stage_id", None) or "", contract_arg=args.contract or args.tasks or "")):
            return 1, {"command": "worktree", "passed": False, "error": serr}
        reg_rs, forb = ",".join(cap.write_scope), merge_csv(merge_csv(DEFAULT_FORBIDDEN_SCOPE, args.forbidden or ""), ",".join(cap.extra_forbidden))
        cts = args.task_scope or args.role_scope or reg_rs
        if args.role_scope and args.task_scope:
            cts = ",".join(t for t in (x.strip() for x in args.task_scope.split(",")) if t and t in {y.strip() for y in args.role_scope.split(",")}) or args.task_scope
        sa.extend(["--task-id", args.task_id, "--tier", args.tier, "--role-scope", reg_rs, "--task-scope", cts, "--state-dir", str(state_dir), "--forbidden", forb] + (["--parallel"] if args.parallel else []) + (["--base", args.base] if args.base else []) + (["--worktree-root", args.worktree_root] if getattr(args, "worktree_root", None) else []) + (["--allow-default-branch"] if args.allow_default_branch else []))
        code, body = script_resp("worktree", run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", sa, state_dir=state_dir, task_id=args.task_id))
        if code == 0:
            w_ov = float((rprof.get("budgets") or {}).get("weight", 1.0)) if rprof.get("is_specialist") else None
            rsv = reserve_task_budget(state_dir, args.task_id, args.role, args.tier, policy, base_role_id=cap.base_role_id, weight_override=w_ov, repo_root=repo, plugin_root=PLUGIN_ROOT)
            body["budget_reservation"] = rsv
            if not rsv.get("reserved"):
                return 1, {**body, "passed": False, "error": rsv.get("error", "SESSION_BUDGET_INSUFFICIENT")}
        if code == 0 and (args.build_capsule or args.inject_traps) and (fail := _maybe_build_worktree_capsule(args, repo, policy, state_dir, body, cap.base_role_id)):
            return fail
        if code == 0 and args.check_parallel_contracts:
            if not args.tasks:
                return 1, {**body, "passed": False, "error": "MISSING_TASKS_FOR_PARALLEL_CONTRACTS: pass --tasks"}
            pol_p, _ = resolve_policy_and_baseline(repo, state_dir, None)
            req_s, des_s = _pair_sibling_specs(args.tasks, repo, state_dir)
            tasks_abs = (Path(args.tasks) if Path(args.tasks).is_absolute() else (repo / args.tasks)).resolve()
            targs = ["--phase", "tasks", *(["--req", req_s] if req_s else []), *(["--des", des_s] if des_s else []), "--tasks", str(tasks_abs), "--policy", str(pol_p), "--check-parallel-contracts", "--json"]
            pr = run_bundled_script("skills/1gov-plan/scripts/sdd-trace-check.py", targs, state_dir=state_dir, task_id=args.task_id)
            body["parallel_contracts"] = pr["parsed"] or {"passed": pr["passed"], "stderr": pr["stderr"]}
            if not pr["passed"]:
                return 1, {**body, "passed": False}
        return code, body
    if sub == "verify-scope":
        res = run_scope_check(repo, state_dir, args.base or "HEAD", args.task_id, args.effective_scope, args.forbidden)
        return (0 if res.get("passed") else 1), {"command": "worktree", **res}
    sa.extend(["--state-dir", str(state_dir)] if sub == "stack-status" else ["--worktree", args.worktree, "--state-dir", str(state_dir), *(["--force-clean"] if args.force_clean else [])])
    code, body = script_resp("worktree", run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", sa, state_dir=state_dir, task_id=getattr(args, "task_id", None)))
    if sub == "teardown" and code == 0 and getattr(args, "task_id", None):
        release_task_budget(state_dir, args.task_id)
    return code, body


def handle_capsule(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    try:
        rprof = resolve_effective_role(repo, state_dir, args.role, PLUGIN_ROOT, policy=policy)
    except (ValueError, FileNotFoundError) as exc:
        return 1, {"command": "capsule", "passed": False, "error": f"UNKNOWN_ROLE_FORBIDDEN: {exc}"}
    base_id = str(rprof.get("base_role_id") or args.role)
    tid = getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None
    sid = (getattr(args, "stage_id", None) or "").strip() or None
    eff_tok = args.max_tokens if args.max_tokens is not None else int(policy.get("size_caps", {}).get("context_capsule_max_tokens", 16000))
    if args.out and (oerr := check_agent_out_path(Path(args.out).resolve(), repo)):
        return 1, {"command": "capsule", "passed": False, "error": oerr}
    if base_id == "debugger":
        record_debug_snapshot(repo, state_dir, tid or "TASK-DEBUG")
    if base_id == "reviewer" or args.strip_narrative or args.verify_maker_checker:
        bs = (getattr(args, "author_session", None) or os.environ.get("ONEGOV_AUTHOR_SESSION", "") or args.builder_session or os.environ.get("ONEGOV_BUILDER_SESSION", "")).strip()
        rs = (args.reviewer_session or os.environ.get("ONEGOV_REVIEWER_SESSION", "")).strip()
        if not bs or not rs:
            return 1, {"command": "capsule", "passed": False, "error": "MISSING_SESSION_ID: provide explicit --builder-session/--author-session and --reviewer-session"}
        if bs == rs:
            return 1, {"command": "capsule", "passed": False, "error": "MAKER_CHECKER_VIOLATION: author/builder and reviewer sessions must be distinct (LAW-14.1)"}
        subj = (getattr(args, "subject", None) or "code").strip()
        cap_wf = {"vision_prd": "stage1/discover", "sdd_spec": "stage1/plan", "code": "stage2/review"}[subj]
        od = Path(args.out).resolve() if args.out else (state_dir / "capsules" / "review")
        eff_contract = args.contract
        if subj == "sdd_spec":
            app = load_stage1_spec_approval(state_dir) or {}
            if not eff_contract and (pfiles := [str(x).strip() for x in (app.get("pending_spec_files") or []) if str(x).strip()]):
                eff_contract = ",".join(pfiles)
            sid = sid or str(app.get("stage_id") or "").strip() or (_extract_spec_stage_id([(Path(c.strip()) if Path(c.strip()).is_absolute() else (repo / c.strip())) for c in eff_contract.split(",") if c.strip()]) if eff_contract else None)
        da = ["--repo", str(repo), "--base", args.base or "HEAD", "--subject", subj, "--builder-session", bs, "--reviewer-session", rs, "--out", str(od), "--max-tokens", str(eff_tok), "--json"] + (["--contract", eff_contract] if eff_contract else []) + (["--logs-dir", args.logs_dir] if args.logs_dir else [])
        return script_resp("capsule", run_bundled_script("skills/1gov-review/scripts/diff-capsule.py", da, state_dir=state_dir, task_id=tid, stage_id=sid, workflow_id=cap_wf, commit_sha=repo_head_sha(repo) or None))
    traps = extract_traps(repo / policy.get("docs", {}).get("decisions_traps_path", "docs/DECISIONS-AND-TRAPS.md"), [t.strip() for t in (args.subsystem or "").split(",") if t.strip()], int(policy.get("size_caps", {}).get("trap_memory_max_injected", 5)))
    cap = assemble_capsule(args.role, PLUGIN_ROOT / "prompts" / f"{base_id}.core.md", ([{"name": Path(args.contract).name, "path": str(Path(args.contract).resolve())}] if args.contract else []), traps, max_tokens=eff_tok)
    if args.out and cap.get("ok"):
        atomic_write_text(Path(args.out).resolve(), cap["markdown"], secret_policy="redact")
    return (0 if cap.get("ok") else 1), {"command": "capsule", "passed": bool(cap.get("ok")), **({"error": cap.get("error")} if not cap.get("ok") else {}), "max_tokens": eff_tok, "estimated_tokens": cap.get("estimated_tokens"), "truncated": cap.get("truncated"), "traps_injected": len(traps), "manifest": cap.get("manifest")}
