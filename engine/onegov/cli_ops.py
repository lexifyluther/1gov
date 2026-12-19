from __future__ import annotations

import argparse, hashlib, json, os, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import DEFAULT_FORBIDDEN_SCOPE, is_agent_session, is_protected_governance_rel, read_json, resolve_effective_task_scope, resolve_repo_root, resolve_state_dir, resolve_worktree_anchor, run_git, validate_safe_id, validate_state_dir
from onegov.platform_compat import reap_posix_children
from onegov.yamlish import load_yaml_file, loads_yaml

def handle_capsule(*a: Any, **kw: Any) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_capsule import handle_capsule as _fn
    return _fn(*a, **kw)

def handle_lint(*a: Any, **kw: Any) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_worktree import handle_lint as _fn
    return _fn(*a, **kw)

def handle_worktree(*a: Any, **kw: Any) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_worktree import handle_worktree as _fn
    return _fn(*a, **kw)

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
_MAX_STDIN_STRUCTURED_BYTES = 2 * 1024 * 1024

def evaluate_checks(ordered: Sequence[Tuple[str, Dict[str, Any]]]) -> Tuple[bool, Optional[str]]:
    first_err, all_ok = None, True
    for _, chk in ordered:
        if not bool(chk["passed"] if "passed" in chk else chk.get("ok", False)):
            all_ok = False
            if first_err is None:
                first_err = str(chk["error"]) if chk.get("error") else ("; ".join(str(v) for v in chk["violations"]) if chk.get("violations") else None)
    return all_ok, first_err

def repo_head_sha(repo: Path) -> str:
    from onegov.targets import path_is_within
    gd = repo / ".git"
    if not gd.exists():
        return ""
    if gd.is_dir() and not gd.is_symlink() and (hp := gd / "HEAD").is_file() and not hp.is_symlink():
        try:
            ht = hp.read_text(encoding="utf-8").strip()
            if len(ht) == 40 and all(c in "0123456789abcdefABCDEF" for c in ht):
                return ht
            if ht.startswith("ref: "):
                rrel = ht[5:].strip()
                if rrel.startswith("refs/") and "\\" not in rrel and ".." not in rrel.split("/"):
                    rp = gd / rrel
                    if not any(p.is_symlink() for p in (rp, *rp.parents) if p != gd.parent and (p == gd or gd in p.parents)) and path_is_within(rp, gd, strict_allow=True)[0]:
                        if rp.is_file():
                            rt = rp.read_text(encoding="utf-8").strip()
                            if len(rt) == 40 and all(c in "0123456789abcdefABCDEF" for c in rt):
                                return rt
                        elif not (gd / "packed-refs").is_file():
                            return ""
        except OSError:
            ht = ""
    p = run_git(repo, ["rev-parse", "HEAD"])
    return (p.stdout or "").rstrip("\r\n") if p.returncode == 0 else ""

def ctx_from_args(args: argparse.Namespace, *, require_initialized: bool = False) -> Tuple[Path, Dict[str, Any], Path]:
    from onegov.gates import load_project_policy
    repo, cmd = resolve_repo_root(getattr(args, "repo", ".")), str(getattr(args, "cmd", "") or "").strip()
    rigor_list = [r.strip().upper() for r in str(getattr(args, "rigor", "") or "").split(",") if r.strip()]
    allow_def = (bool(getattr(args, "use_default_policy", False)) and cmd in ("", "gate", "lint")) or (cmd == "gate" and bool(getattr(args, "public_release_check", False)) and rigor_list == ["V1"])
    return repo, load_project_policy(repo, require_initialized=(bool(require_initialized) and not allow_def)), resolve_state_dir(repo, getattr(args, "state_dir", None))

def resolve_structured_arg(path_arg: Optional[str], *, use_stdin: bool = False) -> str:
    raw = str(path_arg or "").strip()
    if use_stdin:
        if raw and raw != "-":
            raise ValueError(f"CONFLICTING_STDIN_AND_FILE_INPUT: pass either --stdin or a file path, not both ('{raw}')")
        return "-"
    if not raw:
        raise ValueError("MISSING_STRUCTURED_INPUT: pass a file path, '-', or --stdin")
    return raw


def _load_structured_stdin() -> Any:
    buf = getattr(sys.stdin, "buffer", None)
    try:
        raw_bytes = buf.read(_MAX_STDIN_STRUCTURED_BYTES + 1) if buf is not None else sys.stdin.read(_MAX_STDIN_STRUCTURED_BYTES + 1).encode("utf-8")
        if len(raw_bytes) > _MAX_STDIN_STRUCTURED_BYTES:
            raise ValueError(f"STDIN_PAYLOAD_TOO_LARGE: stdin exceeds {_MAX_STDIN_STRUCTURED_BYTES} bytes")
        text = raw_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError(f"INVALID_STDIN_PAYLOAD: invalid UTF-8 on stdin: {exc}") from exc
    if not text.strip():
        raise ValueError("EMPTY_STDIN_STRUCTURED_INPUT: stdin payload is empty")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        try:
            parsed = loads_yaml(text)
        except ValueError as exc:
            raise ValueError(f"INVALID_STDIN_PAYLOAD: {exc}") from exc
    if not isinstance(parsed, (dict, list)):
        raise ValueError(f"INVALID_STDIN_PAYLOAD: expected JSON/YAML mapping or list, got {type(parsed).__name__}")
    return parsed


def load_structured(path_str: str) -> Any:
    raw = str(path_str or "").strip()
    if not raw:
        raise ValueError("MISSING_STRUCTURED_INPUT: pass a file path, '-', or --stdin")
    if raw == "-":
        return _load_structured_stdin()
    p = Path(raw).resolve()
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
        rels.extend(p for p in (up.stdout or "").split("\x00") if p and p not in rels and not p.startswith(".specify/") and p != ".specify")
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
    return reap_posix_children()

def resolve_policy_and_baseline(repo: Path, state_dir: Path, baseline_arg: Optional[str]) -> Tuple[Path, Optional[Path]]:
    main_root, _ = resolve_worktree_anchor(repo)
    pol_p = main_root / ".1gov" / "policy.yaml"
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
    tmeta, res_tid = None, task_id
    br_p = run_git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    cur_br = (br_p.stdout or "").strip() if br_p.returncode == 0 else ""
    if task_id:
        tmeta = read_json(state_dir / "tasks" / f"{validate_safe_id(task_id.strip(), 'task_id')}.json", default=None)
    elif (state_dir / "tasks").is_dir():
        repo_real, cands = os.path.realpath(str(repo)), []
        for fp in sorted((state_dir / "tasks").glob("*.json")):
            d = read_json(fp, default=None)
            if not isinstance(d, dict) or os.path.realpath(str(d.get("worktree_path") or "").rstrip("\r\n")) != repo_real:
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
def run_honesty_check(repo: Path, state_dir: Path, *, base: Optional[str] = None, staged: bool = False, baseline: Optional[str] = None, task_id: Optional[str] = None, stage_id: Optional[str] = None) -> Dict[str, Any]:
    from onegov.gates_v1 import run_inproc_honesty_gate
    try:
        pol_p, bl_p = resolve_policy_and_baseline(repo, state_dir, baseline)
        ha = ["--repo", str(repo), "--policy", str(pol_p), "--json"] + (["--staged", "--base", "HEAD"] if staged else (["--base", base] if base else [])) + (["--baseline", str(bl_p)] if bl_p else [])
        r = run_inproc_honesty_gate(ha, state_dir=state_dir, task_id=task_id, stage_id=stage_id, commit_sha=repo_head_sha(repo) or None)
        return r["parsed"] or {"passed": r["passed"], "stderr": r["stderr"]}
    except (FileNotFoundError, ValueError) as exc:
        return {"passed": False, "error": str(exc)}

def run_scope_check(repo: Path, state_dir: Path, base: str, task_id: Optional[str], effective_scope: Optional[str], forbidden: str = "", *, stage_id: Optional[str] = None) -> Dict[str, Any]:
    from onegov.gates_v1 import run_bundled_script
    eff, forb = resolve_task_scope(state_dir, task_id, effective_scope, forbidden)
    if not eff:
        return {"passed": False, "error": "MISSING_EFFECTIVE_SCOPE: pass --effective-scope or a prepared --task-id"}
    ws = run_bundled_script("skills/1gov-build/scripts/stack-worktree.py", ["verify-scope", "--repo", str(repo), "--base", base, "--effective-scope", eff, "--forbidden", forb, "--json"], state_dir=state_dir, task_id=task_id, stage_id=stage_id, commit_sha=repo_head_sha(repo) or None)
    return ws["parsed"] or {"passed": ws["passed"], "stderr": ws["stderr"]}


def run_mandatory_check(wf_ref: str, ho: Dict[str, Any], state_dir: Path, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from onegov.handoff import check_mandatory_skill_usage
    wf_dir = (PLUGIN_ROOT / "workflows").resolve()
    ref_n = f"{wf_ref.replace('/', '-')}.yaml" if ("/" in wf_ref and not wf_ref.endswith(".yaml") and not Path(wf_ref).is_file()) else wf_ref
    cand = (Path(ref_n) if Path(ref_n).is_file() else (wf_dir / ref_n)).resolve()
    if not cand.is_file() or (cand.parent != wf_dir and wf_dir not in cand.parents):
        return {"passed": False, "error": f"UNTRUSTED_WORKFLOW_PATH: '{wf_ref}' must reside inside bundled workflows/"}
    return check_mandatory_skill_usage(load_yaml_file(cand), ho, context=context, state_dir=state_dir)


def _run_v0(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Dict[str, Any]:
    from onegov.gates import run_v0_sync_governance
    from onegov.spec_v0 import run_v0_gate
    eff_args = args
    if getattr(args, "stdin", False):
        eff_args = argparse.Namespace(**vars(args))
        eff_args.handoff = resolve_structured_arg(getattr(args, "handoff", None), use_stdin=True)
    res = run_v0_gate(eff_args, repo, policy, state_dir, resolve_pol_fn=resolve_policy_and_baseline, load_struct_fn=load_structured, load_ctx_fn=load_context_json, run_mandatory_fn=run_mandatory_check, evaluate_fn=evaluate_checks, head_sha_fn=repo_head_sha)
    if repo.resolve() != PLUGIN_ROOT.resolve() and (repo / "registry" / "laws.registry.json").is_file() and (repo / "engine" / "onegov" / "__init__.py").is_file():
        tsync = run_v0_sync_governance(repo, repo_root=repo, state_dir=state_dir)
        res.setdefault("checks", {})["target_plugin_sync"] = tsync
        if not tsync.get("passed"):
            res["passed"] = False
    return res


def run_rigor(rigor: str, args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path, *, precomputed_pre_sha: Optional[str] = None) -> Dict[str, Any]:
    if rigor == "V0":
        return _run_v0(args, repo, policy, state_dir)
    from onegov.gates_v1 import classify_risk_tier, resolve_formal_modules_union, run_formal_gate, run_v1_arch_and_comment_lint, run_v1_public_hygiene, run_v2_tests, scan_secrets_in_blobs
    from onegov.state import record_gate_receipt
    tid = getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None
    sid = (getattr(args, "stage_id", None) or os.environ.get("ONEGOV_STAGE_ID") or "").strip() or None
    sha = repo_head_sha(repo)
    if rigor == "V1":
        from onegov.integrity import verify_runtime_integrity
        base = "--cached" if args.staged else (args.base or "HEAD")
        col = collect_git_changed_blobs(repo, base, args.staged)
        rel_chk = bool(getattr(args, "public_release_check", False))
        checks: Dict[str, Any] = {
            "runtime_integrity": verify_runtime_integrity(repo, state_dir),
            "secrets_spdx": scan_secrets_in_blobs(col["blobs"], repo_root=repo, check_spdx=bool(policy.get("security", {}).get("spdx_license_check", True)), scope_error=col["error"]),
            "public_hygiene": run_v1_public_hygiene(repo, policy, base_ref=args.base, staged=args.staged, release_check=rel_chk, rev_range=getattr(args, "rev_range", None)),
            "arch_and_comment_lint": run_v1_arch_and_comment_lint(repo, policy, base_ref=args.base, staged=args.staged),
            "risk_tier": classify_risk_tier(repo, base, policy, state_dir),
            "honesty": run_honesty_check(repo, state_dir, base=args.base, staged=args.staged, baseline=getattr(args, "baseline", None), task_id=tid, stage_id=sid),
        }
        if args.verify_write_scope:
            checks["write_scope"] = run_scope_check(repo, state_dir, args.base or "HEAD", tid, args.effective_scope, getattr(args, "forbidden", ""), stage_id=sid)
        gov_hits = [p for p in checks["risk_tier"].get("changed_files", []) if is_protected_governance_rel(p)]
        if is_agent_session() and gov_hits:
            checks["governance_write_lock"] = {"passed": False, "paths": gov_hits, "error": f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent session modified protected governance paths {gov_hits} (LAW-13.1)"}
        st_iso_err = validate_state_dir(state_dir, repo)
        checks["external_state_isolation"] = {"gate_id": "v1-external-state-isolation", "passed": st_iso_err is None, "state_dir": str(state_dir), **({"error": st_iso_err} if st_iso_err else {})}
        ok, _ = evaluate_checks(list(checks.items()))
        res: Dict[str, Any] = {"rigor": "V1", "passed": ok, "checks": checks, **({"reaped_pids": reap_children()} if args.reap_children else {})}
    elif rigor == "V2":
        if getattr(args, "check_counter_metrics", False) and not (args.counter_metric_cmd or "").strip():
            return {"rigor": "V2", "gate_id": "v2-unit-integration-acc", "passed": False, "error": "MISSING_COUNTER_METRIC_CMD: pass --counter-metric-cmd"}
        res = {"rigor": "V2", **run_v2_tests(repo, args.test_cmd, args.counter_metric_cmd, timeout=int(policy.get("verification", {}).get("gate_timeouts_sec", {}).get("v2", 300)), state_dir=state_dir, pythonpath=getattr(args, "pythonpath", None))}
    elif rigor in ("V3", "V4"):
        if getattr(args, "spec_phase", False) and getattr(args, "impl_phase", False):
            return {"rigor": rigor, "passed": False, "error": "CONFLICTING_FORMAL_PHASE: cannot pass both --spec-phase and --impl-phase"}
        plan_ho = read_json(state_dir / "handoffs" / "plan_packet.json", default=None)
        eff_ho = plan_ho if isinstance(plan_ho, dict) else None
        mods = resolve_formal_modules_union(rigor, policy, handoff=eff_ho, caller_modules=[m.strip() for m in (args.modules or "").split(",") if m.strip()])
        eff_phase = "spec" if getattr(args, "spec_phase", False) else "impl"
        res = run_formal_gate(rigor, mods, policy, repo, formal_cmd=getattr(args, "formal_cmd", None), state_dir=state_dir, timeout=int(policy.get("verification", {}).get("gate_timeouts_sec", {}).get("v3" if rigor == "V3" else "v4", 600)), phase=eff_phase, formal_spec=getattr(args, "formal_spec", None), precomputed_pre_sha=precomputed_pre_sha)
    else:
        return {"rigor": rigor, "passed": False, "error": f"UNKNOWN_GATE_RIGOR: '{rigor}' (expected V0, V1, V2, V3, or V4)"}
    if sha:
        record_gate_receipt(state_dir, sha, rigor, bool(res.get("passed", False)), modules=list(res.get("modules") or []) if rigor in ("V3", "V4") else [], details_digest=hashlib.sha256(json.dumps(res, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16], skipped=bool(res.get("skipped", False)), phase=res.get("phase"), backend=res.get("backend"), metrics=res.get("metrics") if isinstance(res.get("metrics"), dict) else None, task_id=tid, stage_id=sid)
    return res


def smoke_skills(target: str) -> Tuple[int, Dict[str, Any]]:
    from onegov.gates import load_project_policy, run_bundled_script, run_v0_sync_governance
    targets = ["1gov", *SKILL_TO_WF.keys()] if target == "all" else [target]
    cap = int(load_project_policy(PLUGIN_ROOT).get("size_caps", {}).get("skill_md_max_lines", 80))
    plan, unique_scripts, results, errors, need_v0 = [], [], [], [], False
    for sk in targets:
        smd = PLUGIN_ROOT / "skills" / sk / "SKILL.md"
        if not smd.is_file():
            errors.append(f"MISSING_SKILL_MD: {sk}")
            continue
        lines, spaths, local_errs = len(smd.read_text(encoding="utf-8").splitlines()), [], []
        if lines > cap:
            local_errs.append(f"SKILL_MD_OVER_CAP: {sk} ({lines}L > {cap}L)")
        if sk == "1gov":
            need_v0 = True
        elif sk in SKILL_TO_WF:
            for a in (load_yaml_file(PLUGIN_ROOT / "workflows" / SKILL_TO_WF[sk]).get("bundled_body", {}) or {}).get("bundled_assets", []):
                ap = str(a.get("asset_path", ""))
                if not (PLUGIN_ROOT / ap).is_file():
                    local_errs.append(f"MISSING_ASSET: {ap}")
                elif a.get("asset_kind") == "script":
                    spaths.append(ap)
                    unique_scripts.append(ap) if ap not in unique_scripts else None
        else:
            local_errs.append(f"UNKNOWN_SKILL: {sk}")
        plan.append((sk, lines, spaths, local_errs))
    v0_res, script_res = None, {}
    if unique_scripts:
        import concurrent.futures
        workers = max(1, min(4, len(unique_scripts), (os.cpu_count() or 4) // 2 or 2))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            sfuts = {ap: pool.submit(run_bundled_script, ap, ["--help"], None, 30) for ap in unique_scripts}
            v0_res = run_v0_sync_governance(PLUGIN_ROOT) if need_v0 else None
            script_res = {ap: f.result() for ap, f in sfuts.items()}
    elif need_v0:
        v0_res = run_v0_sync_governance(PLUGIN_ROOT)
    for sk, lines, spaths, local_errs in plan:
        errors.extend(local_errs)
        errors.extend(v0_res["errors"]) if (sk == "1gov" and v0_res is not None and not v0_res["passed"]) else None
        results.append({"skill": sk, "lines": lines, "scripts": [{"script": ap, "passed": script_res[ap]["passed"]} for ap in spaths]})
        errors.extend(f"SCRIPT_SMOKE_FAIL: {ap} (exit={script_res[ap]['exit_code']})" for ap in spaths if not script_res[ap]["passed"])
    return (0 if not errors else 1), {"command": "skill-smoke", "target": target, "passed": not errors, "checked": results, "errors": errors}

_smoke_skills = smoke_skills

__all__ = ["SKILL_TO_WF", "TYPE_TO_WF", "_smoke_skills", "collect_git_changed_blobs", "ctx_from_args", "evaluate_checks", "handle_capsule", "handle_lint", "handle_worktree", "load_context_json", "load_structured", "merge_csv", "reap_children", "repo_head_sha", "resolve_merge_base", "resolve_policy_and_baseline", "resolve_structured_arg", "resolve_task_scope", "run_honesty_check", "run_mandatory_check", "run_rigor", "run_scope_check", "script_resp", "smoke_skills"]
