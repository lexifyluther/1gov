from __future__ import annotations

import argparse, json, os, sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT, VERSION
from onegov.cli_parser import build_parser
from onegov.common import atomic_copy_file, atomic_write_json, atomic_write_text, bounded_checkpoint_id, check_agent_out_path, DEFAULT_FORBIDDEN_SCOPE, is_agent_session, read_json, redact_obj, resolve_effective_task_scope, resolve_repo_root, resolve_state_dir, resolve_worktree_anchor, validate_state_dir
from onegov.platform_compat import is_windows

_GOVERNED_INIT_CMDS = frozenset({"gate", "lint", "session", "worktree", "capsule", "handoff", "breaker", "ratchet", "review", "verify", "merge", "converge", "workflow", "codemap", "spike", "inbox", "waiver", "budget", "ecosystem"})
_TELEMETRY_CMDS = frozenset({"gate", "worktree", "capsule", "handoff", "breaker", "ratchet", "review", "verify", "merge", "converge", "codemap", "spike", "lint"})
_VALID_RIGORS = frozenset({"V0", "V1", "V2", "V3", "V4"})

def _repo_path(raw: str, repo: Path) -> Path:
    p = Path(raw)
    return p.resolve() if p.is_absolute() else (repo / p).resolve()
def _emit(payload: Dict[str, Any], as_json: bool, code: int, as_markdown: bool = False) -> int:
    safe_p = redact_obj(payload)
    if as_json:
        print(json.dumps(safe_p, indent=2, ensure_ascii=False))
    elif as_markdown and isinstance(safe_p.get("markdown"), str):
        sys.stdout.write(safe_p["markdown"])
    else:
        st = "PASS" if code == 0 else ("QUARANTINE" if code == 2 else "FAIL")
        viols = safe_p.get("violations") if isinstance(safe_p.get("violations"), list) else []
        detail = safe_p.get("error") or ("; ".join(str(v) for v in viols[:3]) if viols else safe_p.get("summary") or safe_p.get("command") or "done")
        print(f"[1gov:{st}] {detail}")
    return code

def _sync_init_git_hook_manifest(repo: Path, state_dir: Path) -> Path:
    from onegov.integrity import write_runtime_manifest
    mp = Path(os.path.realpath(str(state_dir))) / "runtime_manifest.json"
    raw = read_json(mp, default={}) if (mp.is_file() and not mp.is_symlink()) else {}
    prev = raw if isinstance(raw, dict) else {}
    ta = [(Path(p), bool(m.get("allow_symlink"))) for p, m in prev["tier_a_files"].items() if isinstance(m, dict)] if isinstance(prev.get("tier_a_files"), dict) else []
    sdirs = [Path(k) for k in prev["shared_dirs"].keys()] if isinstance(prev.get("shared_dirs"), dict) else []
    hooks = list(prev["ide_hooks"]) if isinstance(prev.get("ide_hooks"), list) else []
    return write_runtime_manifest(repo, state_dir, version=str(prev.get("version") or VERSION), tier_a_files=ta, shared_dirs=sdirs, ide_hooks=hooks, scope="project", allowed_hooks_path=prev.get("allowed_hooks_path"))

def _install_bin_launcher(bin_dir: Path, force: bool) -> Tuple[Optional[str], Optional[str]]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    src_bin = (PLUGIN_ROOT / "bin" / "1gov").resolve()
    if is_windows():
        cmd_p = bin_dir / "1gov.cmd"
        if cmd_p.is_dir():
            return None, f"INSTALL_BIN_IS_DIR: '{cmd_p}' is a directory"
        if cmd_p.exists() and not force and str(src_bin) not in cmd_p.read_text(encoding="utf-8", errors="replace"):
            return None, f"INSTALL_BIN_CONFLICT: '{cmd_p}' already exists (pass --force to replace)"
        atomic_write_text(cmd_p, f"@echo off\r\nsetlocal\r\nset PYTHONUTF8=1\r\n\"{sys.executable}\" \"{src_bin}\" %*\r\n", secret_policy="raw_user_config")
        return str(cmd_p), None
    link = bin_dir / "1gov"
    if link.is_dir() and not link.is_symlink():
        return None, f"INSTALL_BIN_IS_DIR: '{link}' is a directory"
    if link.exists() and not link.is_symlink() and not force:
        return None, f"INSTALL_BIN_CONFLICT: '{link}' already exists and is not a symlink (pass --force to replace)"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(src_bin)
    return str(link), None

def cmd_preflight_init_bind(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    from onegov.binder import bind_all, wire_repo_git_hook
    from onegov.cli_ops import _smoke_skills, ctx_from_args, evaluate_checks
    from onegov.gates import check_cli_root_hygiene, run_v0_sync_governance, validate_project_policy
    from onegov.hardware import evaluate_headroom
    from onegov.integrity import verify_runtime_integrity
    from onegov.owner_profile import collect_stage_runtime_summary
    from onegov.state import load_latest_checkpoint, save_checkpoint
    from onegov.unbinder import unbind_all
    if args.cmd == "preflight":
        repo, policy, state_dir = ctx_from_args(args, require_initialized=False)
        v0, proj_pol = run_v0_sync_governance(PLUGIN_ROOT, repo_root=repo, state_dir=state_dir), validate_project_policy(repo, require_initialized=True)
        hyg, hw, rt = check_cli_root_hygiene(repo, policy), evaluate_headroom(policy, repo, requested_workers=args.workers), verify_runtime_integrity(repo, state_dir)
        iso_err = validate_state_dir(state_dir, repo)
        st_iso = {"gate_id": "v1-external-state-isolation", "passed": iso_err is None, "state_dir": str(state_dir), **({"error": iso_err} if iso_err else {})}
        ok, err = evaluate_checks([("project_policy", proj_pol), ("v0_sync", v0), ("cli_root_hygiene", hyg), ("hardware", hw), ("runtime_integrity", rt), ("external_state_isolation", st_iso)])
        return (0 if ok else 1), {"command": "preflight", "version": VERSION, "stage": args.stage, "passed": ok, "initialized": bool(proj_pol.get("initialized", False)), **({"error": err} if err and not ok else {}), "state_dir": str(state_dir), "v0_sync": v0, "project_policy": proj_pol, "cli_root_hygiene": hyg, "hardware": hw, "runtime_integrity": rt, "external_state_isolation": st_iso, "latest_checkpoint": load_latest_checkpoint(state_dir), "stage_summary": collect_stage_runtime_summary(state_dir, repo)}
    if args.cmd == "init":
        repo, _, state_dir = ctx_from_args(args, require_initialized=False)
        dst, copied = repo / ".1gov" / "policy.yaml", False
        if is_agent_session():
            return 1, {"command": "init", "passed": False, "error": "AGENT_SESSION_FORBIDDEN (LAW-13.1): agents cannot run '1gov init'"}
        if args.force or not dst.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            atomic_copy_file(PLUGIN_ROOT / "config" / "policy.default.yaml", dst)
            copied = True
        state_dir.mkdir(parents=True, exist_ok=True)
        ghook = wire_repo_git_hook(repo, force=bool(args.force)) if getattr(args, "with_git_hook", False) else None
        gpush = ghook.get("pre_push") if isinstance(ghook, dict) and not ghook.get("skipped_custom_hooks_path") else ({**ghook, "manual_snippet": "1gov gate run --rigor V1 --public-release-check"} if isinstance(ghook, dict) and ghook.get("skipped_custom_hooks_path") else None)
        if isinstance(ghook, dict) and (ghook.get("hook") or (isinstance(gpush, dict) and gpush.get("hook"))) and not ghook.get("skipped_custom_hooks_path"):
            _sync_init_git_hook_manifest(repo, state_dir)
        cp = save_checkpoint(state_dir, "init", {"repo": str(repo), "policy_copied": copied, "git_hook_wired": bool(ghook)})
        note = f"init (custom hooksPath '{ghook['hooks_path']}' preserved; add '{ghook['manual_snippet']}' manually)" if isinstance(ghook, dict) and ghook.get("skipped_custom_hooks_path") else "init"
        return 0, {"command": "init", "passed": True, "summary": note, "policy_path": str(dst), "policy_copied": copied, "git_pre_commit": ghook, "git_pre_push": gpush, "state_dir": str(state_dir), "checkpoint": str(cp)}
    if is_agent_session():
        return 1, {"command": args.cmd, "passed": False, "error": f"AGENT_SESSION_FORBIDDEN (LAW-13.1): agents cannot run '1gov {args.cmd}'"}
    eff_scope, tgt_p = getattr(args, "scope", None) or ("project" if getattr(args, "target", None) else "global"), Path(args.target or ".").resolve()
    if args.cmd == "uninstall":
        rm_bin = True if getattr(args, "remove_bin", False) else (None if eff_scope == "global" else False)
        res = unbind_all(tgt_p, cli=args.cli, dry_run=args.dry_run, state_dir_override=args.state_dir, install_bin=args.install_bin, purge_state=bool(args.purge_state), scope=eff_scope, remove_bin=rm_bin, rebind_fn=bind_all)
        return (0 if res["passed"] else 1), {"command": "uninstall", **res}
    res = bind_all(tgt_p, cli=args.cli, dry_run=args.dry_run, state_dir_override=args.state_dir, scope=eff_scope, with_git_hook=bool(getattr(args, "with_git_hook", False)), force=bool(getattr(args, "force", False)))
    if args.cmd == "bind":
        return (0 if res["passed"] else 1), {"command": "bind", **res}
    symlink_path = None
    if args.install_bin and args.install_bin.strip().lower() != "none" and not args.dry_run:
        symlink_path, berr = _install_bin_launcher(Path(args.install_bin).expanduser().resolve(), bool(getattr(args, "force", False)))
        if berr:
            return 1, {"command": "install", "passed": False, "error": berr}
    smoke = None if args.dry_run else _smoke_skills("all")[1]
    ok = bool(res["passed"] and (smoke is None or smoke["passed"]))
    return (0 if ok else 1), {"command": "install", "passed": ok, "symlink": symlink_path, "bind": res, "smoke": smoke}

def cmd_index_codemap_spike(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_ops import ctx_from_args, repo_head_sha
    repo, policy, state_dir = ctx_from_args(args, require_initialized=(args.cmd in _GOVERNED_INIT_CMDS))
    if args.cmd == "index":
        from onegov.capsule import build_index
        src_p = _repo_path(args.file, repo)
        if not src_p.is_file():
            return 1, {"command": "index", "passed": False, "error": f"MISSING_INDEX_INPUT: {args.file}"}
        res = build_index(src_p, min_lines=args.min_lines or int(policy.get("size_caps", {}).get("index_sharding_min_lines", 250)))
        if args.out:
            out_p = _repo_path(args.out, repo)
            if oerr := check_agent_out_path(out_p, repo):
                return 1, {"command": "index", "passed": False, "error": oerr}
            atomic_write_json(out_p, res, secret_policy="redact")
        return 0, {"command": "index", "passed": True, **res}
    if args.cmd == "codemap":
        from onegov.gates_v1 import run_inproc_explore_script
        out_dir = _repo_path(args.out, repo) if args.out else (state_dir / "codemap")
        if args.out and (oerr := check_agent_out_path(out_dir, repo)):
            return 1, {"command": "codemap", "passed": False, "error": oerr}
        tid, sid, csha = getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None, (getattr(args, "stage_id", None) or os.environ.get("ONEGOV_STAGE_ID") or "").strip() or None, repo_head_sha(repo) or None
        eff_tok = args.max_tokens if args.max_tokens is not None else int(policy.get("size_caps", {}).get("context_capsule_max_tokens", 16000))
        pa = ["--repo", str(repo), "--out", str(out_dir), "--mode", args.mode, "--max-tokens", str(eff_tok), "--json"] + (["--incremental"] if args.incremental else []) + (["--snapshot-baseline"] if args.snapshot_baseline else [])
        da = ["--repo", str(repo), "--out", str(out_dir), "--json"] + (["--incremental"] if args.incremental else []) + (["--entrypoints", args.entrypoints] if args.entrypoints else [])
        rd = run_inproc_explore_script("skills/1gov-explore/scripts/dep-graph.py", da, state_dir=state_dir, task_id=tid, stage_id=sid, workflow_id="stage1/explore", commit_sha=csha)
        rp = run_inproc_explore_script("skills/1gov-explore/scripts/codemap-pack.py", pa, state_dir=state_dir, task_id=tid, stage_id=sid, workflow_id="stage1/explore", commit_sha=csha)
        ok = bool(rp["passed"] and rd["passed"])
        return (0 if ok else 1), {"command": "codemap", "passed": ok, "out_dir": str(out_dir), "codemap_pack": rp["parsed"] or rp, "dep_graph": rd["parsed"] or rd}
    from onegov.budget import check_spike_expiry
    from onegov.roles_lease import write_spike_meta
    from onegov.state import save_checkpoint
    if args.action == "check":
        chk = check_spike_expiry(state_dir, args.task_id)
        return (0 if chk["passed"] else 1), {"command": "spike", "action": "check", **chk}
    meta = write_spike_meta(state_dir, args.task_id, repo_root=repo, timeout_min=int(args.timeout_min))
    save_checkpoint(state_dir, bounded_checkpoint_id("spike", meta["task_id"]), meta)
    return 0, {"command": "spike", "passed": True, **meta}
def cmd_gate_worktree_capsule(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_ops import ctx_from_args, handle_capsule, handle_lint, handle_worktree, run_rigor
    repo, policy, state_dir = ctx_from_args(args, require_initialized=(args.cmd in _GOVERNED_INIT_CMDS))
    if args.cmd == "lint":
        return handle_lint(args, repo, policy, state_dir)
    if args.cmd == "gate":
        rigors = [r.strip().upper() for r in args.rigor.split(",") if r.strip()]
        invalid = [r for r in rigors if r not in _VALID_RIGORS]
        if not rigors or invalid:
            return 1, {"command": "gate", "passed": False, "error": f"UNKNOWN_GATE_RIGOR: {', '.join(invalid) or args.rigor} (expected V0, V1, V2, V3, or V4)", "rigors": rigors, "results": []}
        can_par = len(rigors) >= 2 and set(rigors) <= {"V3", "V4"} and not getattr(args, "formal_cmd", None)
        if can_par:
            from onegov.hardware import evaluate_headroom
            from onegov.receipt_auth import compute_repo_snapshot_sha
            can_par = int(evaluate_headroom(policy, repo, requested_workers=len(rigors)).get("recommended_workers", 1)) >= 2
        if can_par:
            import concurrent.futures
            pre_sha = compute_repo_snapshot_sha(repo.resolve())
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(rigors)) as pool:
                results = [f.result() for f in [pool.submit(run_rigor, r, args, repo, policy, state_dir, precomputed_pre_sha=pre_sha) for r in rigors]]
        else:
            results = [run_rigor(r, args, repo, policy, state_dir) for r in rigors]
        ok = bool(results) and all(r.get("passed", False) for r in results)
        return (0 if ok else 1), {"command": "gate", "passed": ok, "rigors": rigors, "results": results}
    return handle_worktree(args, repo, policy, state_dir) if args.cmd == "worktree" else handle_capsule(args, repo, policy, state_dir)
def cmd_stage2_flows(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_capsule import handle_breaker as _handle_breaker, handle_converge_assess, handle_verify_v24
    from onegov.cli_flow import handle_converge, handle_handoff, handle_merge, handle_ratchet, handle_review, handle_verify
    from onegov.cli_ops import ctx_from_args
    repo, policy, state_dir = ctx_from_args(args, require_initialized=True)
    if args.cmd == "verify" and args.action in ("ingest-evidence", "register-brief", "record-visual-audit"):
        return handle_verify_v24(args, repo, policy, state_dir)
    if args.cmd == "converge" and args.action == "assess":
        return handle_converge_assess(args, repo, policy, state_dir)
    return {"breaker": _handle_breaker, "handoff": handle_handoff, "ratchet": handle_ratchet, "review": handle_review, "verify": handle_verify, "merge": handle_merge, "converge": handle_converge}[args.cmd](args, repo, policy, state_dir)
def _handle_session_cli(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    from onegov.roles_flow import enforce_cli_agent_boundary
    from onegov.roles_lease import bind_session_role
    from onegov.roles_project import resolve_effective_role
    from onegov.roles_session import FORBIDDEN_SUBAGENT_ROLES, extract_session_identity, normalize_role_id
    if is_agent_session() and (berr := enforce_cli_agent_boundary(args, repo=repo, policy=policy, state_dir=state_dir)):
        return 1, {"command": "session", "action": args.action, "passed": False, "error": berr}
    sid_a, sid_b = (getattr(args, "session_id", "") or "").strip(), (getattr(args, "conversation_id", "") or "").strip()
    if sid_a and sid_b and sid_a != sid_b:
        return 1, {"command": "session", "action": args.action, "passed": False, "error": "CONFLICTING_SESSION_ID: --session-id and --conversation-id differ"}
    raw_role = normalize_role_id(getattr(args, "role", None))
    if raw_role in FORBIDDEN_SUBAGENT_ROLES:
        return 1, {"command": "session", "action": args.action, "passed": False, "error": f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent lease cannot target role '{raw_role}'"}
    try:
        rprof = resolve_effective_role(repo, state_dir, raw_role, PLUGIN_ROOT, policy=policy)
    except (ValueError, FileNotFoundError) as exc:
        return 1, {"command": "session", "action": args.action, "passed": False, "error": f"UNKNOWN_ROLE_FORBIDDEN: {exc}"}
    if normalize_role_id(rprof.get("base_role_id")) in FORBIDDEN_SUBAGENT_ROLES:
        return 1, {"command": "session", "action": args.action, "passed": False, "error": f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent lease cannot target role '{raw_role}'"}
    conv_id, root_id, _ = extract_session_identity()
    parent_sid = (getattr(args, "parent_session", "") or "").strip() or (root_id or conv_id or "")
    res = bind_session_role(state_dir, raw_role, session_id=(sid_a or sid_b), parent_session_id=parent_sid, task_id=(getattr(args, "task_id", "") or "").strip(), stage_id=(getattr(args, "stage_id", "") or "").strip(), ttl_min=int(getattr(args, "ttl_min", 60)))
    return (0 if res.get("passed") else 1), {"command": "session", "action": args.action, **res}
def _fast_guard_ctx(args: argparse.Namespace) -> Tuple[Path, Dict[str, Any], Path]:
    from onegov.yamlish import load_yaml_file
    repo = resolve_repo_root(getattr(args, "repo", "."))
    state_dir, (main_root, _) = resolve_state_dir(repo, getattr(args, "state_dir", None)), resolve_worktree_anchor(repo)
    gov_dir, proj_p = main_root / ".1gov", main_root / ".1gov" / "policy.yaml"
    if gov_dir.is_symlink() or proj_p.is_symlink():
        raise ValueError(f"POLICY_SYMLINK_FORBIDDEN: '{proj_p}' or '{gov_dir}' must not be a symlink")
    if not isinstance(base := load_yaml_file(PLUGIN_ROOT / "config" / "policy.default.yaml"), dict):
        raise ValueError(f"DEFAULT_POLICY_NOT_MAPPING: got {type(base).__name__}")
    if proj_p.is_file():
        from onegov.schema_check import validate_against_schema
        if not isinstance(ov := load_yaml_file(proj_p), dict):
            raise ValueError(f"PROJECT_POLICY_NOT_MAPPING: got {type(ov).__name__}")
        dm = lambda b, o: {**b, **{k: (dm(b[k], v) if (isinstance(v, dict) and isinstance(b.get(k), dict)) else v) for k, v in o.items()}}
        base = dm(base, ov)
        if errs := validate_against_schema(base, "policy.schema.json", PLUGIN_ROOT):
            raise ValueError("; ".join(f"POLICY_SCHEMA_ERROR: {e}" for e in errs[:5]))
    return repo, base, state_dir
def _handle_guard_cmd(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    from onegov.guard_cmd import check_destructive_command
    from onegov.roles_project import build_capability_from_profile, resolve_effective_role
    from onegov.roles_session import SessionKind, classify_session, extract_session_identity
    exp = getattr(args, "role", None)
    kind, l1_r, _ = classify_session(explicit_role=exp)
    if kind == SessionKind.HUMAN_OWNER:
        eff_role = None
    elif not extract_session_identity()[2]:
        eff_role = l1_r
    else:
        from onegov.roles_flow import resolve_runtime_session_role
        eff_role = resolve_runtime_session_role(state_dir, repo=repo, policy=policy, explicit=exp)
    eff_tid = (getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or "").strip()
    err, eff_list, forb_list = resolve_effective_task_scope(state_dir, eff_tid, getattr(args, "task_scope", None) or "", use_env=False)
    if err:
        raise ValueError(err)
    eff_fb = [t.strip() for r in (DEFAULT_FORBIDDEN_SCOPE, ",".join(forb_list)) for t in r.split(",") if t.strip()]
    cap_ov, spike_wds = None, ()
    if eff_role:
        cap_ov = build_capability_from_profile(resolve_effective_role(repo, state_dir, eff_role, PLUGIN_ROOT, policy=policy), policy, repo)
        if cap_ov.base_role_id in ("architect", "orchestrator"):
            from onegov.roles_lease import resolve_active_spike_workdirs
            spike_wds = resolve_active_spike_workdirs(state_dir, eff_tid)
    res = check_destructive_command(args.cmd_text, repo, state_dir, role=eff_role, cap_override=cap_ov, policy=policy, stage_id=getattr(args, "stage_id", "") or "", spike_work_dirs=spike_wds, task_scope=eff_list or None, task_forbidden=list(dict.fromkeys(eff_fb)) or None)
    return (0 if res["passed"] else 1), {"command": "guard-cmd", **res}

def _handle_ecosystem_cli(args: argparse.Namespace, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_capsule import handle_ecosystem_discover
    from onegov.cli_ops import load_structured
    from onegov.ecosystem import check_slot_permission, probe_slot_availability, validate_slot_descriptor
    from onegov.roles_data import is_verifier_pre_seal_active
    from onegov.roles_project import is_project_slot_trusted, resolve_effective_role
    from onegov.schema_check import validate_against_schema
    from onegov.targets import path_is_within
    if args.action == "discover":
        return handle_ecosystem_discover(args, repo, policy, state_dir)
    if not str(args.slot or "").strip():
        return 1, {"command": "ecosystem", "passed": False, "error": "MISSING_SLOT: '1gov ecosystem check' requires --slot"}
    role_arg = (args.role or "").strip() or "scout"
    if args.owner_approved and is_agent_session():
        return 1, {"command": "ecosystem", "passed": False, "error": "AGENT_SESSION_FORBIDDEN (LAW-17.3): agents cannot pass --owner-approved"}
    slot_p, slots_root = _repo_path(args.slot, repo), repo / ".1gov" / "slots"
    if path_is_within(slot_p, slots_root)[0] or path_is_within(slot_p, slots_root, follow_symlinks=False)[0]:
        ok_tr, terr = is_project_slot_trusted(repo, state_dir, slot_p)
        if not ok_tr:
            return 1, {"command": "ecosystem", "passed": False, "error": terr or "UNTRUSTED_PROJECT_SLOT"}
    slot, rprof = load_structured(str(slot_p)), resolve_effective_role(repo, state_dir, role_arg, PLUGIN_ROOT, policy=policy)
    base_id = str(rprof.get("base_role_id") or role_arg)
    blind = base_id in ("reviewer", "arbitrator") or (base_id == "verifier" and is_verifier_pre_seal_active(state_dir, getattr(args, "stage_id", "") or ""))
    errs = list(dict.fromkeys(validate_slot_descriptor(slot) + validate_against_schema(slot, "ecosystem-slot.schema.json")))
    perm = check_slot_permission(slot, str(rprof.get("max_side_effect_class") or "read_only"), policy, owner_approved=args.owner_approved, role_id=role_arg, base_role_id=base_id, blind_active=blind)
    probe = probe_slot_availability(slot, policy) if args.probe and perm["allowed"] else None
    ok = bool(not errs and perm["allowed"] and (probe is None or probe["available"]))
    return (0 if ok else 1), {"command": "ecosystem", "passed": ok, "validation_errors": errs, "permission": perm, "probe": probe}

def cmd_state_and_guards(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if args.cmd == "guard-tool":
        from onegov.guard_tool import guard_tool_invocation
        stdin_raw = sys.stdin.read() if (not args.cmd_text and not args.slot and not args.file and not sys.stdin.isatty()) else None
        return guard_tool_invocation(cmd_text=args.cmd_text, slot_ref=args.slot, file_path=args.file, tool_name=args.tool, role=args.role, task_scope_csv=args.task_scope, task_id=args.task_id, stage_id=args.stage_id, repo_arg=args.repo, state_dir_override=args.state_dir, stdin_raw=stdin_raw, interactive_owner=bool(getattr(args, "interactive_owner", False)))
    if args.cmd == "guard-cmd":
        return _handle_guard_cmd(args, *_fast_guard_ctx(args))
    from onegov.cli_ops import ctx_from_args, repo_head_sha
    repo, policy, state_dir = ctx_from_args(args, require_initialized=(args.cmd in _GOVERNED_INIT_CMDS))
    if args.cmd in ("profile", "status", "roles", "budget", "session", "ecosystem"):
        from onegov.owner_profile import handle_profile_cli, handle_status_cli
        from onegov.roles_sync import handle_budget_cli, handle_roles_cli
        return {"profile": handle_profile_cli, "status": handle_status_cli, "roles": handle_roles_cli, "budget": handle_budget_cli, "session": _handle_session_cli, "ecosystem": _handle_ecosystem_cli}[args.cmd](args, repo, policy, state_dir)
    from onegov.state import add_inbox_item, add_waiver, archive_revoked_waivers, list_inbox, resolve_inbox_item, verify_waivers
    redact_non_git = bool(policy.get("security", {}).get("redact_non_git_outputs", True))
    if args.cmd == "inbox":
        if args.action == "list":
            return 0, {"command": "inbox", "passed": True, "count": len(items := list_inbox(state_dir, status=args.status)), "items": items}
        if args.action == "add":
            opts = [o.strip() for o in (args.options or "approve,reject").split(",") if o.strip()]
            return 0, {"command": "inbox", "passed": True, "item_id": (path := add_inbox_item(state_dir, args.id, args.kind or "decision", args.summary or "", args.branch or "HEAD", opts, args.recommended or opts[0], redact=redact_non_git)).stem, "path": str(path)}
        return 0, {"command": "inbox", "passed": True, "item": resolve_inbox_item(state_dir, args.id, args.decision or "approved", args.note or "", redact=redact_non_git)}
    if args.cmd == "waiver":
        if args.action == "add":
            return 0, {"command": "waiver", "passed": True, "waiver": add_waiver(state_dir, args.clause_id, args.reason, args.compensating_control, expires_at=args.expires_at, expires_milestone=args.expires_milestone, owner_approved_by=args.owner_approved_by, current_milestone=args.milestone)}
        if args.action == "archive-revoked":
            return 0, {"command": "waiver", "action": "archive-revoked", "passed": True, **archive_revoked_waivers(state_dir)}
        return (0 if (rep := verify_waivers(state_dir, current_milestone=args.milestone))["ok"] else 1), {"command": "waiver", "passed": rep["ok"], **rep}
    from onegov.router import load_workflow_state, route_workflow_outcome
    if args.action == "state":
        return 0, {"command": "workflow", "action": "state", "passed": True, "state": load_workflow_state(state_dir)}
    res = route_workflow_outcome(state_dir, args.workflow, args.outcome, step_id=args.step_id, require_receipt=is_agent_session(), receipt_ref=getattr(args, "receipt_ref", None), head_sha=repo_head_sha(repo) or "UNBORN", task_id=(getattr(args, "task_id", None) or "").strip() or None, stage_id=(getattr(args, "stage_id", None) or "").strip() or None)
    return (0 if res["passed"] else 1), {"command": "workflow", "action": "next", **res}
def _record_cli_telemetry(args: argparse.Namespace, payload: Dict[str, Any]) -> None:
    cmd, act = str(getattr(args, "cmd", "") or "").strip().lower(), str(getattr(args, "action", "") or "").strip().lower()
    if bool(getattr(args, "dry_run", False)) or (cmd not in _TELEMETRY_CMDS and not (cmd == "workflow" and act == "next")):
        return
    try:
        from onegov.budget_telemetry import record_auto_step_telemetry
        from onegov.cli_ops import ctx_from_args
        repo, policy, state_dir = ctx_from_args(args, require_initialized=False)
        record_auto_step_telemetry(repo, state_dir, policy, source="cli", cmd=cmd, action=act, explicit_task_id=getattr(args, "task_id", None), stage_id=getattr(args, "stage_id", None), payload=payload)
    except (OSError, ValueError):
        return
def _resolve_smoke_ctx(args: argparse.Namespace) -> Tuple[Optional[Path], Optional[Dict[str, Any]], Optional[Path]]:
    raw_r, raw_sd = (getattr(args, "repo", None) or "").strip(), (getattr(args, "state_dir", None) or os.environ.get("ONEGOV_STATE_DIR") or "").strip()
    try:
        if raw_r:
            from onegov.cli_ops import ctx_from_args
            return ctx_from_args(args, require_initialized=False)
        cwd_r = resolve_repo_root(str(Path.cwd()))
        if cwd_r != cwd_r.parent and (resolve_worktree_anchor(cwd_r)[0] / ".1gov" / "policy.yaml").is_file():
            return cwd_r, None, resolve_state_dir(cwd_r, raw_sd or None)
        return (None, None, Path(os.path.realpath(str(Path(raw_sd).expanduser())))) if raw_sd else (None, None, None)
    except (OSError, ValueError):
        return None, None, None
def _build_cli_parser(only_cmd: Optional[str] = None) -> argparse.ArgumentParser:
    parser = build_parser(only_cmd=only_cmd)
    sub = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
    git_help = "Wire both .git/hooks/pre-commit (V1 staged) and .git/hooks/pre-push (V1 public-release-check) hooks (passive on repos without .1gov/policy.yaml)"
    for act in (a for nm in ("init", "install", "bind") for sp in ([sub.choices.get(nm)] if sub else []) if sp for a in sp._actions if "--with-git-hook" in a.option_strings):
        act.help = git_help
    return parser

def _run_smoke_cmd(a: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    from onegov.cli_ops import _smoke_skills
    return _smoke_skills(a.target)

def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    first_cmd = None if any(a in ("-h", "--help", "--version") for a in raw_argv) else next((a for a in raw_argv if not a.startswith("-")), None)
    args = _build_cli_parser(only_cmd=first_cmd).parse_args(raw_argv)
    dispatch = {**dict.fromkeys(("preflight", "init", "install", "uninstall", "bind"), cmd_preflight_init_bind), "skill-smoke": _run_smoke_cmd, **dict.fromkeys(("index", "codemap", "spike"), cmd_index_codemap_spike), **dict.fromkeys(("gate", "lint", "worktree", "capsule"), cmd_gate_worktree_capsule), **dict.fromkeys(("handoff", "breaker", "ratchet", "review", "verify", "merge", "converge"), cmd_stage2_flows), **dict.fromkeys(("profile", "status", "inbox", "waiver", "ecosystem", "budget", "roles", "session", "workflow", "guard-cmd", "guard-tool"), cmd_state_and_guards)}
    try:
        if is_agent_session() and args.cmd != "guard-tool":
            from onegov.roles_flow import enforce_cli_agent_boundary
            if args.cmd in ("install", "uninstall", "bind", "init"):
                berr = enforce_cli_agent_boundary(args, raw_argv=raw_argv)
            elif args.cmd == "guard-cmd":
                r, p, sd = _fast_guard_ctx(args)
                berr = enforce_cli_agent_boundary(args, repo=r, policy=p, state_dir=sd, raw_argv=raw_argv)
            else:
                from onegov.cli_ops import ctx_from_args
                r, p, sd = _resolve_smoke_ctx(args) if args.cmd == "skill-smoke" else ctx_from_args(args, require_initialized=False)
                berr = enforce_cli_agent_boundary(args, repo=r, policy=p, state_dir=sd, raw_argv=raw_argv)
            if berr:
                return _emit({"command": args.cmd, "passed": False, "error": berr}, bool(getattr(args, "as_json", False)), 1)
        code, payload = dispatch[args.cmd](args)
        _record_cli_telemetry(args, payload)
    except Exception as exc:
        code, payload = 1, {"command": args.cmd, "passed": False, "error": f"{type(exc).__name__}: {exc}"}
    return _emit(payload, bool(getattr(args, "as_json", False)), code, as_markdown=bool(getattr(args, "markdown", False)))

if __name__ == "__main__":
    raise SystemExit(main())
