"""1GOV Layer 5 Unified Deterministic CLI (0-token orchestrator entrypoint)."""
from __future__ import annotations

import argparse, datetime as dt, json, os, shutil, sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT, VERSION
from onegov.binder import bind_all, wire_repo_git_hook
from onegov.unbinder import unbind_all
from onegov.budget import check_spike_expiry
from onegov.capsule import build_index
from onegov.cli_flow import handle_converge, handle_handoff, handle_merge, handle_ratchet, handle_review, handle_verify
from onegov.cli_ops import SKILL_TO_WF, ctx_from_args, evaluate_checks, handle_capsule, handle_worktree, load_structured, resolve_task_scope, run_rigor, script_resp
from onegov.cli_parser import build_parser
from onegov.common import atomic_write_json, bounded_checkpoint_id, check_agent_out_path, effective_session_role, format_utc, is_agent_session, redact_obj, utc_now, validate_safe_id
from onegov.ecosystem import check_slot_permission, probe_slot_availability, validate_slot_descriptor
from onegov.gates import check_cli_root_hygiene, check_destructive_command, load_project_policy, run_bundled_script, run_v0_sync_governance, validate_project_policy
from onegov.guard_tool import guard_tool_invocation
from onegov.hardware import evaluate_headroom
from onegov.integrity import verify_runtime_integrity
from onegov.owner_profile import handle_profile_cli, handle_status_cli
from onegov.roles_data import is_verifier_pre_seal_active, resolve_active_spike_workdir
from onegov.roles_flow import enforce_cli_agent_boundary, record_debug_snapshot
from onegov.roles_project import build_capability_from_profile, is_project_slot_trusted, resolve_effective_role
from onegov.roles_sync import handle_budget_cli, handle_roles_cli
from onegov.router import load_workflow_state, route_workflow_outcome
from onegov.schema_check import validate_against_schema
from onegov.state import add_inbox_item, add_waiver, list_inbox, load_latest_checkpoint, resolve_inbox_item, save_checkpoint, verify_waivers
from onegov.targets import path_is_within
from onegov.yamlish import load_yaml_file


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


def _smoke_skills(target: str) -> Tuple[int, Dict[str, Any]]:
    targets = ["1gov", *SKILL_TO_WF.keys()] if target == "all" else [target]
    cap = int(load_project_policy(PLUGIN_ROOT).get("size_caps", {}).get("skill_md_max_lines", 80))
    results, errors = [], []
    for sk in targets:
        smd = PLUGIN_ROOT / "skills" / sk / "SKILL.md"
        if not smd.is_file():
            errors.append(f"MISSING_SKILL_MD: {sk}")
            continue
        lines, scripts_ok = len(smd.read_text(encoding="utf-8").splitlines()), []
        if lines > cap:
            errors.append(f"SKILL_MD_OVER_CAP: {sk} ({lines}L > {cap}L)")
        if sk == "1gov":
            v0 = run_v0_sync_governance(PLUGIN_ROOT)
            if not v0["passed"]:
                errors.extend(v0["errors"])
        elif sk in SKILL_TO_WF:
            wf = load_yaml_file(PLUGIN_ROOT / "workflows" / SKILL_TO_WF[sk])
            for a in (wf.get("bundled_body", {}) or {}).get("bundled_assets", []):
                ap = str(a.get("asset_path", ""))
                if not (PLUGIN_ROOT / ap).is_file():
                    errors.append(f"MISSING_ASSET: {ap}")
                elif a.get("asset_kind") == "script":
                    r = run_bundled_script(ap, ["--help"], timeout=30)
                    scripts_ok.append({"script": ap, "passed": r["passed"]})
                    if not r["passed"]:
                        errors.append(f"SCRIPT_SMOKE_FAIL: {ap} (exit={r['exit_code']})")
        else:
            errors.append(f"UNKNOWN_SKILL: {sk}")
        results.append({"skill": sk, "lines": lines, "scripts": scripts_ok})
    return (0 if not errors else 1), {
        "command": "skill-smoke", "target": target, "passed": not errors, "checked": results, "errors": errors,
    }


def cmd_preflight_init_bind(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if args.cmd == "preflight":
        repo, policy, state_dir = ctx_from_args(args)
        v0 = run_v0_sync_governance(PLUGIN_ROOT, repo_root=repo, state_dir=state_dir)
        proj_pol = validate_project_policy(repo)
        hyg = check_cli_root_hygiene(repo, policy)
        hw = evaluate_headroom(policy, repo, requested_workers=args.workers)
        rt = verify_runtime_integrity(repo, state_dir)
        cp = load_latest_checkpoint(state_dir)
        ok, err = evaluate_checks([
            ("v0_sync", v0), ("project_policy", proj_pol), ("cli_root_hygiene", hyg),
            ("hardware", hw), ("runtime_integrity", rt),
        ])
        return (0 if ok else 1), {
            "command": "preflight", "version": VERSION, "stage": args.stage, "passed": ok,
            **({"error": err} if err and not ok else {}), "state_dir": str(state_dir),
            "v0_sync": v0, "project_policy": proj_pol, "cli_root_hygiene": hyg,
            "hardware": hw, "runtime_integrity": rt, "latest_checkpoint": cp,
        }
    if args.cmd == "init":
        repo, _, state_dir = ctx_from_args(args)
        dst, copied = repo / ".1gov" / "policy.yaml", False
        if is_agent_session():
            return 1, {"command": "init", "passed": False, "error": "AGENT_SESSION_FORBIDDEN (LAW-13.1): agents cannot run '1gov init'"}
        if args.force or not dst.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PLUGIN_ROOT / "config" / "policy.default.yaml", dst)
            copied = True
        state_dir.mkdir(parents=True, exist_ok=True)
        ghook = wire_repo_git_hook(repo, force=bool(args.force)) if getattr(args, "with_git_hook", False) else None
        cp = save_checkpoint(state_dir, "init", {"repo": str(repo), "policy_copied": copied, "git_hook_wired": bool(ghook)})
        note = f"init (custom hooksPath '{ghook['hooks_path']}' preserved; add '{ghook['manual_snippet']}' manually)" if isinstance(ghook, dict) and ghook.get("skipped_custom_hooks_path") else "init"
        return 0, {"command": "init", "passed": True, "summary": note, "policy_path": str(dst), "policy_copied": copied, "git_pre_commit": ghook, "state_dir": str(state_dir), "checkpoint": str(cp)}
    if is_agent_session():
        return 1, {"command": args.cmd, "passed": False, "error": f"AGENT_SESSION_FORBIDDEN (LAW-13.1): agents cannot run '1gov {args.cmd}'"}
    eff_scope = getattr(args, "scope", None) or ("project" if getattr(args, "target", None) else "global")
    tgt_p = Path(args.target or ".").resolve()
    if args.cmd == "uninstall":
        rm_bin = True if getattr(args, "remove_bin", False) else (None if eff_scope == "global" else False)
        res = unbind_all(tgt_p, cli=args.cli, dry_run=args.dry_run, state_dir_override=args.state_dir, install_bin=args.install_bin, purge_state=bool(args.purge_state), scope=eff_scope, remove_bin=rm_bin)
        return (0 if res["passed"] else 1), {"command": "uninstall", **res}
    res = bind_all(tgt_p, cli=args.cli, dry_run=args.dry_run, state_dir_override=args.state_dir, scope=eff_scope, with_git_hook=bool(getattr(args, "with_git_hook", False)), force=bool(getattr(args, "force", False)))
    if args.cmd == "bind":
        return (0 if res["passed"] else 1), {"command": "bind", **res}
    symlink_path = None
    if args.install_bin and args.install_bin.strip().lower() != "none" and not args.dry_run:
        bin_dir = Path(args.install_bin).expanduser().resolve()
        bin_dir.mkdir(parents=True, exist_ok=True)
        link = bin_dir / "1gov"
        if link.is_dir() and not link.is_symlink():
            return 1, {"command": "install", "passed": False, "error": f"INSTALL_BIN_IS_DIR: '{link}' is a directory"}
        if link.exists() and not link.is_symlink() and not getattr(args, "force", False):
            return 1, {"command": "install", "passed": False, "error": f"INSTALL_BIN_CONFLICT: '{link}' already exists and is not a symlink (pass --force to replace)"}
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(PLUGIN_ROOT / "bin" / "1gov")
        symlink_path = str(link)
    smoke = None if args.dry_run else _smoke_skills("all")[1]
    ok = bool(res["passed"] and (smoke is None or smoke["passed"]))
    return (0 if ok else 1), {"command": "install", "passed": ok, "symlink": symlink_path, "bind": res, "smoke": smoke}


def cmd_index_codemap_spike(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    repo, policy, state_dir = ctx_from_args(args)
    if args.cmd == "index":
        src_p = Path(args.file).resolve()
        if not src_p.is_file():
            return 1, {"command": "index", "passed": False, "error": f"MISSING_INDEX_INPUT: {args.file}"}
        min_l = args.min_lines or int(policy.get("size_caps", {}).get("index_sharding_min_lines", 250))
        res = build_index(src_p, min_lines=min_l)
        if args.out:
            out_p = Path(args.out).resolve()
            if oerr := check_agent_out_path(out_p, repo):
                return 1, {"command": "index", "passed": False, "error": oerr}
            atomic_write_json(out_p, res, secret_policy="redact")
        return 0, {"command": "index", "passed": True, **res}
    if args.cmd == "codemap":
        out_dir = Path(args.out).resolve() if args.out else (state_dir / "codemap")
        if args.out and (oerr := check_agent_out_path(out_dir, repo)):
            return 1, {"command": "codemap", "passed": False, "error": oerr}
        tid = getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None
        eff_tok = args.max_tokens if args.max_tokens is not None else int(policy.get("size_caps", {}).get("context_capsule_max_tokens", 16000))
        pa = ["--repo", str(repo), "--out", str(out_dir), "--mode", args.mode, "--max-tokens", str(eff_tok), "--json"]
        pa += (["--incremental"] if args.incremental else []) + (["--snapshot-baseline"] if args.snapshot_baseline else [])
        da = ["--repo", str(repo), "--out", str(out_dir), "--json"]
        da += (["--incremental"] if args.incremental else []) + (["--entrypoints", args.entrypoints] if args.entrypoints else [])
        rp = run_bundled_script("skills/1gov-explore/scripts/codemap-pack.py", pa, state_dir=state_dir, task_id=tid)
        rd = run_bundled_script("skills/1gov-explore/scripts/dep-graph.py", da, state_dir=state_dir, task_id=tid)
        ok = bool(rp["passed"] and rd["passed"])
        return (0 if ok else 1), {"command": "codemap", "passed": ok, "out_dir": str(out_dir), "codemap_pack": rp["parsed"] or rp, "dep_graph": rd["parsed"] or rd}
    if args.action == "check":
        chk = check_spike_expiry(state_dir, args.task_id)
        return (0 if chk["passed"] else 1), {"command": "spike", "action": "check", **chk}
    safe_tid = validate_safe_id(args.task_id, "task_id")
    cp_id = bounded_checkpoint_id("spike", safe_tid)
    scratch = state_dir / "scratch" / safe_tid
    work_dir = scratch / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    now, mins = utc_now(), max(1, int(args.timeout_min))
    meta = {
        "task_id": safe_tid, "scratch_dir": str(scratch), "work_dir": str(work_dir), "timeout_min": mins,
        "isolated_scratch": True, "enforce_timeout": True,
        "started_at_utc": format_utc(now), "expires_at_utc": format_utc(now + dt.timedelta(minutes=mins)),
    }
    atomic_write_json(scratch / "spike-meta.json", meta, secret_policy="redact")
    save_checkpoint(state_dir, cp_id, meta)
    return 0, {"command": "spike", "passed": True, **meta}


def cmd_gate_worktree_capsule(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    repo, policy, state_dir = ctx_from_args(args)
    if args.cmd == "gate":
        rigors = [r.strip().upper() for r in args.rigor.split(",") if r.strip()]
        results = [run_rigor(r, args, repo, policy, state_dir) for r in rigors]
        ok = bool(results) and all(r.get("passed", False) for r in results)
        return (0 if ok else 1), {"command": "gate", "passed": ok, "rigors": rigors, "results": results}
    return handle_worktree(args, repo, policy, state_dir) if args.cmd == "worktree" else handle_capsule(args, repo, policy, state_dir)


def cmd_stage2_flows(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    repo, policy, state_dir = ctx_from_args(args)
    if args.cmd == "breaker":
        b = policy.get("budgets", {})
        if args.action == "evaluate":
            ba = [
                "evaluate", "--state-dir", str(state_dir), "--task-id", args.task_id, "--error-class", args.error_class,
                "--max-infra", str(b.get("max_infra_retries", 3)), "--max-tech", str(b.get("max_tech_retries", 2)),
                "--backoff-sec", str(b.get("infra_backoff_initial_sec", 5)), "--repo", str(repo), "--json",
            ] + (["--branch", args.branch] if args.branch else [])
        else:
            ba = ["unlock-fraud", "--state-dir", str(state_dir), "--task-id", args.task_id, "--owner-token", args.owner_token or "", "--json"]
        res = run_bundled_script("skills/1gov-debug/scripts/breaker-triage.py", ba, state_dir=state_dir, task_id=args.task_id)
        code, body = script_resp("breaker", res, keep_code=True)
        if args.action == "evaluate" and args.error_class == "honest_technical":
            record_debug_snapshot(repo, state_dir, args.task_id)
        if args.action == "evaluate" and args.quarantine_on_fraud and args.error_class == "confirmed_fraud" and not body.get("fraud_locked"):
            return 2, {**body, "passed": False, "error": "FRAUD_QUARANTINE_NOT_LOCKED"}
        return code, body
    handlers = {
        "handoff": handle_handoff, "ratchet": handle_ratchet, "review": handle_review,
        "verify": handle_verify, "merge": handle_merge, "converge": handle_converge,
    }
    return handlers[args.cmd](args, repo, policy, state_dir)


def cmd_state_and_guards(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if args.cmd == "guard-tool":
        stdin_raw = sys.stdin.read() if (not args.cmd_text and not args.slot and not args.file and not sys.stdin.isatty()) else None
        return guard_tool_invocation(
            cmd_text=args.cmd_text, slot_ref=args.slot, file_path=args.file, tool_name=args.tool,
            role=args.role, task_scope_csv=args.task_scope, task_id=args.task_id, stage_id=args.stage_id,
            repo_arg=args.repo, state_dir_override=args.state_dir, stdin_raw=stdin_raw,
            interactive_owner=bool(getattr(args, "interactive_owner", False)),
        )
    repo, policy, state_dir = ctx_from_args(args)
    if args.cmd == "profile":
        return handle_profile_cli(args, repo, policy, state_dir)
    if args.cmd == "status":
        return handle_status_cli(args, repo, policy, state_dir)
    if args.cmd == "roles":
        return handle_roles_cli(args, repo, policy, state_dir)
    if args.cmd == "budget":
        return handle_budget_cli(args, repo, policy, state_dir)
    redact_non_git = bool(policy.get("security", {}).get("redact_non_git_outputs", True))
    if args.cmd == "inbox":
        if args.action == "list":
            items = list_inbox(state_dir, status=args.status)
            return 0, {"command": "inbox", "passed": True, "count": len(items), "items": items}
        if args.action == "add":
            opts = [o.strip() for o in (args.options or "approve,reject").split(",") if o.strip()]
            path = add_inbox_item(state_dir, args.id, args.kind or "decision", args.summary or "", args.branch or "HEAD", opts, args.recommended or opts[0], redact=redact_non_git)
            return 0, {"command": "inbox", "passed": True, "item_id": args.id, "path": str(path)}
        return 0, {"command": "inbox", "passed": True, "item": resolve_inbox_item(state_dir, args.id, args.decision or "approved", args.note or "", redact=redact_non_git)}
    if args.cmd == "waiver":
        if args.action == "add":
            w = add_waiver(state_dir, args.clause_id, args.reason, args.compensating_control, expires_at=args.expires_at, expires_milestone=args.expires_milestone, owner_approved_by=args.owner_approved_by, current_milestone=args.milestone)
            return 0, {"command": "waiver", "passed": True, "waiver": w}
        rep = verify_waivers(state_dir, current_milestone=args.milestone)
        return (0 if rep["ok"] else 1), {"command": "waiver", "passed": rep["ok"], **rep}
    if args.cmd == "ecosystem":
        if args.owner_approved and is_agent_session():
            return 1, {"command": "ecosystem", "passed": False, "error": "AGENT_SESSION_FORBIDDEN (LAW-17.3): agents cannot pass --owner-approved"}
        slot_p = Path(args.slot).resolve()
        slots_root = repo / ".1gov" / "slots"
        if path_is_within(slot_p, slots_root)[0] or path_is_within(slot_p, slots_root, follow_symlinks=False)[0]:
            ok_tr, terr = is_project_slot_trusted(repo, state_dir, slot_p)
            if not ok_tr:
                return 1, {"command": "ecosystem", "passed": False, "error": terr or "UNTRUSTED_PROJECT_SLOT"}
        slot = load_structured(args.slot)
        rprof = resolve_effective_role(repo, state_dir, args.role, PLUGIN_ROOT, policy=policy)
        base_id = str(rprof.get("base_role_id") or args.role)
        blind = base_id in ("reviewer", "arbitrator") or (base_id == "verifier" and is_verifier_pre_seal_active(state_dir, getattr(args, "stage_id", "") or ""))
        errs = list(dict.fromkeys(validate_slot_descriptor(slot) + validate_against_schema(slot, "ecosystem-slot.schema.json")))
        perm = check_slot_permission(slot, str(rprof.get("max_side_effect_class") or "read_only"), policy, owner_approved=args.owner_approved, role_id=args.role, base_role_id=base_id, blind_active=blind)
        probe = probe_slot_availability(slot, policy) if args.probe and perm["allowed"] else None
        ok = bool(not errs and perm["allowed"] and (probe is None or probe["available"]))
        return (0 if ok else 1), {"command": "ecosystem", "passed": ok, "validation_errors": errs, "permission": perm, "probe": probe}
    if args.cmd == "workflow":
        if args.action == "state":
            return 0, {"command": "workflow", "action": "state", "passed": True, "state": load_workflow_state(state_dir)}
        res = route_workflow_outcome(state_dir, args.workflow, args.outcome, step_id=args.step_id)
        return (0 if res["passed"] else 1), {"command": "workflow", "action": "next", **res}
    eff_role = effective_session_role(getattr(args, "role", None))
    eff_tid = getattr(args, "task_id", None) or os.environ.get("ONEGOV_TASK_ID") or None
    eff_sc, eff_fb = resolve_task_scope(state_dir, eff_tid, getattr(args, "task_scope", None), "")
    cap_ov, spike_wd = None, None
    if eff_role:
        rprof = resolve_effective_role(repo, state_dir, eff_role, PLUGIN_ROOT, policy=policy)
        cap_ov = build_capability_from_profile(rprof, policy, repo)
        if cap_ov.base_role_id == "architect" and eff_tid:
            spike_wd = resolve_active_spike_workdir(state_dir, eff_tid)
    res = check_destructive_command(
        args.cmd_text, repo, state_dir, role=eff_role, cap_override=cap_ov, policy=policy,
        stage_id=getattr(args, "stage_id", "") or "", spike_work_dir=spike_wd,
        task_scope=[x.strip() for x in eff_sc.split(",") if x.strip()] or None,
        task_forbidden=[x.strip() for x in eff_fb.split(",") if x.strip()] or None,
    )
    return (0 if res["passed"] else 1), {"command": "guard-cmd", **res}


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(raw_argv)
    dispatch = {
        **dict.fromkeys(("preflight", "init", "install", "uninstall", "bind"), cmd_preflight_init_bind),
        "skill-smoke": lambda a: _smoke_skills(a.target),
        **dict.fromkeys(("index", "codemap", "spike"), cmd_index_codemap_spike),
        **dict.fromkeys(("gate", "worktree", "capsule"), cmd_gate_worktree_capsule),
        **dict.fromkeys(("handoff", "breaker", "ratchet", "review", "verify", "merge", "converge"), cmd_stage2_flows),
        **dict.fromkeys(("profile", "status", "inbox", "waiver", "ecosystem", "budget", "roles", "workflow", "guard-cmd", "guard-tool"), cmd_state_and_guards),
    }
    try:
        if is_agent_session() and args.cmd != "guard-tool":
            if args.cmd in ("install", "uninstall", "bind", "skill-smoke", "init"):
                berr = enforce_cli_agent_boundary(args, raw_argv=raw_argv)
            else:
                r, p, sd = ctx_from_args(args)
                berr = enforce_cli_agent_boundary(args, repo=r, policy=p, state_dir=sd, raw_argv=raw_argv)
            if berr:
                return _emit({"command": args.cmd, "passed": False, "error": berr}, bool(getattr(args, "as_json", False)), 1)
        code, payload = dispatch[args.cmd](args)
    except Exception as exc:
        code, payload = 1, {"command": args.cmd, "passed": False, "error": f"{type(exc).__name__}: {exc}"}
    return _emit(payload, bool(getattr(args, "as_json", False)), code, as_markdown=bool(getattr(args, "markdown", False)))


if __name__ == "__main__":
    raise SystemExit(main())
