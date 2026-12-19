from __future__ import annotations

import ast, json, re, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT
from onegov.budget import check_budget_limits, compute_role_budget, record_budget_usage, request_budget_extension
from onegov.budget_clock import close_pause_interval, open_pause_interval
from onegov.budget_telemetry import reconcile_orphan_reservations
from onegov.common import effective_session_role, file_sha256, is_agent_session, is_num, normalize_role_id
from onegov.roles_data import ROLE_ORDER, load_role_profile
from onegov.roles_project import inspect_project_roles, resolve_effective_role, trust_project_roles, validate_specialist_profile
from onegov.roles_render import (
    BIJECTIVE_VI_GLOSSARY, HOOK_FILTERED_CLIS, SUPPORTED_CLIS, find_forbidden_model_names,
    map_cli_tools, render_bound_agent, strip_managed_blocks, sync_workforce_doc,
)
from onegov.schema_check import validate_against_schema
from onegov.yamlish import load_yaml_file

_DOC_VER_RE = re.compile(r"Phiên bản:\*\*\s*`?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`?")
_GLOSSARY_TO_DEF: Dict[str, str] = {
    "functional_team": "functionalTeam", "role_class": "roleClass", "maker_checker_class": "makerCheckerClass",
    "model_tier": "modelTier", "allowed_tools": "allowedTool", "shell_policy": "shellPolicy",
    "read_scope": "readScope", "write_scope": "writeScope", "mounts": "mountId",
    "max_side_effect_class": "sideEffectClass", "authorized_actions": "authorizedAction",
    "forbidden_actions": "forbiddenAction", "blind_to_inputs": "blindInput", "handoff_outputs": "handoffType",
}
_CLI_SHARED_ROLES_DIRS = (
    ".claude/skills/_shared/roles", ".cursor/skills/_shared/roles", ".codex/skills/_shared/roles",
    ".gemini/skills/_shared/roles", ".agents/skills/_shared/roles", ".opencode/skills/_shared/roles",
)


def _axis1_roles_and_budgets(root: Path, policy: Dict[str, Any], errors: List[str]) -> Dict[str, Dict[str, Any]]:
    roles: Dict[str, Dict[str, Any]] = {}
    rdir = root / "roles"
    if not rdir.is_dir():
        errors.append("AXIS1_MISSING_ROLES_DIR: roles/ directory missing")
        return roles
    for rid in ROLE_ORDER:
        rf = rdir / f"{rid}.yaml"
        if rf.is_symlink() or not rf.is_file():
            errors.append(f"AXIS1_MISSING_ROLE_FILE: roles/{rid}.yaml missing or symlinked")
            continue
        try:
            doc = load_yaml_file(rf)
        except (OSError, ValueError) as exc:
            errors.append(f"AXIS1_INVALID_ROLE_YAML ({rid}): {exc}")
            continue
        if errs := validate_against_schema(doc, "role.schema.json", root):
            errors.extend(f"AXIS1_ROLE_SCHEMA ({rid}): {e}" for e in errs[:4])
            continue
        if hits := find_forbidden_model_names(rf.read_text(encoding="utf-8", errors="replace")):
            errors.append(f"AXIS1_HARDCODED_MODEL ({rid}): {', '.join(hits)}")
        roles[rid] = doc
    if len(roles) != len(ROLE_ORDER):
        return roles
    bpol = policy.get("budgets") or {}
    b_sess = float(bpol.get("max_cost_usd_per_session", bpol.get("max_session_cost_usd", 15.0)))
    max_tok = int(bpol.get("max_tokens_per_task", 120000))
    usable_exp = min(max_tok, int((policy.get("size_caps") or {}).get("context_capsule_max_tokens", 16000)) + 4000)
    for gov in ("orchestrator", "arbitrator"):
        gb = roles[gov].get("budgets") or {}
        if float(gb.get("soft_grant_ratio", 0)) != 1.0 or int(gb.get("max_autonomous_extensions", -1)) != 0 or gb.get("extension_approver") is not None:
            errors.append(f"AXIS1_GOV_BUDGET_INVARIANT: '{gov}' must have soft=1.0, max_ext=0, approver=null")
    hc = lambda r, t="L": compute_role_budget(r, t, policy, plugin_root=root)["hard_cost_usd"]
    stage_l = hc("scout") + hc("architect") + hc("builder") + 2 * hc("reviewer") + hc("verifier") + hc("orchestrator")
    if stage_l + hc("debugger") > b_sess + 1e-4:
        errors.append(f"AXIS1_BUDGET_STAGE_L_OVERFLOW: Stage(L)+dbg={stage_l + hc('debugger'):.4f} > {b_sess}")
    if hc("architect") + hc("reviewer") + hc("orchestrator") > b_sess * 0.30 + 1e-4:
        errors.append(f"AXIS1_BUDGET_DISCOVER_OVERFLOW: Discover(L) > 30% of {b_sess}")
    if 4 * hc("orchestrator") > b_sess * 0.20 + 1e-4:
        errors.append(f"AXIS1_BUDGET_ORCH_OVERFLOW: 4*orch > 20% of {b_sess}")
    for rid in ROLE_ORDER:
        for tier in ("S", "M", "L"):
            cb = compute_role_budget(rid, tier, policy, mode="A2", plugin_root=root)
            if cb["soft_tokens"] < usable_exp or cb["soft_steps"] < 5:
                errors.append(f"AXIS1_BUDGET_STARVATION ({rid}/{tier}): soft_tokens={cb['soft_tokens']}, soft_steps={cb['soft_steps']}")
    return roles


def _axis2_book_and_blocks(root: Path, roles: Dict[str, Dict[str, Any]], policy: Dict[str, Any], errors: List[str]) -> None:
    book = root / "docs" / "05-WORKFORCE-AND-ROLES.md"
    if not book.is_file():
        errors.append("AXIS2_MISSING_WORKFORCE_BOOK: docs/05-WORKFORCE-AND-ROLES.md missing")
        return
    txt = book.read_text(encoding="utf-8", errors="replace")
    vm = _DOC_VER_RE.search("\n".join(txt.splitlines()[:12]))
    exp_ver = "2.4"
    reg_p = root / "registry" / "laws.registry.json"
    if reg_p.is_file():
        try:
            rd = json.loads(reg_p.read_text(encoding="utf-8"))
            if isinstance(rd, dict) and str(rd.get("version") or "").strip():
                exp_ver = str(rd["version"]).strip()
        except (OSError, json.JSONDecodeError):
            exp_ver = "2.4"
    if not vm or vm.group(1) != exp_ver:
        errors.append(f"AXIS2_BOOK_VERSION_DRIFT: 05-WORKFORCE-AND-ROLES.md expected v{exp_ver}, got {vm.group(1) if vm else 'missing'}")
    if len(roles) == len(ROLE_ORDER):
        try:
            sres = sync_workforce_doc(book, roles, policy, check_only=True)
            if not sres["passed"]:
                errors.extend(f"AXIS2_MANAGED_BLOCK_DRIFT: {b}" for b in (sres.get("drifted_blocks") or [sres.get("error", "sync_failed")]))
        except (ValueError, FileNotFoundError) as exc:
            errors.append(f"AXIS2_BROKEN_SYNC_MARKER: {exc}")
            return
    try:
        outside = strip_managed_blocks(txt)
    except (ValueError, FileNotFoundError) as exc:
        errors.append(f"AXIS2_BROKEN_SYNC_MARKER: {exc}")
        return
    if re.search(r"<!--\s*1GOV:SYNC:", re.sub(r"`[^`]*`", "", outside)):
        errors.append("AXIS2_BROKEN_SYNC_MARKER_OUTSIDE_BLOCK: stray 1GOV:SYNC marker in Book 05")
    if hits := find_forbidden_model_names(outside):
        errors.append(f"AXIS2_HARDCODED_MODEL_IN_BOOK: {', '.join(hits)}")


def _axis3_ssot_and_shared_roles(root: Path, repo_root: Optional[Path], errors: List[str]) -> None:
    rd_p = root / "engine" / "onegov" / "roles_data.py"
    if not rd_p.is_file():
        rd_p = Path(__file__).with_name("roles_data.py")
    tree = ast.parse(rd_p.read_text(encoding="utf-8"))
    for node in tree.body:
        names = ([t.id for t in node.targets if isinstance(t, ast.Name)] if isinstance(node, ast.Assign)
                 else ([node.target.id] if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) else []))
        if "DEFAULT_ROLES" in names:
            errors.append("AXIS3_SSOT_VIOLATION: DEFAULT_ROLES fallback still exists in roles_data.py")
    if repo_root is None:
        return
    src_hashes = {f"{rid}.yaml": file_sha256(root / "roles" / f"{rid}.yaml") for rid in ROLE_ORDER if (root / "roles" / f"{rid}.yaml").is_file()}
    for rel in _CLI_SHARED_ROLES_DIRS:
        sd = Path(repo_root) / rel
        if not sd.exists():
            continue
        if sd.is_symlink() or not sd.is_dir():
            errors.append(f"AXIS3_SHARED_ROLES_TAMPER: '{rel}' is symlink or non-directory")
            continue
        cur = {f.name: f for f in sd.iterdir() if not f.name.startswith(".") and f.name != "__pycache__"}
        if set(cur) != set(src_hashes):
            errors.append(f"AXIS3_SHARED_ROLES_DRIFT: '{rel}' file set mismatch")
            continue
        for fn, sha in src_hashes.items():
            if cur[fn].is_symlink() or not cur[fn].is_file() or file_sha256(cur[fn]) != sha:
                errors.append(f"AXIS3_SHARED_ROLES_HASH_MISMATCH: '{rel}/{fn}'")


def _axis4_cross_asset_and_glossary(root: Path, roles: Dict[str, Dict[str, Any]], errors: List[str]) -> None:
    if len(roles) != len(ROLE_ORDER):
        return
    prompts = {p.name[:-len(".core.md")] for p in (root / "prompts").glob("*.core.md")}
    if prompts != set(ROLE_ORDER):
        errors.append(f"AXIS4_PROMPT_ROLE_MISMATCH: prompts={sorted(prompts)}")
    disk_skills = {p.parent.name for p in (root / "skills").glob("1gov*/SKILL.md")}
    role_skills = {sk for r in roles.values() for sk in (r.get("allowed_skills") or [])}
    if role_skills != disk_skills:
        errors.append(f"AXIS4_SKILL_COVERAGE_DRIFT: disk={sorted(disk_skills - role_skills)} role={sorted(role_skills - disk_skills)}")
    hschema = json.loads((root / "schemas" / "handoff.schema.json").read_text(encoding="utf-8"))
    exp_ho = set(((hschema.get("properties") or {}).get("handoff_type") or {}).get("enum") or [])
    role_ho = {h for r in roles.values() for h in (r.get("handoff_outputs") or [])}
    if role_ho != exp_ho:
        errors.append(f"AXIS4_HANDOFF_COVERAGE_DRIFT: schema={sorted(exp_ho - role_ho)} role={sorted(role_ho - exp_ho)}")
    sec_rank = {"read_only": 0, "workspace_write": 1, "external_side_effect": 2}
    for wp in sorted((root / "workflows").glob("*.yaml")):
        wf = load_yaml_file(wp)
        for st in (wf.get("steps") or []) if isinstance(wf, dict) else ():
            rid = st.get("role_id")
            if not rid:
                continue
            if rid not in roles:
                errors.append(f"AXIS4_UNKNOWN_WORKFLOW_ROLE ({wp.name}): '{rid}'")
                continue
            ho_t = st.get("handoff_type")
            if isinstance(ho_t, str) and ho_t and ho_t not in (roles[rid].get("handoff_outputs") or []):
                errors.append(f"AXIS4_WORKFLOW_HANDOFF_DRIFT ({wp.name}:{st.get('step_id')}): '{rid}' lacks '{ho_t}'")
            r_rk = sec_rank.get(str(roles[rid].get("max_side_effect_class") or "read_only"), 0)
            for es in (st.get("ecosystem_slots") or []):
                if isinstance(es, dict) and (sc := es.get("max_side_effect_class")) and sec_rank.get(str(sc), 99) > r_rk:
                    errors.append(f"AXIS4_WORKFLOW_SLOT_ESCALATION ({wp.name}:{st.get('step_id')}): '{es.get('slot_name')}' exceeds '{rid}'")
    rschema = json.loads((root / "schemas" / "role.schema.json").read_text(encoding="utf-8"))
    defs = rschema.get("$defs") or {}
    for gcat, dkey in _GLOSSARY_TO_DEF.items():
        enum_vals = set((defs.get(dkey) or {}).get("enum") or [])
        gmap = BIJECTIVE_VI_GLOSSARY.get(gcat) or {}
        if set(gmap) != enum_vals:
            errors.append(f"AXIS4_GLOSSARY_COVERAGE ({gcat}): missing={sorted(enum_vals - set(gmap))} extra={sorted(set(gmap) - enum_vals)}")
        if len(set(gmap.values())) != len(gmap):
            errors.append(f"AXIS4_GLOSSARY_NOT_BIJECTIVE ({gcat}): duplicate Vietnamese labels")


def _axis5_dry_render_48(root: Path, roles: Dict[str, Dict[str, Any]], policy: Dict[str, Any], errors: List[str]) -> int:
    cap = int((policy.get("size_caps") or {}).get("bound_agent_prompt_max_lines", 120))
    rendered = 0
    for rid in ROLE_ORDER:
        if rid not in roles or not (root / "prompts" / f"{rid}.core.md").is_file():
            continue
        pcore = (root / "prompts" / f"{rid}.core.md").read_text(encoding="utf-8")
        for cli in SUPPORTED_CLIS:
            try:
                _, nlines = render_bound_agent(rid, roles[rid], pcore, cli, max_lines=cap)
                if nlines > cap:
                    errors.append(f"AXIS5_AGENT_OVER_CAP ({rid}/{cli}): {nlines}L > {cap}L")
                if roles[rid].get("shell_policy") == "gov_cli_only" and cli not in HOOK_FILTERED_CLIS:
                    if any("Bash" in t for t in map_cli_tools(roles[rid], cli)):
                        errors.append(f"AXIS5_FAIL_CLOSED_BASH_BREACH ({rid}/{cli})")
                rendered += 1
            except ValueError as exc:
                errors.append(f"AXIS5_RENDER_ERROR ({rid}/{cli}): {exc}")
    return rendered


def _plugin_default_policy(root: Path, fallback: Dict[str, Any]) -> Dict[str, Any]:
    pf = Path(root) / "config" / "policy.default.yaml"
    if pf.is_file() and not pf.is_symlink():
        ld = load_yaml_file(pf)
        if isinstance(ld, dict):
            return ld
    return fallback


def run_roles_v0_six_axes(
    plugin_root: Path, policy: Dict[str, Any], *, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None,
    project_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    root = Path(plugin_root).resolve()
    ax_errs: Dict[str, List[str]] = {f"axis{i}": [] for i in range(1, 7)}
    warnings: List[str] = []
    roles = _axis1_roles_and_budgets(root, policy, ax_errs["axis1"])
    _axis2_book_and_blocks(root, roles, policy, ax_errs["axis2"])
    _axis3_ssot_and_shared_roles(root, repo_root, ax_errs["axis3"])
    _axis4_cross_asset_and_glossary(root, roles, ax_errs["axis4"])
    n_rendered = _axis5_dry_render_48(root, roles, policy, ax_errs["axis5"])
    if repo_root is not None and state_dir is not None:
        pr = inspect_project_roles(repo_root, state_dir, root, policy=project_policy)
        if not pr["passed"]:
            ax_errs["axis6"].extend(f"AXIS6_PROJECT_ROLE: {e}" for e in pr["errors"])
        warnings.extend(pr.get("warnings") or [])
        for fn in ("AGENTS.md", "CLAUDE.md", "GEMINI.md"):
            fp = Path(repo_root) / fn
            if fp.is_file() and "1GOV:PROJECT-ROLES" in fp.read_text(encoding="utf-8", errors="replace"):
                ax_errs["axis6"].append(f"AXIS6_CLI_ROOT_CONTAMINATED: {fn} contains 1GOV:PROJECT-ROLES marker")
    all_errs = [e for k in sorted(ax_errs) for e in ax_errs[k]]
    return {
        "passed": not all_errs, "axes": {k: {"passed": not v, "errors": v} for k, v in ax_errs.items()},
        "errors": all_errs, "warnings": warnings,
        "counts": {"role_files": len(roles), "bound_agents_checked": n_rendered, "managed_blocks": 10},
    }


def handle_roles_cli(args: Any, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    plug_pol = _plugin_default_policy(PLUGIN_ROOT, policy)
    if args.action == "sync-doc":
        if not args.check and is_agent_session():
            return 1, {"command": "roles", "action": "sync-doc", "passed": False, "error": "OWNER_ONLY_ACTION: '1gov roles sync-doc' without --check is Owner-only"}
        roles = {rid: load_role_profile(rid, PLUGIN_ROOT) for rid in ROLE_ORDER}
        res = sync_workforce_doc(PLUGIN_ROOT / "docs" / "05-WORKFORCE-AND-ROLES.md", roles, plug_pol, check_only=bool(args.check))
        return (0 if res["passed"] else 1), {"command": "roles", "action": "sync-doc", **res}
    if args.action == "trust":
        res = trust_project_roles(repo, state_dir, policy, PLUGIN_ROOT)
        return (0 if res["passed"] else 1), {"command": "roles", "action": "trust", **res}
    if getattr(args, "role_file", None):
        raw_rf = Path(args.role_file)
        if raw_rf.is_symlink() or not raw_rf.is_file():
            return 1, {"command": "roles", "action": "check", "passed": False, "error": f"INVALID_ROLE_FILE: '{raw_rf}' missing or symlinked"}
        rf = raw_rf.resolve()
        doc = load_yaml_file(rf)
        errs = list(validate_against_schema(doc, "role.schema.json", PLUGIN_ROOT))
        if hits := find_forbidden_model_names(rf.read_text(encoding="utf-8", errors="replace")):
            errs.append(f"HARDCODED_MODEL_NAME: {', '.join(hits)}")
        if isinstance(doc, dict) and "extends" in doc:
            errs.extend(validate_specialist_profile(doc, raw_rf.stem, PLUGIN_ROOT, policy=policy, repo_root=repo))
        dedup = list(dict.fromkeys(errs))
        return (0 if not dedup else 1), {"command": "roles", "action": "check", "passed": not dedup, "role_file": str(rf), "errors": dedup}
    v0 = run_roles_v0_six_axes(PLUGIN_ROOT, plug_pol, repo_root=repo, state_dir=state_dir, project_policy=policy)
    pr = inspect_project_roles(repo, state_dir, PLUGIN_ROOT, policy=policy)
    roles = {rid: load_role_profile(rid, PLUGIN_ROOT) for rid in ROLE_ORDER}
    skills_cov = sorted({s for r in roles.values() for s in (r.get("allowed_skills") or [])})
    ho_cov = sorted({h for r in roles.values() for h in (r.get("handoff_outputs") or [])})
    return (0 if v0["passed"] else 1), {
        "command": "roles", "action": "check", **v0, "project_roles": pr,
        "core_roles": len(roles), "skills_covered": len(skills_cov), "handoffs_covered": len(ho_cov),
    }


def _handle_budget_reconcile(args: Any, repo: Path, state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    if is_agent_session() and normalize_role_id(effective_session_role()) != "orchestrator":
        return 1, {"command": "budget", "action": "reconcile", "passed": False, "error": "FORBIDDEN_ROLE_1GOV_SUBCMD: only orchestrator or Owner may run '1gov budget reconcile'"}
    raw_active, raw_stale = getattr(args, "active_task_ids", None), getattr(args, "stale_hours", None)
    has_active = (isinstance(raw_active, str) and bool(raw_active.strip())) or (isinstance(raw_active, (list, tuple, set)) and len(raw_active) > 0)
    stale_argv = any(a == "--stale-hours" or a.startswith("--stale-hours=") for a in sys.argv[1:])
    has_stale_ov = bool(getattr(args, "stale_hours_explicit", False)) or stale_argv or (raw_stale is not None and (not is_num(raw_stale) or abs(float(raw_stale) - 24.0) > 1e-9))
    if is_agent_session() and (has_active or has_stale_ov):
        return 1, {"command": "budget", "action": "reconcile", "passed": False, "error": "FORBIDDEN_OWNER_ONLY_FLAG: --active-task-ids and --stale-hours overrides require Owner session"}
    eff_active: Optional[List[str]] = None
    if has_active:
        eff_active = [x.strip() for x in raw_active.split(",") if x.strip()] if isinstance(raw_active, str) else [str(x).strip() for x in raw_active if str(x).strip()]
    eff_stale = 24.0 if raw_stale is None else raw_stale
    try:
        res = reconcile_orphan_reservations(state_dir, repo, active_task_ids=eff_active, stale_hours=eff_stale)
    except ValueError as exc:
        return 1, {"command": "budget", "action": "reconcile", "passed": False, "error": str(exc)}
    return 0, {"command": "budget", "action": "reconcile", **res}


def handle_budget_cli(args: Any, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    if args.action == "pause":
        if is_agent_session():
            return 1, {"command": "budget", "action": "pause", "passed": False, "error": "FORBIDDEN_OWNER_ONLY_COMMAND: '1gov budget pause' is Owner-only"}
        try:
            res = open_pause_interval(state_dir, args.task_id, (getattr(args, "reason", None) or "").strip() or "owner_manual_pause", ref_id=(getattr(args, "ref_id", None) or "").strip())
        except ValueError as exc:
            return 1, {"command": "budget", "action": "pause", "passed": False, "error": str(exc)}
        return 0, {"command": "budget", "action": "pause", **res}
    if args.action == "resume":
        if is_agent_session():
            return 1, {"command": "budget", "action": "resume", "passed": False, "error": "FORBIDDEN_OWNER_ONLY_COMMAND: '1gov budget resume' is Owner-only"}
        try:
            res = close_pause_interval(state_dir, args.task_id, reason=(getattr(args, "reason", None) or "").strip() or None, ref_id=(getattr(args, "ref_id", None) or "").strip() or None)
        except ValueError as exc:
            return 1, {"command": "budget", "action": "resume", "passed": False, "error": str(exc)}
        return 0, {"command": "budget", "action": "resume", **res}
    if args.action == "reconcile":
        return _handle_budget_reconcile(args, repo, state_dir)
    role_arg = (getattr(args, "role", None) or "").strip() or None
    tier_arg = (getattr(args, "tier", None) or "").strip() or None
    mode_arg = (getattr(args, "mode", None) or "").strip() or None
    base_id, w_ov = None, None
    if role_arg:
        rprof = resolve_effective_role(repo, state_dir, role_arg, PLUGIN_ROOT, policy=policy)
        base_id = str(rprof.get("base_role_id") or role_arg)
        w_ov = float((rprof.get("budgets") or {}).get("weight", 1.0)) if rprof.get("is_specialist") else None
    if args.action == "record":
        rec = record_budget_usage(state_dir, args.task_id, tokens_delta=args.tokens, cost_usd_delta=args.cost_usd, tool_steps_delta=args.tool_steps, elapsed_minutes=args.elapsed_minutes, role_id=role_arg, tier=tier_arg, repo_root=repo)
        chk = check_budget_limits(state_dir, args.task_id, policy, role=role_arg, base_role_id=base_id, tier=tier_arg, mode=mode_arg, weight_override=w_ov, plugin_root=PLUGIN_ROOT)
        return (0 if chk["passed"] else 1), {"command": "budget", "action": "record", "recorded": rec, **chk}
    if args.action == "extend":
        comp = [x.strip() for x in (getattr(args, "completed_checkers", "") or "").split(",") if x.strip()]
        extra_m = float(getattr(args, "extra_minutes", 0.0) or 0.0)
        res = request_budget_extension(
            state_dir, args.task_id, role_arg or "builder", tier_arg or "M", policy, base_role_id=base_id,
            weight_override=w_ov, repo_root=repo, progress_digest=(getattr(args, "progress_digest", "") or ""),
            completed_checkers=comp, session_kind=(getattr(args, "session_kind", "stage") or "stage"),
            mode=mode_arg, plugin_root=PLUGIN_ROOT, extra_minutes=extra_m,
        )
        return (0 if res.get("granted") else 1), {"command": "budget", "action": "extend", "passed": bool(res.get("granted")), **res}
    reconcile = reconcile_orphan_reservations(state_dir, repo)
    chk = check_budget_limits(state_dir, args.task_id, policy, role=role_arg, base_role_id=base_id, tier=tier_arg, mode=mode_arg, weight_override=w_ov, plugin_root=PLUGIN_ROOT)
    return (0 if chk["passed"] else 1), {"command": "budget", "action": "check", "reconciliation": reconcile, **chk}
