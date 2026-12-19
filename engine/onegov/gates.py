from __future__ import annotations

import json, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import resolve_worktree_anchor
from onegov.yamlish import load_yaml_file

SIX_BOOKS: Tuple[str, ...] = (
    "docs/01-CONSTITUTION.md", "docs/02-LAWS.md", "docs/03-PLAYBOOK-OVERVIEW.md",
    "docs/04-RUNTIME-INFRASTRUCTURE.md", "docs/04-FORMAL-INVARIANTS.md", "docs/05-WORKFORCE-AND-ROLES.md",
)
_POLICY_VAL_CACHE: Dict[Tuple[Any, ...], Dict[str, Any]] = {}

_LAW_HEADING_RE = re.compile(r"^###\s+`?(LAW-\d{2})`?", re.MULTILINE)
_FIVE_BOOKS = SIX_BOOKS
_CLI_ROOT_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")
_CLI_STATE_LEAK_RES = (
    ("TASK_CHECKLIST", re.compile(r"^\s*[-*]\s+\[[ xX]\]\s+")),
    ("PHASE_STATUS_LOG", re.compile(r"\bPhase\s+M\d*\b|\bStage\s+\d+\s*[:—-]\s*(?:done|complete|in[- ]progress)", re.I)),
    ("TASK_ID_LOG", re.compile(r"\bTASK-[A-Za-z0-9._-]+\b")),
    ("LIVE_PROGRESS_MARKER", re.compile(r"<!--\s*1GOV:PROGRESS:(?:START|END)\s*-->")),
)
_REQ_ROLE_KEYS = {"role_id", "accountability", "objectives", "read_scope", "write_scope", "allowed_tools", "max_side_effect_class", "forbidden_actions", "model_tier", "budgets"}


def _deep_merge(base: Dict[str, Any], ov: Dict[str, Any]) -> Dict[str, Any]:
    return {**base, **{k: (_deep_merge(base[k], v) if (isinstance(v, dict) and isinstance(base.get(k), dict)) else v) for k, v in ov.items()}}


def validate_project_policy(repo_root: Path, plugin_root: Path = PLUGIN_ROOT, *, require_initialized: bool = False) -> Dict[str, Any]:
    p_root = Path(plugin_root).resolve()
    main_root, _ = resolve_worktree_anchor(Path(repo_root))
    def_p = p_root / "config" / "policy.default.yaml"
    gov_dir = main_root / ".1gov"
    proj_p = gov_dir / "policy.yaml"
    if gov_dir.is_symlink() or proj_p.is_symlink():
        return {
            "gate_id": "v0-project-policy-schema", "passed": False, "initialized": False,
            "policy": {}, "policy_path": str(proj_p), "policy_anchor_root": str(main_root),
            "errors": [f"POLICY_SYMLINK_FORBIDDEN: '{proj_p}' or '{gov_dir}' must not be a symlink"],
        }
    initialized = proj_p.is_file()
    if require_initialized and not initialized:
        return {"gate_id": "v0-project-policy-schema", "passed": False, "initialized": False, "policy": {}, "policy_path": str(proj_p), "policy_anchor_root": str(main_root), "errors": [f"REPO_NOT_INITIALIZED: missing '{proj_p}'; run '1gov init --repo .' as Owner"]}
    ckey: Optional[Tuple[Any, ...]] = None
    if def_p.is_file() and not def_p.is_symlink():
        try:
            dst = def_p.stat()
            pst = proj_p.stat() if initialized else None
            ckey = (str(def_p), dst.st_mtime_ns, dst.st_ctime_ns, dst.st_size, str(proj_p) if initialized else "", pst.st_mtime_ns if pst else 0, pst.st_ctime_ns if pst else 0, pst.st_size if pst else 0, initialized, str(main_root))
            if (hit := _POLICY_VAL_CACHE.get(ckey)) is not None:
                return json.loads(json.dumps(hit))
        except OSError:
            ckey = None
    try:
        base = load_yaml_file(def_p) if def_p.is_file() else {}
    except (OSError, ValueError) as exc:
        return {"gate_id": "v0-project-policy-schema", "passed": False, "initialized": initialized, "policy": {}, "errors": [f"DEFAULT_POLICY_INVALID: {exc}"]}
    if not isinstance(base, dict):
        return {"gate_id": "v0-project-policy-schema", "passed": False, "initialized": initialized, "policy": {}, "errors": ["DEFAULT_POLICY_NOT_MAPPING"]}
    merged, same_as_def = dict(base), False
    if initialized:
        try:
            same_as_def = def_p.is_file() and not def_p.is_symlink() and proj_p.read_bytes() == def_p.read_bytes()
        except OSError:
            same_as_def = False
        if not same_as_def:
            try:
                ov = load_yaml_file(proj_p)
            except (OSError, ValueError) as exc:
                return {"gate_id": "v0-project-policy-schema", "passed": False, "initialized": initialized, "policy": {}, "policy_path": str(proj_p), "errors": [f"PROJECT_POLICY_PARSE_ERROR: {exc}"]}
            if not isinstance(ov, dict):
                return {"gate_id": "v0-project-policy-schema", "passed": False, "initialized": initialized, "policy": {}, "policy_path": str(proj_p), "errors": [f"PROJECT_POLICY_NOT_MAPPING: got {type(ov).__name__}"]}
            merged = _deep_merge(base, ov)
    if (same_as_def or not initialized) and p_root == PLUGIN_ROOT.resolve() and def_p.is_file():
        errs: List[str] = []
    else:
        from onegov.schema_check import validate_against_schema
        errs = [f"POLICY_SCHEMA_ERROR: {e}" for e in validate_against_schema(merged, "policy.schema.json", p_root)]
    res = {"gate_id": "v0-project-policy-schema", "passed": not errs, "initialized": initialized, "policy": merged, "policy_path": str(proj_p if initialized else def_p), "policy_anchor_root": str(main_root), "errors": errs}
    if ckey is not None and not errs:
        if len(_POLICY_VAL_CACHE) >= 16:
            _POLICY_VAL_CACHE.clear()
        _POLICY_VAL_CACHE[ckey] = json.loads(json.dumps(res))
    return res


def load_project_policy(repo_root: Path, *, require_initialized: bool = False) -> Dict[str, Any]:
    res = validate_project_policy(repo_root, require_initialized=require_initialized)
    if not res["passed"]:
        raise ValueError("; ".join(res["errors"][:5]))
    return res["policy"]


def _leaf_keys(data: Dict[str, Any], prefix: str = "") -> Set[str]:
    out: Set[str] = set()
    for k, v in data.items():
        full = f"{prefix}.{k}" if prefix else str(k)
        out.update(_leaf_keys(v, full)) if (isinstance(v, dict) and v) else out.add(full)
    return out


def _check_clause_parity(laws_text: str, reg: Dict[str, Any], errors: List[str]) -> Tuple[Set[str], int]:
    cur, in_r, cnts, inline, v_lvls = None, False, {}, {}, set()
    for ln in laws_text.splitlines():
        hm = _LAW_HEADING_RE.match(ln)
        if hm:
            lid = hm.group(1)
            if lid in cnts:
                errors.append(f"DUPLICATE_LAW_HEADING_MD: {lid}")
            cur, in_r = lid, False
            cnts.setdefault(lid, 0)
            inline.setdefault(lid, False)
            continue
        if not cur:
            continue
        rm = re.match(r"^- \*\*Quy tắc:\*\*(.*)$", ln)
        if rm:
            in_r = True
            inline[cur] = inline[cur] or bool(rm.group(1).strip())
            continue
        if in_r and re.match(r"^- \*\*", ln):
            in_r = False
        elif in_r:
            if re.match(r"^  (\d+)\.\s", ln):
                cnts[cur] += 1
            elif cur == "LAW-12" and (vm := re.search(r"\*\*`(V[0-4])`", ln)):
                v_lvls.add(vm.group(1))
    for lid in list(cnts):
        if cnts[lid] == 0 and inline.get(lid):
            cnts[lid] = 1
        elif lid == "LAW-12":
            rigor_clauses = int("V0" in v_lvls) + int("V1" in v_lvls) + int("V2" in v_lvls) + int("V3" in v_lvls and "V4" in v_lvls)
            if rigor_clauses > 0 and cnts[lid] >= 1:
                cnts[lid] = (cnts[lid] - 1) + rigor_clauses
    md_laws, rlist = set(cnts), [str(law.get("id", "")) for law in reg.get("laws", [])]
    if len(rlist) != len(set(rlist)):
        errors.append("DUPLICATE_LAW_ID_IN_REGISTRY")
    reg_laws = set(rlist)
    if md_laws != reg_laws:
        errors.append(f"LAWS_MD_REGISTRY_DRIFT: md_only={sorted(md_laws - reg_laws)} reg_only={sorted(reg_laws - md_laws)}")
    seen_c, total_c = set(), 0
    for law in reg.get("laws", []):
        lid, cls = str(law.get("id", "")), law.get("clauses", []) or []
        total_c += len(cls)
        if lid in cnts and cnts[lid] != len(cls):
            errors.append(f"CLAUSE_COUNT_DRIFT: {lid} has {cnts[lid]} in 02-LAWS.md vs {len(cls)} in laws.registry.json")
        for cl in cls:
            cid = str(cl.get("clause_id", ""))
            if cid in seen_c:
                errors.append(f"DUPLICATE_CLAUSE_ID_IN_REGISTRY: {cid}")
            seen_c.add(cid)
            if not cid.startswith(f"{lid}."):
                errors.append(f"CLAUSE_PARENT_MISMATCH: {cid} under {lid}")
    return reg_laws, total_c


def _check_workflows_and_assets(root: Path, reg_gates: Set[str], errors: List[str]) -> Tuple[int, int, Dict[str, Dict[str, Any]], Set[str]]:
    from onegov.gates_sync_checks import check_script_executable
    from onegov.schema_check import validate_against_schema
    wfs, assets, wf_cmds, wf_by_id, wf_gates = sorted((root / "workflows").glob("*.yaml")), set(), set(), {}, set()
    file_ok: Dict[str, bool] = {}
    exec_ok: Dict[str, bool] = {}
    has_file = lambda rel_p: file_ok.setdefault(rel_p, (root / rel_p).is_file())
    is_exec = lambda rel_p: exec_ok.setdefault(rel_p, check_script_executable(root, rel_p))
    if len(wfs) != 8:
        errors.append(f"WORKFLOW_COUNT_MISMATCH: expected 8 workflows, found {len(wfs)}")
    for wp in wfs:
        try:
            wf = load_yaml_file(wp)
        except (OSError, ValueError) as exc:
            errors.append(f"INVALID_WORKFLOW_YAML: {wp.name}: {exc}")
            continue
        if not isinstance(wf, dict):
            errors.append(f"INVALID_WORKFLOW_YAML: {wp.name}")
            continue
        if wfid := str(wf.get("workflow_id") or "").strip():
            wf_by_id[wfid] = wf
        errors.extend(f"WORKFLOW_SCHEMA_ERROR ({wp.name}): {se}" for se in validate_against_schema(wf, "workflow.schema.json", root)[:5])
        for a in (wf.get("bundled_body") or {}).get("bundled_assets", []) or []:
            ap = str(a.get("asset_path", ""))
            if not ap:
                continue
            assets.add(ap)
            if not has_file(ap):
                errors.append(f"MISSING_BUNDLED_ASSET: {ap} (from {wp.name})")
            elif a.get("asset_kind") == "script" and not is_exec(ap):
                errors.append(f"NON_EXECUTABLE_SCRIPT: {ap} lacks +x permission")
        for st in wf.get("steps", []) or []:
            cmd = str(st.get("layer5_command") or "").strip()
            if cmd.startswith("1gov "):
                wf_cmds.add(cmd)
            for g in (st.get("gates") or []):
                wf_gates.add(str(g))
                if g not in reg_gates:
                    errors.append(f"UNKNOWN_WORKFLOW_GATE: '{g}' in {wp.name}")
            if st.get("prompt_core_ref") and not has_file(str(st["prompt_core_ref"])):
                errors.append(f"MISSING_PROMPT_REF: {st['prompt_core_ref']} in {wp.name}")
            errors.extend(f"MISSING_ON_ERROR_PROMPT: {r} in {wp.name}" for r in (st.get("on_error_prompt_refs") or []) if not has_file(str(r)))
            errors.extend(f"MISSING_MANDATORY_ASSET: {m['asset_ref']} in {wp.name}" for m in (st.get("mandatory_internal_skills") or []) if m.get("asset_ref") and not has_file(str(m["asset_ref"])))
    if len(assets) != 21:
        errors.append(f"BUNDLED_ASSET_COUNT_MISMATCH: expected 21 assets, found {len(assets)}")
    pb_path = root / "docs" / "03-PLAYBOOK-OVERVIEW.md"
    if pb_path.is_file() and wf_cmds:
        pb_txt = pb_path.read_text(encoding="utf-8", errors="replace")
        pb_cmds = {c.strip() for c in re.findall(r"`(1gov [^`]+)`", pb_txt) if "--" in c or len(c.split()) >= 3}
        if pb_cmds != wf_cmds:
            errors.append(f"PLAYBOOK_WORKFLOW_CMD_DRIFT: wf_only={sorted(wf_cmds - pb_cmds)} pb_only={sorted(pb_cmds - wf_cmds)}")
    return len(wfs), len(assets), wf_by_id, wf_gates


def _check_docs_caps_and_roles(root: Path, policy: Dict[str, Any], errors: List[str]) -> Tuple[int, int, int, Dict[str, Dict[str, Any]]]:
    from onegov.gates_sync_checks import check_unified_forbidden_models
    from onegov.roles_data import ROLE_ORDER
    caps = policy.get("size_caps", {})
    scap, pcap = int(caps.get("skill_md_max_lines", 80)), int(caps.get("bound_agent_prompt_max_lines", 120))
    smds, cps = sorted((root / "skills").glob("1gov*/SKILL.md")), sorted((root / "prompts").glob("*.core.md"))
    if len(smds) != 9:
        errors.append(f"SKILL_COUNT_MISMATCH: expected 9 core skills, found {len(smds)}")
    if len(cps) != 8:
        errors.append(f"CORE_PROMPT_COUNT_MISMATCH: expected 8 core prompts, found {len(cps)}")
    for fp, cap, tag in [(p, scap, "SKILL_MD") for p in smds] + [(p, pcap, "CORE_PROMPT") for p in cps]:
        nl = len(fp.read_text(encoding="utf-8", errors="replace").splitlines())
        if nl > cap:
            errors.append(f"{tag}_OVER_CAP: {fp.relative_to(root)} has {nl}L > {cap}L")
    roles: Dict[str, Dict[str, Any]] = {}
    for rid in ROLE_ORDER:
        rf = root / "roles" / f"{rid}.yaml"
        if rf.is_file() and not rf.is_symlink():
            try:
                if isinstance(rd := load_yaml_file(rf), dict):
                    roles[rid] = rd
            except (OSError, ValueError):
                continue
    check_unified_forbidden_models(root, errors)
    return len(smds), len(cps), len(roles), roles


def run_v0_sync_governance(
    plugin_root: Path, *, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    from onegov.gates_sync_checks import check_native_slots_sync, check_registry_cross_refs, check_six_books_and_doc_truth, check_workflow_cli_commands, check_workflows_and_roles_versions
    from onegov.roles_sync import run_roles_v0_six_axes
    from onegov.schema_check import audit_schema_if_required, validate_against_schema
    root, errs = Path(plugin_root).resolve(), []
    lmd, rfile, pfile = root / "docs" / "02-LAWS.md", root / "registry" / "laws.registry.json", root / "config" / "policy.default.yaml"
    errs.extend(f"MISSING_CORE_FILE: {p}" for p in (lmd, rfile, pfile) if not p.is_file())
    if errs:
        return {"gate_id": "v0-sync-governance", "passed": False, "errors": errs}
    errs.extend(audit_schema_if_required(root))
    reg, pol = json.loads(rfile.read_text(encoding="utf-8")), load_yaml_file(pfile)
    ver = str(reg.get("version") or "2.4").strip()
    errs.extend(f"LAWS_REGISTRY_SCHEMA_ERROR: {e}" for e in validate_against_schema(reg, "laws.schema.json", root)[:5])
    errs.extend(f"DEFAULT_POLICY_SCHEMA_ERROR: {e}" for e in validate_against_schema(pol, "policy.schema.json", root)[:5])
    rlaws, n_cls = _check_clause_parity(lmd.read_text(encoding="utf-8"), reg, errs)
    rpkeys = {k for lw in reg.get("laws", []) for cl in lw.get("clauses", []) for k in cl.get("policy_keys", [])}
    rgates = {g["gate_id"] for lw in reg.get("laws", []) for cl in lw.get("clauses", []) for g in cl.get("gates", [])}
    pleaves = _leaf_keys(pol) - {"schema_version"}
    if pleaves != rpkeys:
        errs.append(f"POLICY_KEYS_DRIFT: policy_only={sorted(pleaves - rpkeys)} reg_only={sorted(rpkeys - pleaves)}")
    n_wf, n_as, wf_by_id, wf_gates = _check_workflows_and_assets(root, rgates, errs)
    n_sk, n_pr, n_rl, roles = _check_docs_caps_and_roles(root, pol, errs)
    check_workflows_and_roles_versions(root, ver, wf_by_id, roles, errs)
    n_cmds = check_workflow_cli_commands(wf_by_id, errs)
    n_ghosts = check_registry_cross_refs(reg, wf_by_id, wf_gates, errs)
    n_slots = check_native_slots_sync(root, ver, wf_by_id, roles, errs)
    doc_cnts = check_six_books_and_doc_truth(root, ver, len(pleaves), len(rgates), errs)
    r6 = run_roles_v0_six_axes(root, pol, repo_root=repo_root, state_dir=state_dir, project_policy=None)
    errs.extend(r6["errors"])
    return {
        "gate_id": "v0-sync-governance", "passed": not errs,
        "counts": {
            "laws": len(rlaws), "clauses": n_cls, "policy_leaf_keys": len(pleaves), "registry_gates": len(rgates),
            "ghost_gates": n_ghosts, "workflows": n_wf, "workflow_cli_commands": n_cmds, "bundled_assets": n_as,
            "core_skills": n_sk, "core_prompts": n_pr, "role_files": n_rl, "native_slots": n_slots,
            "books": doc_cnts["books"], "v3_models": doc_cnts["v3_models"], "v4_proofs": doc_cnts["v4_proofs"],
            "engine_modules": doc_cnts["engine_modules"], "cli_groups": doc_cnts["cli_groups"],
        },
        "roles_v0_axes": r6["axes"], "warnings": r6["warnings"], "errors": errs,
    }


def check_cli_root_hygiene(repo_root: Path, policy: Dict[str, Any]) -> Dict[str, Any]:
    max_l, checked, viols = int(policy.get("size_caps", {}).get("cli_root_instruction_max_lines", 80)), [], []
    for fn in _CLI_ROOT_FILES:
        fp = Path(repo_root) / fn
        if not fp.is_file():
            continue
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        checked.append({"file": fn, "lines": len(lines), "max_lines": max_l})
        if len(lines) > max_l:
            viols.append(f"CLI_ROOT_OVER_CAP: {fn} has {len(lines)} lines (max {max_l})")
        for idx, ln in enumerate(lines, 1):
            for code, pat in _CLI_STATE_LEAK_RES:
                if pat.search(ln):
                    viols.append(f"CLI_ROOT_STATE_LEAK({code}): {fn}:{idx}")
                    break
    return {"gate_id": "v0-cli-root-hygiene", "passed": not viols, "max_lines": max_l, "checked_files": checked, "violations": viols}


_GV1_EXPORTS = frozenset({"check_destructive_command", "classify_risk_tier", "run_bundled_script", "run_formal_gate", "run_inproc_honesty_gate", "run_v1_arch_and_comment_lint", "run_v2_tests", "scan_secrets_in_blobs", "scan_secrets_in_files"})
_HO_EXPORTS = frozenset({"DefectClass", "PreventionTier", "check_defect_taxonomy", "check_four_tier_prevention", "check_handoff_envelope", "check_mandatory_skill_usage"})

def __getattr__(name: str) -> Any:
    if name == "_FORBIDDEN_MODEL_RE":
        from onegov.roles_render import FORBIDDEN_MODEL_RE
        return FORBIDDEN_MODEL_RE
    if name in _GV1_EXPORTS:
        import onegov.gates_v1 as _gv1
        return getattr(_gv1, name)
    if name in _HO_EXPORTS:
        import onegov.handoff as _ho
        return getattr(_ho, name)
    raise AttributeError(f"module 'onegov.gates' has no attribute {name!r}")

__all__ = ["DefectClass", "PreventionTier", "load_project_policy", "validate_project_policy", "run_v0_sync_governance", "check_defect_taxonomy", "check_mandatory_skill_usage", "check_cli_root_hygiene", "check_four_tier_prevention", "check_handoff_envelope", "check_destructive_command", "scan_secrets_in_files", "scan_secrets_in_blobs", "classify_risk_tier", "run_bundled_script", "run_inproc_honesty_gate", "run_v1_arch_and_comment_lint", "run_v2_tests", "run_formal_gate"]
