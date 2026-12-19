from __future__ import annotations

import argparse
import ast
import os
import re
import shlex
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from onegov import VERSION
from onegov.cli_parser import build_parser
from onegov.common import run_git
from onegov.lint_rules import ENGINE_LAYER_MAP
from onegov.platform_compat import is_windows
from onegov.roles_data import ROLE_ORDER
from onegov.roles_render import find_forbidden_model_names
from onegov.schema_check import validate_against_schema
from onegov.yamlish import load_yaml_file

SIX_BOOKS: Tuple[str, ...] = (
    "docs/01-CONSTITUTION.md",
    "docs/02-LAWS.md",
    "docs/03-PLAYBOOK-OVERVIEW.md",
    "docs/04-RUNTIME-INFRASTRUCTURE.md",
    "docs/04-FORMAL-INVARIANTS.md",
    "docs/05-WORKFORCE-AND-ROLES.md",
)
_DOC_VERSION_RE = re.compile(r"Phiên bản:\*\*\s*`?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`?")
_INV_IDS: Tuple[str, ...] = tuple(f"I{i}" for i in range(1, 19))
_RELEASE_DOCS: Tuple[str, ...] = ("docs/04-RUNTIME-INFRASTRUCTURE.md", "README.md", "README.vi.md", "CONTRIBUTING.md")
_GIT_EXEC_CACHE: Dict[Tuple[str, int, int], Dict[str, str]] = {}


def _git_index_exec_map(root: Path) -> Optional[Dict[str, str]]:
    gpath = root / ".git"
    if not gpath.exists():
        return None
    idx_p = (gpath / "index") if gpath.is_dir() else None
    ckey: Optional[Tuple[str, int, int]] = None
    if idx_p is not None and idx_p.is_file() and not idx_p.is_symlink():
        try:
            st = idx_p.stat()
            ckey = (os.path.realpath(str(root)), st.st_mtime_ns, st.st_size)
        except OSError:
            ckey = None
    if ckey is not None and (cached := _GIT_EXEC_CACHE.get(ckey)) is not None:
        return cached
    proc = run_git(root, ["ls-files", "-s", "-z"])
    if proc.returncode != 0:
        return None
    modes: Dict[str, str] = {}
    for ent in (proc.stdout or "").split("\x00"):
        if "\t" in ent:
            meta, rel_p = ent.split("\t", 1)
            if parts := meta.split():
                modes[rel_p.replace("\\", "/")] = parts[0]
    if ckey is not None:
        if len(_GIT_EXEC_CACHE) >= 32:
            _GIT_EXEC_CACHE.clear()
        _GIT_EXEC_CACHE[ckey] = modes
    return modes


def check_script_executable(root: Path, rel: str) -> bool:
    fp = root / rel
    if not fp.is_file():
        return False
    if not is_windows():
        return os.access(fp, os.X_OK)
    if (modes := _git_index_exec_map(root)) is not None and (m := modes.get(rel.replace("\\", "/"))) is not None:
        return m == "100755"
    try:
        return fp.read_bytes()[:2] == b"#!"
    except OSError:
        return False


def count_formal_specs(root: Path) -> Tuple[int, int]:
    v3_n, v4_n = 0, 0
    fdir = root / "formal"
    if not fdir.is_dir():
        return 0, 0
    for fp in sorted(fdir.glob("v[34]_*.py")):
        try:
            src = fp.read_text(encoding="utf-8")
            m = re.search(r"(?m)^(?:V3_MODELS|V4_PROOFS)\b", src)
            tree = ast.parse(src[m.start():]) if m else ast.parse(src)
        except (OSError, SyntaxError):
            try:
                tree = ast.parse(src)
            except (OSError, SyntaxError, NameError):
                continue
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and isinstance(node.value, ast.List):
                name, count = node.target.id, len(node.value.elts)
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.List):
                name, count = node.targets[0].id, len(node.value.elts)
            else:
                continue
            if name == "V3_MODELS":
                v3_n += count
            elif name == "V4_PROOFS":
                v4_n += count
    return v3_n, v4_n


def check_workflows_and_roles_versions(
    root: Path, ver: str, wf_by_id: Dict[str, Dict[str, Any]], roles: Dict[str, Dict[str, Any]], errors: List[str],
) -> None:
    for wfid, wf in sorted(wf_by_id.items()):
        if str(wf.get("schema_version") or "").strip() != ver:
            errors.append(f"WORKFLOW_VERSION_DRIFT ({wfid}): expected schema_version '{ver}', got '{wf.get('schema_version')}'")
    for rid, rdoc in sorted(roles.items()):
        if str(rdoc.get("schema_version") or "").strip() != ver:
            errors.append(f"ROLE_VERSION_DRIFT ({rid}): expected schema_version '{ver}', got '{rdoc.get('schema_version')}'")


def check_workflow_cli_commands(wf_by_id: Dict[str, Dict[str, Any]], errors: List[str]) -> int:
    parser = build_parser()
    sub = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
    choices = sub.choices if sub is not None else {}
    checked = 0
    for wfid, wf in sorted(wf_by_id.items()):
        for st in wf.get("steps") or ():
            if not isinstance(st, dict):
                continue
            cmd = str(st.get("layer5_command") or "").strip()
            if not cmd.startswith("1gov "):
                continue
            checked += 1
            sid = str(st.get("step_id") or "")
            try:
                toks = shlex.split(cmd)
            except ValueError as exc:
                errors.append(f"WORKFLOW_CMD_SYNTAX ({wfid}:{sid}): {exc}")
                continue
            if len(toks) < 2 or toks[1] not in choices:
                errors.append(f"WORKFLOW_UNKNOWN_CLI_CMD ({wfid}:{sid}): '{cmd}'")
                continue
            sp = choices[toks[1]]
            opts = {o for act in sp._actions for o in act.option_strings}
            act_choice = next((set(a.choices) for a in sp._actions if a.dest == "action" and a.choices), None)
            idx = 2
            if act_choice is not None:
                if idx >= len(toks) or toks[idx] not in act_choice:
                    errors.append(f"WORKFLOW_UNKNOWN_CLI_ACTION ({wfid}:{sid}): '{cmd}'")
                idx += 1
            for tok in toks[idx:]:
                if tok.startswith("--"):
                    flag = tok.split("=", 1)[0]
                    if flag not in opts:
                        errors.append(f"WORKFLOW_UNKNOWN_CLI_FLAG ({wfid}:{sid}): '{flag}' not recognized by '1gov {toks[1]}'")
    return checked


def check_registry_cross_refs(
    reg: Dict[str, Any], wf_by_id: Dict[str, Dict[str, Any]], wf_gates: Set[str], errors: List[str],
) -> int:
    role_set, wf_set = set(ROLE_ORDER), set(wf_by_id)
    reg_gates: Set[str] = set()
    for law in reg.get("laws") or ():
        for cl in law.get("clauses") or ():
            cid = str(cl.get("clause_id") or "")
            for ref in cl.get("playbook_flow_refs") or ():
                rs = str(ref).strip()
                base_ref = rs.split("#", 1)[0]
                if base_ref != "*" and base_ref not in wf_set:
                    errors.append(f"REGISTRY_UNKNOWN_FLOW_REF ({cid}): '{rs}' not in workflows/*.yaml")
            for role in cl.get("applicable_roles") or ():
                rl = str(role).strip()
                if rl != "*" and rl not in role_set:
                    errors.append(f"REGISTRY_UNKNOWN_ROLE ({cid}): '{rl}' not in ROLE_ORDER")
            for g in cl.get("gates") or ():
                if isinstance(g, dict) and g.get("gate_id"):
                    reg_gates.add(str(g["gate_id"]))
    ghosts = sorted(reg_gates - wf_gates)
    for g in ghosts:
        errors.append(f"REGISTRY_GHOST_GATE: '{g}' declared in laws.registry.json but unreferenced in workflows/*.yaml")
    return len(ghosts)


def check_native_slots_sync(
    root: Path, ver: str, wf_by_id: Dict[str, Dict[str, Any]], roles: Dict[str, Dict[str, Any]], errors: List[str],
) -> int:
    nsp = root / "config" / "native-slots.yaml"
    if not nsp.is_file() or nsp.is_symlink():
        errors.append("MISSING_NATIVE_SLOTS_YAML: config/native-slots.yaml missing or symlinked")
        return 0
    try:
        doc = load_yaml_file(nsp)
    except (OSError, ValueError) as exc:
        errors.append(f"INVALID_NATIVE_SLOTS_YAML: {exc}")
        return 0
    if not isinstance(doc, dict) or str(doc.get("schema_version") or "").strip() != ver:
        errors.append(f"NATIVE_SLOTS_VERSION_DRIFT: expected schema_version '{ver}'")
    slots = [s for s in (doc.get("slots") or []) if isinstance(s, dict)] if isinstance(doc, dict) else []
    wf_slots: Dict[str, Set[str]] = {}
    for wfid, wf in wf_by_id.items():
        wf_slots[wfid] = {str(es.get("slot_name") or "").strip() for st in (wf.get("steps") or ()) if isinstance(st, dict) for es in (st.get("ecosystem_slots") or ()) if isinstance(es, dict) and es.get("slot_name")}
    for sl in slots:
        sid = str(sl.get("slot_id") or "<unnamed>")
        errors.extend(f"NATIVE_SLOT_SCHEMA ({sid}): {se}" for se in validate_against_schema(sl, "ecosystem-slot.schema.json", root)[:4])
        flows = [str(f).strip() for f in (sl.get("attach_to_flows") or []) if str(f).strip()]
        for fl in flows:
            if fl not in wf_by_id:
                errors.append(f"NATIVE_SLOT_UNKNOWN_FLOW ({sid}): '{fl}' not in workflows/*.yaml")
        for sname in (str(x).strip() for x in (sl.get("attach_to_slots") or []) if str(x).strip()):
            if not any(sname in wf_slots.get(fl, set()) for fl in flows):
                errors.append(f"NATIVE_SLOT_UNKNOWN_WORKFLOW_SLOT ({sid}): '{sname}' not declared in attached workflows {flows}")
        nb = sl.get("native_binding") if isinstance(sl.get("native_binding"), dict) else {}
        st_sub = str(nb.get("subagent_type") or "").strip().lower()
        ctags = {str(t).strip() for t in (sl.get("capability_tags") or []) if str(t).strip()}
        for rl in (str(r).strip() for r in (nb.get("allowed_roles") or []) if str(r).strip()):
            if rl not in roles:
                errors.append(f"NATIVE_SLOT_UNKNOWN_ROLE ({sid}): '{rl}' not in roles/*.yaml")
                continue
            r_subs = {str(x).strip().lower() for x in (roles[rl].get("allowed_native_subagents") or []) if str(x).strip()}
            r_tags = {str(x).strip() for x in (roles[rl].get("allowed_native_capability_tags") or []) if str(x).strip()}
            if sl.get("provider_kind") == "cli_native_subagent" and st_sub and st_sub not in r_subs:
                errors.append(f"NATIVE_SLOT_ROLE_SUBAGENT_MISMATCH ({sid}): role '{rl}' lacks allowed_native_subagents '{st_sub}'")
            if ctags and not (ctags & r_tags):
                errors.append(f"NATIVE_SLOT_ROLE_TAG_MISMATCH ({sid}): role '{rl}' allowed_native_capability_tags disjoint from {sorted(ctags)}")
    return len(slots)


def _extract_top_str_const(tree: ast.Module, target_name: str) -> Optional[str]:
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == target_name:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                return node.value.value
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == target_name and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    return node.value.value
                if isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)) and len(tgt.elts) == len(node.value.elts):
                    for te, ve in zip(tgt.elts, node.value.elts):
                        if isinstance(te, ast.Name) and te.id == target_name and isinstance(ve, ast.Constant) and isinstance(ve.value, str):
                            return ve.value
    return None


def check_script_and_release_versions(root: Path, ver: str, errors: List[str]) -> None:
    for fp in sorted((root / "skills").glob("1gov*/scripts/*.py")):
        try:
            src = fp.read_text(encoding="utf-8")
            if "SCHEMA_VERSION" not in src:
                continue
            sval = _extract_top_str_const(ast.parse(src), "SCHEMA_VERSION")
        except (OSError, SyntaxError) as exc:
            errors.append(f"SCRIPT_SCHEMA_PARSE_ERROR: {fp.relative_to(root).as_posix()}: {exc}")
            continue
        if sval is not None and sval.strip() != ver:
            errors.append(f"SCRIPT_SCHEMA_VERSION_DRIFT: {fp.relative_to(root).as_posix()} declares SCHEMA_VERSION '{sval}' != '{ver}'")
    rel_ver = VERSION
    init_p = root / "engine" / "onegov" / "__init__.py"
    if init_p.is_file():
        try:
            if parsed_v := _extract_top_str_const(ast.parse(init_p.read_text(encoding="utf-8")), "VERSION"):
                rel_ver = parsed_v.strip()
        except (OSError, SyntaxError) as exc:
            errors.append(f"RELEASE_VERSION_PARSE_ERROR: {exc}")
    for rel in _RELEASE_DOCS:
        fp = root / rel
        if fp.is_file() and rel_ver not in fp.read_text(encoding="utf-8", errors="replace"):
            errors.append(f"RELEASE_VERSION_DOC_DRIFT: {rel} missing runtime VERSION '{rel_ver}'")


def check_six_books_and_doc_truth(
    root: Path, ver: str, pleaves_count: int, rgates_count: int, errors: List[str],
) -> Dict[str, int]:
    check_script_and_release_versions(root, ver, errors)
    for rel in SIX_BOOKS:
        fp = root / rel
        if not fp.is_file():
            errors.append(f"MISSING_GOVERNANCE_BOOK: {rel}")
            continue
        vm = _DOC_VERSION_RE.search("\n".join(fp.read_text(encoding="utf-8", errors="replace").splitlines()[:15]))
        if not vm or vm.group(1) != ver:
            errors.append(f"BOOK_VERSION_DRIFT: {rel} expected v{ver}, found {vm.group(1) if vm else 'missing'}")
    v3_n, v4_n = count_formal_specs(root)
    inv_p = root / "docs" / "04-FORMAL-INVARIANTS.md"
    if inv_p.is_file():
        itxt = inv_p.read_text(encoding="utf-8", errors="replace")
        missing_invs = [iid for iid in _INV_IDS if not re.search(rf"(?<![A-Za-z0-9_]){iid}(?![A-Za-z0-9_])", itxt)]
        if missing_invs:
            errors.append(f"FORMAL_BOOK_MISSING_INVARIANTS: 04-FORMAL-INVARIANTS.md missing {', '.join(missing_invs)}")
        if str(v3_n) not in itxt or str(v4_n) not in itxt:
            errors.append(f"FORMAL_BOOK_COUNT_DRIFT: 04-FORMAL-INVARIANTS.md must reflect {v3_n} V3 models and {v4_n} V4 proofs")
    rt_p = root / "docs" / "04-RUNTIME-INFRASTRUCTURE.md"
    parser = build_parser()
    sub = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
    cli_cmds = sorted(sub.choices) if sub is not None else []
    if rt_p.is_file():
        rtxt = rt_p.read_text(encoding="utf-8", errors="replace")
        eng_n = len(ENGINE_LAYER_MAP)
        if str(eng_n) not in rtxt:
            errors.append(f"RUNTIME_BOOK_MODULE_COUNT_DRIFT: 04-RUNTIME-INFRASTRUCTURE.md must reflect {eng_n} engine modules")
        if str(pleaves_count) not in rtxt:
            errors.append(f"RUNTIME_BOOK_POLICY_COUNT_DRIFT: 04-RUNTIME-INFRASTRUCTURE.md must reflect {pleaves_count} policy leaf keys")
        miss_cmds = [c for c in cli_cmds if f"1gov {c}" not in rtxt and f"`{c}`" not in rtxt]
        if miss_cmds:
            errors.append(f"RUNTIME_BOOK_MISSING_CLI_CMDS: 04-RUNTIME-INFRASTRUCTURE.md omits CLI group(s): {', '.join(miss_cmds[:8])}")
    return {"books": len(SIX_BOOKS), "v3_models": v3_n, "v4_proofs": v4_n, "engine_modules": len(ENGINE_LAYER_MAP), "cli_groups": len(cli_cmds), "policy_leaf_keys": pleaves_count, "registry_gates": rgates_count}


def check_unified_forbidden_models(root: Path, errors: List[str]) -> None:
    targets: List[Path] = [
        *(root / rel for rel in SIX_BOOKS),
        *sorted((root / "workflows").glob("*.yaml")),
        *sorted((root / "roles").glob("*.yaml")),
        *sorted((root / "prompts").glob("*.core.md")),
        *sorted((root / "prompts" / "on-error").glob("*.md")),
        *sorted((root / "skills").glob("1gov*/SKILL.md")),
        root / "config" / "native-slots.yaml",
        *sorted((root / "schemas").glob("*.json")),
    ]
    for fp in targets:
        if fp.is_file() and (hits := find_forbidden_model_names(fp.read_text(encoding="utf-8", errors="replace"))):
            errors.append(f"HARDCODED_MODEL_NAME: {fp.relative_to(root)} contains {', '.join(hits)}")


__all__ = [
    "SIX_BOOKS", "check_native_slots_sync", "check_registry_cross_refs", "check_script_and_release_versions",
    "check_script_executable", "check_six_books_and_doc_truth", "check_unified_forbidden_models",
    "check_workflow_cli_commands", "check_workflows_and_roles_versions", "count_formal_specs",
]
