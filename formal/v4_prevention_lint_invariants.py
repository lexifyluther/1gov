from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from onegov.handoff import PreventionTier, check_four_tier_prevention
from onegov.lint_rules import (
    ENGINE_LAYER_MAP, EXPLICIT_ENGINE_PEER_BANS, compute_changed_lines, inspect_engine_architecture, lint_file_content,
)
from onegov.roles_data import load_role_capability, resolve_sdd_doc_globs, resolve_write_globs

_SCHEMA_VERS = ("2.2", "2.3", "2.4", "")
_REQ_CASES = (
    "discover_packet", "plan_requirements", "plan_design", "plan_tasks",
    "build_packet", "debug_honest", "debug_infra", "review_with_defect", "review_clean",
)
_EXEMPT_CASES = frozenset({"debug_infra", "review_clean"})
_TIER_VALS = (
    None, PreventionTier.TIER1_API_TYPE.value, PreventionTier.TIER2_ZERO_TOKEN_LINT.value,
    PreventionTier.TIER3_AUTOMATED_TEST.value, "bogus_tier",
)
_T4_HTYPES = ("discover_packet", "plan_packet", "build_packet")
_T4_TARGETS = ("pure_md", "code_scope", "code_changed", "v3_mod", "v4_mod")
_T4_JUSTS = {"substantive": "Pure markdown handbook edit with zero executable code paths", "boilerplate": "docs only", "short": "too short", "none": None}
_ROLES = ("architect", "builder", "scout", "reviewer", "verifier", "debugger", "arbitrator")
_DOCS_DIRS = ("docs", "specs_root", "project/docs")
_DAG_SRCS = ("jsonc", "common_git", "guard_git_flags", "lint_lex_polyglot", "lint_rules_js", "patch_parse_unified", "patch_replay", "binder", "cli")
_DAG_DSTS = ("jsonc", "common_git", "lint_rules_js", "patch_parse", "patch_reconstruct", "binder", "cli")
_REQ_SHARED = frozenset({"jsonc.py", "common_git.py", "guard_git_flags.py", "lint_lex_polyglot.py", "lint_rules_js.py"})
_SEMI_CASES: Tuple[Tuple[str, str, Optional[str], Tuple[int, ...]], ...] = (
    ("compound_new", "x = 1; y = 2\n", None, (1,)),
    ("brownfield_add_semi", "legacy = 1; old = 2\na = 1; b = 2\n", "legacy = 1; old = 2\n", (2,)),
    ("brownfield_legacy_untouched", "legacy = 1; old = 2\nclean = 3\n", "legacy = 1; old = 2\n", ()),
    ("string_literal", 'msg = "a; b"\n', None, ()),
    ("comment_literal", "# a; b\nx = 1\n", None, ()),
    ("unterminated_multiline", 's = """unterminated\n', None, ()),
    ("bad_indent", "def f():\n  x = 1\n y = 2\n", None, ()),
    ("semi_then_unterminated", 'x = 1; y = 2\ns = """unterminated\n', None, (1,)),
)

def _err_code(res: Dict[str, Any]) -> str:
    err = str(res.get("error") or "")
    return err.split(":", 1)[0].strip() if err else ""

def _mk_req_handoff(schema_version: str, case: str, tier: Optional[str]) -> Dict[str, Any]:
    ho: Dict[str, Any] = {"changed_files": [{"path": "engine/onegov/handoff.py", "action": "modified", "lines_added": 1, "lines_deleted": 0}], "defects": [], "payload": {}}
    if schema_version:
        ho["schema_version"] = schema_version
    if case.startswith("plan_"):
        ho["handoff_type"], ho["payload"]["sdd_phase"] = "plan_packet", case.split("_", 1)[1]
    elif case in ("discover_packet", "build_packet"):
        ho["handoff_type"] = case
    elif case == "debug_honest":
        ho["handoff_type"], ho["payload"] = "debug_packet", {"error_class": "honest_technical", "fix_delegated_to_builder": True}
    elif case == "debug_infra":
        ho["handoff_type"], ho["payload"] = "debug_packet", {"error_class": "infra_transient", "fix_delegated_to_builder": False}
    elif case == "review_with_defect":
        df: Dict[str, Any] = {"defect_id": "DEF-1", "severity": "major", "error_class": "honest_technical", "location": "engine/onegov/handoff.py:10", **({"prevention_tier": tier} if tier is not None else {})}
        ho["handoff_type"], ho["defects"] = "review_packet", [df]
        return ho
    else:
        ho["handoff_type"] = "review_packet"
    if tier is not None:
        ho["payload"]["prevention_tier"] = tier
    return ho

def _req_eval(schema_version: str, case: str, tier: Optional[str], enforce: bool) -> Tuple[bool, bool, str]:
    res = check_four_tier_prevention(_mk_req_handoff(schema_version, case, tier), {"lint": {"enforce_four_tier_prevention": enforce}})
    return (bool(res["passed"]), bool(res.get("active")), _err_code(res))

def _req_no_v22_bypass_axiom(schema_version: Any, case: Any, tier: Any, enforce: Any) -> bool:
    if schema_version not in _SCHEMA_VERS or case not in _REQ_CASES or tier not in _TIER_VALS or not isinstance(enforce, bool):
        return False
    res = check_four_tier_prevention(_mk_req_handoff(schema_version, case, tier), {"lint": {"enforce_four_tier_prevention": enforce}})
    if not enforce:
        return res["passed"] is True and res.get("active") is False and res.get("skipped") is True
    if res.get("active") is not True:
        return False
    if tier == "bogus_tier":
        return res["passed"] is False and _err_code(res) == "INVALID_PREVENTION_TIER"
    if tier is None:
        return (res["passed"] is True) if case in _EXEMPT_CASES else (res["passed"] is False and _err_code(res) == "MISSING_PREVENTION_TIER")
    if case == "debug_infra" and tier == PreventionTier.TIER3_AUTOMATED_TEST.value:
        return res["passed"] is False and _err_code(res) == "MISSING_RATCHET_PROOFS_FOR_TIER3"
    return res["passed"] is True

def _mk_t4_handoff(htype: str, pure_doc: Optional[bool], target_kind: str, just_kind: str) -> Dict[str, Any]:
    pay: Dict[str, Any] = {
        "prevention_tier": PreventionTier.TIER4_PROSE_ONLY.value,
        **({"pure_doc_deliverable": pure_doc} if pure_doc is not None else {}),
        **({"tier4_justification": _T4_JUSTS[just_kind]} if _T4_JUSTS[just_kind] is not None else {}),
    }
    if htype == "build_packet":
        p = "docs/README.md" if target_kind == "pure_md" else "engine/onegov/handoff.py"
        return {"schema_version": "2.2", "handoff_type": htype, "changed_files": [{"path": p, "action": "modified", "lines_added": 1, "lines_deleted": 0}], "defects": [], "payload": pay}
    if htype == "plan_packet":
        pay["sdd_phase"] = "tasks"
    pay["v3_modules"] = ["engine/onegov/router.py"] if target_kind == "v3_mod" else []
    pay["v4_modules"] = ["engine/onegov/handoff.py"] if target_kind == "v4_mod" else []
    pay["task_write_scopes"] = {"TASK-1": ["engine/onegov/handoff.py" if target_kind == "code_scope" else "docs/guide.md"]}
    cf = "engine/onegov/handoff.py" if target_kind == "code_changed" else "docs/specs/design.md"
    return {"schema_version": "2.2", "handoff_type": htype, "changed_files": [{"path": cf, "action": "modified", "lines_added": 1, "lines_deleted": 0}], "defects": [], "payload": pay}

def _t4_eval(htype: str, pure_doc: Optional[bool], target_kind: str, just_kind: str) -> Tuple[bool, str]:
    res = check_four_tier_prevention(_mk_t4_handoff(htype, pure_doc, target_kind, just_kind), {})
    return (bool(res["passed"]), _err_code(res))

def _t4_loophole_axiom(htype: Any, pure_doc: Any, target_kind: Any, just_kind: Any) -> bool:
    if htype not in _T4_HTYPES or pure_doc not in (None, False, True) or target_kind not in _T4_TARGETS or just_kind not in _T4_JUSTS:
        return False
    passed, code = _t4_eval(htype, pure_doc, target_kind, just_kind)
    exp_ok = (target_kind == "pure_md" and just_kind == "substantive" and pure_doc is not False) if htype == "build_packet" else (pure_doc is True and target_kind == "pure_md" and just_kind == "substantive")
    return (passed is True and code == "") if exp_ok else (passed is False and code == "PROSE_ONLY_PREVENTION_FORBIDDEN")

def _mk_doc_policy(docs_dir: str) -> Dict[str, Any]:
    return {"docs": {"overview_roadmap_path": f"{docs_dir}/PROJECT-OVERVIEW.md", "current_stage_path": f"{docs_dir}/CURRENT-STAGE.md", "decisions_traps_path": f"{docs_dir}/DECISIONS-AND-TRAPS.md", "archive_dir": f"{docs_dir}/archive"}}

def _specs_eval(role: str, docs_dir: str) -> Tuple[bool, bool, bool]:
    cap, sg = load_role_capability(role, policy=_mk_doc_policy(docs_dir)), f"{docs_dir}/specs/**"
    return (cap.read_only, sg in cap.write_scope, sg in cap.extra_forbidden)

def _specs_scope_axiom(role: Any, docs_dir: Any) -> bool:
    if role not in _ROLES or docs_dir not in _DOCS_DIRS:
        return False
    pol, sg = _mk_doc_policy(docs_dir), f"{docs_dir}/specs/**"
    a_sdd, f_sdd = resolve_write_globs(["sdd_docs"], pol)
    a_prod, f_prod = resolve_write_globs(["product_code"], pol)
    cap = load_role_capability(role, policy=pol)
    base_ok = (sg in resolve_sdd_doc_globs(pol)) and (sg in a_sdd and not f_sdd) and ("**" in a_prod and sg in f_prod)
    if role == "architect":
        return base_ok and (not cap.read_only) and (sg in cap.write_scope) and (sg not in cap.extra_forbidden)
    if role == "builder":
        return base_ok and (not cap.read_only) and ("**" in cap.write_scope) and (sg in cap.extra_forbidden)
    return base_ok and cap.read_only and cap.write_scope == ()

def _dag_eval(src_mod: str, dst_mod: str) -> bool:
    return any(v.get("rule_id") == "LINT_ENGINE_LAYER_VIOLATION" for v in lint_file_content(f"engine/onegov/{src_mod}.py", f"import onegov.{dst_mod}\n", {}))

def _dag_76stem_axiom(src_mod: Any, dst_mod: Any) -> bool:
    if src_mod not in ENGINE_LAYER_MAP or dst_mod not in ENGINE_LAYER_MAP or len(ENGINE_LAYER_MAP) != 82 or not all(0 <= lv <= 5 for lv in ENGINE_LAYER_MAP.values()):
        return False
    must_fail = src_mod != dst_mod and (ENGINE_LAYER_MAP[dst_mod] > ENGINE_LAYER_MAP[src_mod] or (src_mod, dst_mod) in EXPLICIT_ENGINE_PEER_BANS)
    if _dag_eval(src_mod, dst_mod) != must_fail:
        return False
    if src_mod == "jsonc" and dst_mod == "jsonc":
        if any(not _dag_eval(ps, pd) for ps, pd in EXPLICIT_ENGINE_PEER_BANS):
            return False
        arch = inspect_engine_architecture(".")
        return bool(arch["stems_match"] and len(arch["disk_stems"]) == 82 and arch["files_scanned"] == 82 and arch["lint_passed"] and not arch["violations"])
    return True

def _shared_27file_axiom(src_mod: Any, dst_mod: Any) -> bool:
    if src_mod not in ENGINE_LAYER_MAP or dst_mod not in ENGINE_LAYER_MAP:
        return False
    if src_mod == "jsonc" and dst_mod == "jsonc":
        arch = inspect_engine_architecture(".")
        sfiles = arch["shared_files"]
        return bool(len(sfiles) == 29 and len(set(sfiles)) == 29 and _REQ_SHARED <= set(sfiles) and all(0 <= ENGINE_LAYER_MAP.get(st, 99) <= 2 for st in arch["shared_stems"]) and arch["lint_passed"] and not any(v.get("rule_id") == "LINT_ENGINE_SHARED_CLOSURE_LEAK" for v in arch["violations"]))
    return True

def _semi_eval(case_idx: int, block_semi: bool) -> Tuple[int, ...]:
    _, src, old_src, _ = _SEMI_CASES[case_idx]
    pol = {"lint": {"block_inline_semicolons": block_semi, "block_narrating_comments": False, "comment_max_ratio": 1.0, "layer_boundaries_enabled": False}}
    viols = lint_file_content("src/sample.py", src, pol, changed_lines=compute_changed_lines(old_src, src), old_content=old_src)
    return tuple(int(v["line"]) for v in viols if v.get("rule_id") == "LINT_INLINE_SEMICOLON_FORBIDDEN")

def _semi_soundness_axiom(case_idx: Any, block_semi: Any) -> bool:
    if not isinstance(case_idx, int) or isinstance(case_idx, bool) or not (0 <= case_idx < len(_SEMI_CASES)) or not isinstance(block_semi, bool):
        return False
    if _semi_eval(case_idx, block_semi) != (_SEMI_CASES[case_idx][3] if block_semi else ()):
        return False
    if case_idx == 0 and block_semi:
        def_v = lint_file_content("src/new.py", "a = 1; b = 2\n", {})
        sup_v = lint_file_content("src/new.py", "# lint_inline_semicolon_forbidden\nx = 1\n", {})
        return any(v.get("rule_id") == "LINT_INLINE_SEMICOLON_FORBIDDEN" and v.get("line") == 1 for v in def_v) and any(v.get("rule_id") == "LINT_INLINE_SUPPRESSION_FORBIDDEN" for v in sup_v)
    return True

V4_PROOFS: List[Dict[str, Any]] = [
    {
        "name": "four_tier_no_v22_bypass_and_required_packets", "kind": "exhaustive",
        "domain": {"schema_version": _SCHEMA_VERS, "case": _REQ_CASES, "tier": _TIER_VALS, "enforce": (True, False)},
        "fn": _req_eval,
        "axioms": {"no_schema_version_bypass_and_exact_required_packets": _req_no_v22_bypass_axiom},
        "falsifying_inputs": [{"schema_version": 999, "case": "bogus", "tier": None, "enforce": True}],
    },
    {
        "name": "four_tier_prose_only_loophole_closure", "kind": "exhaustive",
        "domain": {"htype": _T4_HTYPES, "pure_doc": (None, False, True), "target_kind": _T4_TARGETS, "just_kind": tuple(_T4_JUSTS.keys())},
        "fn": _t4_eval,
        "axioms": {"stage1_and_build_tier4_soundness": _t4_loophole_axiom},
        "falsifying_inputs": [{"htype": "unknown", "pure_doc": True, "target_kind": "pure_md", "just_kind": "substantive"}],
    },
    {
        "name": "sdd_specs_write_scope_separation", "kind": "exhaustive",
        "domain": {"role": _ROLES, "docs_dir": _DOCS_DIRS},
        "fn": _specs_eval,
        "axioms": {"specs_glob_in_sdd_docs_and_role_separation": _specs_scope_axiom},
        "falsifying_inputs": [{"role": "superadmin", "docs_dir": "docs"}],
    },
    {
        "name": "engine_76stem_dag_and_27file_shared_closure", "kind": "exhaustive",
        "domain": {"src_mod": _DAG_SRCS, "dst_mod": _DAG_DSTS},
        "fn": _dag_eval,
        "axioms": {"exact_76stem_dag_and_peer_bans": _dag_76stem_axiom, "exact_27file_shared_closure_l0_to_l2": _shared_27file_axiom},
        "falsifying_inputs": [{"src_mod": "unregistered_mod", "dst_mod": "cli"}],
    },
    {
        "name": "inline_semicolon_lint_soundness", "kind": "exhaustive",
        "domain": {"case_idx": tuple(range(len(_SEMI_CASES))), "block_semi": (True, False)},
        "fn": _semi_eval,
        "axioms": {"semicolon_detection_brownfield_and_error_safety": _semi_soundness_axiom},
        "falsifying_inputs": [{"case_idx": -1, "block_semi": True}],
    },
]
