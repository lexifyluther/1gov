from __future__ import annotations

import ast, difflib, posixpath, re
from pathlib import Path, PurePosixPath
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.common import glob_match, norm_rel, read_text_with_bom
from onegov.lint_lex import CommentSpan, JsToken, POLYGLOT_COMMENT_EXTS, PyImport, extract_sfc_blocks, lex_file_comments, lex_js_ts, lex_python, lex_python_with_semis, strip_comment_body
from onegov.lint_rules_js import check_js_banned_apis, extract_js_imports, resolve_js_targets

ENGINE_LAYER_MAP: Dict[str, int] = {
    "__init__": 0, "platform_compat": 0, "glob_algebra": 0, "targets": 0, "targets_patch": 0, "yamlish": 0, "jsonc": 0, "hardware": 0, "cli_parser": 0, "roles_session": 0,
    "common": 1, "common_git": 1, "schema_check": 1, "capsule": 1, "ecosystem": 1, "state_waivers": 1, "receipt_auth": 1, "lint_lex": 1, "lint_lex_polyglot": 1, "spec_v0_checks": 1, "formal_builtins": 1, "spec_audit": 1,
    "shared_consts": 2, "roles_data": 2, "roles_lease": 2, "roles_project": 2, "roles_render": 2, "state": 2, "budget": 2, "budget_clock": 2, "router": 2, "handoff": 2,
    "guard_flags": 2, "guard_git_flags": 2, "guard_lex": 2, "guard_runners": 2, "guard_shell_tools": 2, "guard_role": 2, "guard_cmd": 2,
    "public_hygiene": 2, "public_hygiene_git": 2, "lint_rules": 2, "lint_rules_js": 2, "display_isolation": 2, "patch_parse": 2, "patch_parse_unified": 2, "session_attest": 2, "router_receipts": 2, "verify_dossier": 2, "cli_capabilities": 2, "spec_converge": 2,
    "binder_specs": 3, "binder_templates": 3, "roles_sync": 3, "integrity_rules": 3, "integrity": 3, "integrity_checks": 3,
    "formal_engine": 3, "gates_v1": 3, "gates_v2": 3, "gates_sync_checks": 3, "gates": 3, "patch_reconstruct": 3, "patch_replay": 3, "budget_telemetry": 3, "guard_tool_policy": 3, "review_dispatch": 3, "verify_gates": 3, "verify_ratchet": 3, "guard_cli_native": 3, "verify_evidence": 3,
    "roles_flow": 4, "owner_profile": 4, "spec_v0": 4, "interactive_guard": 4, "guard_lint_hook": 4, "guard_tool": 4, "merge_gates": 4, "binder": 4, "unbinder": 4,
    "cli_worktree": 5, "cli_capsule": 5, "cli_ops": 5, "cli_flow": 5, "cli": 5,
}
EXPLICIT_ENGINE_PEER_BANS: FrozenSet[Tuple[str, str]] = frozenset({
    ("integrity", "binder_specs"), ("integrity_rules", "binder_specs"),
    ("integrity", "binder_templates"), ("integrity_rules", "binder_templates"),
    ("integrity_checks", "binder_specs"), ("integrity_checks", "binder_templates"),
    ("unbinder", "binder"), ("interactive_guard", "roles_flow"), ("guard_tool", "gates"),
})
EXEMPT_COMMENT_KINDS: FrozenSet[str] = frozenset({"legal_spdx", "shebang", "sync_anchor"})
_ENGINE_GLOBAL_RULES: FrozenSet[str] = frozenset({"LINT_ENGINE_LAYER_VIOLATION", "LINT_ENGINE_SHARED_CLOSURE_LEAK"})
_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
_SFC_EXTS = frozenset({".vue", ".svelte"})
_SH_EXTS, _YAML_EXTS = frozenset({".sh", ".bash", ".zsh"}), frozenset({".yaml", ".yml"})
_COMMENT_EXTS = frozenset({".py", ".md"}) | _JS_EXTS | _SH_EXTS | _YAML_EXTS | POLYGLOT_COMMENT_EXTS
_INLINE_SUPPRESS_RE = re.compile(
    r"(?i)(?:\b1gov[-_ ]?(?:ignore|disable|noqa|skip|allow|suppress)\b|\blint_(?:banned_api|comment|cross_layer|engine_layer|inline_suppression|inline_semicolon)\w*\b|"
    r"\beslint-disable(?:-(?:next-)?line)?\b(?=.*(?:\buseeffect\b|\bsettimeout\b|react-hooks|no-restricted|import/|no-import))|"
    r"^\s*eslint-disable(?:-(?:next-)?line)?\s*$|\bbiome-ignore\b(?=.*(?:\buseeffect\b|\bsettimeout\b|correctness|suspicious|style))|"
    r"(?<![A-Za-z0-9_])@(?:ts-ignore|ts-expect-error|ts-nocheck)\b(?=.*(?:\buseeffect\b|\bsettimeout\b|\b1gov\b|\blayer\b))|"
    r"\bnoqa\b(?=.*(?:\b1gov\b|\blint_|\buseeffect\b|\bsettimeout\b|\blayer\b)))"
)

def _vio(rule_id: str, rel: str, line: int, reason: str, guidance: str) -> Dict[str, Any]:
    return {"rule_id": rule_id, "file": rel, "line": int(line), "reason": reason, "fix_guidance": guidance}

def compute_changed_lines(old_text: Optional[str], new_text: str) -> Optional[Set[int]]:
    if old_text is None:
        return None
    ops = difflib.SequenceMatcher(None, old_text.splitlines(), new_text.splitlines()).get_opcodes()
    return {ln for tag, _, _, j1, j2 in ops if tag in ("insert", "replace") for ln in range(j1 + 1, j2 + 1)}

def _lex_by_ext(ext: str, content: str, *, detect_narrating: bool = True) -> Tuple[List[CommentSpan], List[JsToken], List[PyImport], List[int]]:
    if ext == ".py":
        c, imps, semis = lex_python_with_semis(content, detect_narrating=detect_narrating)
        return c, [], imps, semis
    if ext in _JS_EXTS:
        toks, c = lex_js_ts(content, detect_narrating=detect_narrating)
        return c, toks, [], []
    return (lex_file_comments(ext, content, detect_narrating=detect_narrating), [], [], []) if ext in _COMMENT_EXTS else ([], [], [], [])

def _comment_line_set(lines: Sequence[str], spans: Sequence[CommentSpan], *, exempt: bool) -> Set[int]:
    n = len(lines)
    return {ln for sp in spans if (sp.kind in EXEMPT_COMMENT_KINDS) == exempt for ln in range(max(1, sp.line), min(n, sp.end_line) + 1) if lines[ln - 1].strip()}

def _check_py_semicolons(rel: str, content: str, out: List[Dict[str, Any]], semi_lines: Optional[Sequence[int]] = None) -> None:
    if ";" not in content:
        return
    lines_with_semi = lex_python_with_semis(content, detect_narrating=False)[2] if semi_lines is None else semi_lines
    for ln in lines_with_semi:
        out.append(_vio("LINT_INLINE_SEMICOLON_FORBIDDEN", rel, ln, "Inline Python semicolon statement separator ';' is forbidden", "Split compound statements onto separate lines instead of packing with ';'."))

def _check_comments(rel: str, content: str, spans: Sequence[CommentSpan], lcfg: Dict[str, Any], out: List[Dict[str, Any]]) -> Set[int]:
    block_narr = bool(lcfg.get("block_narrating_comments", True))
    for sp in spans:
        if _INLINE_SUPPRESS_RE.search(strip_comment_body(sp.text, sp.source)):
            out.append(_vio("LINT_INLINE_SUPPRESSION_FORBIDDEN", rel, sp.line, "Inline suppression targeting 1GOV lint rules is forbidden", "Remove inline suppression; fix the violation or ask Owner to add a narrow glob in .1gov/policy.yaml."))
        if block_narr and sp.kind == "narrating":
            out.append(_vio("LINT_COMMENT_NARRATING", rel, sp.line, "Narrating/explanatory comment restates code behavior", "Delete the narrating comment; let clear symbol/function names express behavior directly."))
        elif block_narr and sp.kind == "justifying":
            out.append(_vio("LINT_COMMENT_JUSTIFYING", rel, sp.line, "Justifying/apologetic workaround comment detected", "Delete the justifying comment and fix the root cause (or state a terse technical invariant only if non-obvious)."))
    lines = content.splitlines()
    non_blank, max_ratio = sum(1 for ln in lines if ln.strip()), float(lcfg.get("comment_max_ratio", 0.05))
    non_ex = _comment_line_set(lines, spans, exempt=False) if non_blank >= 5 else set()
    over = (len(non_ex) / non_blank > max_ratio) if non_blank >= 20 else (len(non_ex) > max(1, int(non_blank * max_ratio)))
    if non_ex and over:
        out.append(_vio("LINT_COMMENT_RATIO_EXCEEDED", rel, min(non_ex), f"Non-exempt comment ratio {len(non_ex) / non_blank:.1%} ({len(non_ex)}/{non_blank}) exceeds cap {max_ratio:.1%}", f"Remove redundant comments and docstrings until non-exempt comment lines stay <= {max_ratio:.0%} of non-blank lines."))
    return non_ex

def _resolve_py_targets(rel: str, spec: str, *, level: int = 0, names: Sequence[str] = ()) -> List[Tuple[str, bool]]:
    clean = [nm for nm in names[:500] if nm and nm != "*"]
    if level >= 1:
        parts, sp = [p for p in posixpath.dirname(rel).split("/") if p], spec.replace(".", "/")
        pref = "/".join(parts[: max(0, len(parts) - (level - 1))])
        return [(posixpath.normpath(posixpath.join(pref, item) if pref else item), True) for item in (([sp] + [f"{sp}/{nm}" for nm in clean]) if sp else clean)]
    return [(c, True) for c in ([mp, f"src/{mp}"] + [f"{mp}/{nm}" for nm in clean])] if (mp := spec.replace(".", "/")) else []

def _target_matches(cands: Sequence[str], pat: str, ext: str) -> bool:
    return any(glob_match(c, pat) or (not Path(c).suffix and bool(ext) and glob_match(f"{c}{ext}", pat)) for c in cands)

def _check_layer_boundaries(rel: str, imports: Sequence[Tuple[Sequence[Tuple[str, bool]], int]], lcfg: Dict[str, Any], out: List[Dict[str, Any]]) -> None:
    src_dirs, ext = tuple(p.lower() for p in PurePosixPath(rel).parts[:-1]), Path(rel).suffix.lower()
    pairs = [["main", "renderer"]] if lcfg.get("canonical_layer_pairs") is None else lcfg["canonical_layer_pairs"]
    custom_rules, hierarchy = (lcfg.get("custom_layer_rules") or []), (lcfg.get("layer_hierarchy") or [])
    src_h = next((e for e in hierarchy if isinstance(e, dict) and any(glob_match(rel, g) for g in (e.get("globs") or []))), None)
    seen: Set[Tuple[str, int]] = set()
    def add_once(key: Tuple[str, int], reason: str, guide: str) -> None:
        if key not in seen:
            seen.add(key)
            out.append(_vio("LINT_CROSS_LAYER_IMPORT", rel, key[1], reason, guide))
    for cands, ln in imports:
        local_cands, all_cands = [t for t, loc in cands if loc], [t for t, _ in cands]
        for pair in pairs:
            if local_cands and isinstance(pair, (list, tuple)) and len(pair) == 2:
                la, lb = str(pair[0]).lower(), str(pair[1]).lower()
                for s_l, d_l in ((la, lb), (lb, la)):
                    if s_l in src_dirs and d_l not in src_dirs and any(d_l in tuple(p.lower() for p in PurePosixPath(t).parts) for t in local_cands):
                        add_once((f"c:{s_l}->{d_l}", ln), f"Forbidden cross-layer import from '{s_l}' into '{d_l}'", f"Remove direct '{s_l}' -> '{d_l}' import; route through a shared IPC/contract layer.")
        for rule in custom_rules:
            if isinstance(rule, dict) and glob_match(rel, str(rule.get("from_glob", ""))) and _target_matches(all_cands, str(rule.get("forbid_glob", "")), ext):
                add_once((f"r:{rule.get('forbid_glob')}", ln), f"Import violates custom layer rule '{rule['from_glob']}' -x-> '{rule['forbid_glob']}'", str(rule.get("guidance") or "Respect declared layer boundaries."))
        if src_h is not None and local_cands:
            s_lv, s_nm = int(src_h["level"]), str(src_h["name"])
            for ent in hierarchy:
                if isinstance(ent, dict) and int(ent["level"]) > s_lv and any(_target_matches(local_cands, g, ext) for g in (ent.get("globs") or [])):
                    add_once((f"h:{s_lv}->{ent['level']}", ln), f"Upward layer import from '{s_nm}' (L{s_lv}) to '{ent['name']}' (L{ent['level']})", f"Move shared symbol from '{ent['name']}' down to '{s_nm}' (L{s_lv}) or lower, or invert control via callback.")

def _extract_engine_deps(py_imports: Sequence[PyImport], layer_map: Dict[str, int] = ENGINE_LAYER_MAP) -> List[Tuple[str, int]]:
    deps: List[Tuple[str, int]] = []
    for imp in py_imports:
        if imp.level == 1:
            deps.extend([(imp.module.split(".")[0], imp.line)] if imp.module else [(nm, imp.line) for nm in imp.names if nm in layer_map])
        elif imp.level == 0 and imp.module == "onegov":
            deps.extend((nm, imp.line) for nm in imp.names if nm in layer_map)
        elif imp.level == 0 and imp.module.startswith("onegov."):
            deps.append((imp.module.split(".", 2)[1], imp.line))
    return deps

def _check_engine_edges(rel: str, py_imports: Sequence[PyImport], out: List[Dict[str, Any]], layer_map: Dict[str, int] = ENGINE_LAYER_MAP) -> None:
    src = Path(rel).stem
    if src not in layer_map or not (0 <= layer_map[src] <= 5):
        return out.append(_vio("LINT_ENGINE_LAYER_VIOLATION", rel, 1, f"Unregistered engine module 'onegov.{src}' missing from 6-layer map", "Register module in ENGINE_LAYER_MAP (L0..L5) or move outside engine/onegov/."))
    src_lv = layer_map[src]
    for dst, ln in _extract_engine_deps(py_imports, layer_map):
        if dst == src:
            continue
        if dst not in layer_map or not (0 <= layer_map[dst] <= 5):
            out.append(_vio("LINT_ENGINE_LAYER_VIOLATION", rel, ln, f"Import of unregistered engine module 'onegov.{dst}'", "Register target module in ENGINE_LAYER_MAP (L0..L5)."))
        elif layer_map[dst] > src_lv:
            out.append(_vio("LINT_ENGINE_LAYER_VIOLATION", rel, ln, f"Upward engine import: {src} (L{src_lv}) -> {dst} (L{layer_map[dst]})", f"Move shared helper to L{src_lv} or lower, or invert dependency via callback parameter."))
        elif (src, dst) in EXPLICIT_ENGINE_PEER_BANS:
            out.append(_vio("LINT_ENGINE_LAYER_VIOLATION", rel, ln, f"Forbidden engine peer/shortcut import: {src} (L{src_lv}) -> {dst} (L{layer_map[dst]})", "Decouple via engine/onegov/shared_consts.py (L2), state.py (L2), or callback injection."))

def _parse_top_literal(src: str, name: str) -> Any:
    try:
        for node in ast.parse(src).body:
            val = node.value if (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name) else (node.value if (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)) else None)
            if val is not None:
                return ast.literal_eval(val)
    except (SyntaxError, ValueError):
        return None
    return None

def _parse_shared_files(binder_src: str) -> List[str]:
    return [str(x) for x in parsed] if isinstance((parsed := _parse_top_literal(binder_src, "_SHARED_ENGINE_FILES")), (tuple, list)) else []

def _parse_layer_map(lint_src: str) -> Dict[str, int]:
    return parsed if isinstance((parsed := _parse_top_literal(lint_src, "ENGINE_LAYER_MAP")), dict) and all(isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 5 for k, v in parsed.items()) else ENGINE_LAYER_MAP

def _resolve_layer_map(repo_root: Optional[Path], overrides: Optional[Dict[str, str]] = None) -> Dict[str, int]:
    src = overrides.get("engine/onegov/lint_rules.py") if overrides else None
    if src is None and repo_root is not None and (fp := repo_root / "engine" / "onegov" / "lint_rules.py").is_file() and not fp.is_symlink():
        src = read_text_with_bom(fp)
    return _parse_layer_map(src) if src is not None else ENGINE_LAYER_MAP

def _resolve_shared_stems(repo_root: Optional[Path], overrides: Optional[Dict[str, str]] = None) -> Set[str]:
    src = overrides.get("engine/onegov/binder.py") if overrides else None
    if src is None and repo_root is not None and (fp := repo_root / "engine" / "onegov" / "binder.py").is_file() and not fp.is_symlink():
        src = read_text_with_bom(fp)
    return {Path(fn).stem for fn in _parse_shared_files(src or "")}

def _py_ast_imports(text: str) -> List[PyImport]:
    try:
        nodes = list(ast.walk(ast.parse(text)))
    except (SyntaxError, ValueError):
        return []
    return [PyImport(a.name, (), 0, n.lineno) for n in nodes if isinstance(n, ast.Import) for a in n.names] + [PyImport(n.module or "", tuple(a.name for a in n.names), n.level or 0, n.lineno) for n in nodes if isinstance(n, ast.ImportFrom)]

def _check_engine_graph(
    repo_root: Path, target_stems: Set[str], overrides: Dict[str, str], out: List[Dict[str, Any]],
    layer_map: Optional[Dict[str, int]] = None, *,
    pre_sources: Optional[Dict[str, str]] = None, pre_imports: Optional[Dict[str, Sequence[PyImport]]] = None,
) -> None:
    if not (eng_dir := repo_root / "engine" / "onegov").is_dir():
        return
    lm = _resolve_layer_map(repo_root, overrides) if layer_map is None else layer_map
    sources: Dict[str, str] = {}
    for fp in sorted(eng_dir.glob("*.py")):
        rel_e = f"engine/onegov/{fp.name}"
        sources[fp.stem] = overrides[rel_e] if rel_e in overrides else (pre_sources[fp.stem] if (pre_sources is not None and fp.stem in pre_sources) else (read_text_with_bom(fp) or ""))
    sources.update({Path(r).stem: t for r, t in overrides.items() if PurePosixPath(r).parts[:2] == ("engine", "onegov") and r.endswith(".py")})
    adj = {
        m: {d for d, _ in _extract_engine_deps(pre_imports[m] if (pre_imports is not None and m in pre_imports and pre_sources is not None and pre_sources.get(m) == t) else _py_ast_imports(t), lm) if d != m and d in sources}
        for m, t in sources.items()
    }
    state, stack, seen_cyc = {}, [], set()
    def dfs(u: str) -> None:
        state[u] = 1
        stack.append(u)
        for v in sorted(adj.get(u, ())):
            if state.get(v, 0) == 1:
                cyc = stack[stack.index(v) :] + [v]
                if (set(cyc) & target_stems) and (key := tuple(sorted(set(cyc)))) not in seen_cyc:
                    seen_cyc.add(key)
                    tgt = next(m for m in cyc if m in target_stems)
                    out.append(_vio("LINT_ENGINE_LAYER_VIOLATION", f"engine/onegov/{tgt}.py", 1, f"Engine dependency cycle detected: {' -> '.join(cyc)}", "Break the cycle by moving shared code to L0-L2 or using callback injection."))
            elif state.get(v, 0) == 0:
                dfs(v)
        stack.pop()
        state[u] = 2
    for m in sorted(sources):
        if state.get(m, 0) == 0:
            dfs(m)
    shared = {Path(fn).stem for fn in _parse_shared_files(sources.get("binder", ""))}
    if shared and ("binder" in target_stems or (target_stems & shared)):
        queue, visited = sorted(shared & set(sources)), set(shared)
        while queue:
            for nxt in sorted(adj.get(queue.pop(0), ())):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        for dep in sorted(visited - {"__init__"}):
            if not (0 <= (lv := lm.get(dep, 99)) <= 2):
                out.append(_vio("LINT_ENGINE_SHARED_CLOSURE_LEAK", "engine/onegov/binder.py", 1, f"_SHARED_ENGINE_FILES transitive dependency '{dep}' (L{lv}) escapes L0..L2 closure", "Keep _SHARED_ENGINE_FILES and all its transitive imports strictly inside L0..L2."))
            elif dep not in shared:
                out.append(_vio("LINT_ENGINE_SHARED_CLOSURE_LEAK", "engine/onegov/binder.py", 1, f"_SHARED_ENGINE_FILES transitive dependency '{dep}.py' is missing from binder._SHARED_ENGINE_FILES", "Add missing L0..L2 dependency to _SHARED_ENGINE_FILES or decouple the import."))

def _filter_brownfield(ext: str, out: List[Dict[str, Any]], changed_lines: Set[int], new_non_ex: Set[int], old_content: Optional[str]) -> List[Dict[str, Any]]:
    old_cnt = len(_comment_line_set(old_content.splitlines(), _lex_by_ext(ext, old_content, detect_narrating=False)[0], exempt=False)) if (old_content is not None and any(v["rule_id"] == "LINT_COMMENT_RATIO_EXCEEDED" for v in out)) else None
    return [v for v in out if v["rule_id"] in _ENGINE_GLOBAL_RULES or (v["rule_id"] == "LINT_COMMENT_RATIO_EXCEEDED" and ((len(new_non_ex) > old_cnt) if old_cnt is not None else bool(new_non_ex & changed_lines))) or (v["rule_id"] != "LINT_COMMENT_RATIO_EXCEEDED" and v["line"] in changed_lines)]

def lint_file_content(rel_path: str, content: str, policy: Dict[str, Any], *, repo_root: Optional[Path] = None, layer_map: Optional[Dict[str, int]] = None, changed_lines: Optional[Set[int]] = None, old_content: Optional[str] = None, _check_graph: bool = True, _out_py_imports: Optional[Dict[str, Sequence[PyImport]]] = None, _shared_stems: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    rel, ext = norm_rel(rel_path), Path(rel_path).suffix.lower()
    lcfg = (policy.get("lint") or {}) if isinstance(policy, dict) else {}
    pairs = [["main", "renderer"]] if lcfg.get("canonical_layer_pairs") is None else lcfg["canonical_layer_pairs"]
    block_narr = bool(lcfg.get("block_narrating_comments", True))
    spans, js_toks, py_imps, py_semis = _lex_by_ext(ext, content, detect_narrating=block_narr)
    out: List[Dict[str, Any]] = []
    new_non_ex = _check_comments(rel, content, spans, lcfg, out) if ext in _COMMENT_EXTS else set()
    ban_on = bool(lcfg.get("banned_apis_enabled", True)) and not any(glob_match(rel, str(p)) for p in (lcfg.get("banned_apis_allowlist") or []))
    lay_on = bool(lcfg.get("layer_boundaries_enabled", True))
    if ext in _JS_EXTS:
        check_js_banned_apis(rel, js_toks, out) if ban_on else None
        _check_layer_boundaries(rel, [(resolve_js_targets(rel, sp, repo_root=repo_root, canonical_pairs=pairs), ln) for sp, ln in extract_js_imports(js_toks)], lcfg, out) if lay_on else None
    elif ext in _SFC_EXTS:
        sfc_imps: List[Tuple[Sequence[Tuple[str, bool]], int]] = []
        for blk, sln in extract_sfc_blocks(content).get("script", ()):
            toks, off = lex_js_ts(blk, detect_narrating=False)[0], sln - 1
            check_js_banned_apis(rel, toks, out, line_offset=off) if ban_on else None
            sfc_imps.extend((resolve_js_targets(rel, sp, repo_root=repo_root, canonical_pairs=pairs), ln + off) for sp, ln in extract_js_imports(toks)) if lay_on else None
        _check_layer_boundaries(rel, sfc_imps, lcfg, out) if sfc_imps else None
    elif ext == ".py":
        _check_layer_boundaries(rel, [(_resolve_py_targets(rel, im.module, level=im.level, names=im.names), im.line) for im in py_imps], lcfg, out) if lay_on else None
        _check_py_semicolons(rel, content, out, py_semis) if bool(lcfg.get("block_inline_semicolons", True)) else None
    rparts = PurePosixPath(rel).parts
    if rparts[:2] == ("engine", "onegov") and ext == ".py":
        stem = Path(rel).stem
        if _out_py_imports is not None:
            _out_py_imports[stem] = py_imps
        lm = _resolve_layer_map(repo_root, {rel: content}) if layer_map is None else layer_map
        _check_engine_edges(rel, py_imps, out, lm)
        _check_engine_graph(repo_root, {stem}, {rel: content}, out, lm, pre_sources={stem: content}, pre_imports={stem: py_imps}) if (_check_graph and repo_root is not None) else None
    elif len(rparts) >= 4 and rparts[0] == "skills" and rparts[1].startswith("1gov") and rparts[2] == "scripts" and ext == ".py" and repo_root is not None:
        lm = _resolve_layer_map(repo_root, None) if layer_map is None else layer_map
        if sh_stems := (_shared_stems if _shared_stems is not None else _resolve_shared_stems(repo_root)):
            for dep, ln in _extract_engine_deps(py_imps, lm):
                if dep != "__init__" and dep not in sh_stems:
                    out.append(_vio("LINT_ENGINE_SHARED_CLOSURE_LEAK", rel, ln, f"Bundled skill script imports 'onegov.{dep}', which is absent from binder._SHARED_ENGINE_FILES", "Import from a module in binder._SHARED_ENGINE_FILES or add the L0..L2 module to _SHARED_ENGINE_FILES."))
    brownfield = bool((policy.get("code_quality") or {}).get("brownfield_baseline_mode", True)) if isinstance(policy, dict) else True
    return _filter_brownfield(ext, out, changed_lines, new_non_ex, old_content) if (changed_lines is not None and brownfield) else out

def lint_repo_files(repo_root: Path, rel_paths: Sequence[str], policy: Dict[str, Any], *, layer_map: Optional[Dict[str, int]] = None, old_contents: Optional[Dict[str, Optional[str]]] = None, file_contents: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    root, violations, eng_stems, scanned = Path(repo_root).resolve(), [], set(), 0
    pre_sources: Dict[str, str] = {}
    pre_imports: Dict[str, Sequence[PyImport]] = {}
    lm = _resolve_layer_map(root, file_contents) if layer_map is None else layer_map
    sh_stems = _resolve_shared_stems(root, file_contents)
    for raw in rel_paths:
        rel = norm_rel(raw)
        if PurePosixPath(rel).parts[:1] == (".specify",):
            continue
        text = file_contents[rel] if (file_contents is not None and rel in file_contents) else (read_text_with_bom(fp) if ((fp := root / rel).is_file() and not fp.is_symlink()) else None)
        if text is None:
            continue
        scanned += 1
        is_eng_py = PurePosixPath(rel).parts[:2] == ("engine", "onegov") and rel.endswith(".py")
        if is_eng_py:
            stem = Path(rel).stem
            eng_stems.add(stem)
            pre_sources[stem] = text
        has_old = old_contents is not None and rel in old_contents
        old_txt = old_contents[rel] if has_old else None
        violations.extend(lint_file_content(rel, text, policy, repo_root=root, layer_map=lm, changed_lines=(compute_changed_lines(old_txt, text) if has_old else None), old_content=old_txt, _check_graph=False, _out_py_imports=pre_imports, _shared_stems=sh_stems))
    _check_engine_graph(root, eng_stems, file_contents or {}, violations, lm, pre_sources=pre_sources, pre_imports=pre_imports) if eng_stems else None
    return {"gate_id": "v1-arch-and-comment-lint", "passed": not violations, "files_scanned": scanned, "violation_count": len(violations), "violations": violations}

def count_repo_comments(repo_root: Path, rel_paths: Sequence[str]) -> Dict[str, Any]:
    root, by_file, scanned = Path(repo_root).resolve(), {}, 0
    by_kind = {k: 0 for k in ("legal_spdx", "shebang", "sync_anchor", "pragma", "narrating", "justifying", "invariant")}
    for raw in rel_paths:
        rel, ext = norm_rel(raw), Path(raw).suffix.lower()
        if ext not in _COMMENT_EXTS or not (fp := root / rel).is_file() or fp.is_symlink() or (text := read_text_with_bom(fp)) is None:
            continue
        scanned += 1
        spans, lines = _lex_by_ext(ext, text)[0], text.splitlines()
        for sp in spans:
            by_kind[sp.kind] = by_kind.get(sp.kind, 0) + sum(1 for ln in range(max(1, sp.line), min(len(lines), sp.end_line) + 1) if lines[ln - 1].strip())
        by_file[rel] = {"exempt": len(_comment_line_set(lines, spans, exempt=True)), "non_exempt": len(_comment_line_set(lines, spans, exempt=False)), "non_blank": sum(1 for ln in lines if ln.strip())}
    ex_tot, non_ex_tot = sum(v["exempt"] for v in by_file.values()), sum(v["non_exempt"] for v in by_file.values())
    return {"files_scanned": scanned, "total_comment_lines": ex_tot + non_ex_tot, "exempt_lines": ex_tot, "non_exempt_lines": non_ex_tot, "by_kind": by_kind, "by_file": by_file}

def inspect_engine_architecture(repo_root: Path) -> Dict[str, Any]:
    root = Path(repo_root).resolve()
    eng_dir = root / "engine" / "onegov"
    disk_stems = sorted(fp.stem for fp in eng_dir.glob("*.py") if fp.is_file() and not fp.is_symlink()) if eng_dir.is_dir() else []
    map_stems = sorted(ENGINE_LAYER_MAP)
    binder_src = read_text_with_bom(eng_dir / "binder.py") or "" if (eng_dir / "binder.py").is_file() else ""
    shared_files = _parse_shared_files(binder_src)
    dag_pol = {"lint": {"block_narrating_comments": False, "comment_max_ratio": 1.0, "layer_boundaries_enabled": True, "block_inline_semicolons": True}}
    rep = lint_repo_files(root, [f"engine/onegov/{m}.py" for m in sorted(set(disk_stems) | set(map_stems))], dag_pol)
    return {
        "disk_stems": disk_stems, "map_stems": map_stems, "stems_match": disk_stems == map_stems,
        "shared_files": shared_files, "shared_stems": [Path(fn).stem for fn in shared_files],
        "lint_passed": bool(rep["passed"]), "files_scanned": int(rep["files_scanned"]), "violations": list(rep["violations"]),
    }
