from __future__ import annotations

import ast, posixpath, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_JS_STATIC_RE = re.compile(r"""(?m)\b(import|export)\s+(type\s+)?(?:[\s\S]*?\s+from\s+|)['"]([^'"]+)['"]""")
_JS_REQ_RE = re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_DYN_RE = re.compile(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_C_CMT_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|/\*[\s\S]*?\*/|//[^\n]*')
JS_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts")
JS_IDXS = ("index.ts", "index.tsx", "index.mts", "index.js", "index.jsx", "index.mjs", "index.d.ts")


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _strip_comments(text: str) -> str:
    return _C_CMT_RE.sub(lambda m: m.group(0) if m.group(0)[0] in ('"', "'", "`") else "\n" * m.group(0).count("\n"), text)


def _is_main_guard(t: ast.AST) -> bool:
    if not isinstance(t, ast.Compare) or len(t.ops) != 1 or len(t.comparators) != 1 or not isinstance(t.ops[0], ast.Eq):
        return False
    return any(isinstance(a, ast.Name) and a.id == "__name__" and isinstance(b, ast.Constant) and b.value == "__main__" for a, b in ((t.left, t.comparators[0]), (t.comparators[0], t.left)))


def _is_tc_guard(t: ast.AST) -> bool:
    return (isinstance(t, ast.Name) and t.id == "TYPE_CHECKING") or (isinstance(t, ast.Attribute) and t.attr == "TYPE_CHECKING")


def _py_regex_fallback(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    imps: List[Dict[str, Any]] = []
    for idx, ln in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*import\s+([A-Za-z0-9_.,\s]+)", ln)
        if m:
            for mod in m.group(1).split(","):
                nm = mod.strip().split(" as ")[0].strip()
                if nm:
                    imps.append({"kind": "import", "module": nm, "level": 0, "names": [], "line": idx, "deferred": False, "type_only": False})
        m2 = re.match(r"^\s*from\s+(\.*)([A-Za-z0-9_.]*)\s+import\s+(.+)", ln)
        if m2:
            names = [n.strip().split(" as ")[0].strip() for n in m2.group(3).split(",")]
            imps.append({"kind": "from", "module": m2.group(2), "level": len(m2.group(1)), "names": names, "line": idx, "deferred": False, "type_only": False})
    return imps, (["python:__main__"] if "__name__" in text and "__main__" in text else [])


def extract_python_facts(text: str) -> Tuple[List[Dict[str, Any]], List[str], bool]:
    empty = not any(ln.strip() and not ln.strip().startswith("#") for ln in text.splitlines())
    try:
        tree = ast.parse(text)
    except SyntaxError:
        imps, eps = _py_regex_fallback(text)
        return imps, eps, empty
    imps, eps = [], []
    def _walk(stmts: Sequence[ast.stmt], in_fn: bool, in_tc: bool) -> None:
        for st in stmts:
            ln = getattr(st, "lineno", 1)
            if isinstance(st, ast.Import):
                imps.extend({"kind": "import", "module": a.name, "level": 0, "names": [], "line": ln, "deferred": in_fn, "type_only": in_tc} for a in st.names)
            elif isinstance(st, ast.ImportFrom):
                imps.append({"kind": "from", "module": st.module or "", "level": st.level or 0, "names": [a.name for a in st.names if a.name != "*"], "line": ln, "deferred": in_fn, "type_only": in_tc})
            elif isinstance(st, ast.If):
                if not in_fn and _is_main_guard(st.test):
                    eps.append("python:__main__")
                _walk(st.body, in_fn, in_tc or _is_tc_guard(st.test))
                _walk(st.orelse, in_fn, in_tc)
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _walk(st.body, True, in_tc)
            elif isinstance(st, ast.ClassDef):
                _walk(st.body, in_fn, in_tc)
            elif isinstance(st, ast.Try):
                _walk(st.body, in_fn, in_tc)
                _walk(st.orelse, in_fn, in_tc)
                _walk(st.finalbody, in_fn, in_tc)
                for h in st.handlers:
                    _walk(h.body, in_fn, in_tc)
            elif isinstance(st, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                _walk(st.body, in_fn, in_tc)
                if hasattr(st, "orelse"):
                    _walk(getattr(st, "orelse"), in_fn, in_tc)
    _walk(tree.body, False, False)
    return imps, eps, empty


def extract_js_ts_facts(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    cl, imps, seen = _strip_comments(text), [], set()
    def _add(kind: str, spec: str, pos: int, deferred: bool, to: bool) -> None:
        key = (spec, kind, deferred, to)
        if key not in seen:
            seen.add(key)
            imps.append({"kind": kind, "spec": spec, "line": _line_of(cl, pos), "deferred": deferred, "type_only": to})
    for m in _JS_STATIC_RE.finditer(cl):
        kw, to, spec, snip = m.group(1), bool(m.group(2)), m.group(3).strip(), m.group(0)
        if (kw == "export" and " from " not in snip and "\nfrom " not in snip) or (kw == "import" and "(" in snip.split(spec)[0] and " from " not in snip):
            continue
        _add("re_exports" if kw == "export" else "imports", spec, m.start(), False, to)
    for m in _JS_REQ_RE.finditer(cl):
        _add("require", m.group(1).strip(), m.start(), False, False)
    for m in _JS_DYN_RE.finditer(cl):
        _add("dynamic_import", m.group(1).strip(), m.start(), True, False)
    return imps, []


def extract_shell_facts(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    lines, imps, dvars = text.splitlines(), [], {}
    eps = ["shell:shebang"] if lines and lines[0].startswith("#!") else []
    for idx, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        mv = re.match(r"^([A-Z_][A-Z0-9_]*)=(.+)$", s)
        if mv:
            val = mv.group(2).strip().strip("\"'")
            if any(k in val for k in ("dirname", "${0%", "$0")):
                dvars[mv.group(1)] = "."
            continue
        ms = re.match(r"^\s*(?:source|\.)\s+(.+?)(?:\s+#.*)?$", ln)
        if ms:
            sp = re.sub(r"\$\{?0%/\*\}?/?", "./", re.sub(r'\$\(dirname\s+["\']?\$0["\']?\)/?', "./", ms.group(1).strip().rstrip(";")))
            sp = sp[1 : sp.index(sp[0], 1)] if sp and sp[0] in ('"', "'") and sp[0] in sp[1:] else (sp.split()[0] if sp.split() else "")
            for vn, vb in dvars.items():
                sp = sp.replace(f"${{{vn}}}", vb).replace(f"${vn}", vb)
            if sp.strip() and "$" not in sp:
                imps.append({"kind": "shell_source", "spec": sp.strip(), "line": idx, "deferred": False, "type_only": False})
    return imps, eps


def extract_language_facts(lang: str, text: str) -> Tuple[List[Dict[str, Any]], List[str], bool]:
    if lang == "python":
        return extract_python_facts(text)
    if lang in ("javascript", "typescript"):
        return (*extract_js_ts_facts(text), False)
    if lang == "shell":
        return (*extract_shell_facts(text), False)
    cl = _strip_comments(text)
    if lang == "go":
        eps = ["go:package_main"] if re.search(r"(?m)^\s*package\s+main\b", cl) and re.search(r"(?m)^\s*func\s+main\s*\(", cl) else []
        imps = [{"kind": "go_import", "spec": m.group(1).strip(), "line": _line_of(cl, m.start()), "deferred": False, "type_only": False} for m in re.finditer(r'(?m)^\s*import\s+(?:[A-Za-z_.]\w*\s+)?"([^"]+)"', cl)]
        for blk in re.finditer(r"(?ms)^\s*import\s*\((.*?)\)", cl):
            imps.extend({"kind": "go_import", "spec": m.group(1).strip(), "line": _line_of(cl, blk.start(1) + m.start()), "deferred": False, "type_only": False} for m in re.finditer(r'"([^"]+)"', blk.group(1)))
        return imps, eps, False
    if lang == "rust":
        eps = ["rust:fn_main"] if re.search(r"(?m)^\s*(?:pub\s+)?(?:async\s+)?fn\s+main\s*\(", cl) else []
        imps = [{"kind": "rust_mod", "spec": m.group(1), "line": _line_of(cl, m.start()), "deferred": False, "type_only": False} for m in re.finditer(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*;", cl)]
        imps += [{"kind": "rust_use", "spec": m.group(1), "line": _line_of(cl, m.start()), "deferred": False, "type_only": False} for m in re.finditer(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+((?:crate|super|self)(?:::[A-Za-z_]\w*)+)", cl)]
        return imps, eps, False
    if lang in ("c", "cpp"):
        eps = ["c:main"] if re.search(r"(?m)^(?:int|void)\s+main\s*\(", cl) else []
        imps = [{"kind": "c_include_quote" if m.group(1) == '"' else "c_include_angle", "spec": m.group(2).strip(), "line": _line_of(cl, m.start()), "deferred": False, "type_only": False} for m in re.finditer(r'(?m)^\s*#\s*include\s*(["<])([^">]+)[">]', cl)]
        return imps, eps, False
    return [], [], False


def resolve_js_candidate(rel_cand: str, known: Set[str]) -> Optional[str]:
    n = posixpath.normpath(rel_cand).lstrip("/")
    if n.startswith(".."):
        return None
    if n in known:
        return n
    swaps = ((".js", (".ts", ".tsx")), (".jsx", (".tsx",)), (".mjs", (".mts",)), (".cjs", (".cts",)))
    for suf, reps in swaps:
        if n.endswith(suf):
            hit = next((n[: -len(suf)] + r for r in reps if (n[: -len(suf)] + r) in known), None)
            if hit:
                return hit
    return next((c for c in ([n + e for e in JS_EXTS] + [posixpath.join(n, i) for i in JS_IDXS]) if c in known), None)


def _resolve_js(src: str, spec: str, known: Set[str], base_url: Optional[str], aliases: Dict[str, List[str]]) -> Optional[str]:
    if spec.startswith("."):
        return resolve_js_candidate(posixpath.normpath(posixpath.join(posixpath.dirname(src), spec)), known)
    if spec.startswith("/"):
        return resolve_js_candidate(spec.lstrip("/"), known)
    for al, tgts in aliases.items():
        if "*" in al:
            pre, post = al.split("*", 1)
            if spec.startswith(pre) and spec.endswith(post):
                cap = spec[len(pre) : len(spec) - len(post) if post else len(spec)]
                hit = next((r for t in tgts for r in (resolve_js_candidate(posixpath.join(base_url, t.replace("*", cap)) if base_url else t.replace("*", cap), known),) if r), None)
                if hit:
                    return hit
        elif spec == al:
            hit = next((r for t in tgts for r in (resolve_js_candidate(posixpath.join(base_url, t) if base_url else t, known),) if r), None)
            if hit:
                return hit
    return resolve_js_candidate(posixpath.join(base_url, spec), known) if base_url else None


def _probe_py(mod_path: str, known: Set[str]) -> Optional[str]:
    n = posixpath.normpath(mod_path).lstrip("/")
    return None if (n.startswith("..") or not n or n == ".") else next((c for c in (f"{n}.py", f"{n}/__init__.py") if c in known), None)


def _detect_py_roots(known: Set[str]) -> List[str]:
    roots: List[str] = ["", "src", "engine", "lib", "app"]
    seen = set(roots)
    dyn: Set[str] = set()
    for path in known:
        if path.endswith("/__init__.py"):
            pkg_dir = posixpath.dirname(path)
            parent = posixpath.dirname(pkg_dir)
            if parent and parent not in seen and f"{parent}/__init__.py" not in known:
                dyn.add(parent)
    roots.extend(sorted(dyn))
    return roots


def _resolve_py(src: str, imp: Dict[str, Any], known: Set[str], py_roots: Optional[Sequence[str]] = None) -> List[str]:
    lvl, mod, names, cdir = int(imp.get("level", 0)), str(imp.get("module", "")), list(imp.get("names", [])), posixpath.dirname(src)
    if lvl > 0:
        parts = [p for p in cdir.split("/") if p]
        if lvl - 1 > len(parts):
            return []
        anc, mrel = "/".join(parts[: len(parts) - (lvl - 1)]), mod.replace(".", "/")
        base = posixpath.join(anc, mrel) if (anc and mrel) else (anc or mrel)
        subs = [s for nm in names for s in (_probe_py(posixpath.join(base, nm) if base else nm, known),) if s]
        return subs or ([t] if (base and (t := _probe_py(base, known))) else [])
    base_roots = list(py_roots) if py_roots is not None else _detect_py_roots(known)
    mrel, roots = mod.replace(".", "/"), base_roots + ([cdir] if cdir and cdir not in base_roots else [])
    if imp.get("kind") == "from" and names:
        subs = [s for r in roots for nm in names for s in (_probe_py(posixpath.join(r, mrel, nm) if r else posixpath.join(mrel, nm), known),) if s]
        if subs:
            return subs
    return next(([t] for r in roots if (t := _probe_py(posixpath.join(r, mrel) if r else mrel, known))), [])


def _resolve_rust(src: str, imp: Dict[str, Any], known: Set[str]) -> Optional[str]:
    cdir, stem, spec = posixpath.dirname(src), Path(src).stem, str(imp.get("spec", ""))
    if imp.get("kind") == "rust_mod":
        cands = [posixpath.join(cdir, f"{spec}.rs") if cdir else f"{spec}.rs", posixpath.join(cdir, spec, "mod.rs") if cdir else f"{spec}/mod.rs"]
        if stem not in ("mod", "lib", "main"):
            cands.append(posixpath.join(cdir, stem, f"{spec}.rs"))
        return next((posixpath.normpath(c) for c in cands if posixpath.normpath(c) in known), None)
    segs = [s for s in spec.split("::") if s]
    if not segs or segs[0] not in ("crate", "self", "super"):
        return None
    anc = ("src" if any(f.startswith("src/") for f in known) else "") if segs[0] == "crate" else (cdir if segs[0] == "self" else posixpath.dirname(cdir))
    for k in range(len(segs) - 1, 0, -1):
        base = posixpath.join(anc, "/".join(segs[1 : k + 1])) if anc else "/".join(segs[1 : k + 1])
        hit = next((posixpath.normpath(c) for c in (f"{base}.rs", f"{base}/mod.rs") if posixpath.normpath(c) in known), None)
        if hit:
            return hit
    return None


def _resolve_one(lang: str, src: str, imp: Dict[str, Any], spec: str, known: Set[str], base_url: Optional[str], aliases: Dict[str, List[str]], go_mod: Optional[str], go_dirs: Dict[str, List[str]], py_roots: Optional[Sequence[str]] = None) -> List[str]:
    if lang == "python":
        return _resolve_py(src, imp, known, py_roots)
    if lang in ("javascript", "typescript"):
        t = _resolve_js(src, spec, known, base_url, aliases)
        return [t] if t else []
    if lang == "go" and go_mod:
        return go_dirs.get("", []) if spec == go_mod else (go_dirs.get(spec[len(go_mod) + 1 :].strip("/"), []) if spec.startswith(go_mod + "/") else [])
    if lang == "rust":
        t = _resolve_rust(src, imp, known)
        return [t] if t else []
    cdir = posixpath.dirname(src)
    if lang in ("c", "cpp"):
        cands = (posixpath.join(cdir, spec), spec, posixpath.join("include", spec), posixpath.join("src", spec))
        hit = next((posixpath.normpath(c) for c in cands if not posixpath.normpath(c).startswith("..") and posixpath.normpath(c) in known), None)
        return [hit] if hit else []
    if lang == "shell":
        cands = (posixpath.join(cdir, spec), spec.lstrip("./"))
        hit = next((posixpath.normpath(c) for c in cands if not posixpath.normpath(c).startswith("..") and posixpath.normpath(c) in known), None)
        return [hit] if hit else []
    return []


def build_dependency_edges(file_facts: Dict[str, Dict[str, Any]], known: Set[str], base_url: Optional[str], aliases: Dict[str, List[str]], go_mod: Optional[str], go_dirs: Dict[str, List[str]]) -> Tuple[List[Dict[str, Any]], Dict[str, Set[str]], Dict[str, Set[str]], Dict[str, Set[str]], Dict[str, List[str]], Dict[str, List[str]]]:
    edges, seen, py_roots = [], set(), _detect_py_roots(known)
    adj, rev, rt = {p: set() for p in file_facts}, {p: set() for p in file_facts}, {p: set() for p in file_facts}
    loc_m, ext_m = {p: [] for p in file_facts}, {p: [] for p in file_facts}
    for src, facts in sorted(file_facts.items()):
        ext_seen: Set[str] = set()
        for imp in facts["raw_imports"]:
            spec = str(imp.get("spec") or imp.get("module") or "")
            tgts = _resolve_one(facts["language"], src, imp, spec, known, base_url, aliases, go_mod, go_dirs, py_roots)
            if not tgts:
                if spec and spec not in ext_seen and not spec.startswith("."):
                    ext_seen.add(spec)
                    ext_m[src].append(spec)
                continue
            d, to, kind, ln = bool(imp.get("deferred")), bool(imp.get("type_only")), str(imp.get("kind", "imports")), int(imp.get("line", 1))
            for tgt in tgts:
                if tgt not in file_facts or (src, tgt, kind) in seen:
                    continue
                seen.add((src, tgt, kind))
                edges.append({"source": src, "target": tgt, "kind": kind, "line": ln, "deferred": d, "type_only": to})
                adj[src].add(tgt)
                rev[tgt].add(src)
                if not d and not to:
                    rt[src].add(tgt)
                if tgt not in loc_m[src]:
                    loc_m[src].append(tgt)
    return edges, adj, rev, rt, loc_m, ext_m
