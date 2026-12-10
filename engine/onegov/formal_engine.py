"""1GOV Layer 5 Built-In Zero-Dependency V3/V4 6-Layer Anti-Forgery Formal Engine & Safe V2 PYTHONPATH Guard."""
from __future__ import annotations

import argparse, ast, collections, importlib.util, inspect, io, itertools, json, os, re, secrets, shutil, subprocess, sys, tempfile, tokenize, types
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    if (_ENG_DIR := str(Path(__file__).resolve().parents[1])) not in sys.path:
        sys.path.insert(0, _ENG_DIR)

from onegov.common import atomic_write_json, glob_match, is_protected_governance_rel, norm_rel, redact_secrets
from onegov.roles_flow import compute_repo_snapshot_sha
from onegov.targets import has_git_dir_part, path_is_within

_V3_TOOLS, _V4_TOOLS = ("tlc", "quint", "z3", "alloy"), ("lake", "lean", "coqchk", "kani")
TOOLCHAIN_ALIASES: Dict[str, Tuple[str, ...]] = {"tla-plus": ("tlc",), "lean4": ("lake", "lean"), "kani": ("kani", "cargo-kani")}
_SKIP_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv"})
_EXPLICIT_SHADOW_STEMS = frozenset({
    "site", "runpy", "sitecustomize", "usercustomize", "unittest", "pytest", "doctest", "onegov", "encodings", "pkgutil", "zipimport", "importlib",
    "io", "codecs", "abc", "os", "sys", "builtins", "re", "json", "subprocess", "shutil", "tempfile", "pathlib", "hashlib", "hmac", "types", "typing",
    "functools", "itertools", "collections", "inspect", "traceback", "warnings", "logging", "argparse", "struct", "stat", "glob", "fnmatch", "time", "datetime", "threading", "signal", "ast", "gc",
})
_FORBIDDEN_SHADOW_STEMS = frozenset(s.lower() for s in (_EXPLICIT_SHADOW_STEMS | frozenset(getattr(sys, "stdlib_module_names", frozenset()))))
_NOT_IMPL_NAME = "NotImplemented" + "Error"
_MARKER_COMMENT_RE = re.compile(r"\b(?:" + "TO" + "DO|" + "FIX" + r"ME)\b", re.I)
_SAFE_STDLIB = frozenset({"math", "itertools", "functools", "collections", "dataclasses", "enum", "typing", "re", "json", "copy", "fractions", "decimal", "bisect", "heapq", "statistics", "string", "datetime", "hashlib", "hmac", "struct", "zlib", "base64", "numbers", "abc"})
_ALL_STDLIB = _FORBIDDEN_SHADOW_STEMS | frozenset({"posix", "nt", "operator", "traceback", "linecache", "pdb", "bdb", "pty", "sqlite3", "tarfile", "zipfile", "gzip", "bz2", "lzma", "webbrowser", "platform", "sysconfig", "fileinput", "shelve", "dbm", "atexit", "faulthandler", "weakref", "mmap", "fcntl", "resource", "termios", "ctypes", "subprocess", "multiprocessing", "socket", "urllib", "http", "pickle", "marshal", "code", "concurrent", "asyncio", "types"})
_DISALLOWED_STDLIB, _BANNED_PKG_ROOTS = (_ALL_STDLIB - _SAFE_STDLIB), frozenset({"onegov", "mock", "pytest", "unittest"})
_BANNED_CALLS = frozenset({"exec", "eval", "compile", "__import__", "open", "getattr", "setattr", "delattr", "vars", "globals", "locals", "dir", "breakpoint", "input", "memoryview", "exit", "quit", "MagicMock", "patch", "attrgetter", "methodcaller"})
_BANNED_NAMES = _BANNED_CALLS | frozenset({"builtins", "__builtins__", "bltns", _NOT_IMPL_NAME})
_BANNED_ATTRS = _BANNED_CALLS | frozenset({
    "_exit", "_getframe", "f_locals", "f_globals", "f_back", "f_code", "gi_frame", "cr_frame", "ag_frame", "tb_frame",
    "stack", "trace", "modules", "system", "popen", "write_text", "write_bytes", "unlink", "remove", "replace",
    "currentframe", "get_objects", "get_referrers", "get_referents", "settrace", "setprofile", "bltns", "weakref",
    "os", "sys", "_os", "_sys", "inspect", "gc", "builtins", "importlib", "subprocess", "shutil", "pathlib",
    "io", "posix", "nt", "codecs", "traceback", "operator", "ctypes", "pickle", "marshal", "runpy", "types",
})

def expand_formal_toolchains(rigor: str, policy: Dict[str, Any]) -> Tuple[List[str], Dict[str, str]]:
    lvl = rigor.strip().upper()
    opt = (policy.get("verification") or {}).get("optional_toolchains", {}) if isinstance(policy, dict) else {}
    raw = (_V3_TOOLS if lvl == "V3" else _V4_TOOLS) + tuple(opt.get("model_check" if lvl == "V3" else "formal_proof", []) or [])
    cands = list(dict.fromkeys(exp for item in raw if (tok := str(item or "").strip()) for exp in TOOLCHAIN_ALIASES.get(tok.lower(), (tok,))))
    return cands, {t: found for t in cands if (found := shutil.which(t))}
def resolve_formal_target_files(repo_root: Path, mods: Sequence[str]) -> Tuple[List[str], List[str]]:
    res_f, miss, all_f = [], [], None
    for pat in mods:
        n = norm_rel(pat)
        if any(c in n for c in "*?["):
            if all_f is None:
                all_f = [norm_rel(str((Path(r) / f).relative_to(repo_root))) for r, ds, fs in os.walk(repo_root) for _ in [ds.__setitem__(slice(None), sorted(d for d in ds if d not in _SKIP_DIRS))] for f in sorted(fs)]
            hits = [f for f in all_f if glob_match(f, n)]
            res_f.extend(h for h in hits if h not in res_f) if hits else miss.append(pat)
        elif (repo_root / n).exists():
            res_f.append(n) if n not in res_f else None
        else:
            miss.append(pat)
    return res_f, miss

def _validate_one_v2_dir(repo_real: Path, raw_d: str) -> Tuple[Optional[str], Optional[str]]:
    d, ns = str(raw_d or "").strip(), str(raw_d or "").strip().replace("\\", "/")
    if not d or "\x00" in d:
        return None, "FORBIDDEN_V2_PYTHONPATH_INVALID: empty or NUL directory entry"
    if Path(d).is_absolute() or ns.startswith(("/", "~")) or (len(ns) >= 2 and ns[1] == ":"):
        return None, f"FORBIDDEN_V2_PYTHONPATH_ABSOLUTE: '{d}' must be repo-relative"
    if ".." in (parts := [p for p in ns.split("/") if p and p != "."]):
        return None, f"FORBIDDEN_V2_PYTHONPATH_TRAVERSAL: '..' forbidden in '{d}'"
    cur = repo_real
    for part in parts:
        if (cur := cur / part).is_symlink():
            return None, f"FORBIDDEN_V2_PYTHONPATH_SYMLINK: '{d}' traverses symlink '{part}'"
    if not cur.is_dir():
        return None, f"FORBIDDEN_V2_PYTHONPATH_NOT_DIR: '{d}' is not an existing directory"
    phys = Path(os.path.realpath(str(cur)))
    in_p, rel = path_is_within(phys, repo_real, strict_allow=True)
    if not in_p or not path_is_within(cur, repo_real, strict_allow=True, follow_symlinks=False)[0] or rel is None:
        return None, f"FORBIDDEN_V2_PYTHONPATH_ESCAPE: '{d}' escapes repository root"
    if has_git_dir_part(phys) or (rel and is_protected_governance_rel(rel)):
        return None, f"FORBIDDEN_V2_PYTHONPATH_PROTECTED: '{d}' touches protected governance path"
    try:
        for ent in sorted(phys.iterdir(), key=lambda x: x.name):
            if ent.is_symlink():
                return None, f"FORBIDDEN_PYTHONPATH_SYMLINK_ENTRY: symlink '{ent.name}' forbidden inside '{d}'"
            nm = ent.name.lower()
            if nm.endswith(".pth"):
                return None, f"FORBIDDEN_V2_PYTHONPATH_PTH: '{ent.name}' forbidden in '{d}'"
            if (ent.is_dir() or nm.endswith((".py", ".pyc", ".pyo", ".so", ".pyd"))) and nm.split(".", 1)[0] in _FORBIDDEN_SHADOW_STEMS:
                return None, f"FORBIDDEN_V2_PYTHONPATH_SHADOW: '{ent.name}' shadows startup/stdlib/runner module in '{d}'"
    except OSError as exc:
        return None, f"FORBIDDEN_V2_PYTHONPATH_UNREADABLE: {exc}"
    return str(phys), None
def validate_v2_pythonpaths(repo_root: Path, raw_dirs: Sequence[str], *, auto_src: bool = False) -> Tuple[List[str], Optional[str]]:
    """Validate repo-relative V2 PYTHONPATH dirs against traversal, symlinks, startup hooks & shadowing."""
    repo_real, items = Path(os.path.realpath(str(repo_root))), (raw_dirs.split(",") if isinstance(raw_dirs, str) else list(raw_dirs))
    if not items:
        if auto_src and (repo_real / "src").is_dir() and not (repo_real / "src").is_symlink():
            abs_src, err = _validate_one_v2_dir(repo_real, "src")
            return ([abs_src], None) if (abs_src and err is None) else ([], None)
        return [], None
    out: List[str] = []
    for raw in items:
        abs_p, err = _validate_one_v2_dir(repo_real, raw)
        if err or abs_p is None:
            return [], err or "FORBIDDEN_V2_PYTHONPATH_INVALID"
        out.append(abs_p) if abs_p not in out else None
    return out, None

def _is_pass_ellip(stmt: ast.AST) -> bool:
    return isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
def _banned_import_root(root: str) -> bool:
    return root.startswith("_") or root.lower() in _BANNED_PKG_ROOTS or root.lower() in _DISALLOWED_STDLIB
def audit_formal_proof_ast(path: Path) -> List[str]:
    """Layer 3 pre-import AST static audit blocking escape hatches, wildcards, dunders, mocks & stubs."""
    try:
        src = Path(path).read_text(encoding="utf-8")
        viols = [f"FORMAL_AST_FORBIDDEN: unfinished marker comment at line {t.start[0]}" for t in tokenize.generate_tokens(io.StringIO(src).readline) if t.type == tokenize.COMMENT and _MARKER_COMMENT_RE.search(t.string)]
        tree = ast.parse(src, filename=str(path))
    except (OSError, tokenize.TokenError, SyntaxError) as exc:
        return [f"FORMAL_AST_PARSE_ERROR: {exc}"]
    for node in ast.walk(tree):
        ln = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            viols.extend(f"FORMAL_AST_FORBIDDEN: banned import '{a.name}' (line {ln})" for a in node.names if _banned_import_root(a.name.split(".")[0]))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if any(a.name == "*" for a in node.names):
                viols.append(f"FORMAL_AST_FORBIDDEN: wildcard import from '{mod}' (line {ln})")
            if mod == "__future__":
                viols.extend(f"FORMAL_AST_FORBIDDEN: banned __future__ import '{a.name}' (line {ln})" for a in node.names if a.name != "annotations")
            else:
                if mod and _banned_import_root(mod.split(".")[0]):
                    viols.append(f"FORMAL_AST_FORBIDDEN: banned import-from '{mod}' (line {ln})")
                viols.extend(f"FORMAL_AST_FORBIDDEN: banned imported member '{a.name}' from '{mod}' (line {ln})" for a in node.names if a.name != "*" and (a.name.startswith("_") or a.name in _BANNED_NAMES or a.name in _BANNED_ATTRS or a.name in _DISALLOWED_STDLIB or a.name.lower() in _BANNED_PKG_ROOTS))
        elif isinstance(node, ast.Name) and node.id in _BANNED_NAMES:
            viols.append(f"FORMAL_AST_FORBIDDEN: banned identifier '{node.id}' (line {ln})")
        elif isinstance(node, ast.Attribute) and (node.attr.startswith("__") or node.attr in _BANNED_ATTRS):
            viols.append(f"FORMAL_AST_FORBIDDEN: banned attribute '.{node.attr}' (line {ln})")
        elif isinstance(node, ast.Call):
            fn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            if fn in _BANNED_CALLS:
                viols.append(f"FORMAL_AST_FORBIDDEN: banned call '{fn}()' (line {ln})")
        elif isinstance(node, ast.ExceptHandler) and len(node.body) == 1 and _is_pass_ellip(node.body[0]):
            viols.append(f"FORMAL_AST_FORBIDDEN: empty except handler (line {ln})")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body[1:] if (node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)) else node.body
            if len(body) == 1 and (_is_pass_ellip(body[0]) or (isinstance(body[0], ast.Raise) and body[0].exc is not None and _NOT_IMPL_NAME in ast.dump(body[0].exc))):
                viols.append(f"FORMAL_AST_FORBIDDEN: stub function body '{node.name}()' (line {ln})")
    return list(dict.fromkeys(viols))

def _freeze_state(val: Any) -> Any:
    if isinstance(val, (bool, int, float, str, bytes, type(None))):
        return (type(val).__name__, val)
    if isinstance(val, (tuple, list)):
        return (type(val).__name__, tuple(_freeze_state(x) for x in val))
    if isinstance(val, (set, frozenset)):
        return ("set", tuple(sorted((_freeze_state(x) for x in val), key=repr)))
    return ("dict", tuple(sorted(((_freeze_state(k), _freeze_state(v)) for k, v in val.items()), key=repr))) if isinstance(val, dict) else (type(val).__name__, repr(val))
def _unpack_next_states(res: Any, init_is_seq: bool) -> List[Any]:
    return [] if res is None else (list(res) if (isinstance(res, types.GeneratorType) or (isinstance(res, (list, set)) and not init_is_seq)) else [res])

def run_builtin_v3_bmc(model: Dict[str, Any]) -> Dict[str, Any]:
    """Layers 1-2: engine-owned BFS bounded model checker with mandatory negative witnesses & state-change floor."""
    if not isinstance(model, dict):
        return {"passed": False, "name": "", "error": "FORMAL_V3_INVALID_MODEL: model must be a dict"}
    name = str(model.get("name") or "").strip() or "unnamed_v3_model"
    fail = lambda err, **kw: {"passed": False, "name": name, "error": err, **kw}
    inits, acts, invs, bads = model.get("initial_states"), model.get("actions"), model.get("invariants"), model.get("invalid_states")
    max_s, max_d, allow_dl = int(model.get("max_states", 5000)), int(model.get("max_depth", 32)), bool(model.get("allow_deadlocks", False))
    if not isinstance(inits, (list, tuple)) or not inits or not isinstance(acts, dict) or not acts or not all(callable(v) for v in acts.values()) or not isinstance(invs, dict) or not invs or not all(callable(v) for v in invs.values()):
        return fail(f"FORMAL_V3_INVALID_MODEL: '{name}' requires non-empty initial_states, actions, and invariants")
    if not isinstance(bads, (list, tuple)) or not bads:
        return fail(f"FORMAL_V3_VACUOUS_INVARIANT: '{name}' requires non-empty invalid_states witnesses")
    for inv_name, inv_fn in invs.items():
        if not any(not bool(inv_fn(bs)) for bs in bads):
            return fail(f"FORMAL_V3_VACUOUS_INVARIANT: invariant '{inv_name}' never returned False on invalid_states")
    init_is_seq, queue, visited = isinstance(inits[0], (list, set)), collections.deque(), set()
    for s0 in inits:
        if (k0 := _freeze_state(s0)) not in visited:
            visited.add(k0)
            queue.append((s0, 0, []))
    explored = verified = changed = deadlocks = 0
    truncated = False
    while queue:
        cur_s, depth, trace = queue.popleft()
        cur_k, explored = _freeze_state(cur_s), explored + 1
        for inv_name, inv_fn in invs.items():
            if not bool(inv_fn(cur_s)):
                return fail(f"FORMAL_V3_INVARIANT_VIOLATED: '{inv_name}' failed at depth {depth}", counterexample={"state": repr(cur_s), "trace": trace, "invariant": inv_name}, states_explored=explored, transitions_verified=verified, changed_transitions=changed)
        if depth >= max_d:
            continue
        enabled = 0
        for act_name, act_fn in acts.items():
            for nxt in _unpack_next_states(act_fn(cur_s), init_is_seq):
                enabled, verified, nxt_k = enabled + 1, verified + 1, _freeze_state(nxt)
                changed += int(nxt_k != cur_k)
                if nxt_k not in visited:
                    if len(visited) >= max_s:
                        truncated = True
                    else:
                        visited.add(nxt_k)
                        queue.append((nxt, depth + 1, [*trace, act_name]))
        if enabled == 0:
            deadlocks += 1
            if not allow_dl:
                return fail(f"FORMAL_V3_DEADLOCK: deadlock at depth {depth}", counterexample={"state": repr(cur_s), "trace": trace}, states_explored=explored, transitions_verified=verified, changed_transitions=changed)
    if explored < 2 or changed < 1:
        return fail(f"FORMAL_TRIVIAL_SEARCH_SPACE: V3 model '{name}' requires states_explored>=2 and changed_transitions>=1 (got states={explored}, changed={changed})", states_explored=explored, transitions_verified=verified, changed_transitions=changed)
    return {"passed": True, "name": name, "states_explored": explored, "transitions_verified": verified, "changed_transitions": changed, "invariants_checked": len(invs), "invalid_witnesses_checked": len(bads), "deadlocks": deadlocks, "truncated": truncated}

def _invoke_point(func: Any, pt: Any) -> Any:
    try:
        params = list(inspect.signature(func).parameters.values())
    except (ValueError, TypeError):
        return func(pt)
    pos = [p for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    var_pos, var_kw = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params), any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    if isinstance(pt, dict):
        return func(**pt) if ((set(pt) <= {p.name for p in params} and pt) or (var_kw and not pos)) else func(pt)
    return (func(pt) if (len(pos) == 1 and not var_pos and len(pt) != 1) else (func(*pt) if (len(pos) == len(pt) or var_pos) else func(pt))) if isinstance(pt, tuple) else func(pt)
def _expand_v4_domain(domain: Any, bads: Sequence[Any]) -> Iterable[Any]:
    if isinstance(domain, dict):
        keys = list(domain.keys())
        return ({k: v for k, v in zip(keys, combo)} for combo in itertools.product(*(domain[k] for k in keys)))
    seq = list(domain)
    if not seq:
        return ()
    if all(isinstance(ax, (list, set, frozenset, range)) for ax in seq):
        return itertools.product(*seq)
    w0 = bads[0] if bads else None
    return itertools.product(*seq) if (all(isinstance(ax, tuple) for ax in seq) and len(seq) >= 2 and (len(seq) < 4 or (isinstance(w0, tuple) and len(w0) == len(seq) and len(seq) != len(seq[0])))) else seq

def run_builtin_v4_exhaustive(proof: Dict[str, Any]) -> Dict[str, Any]:
    """Layers 1-2: engine-owned finite-domain exhaustive/algebraic prover with negative witnesses & image floor."""
    if not isinstance(proof, dict):
        return {"passed": False, "name": "", "error": "FORMAL_V4_INVALID_PROOF: proof must be a dict"}
    name, kind = str(proof.get("name") or "").strip() or "unnamed_v4_proof", str(proof.get("kind") or "exhaustive").strip().lower()
    fail = lambda err, **kw: {"passed": False, "name": name, "error": err, **kw}
    if kind not in ("exhaustive", "algebraic", "inductive"):
        return fail(f"FORMAL_V4_INVALID_PROOF: invalid kind '{kind}'")
    props = {**({"property_fn": proof["property_fn"]} if callable(proof.get("property_fn")) else {}), **({str(k): v for k, v in proof["axioms"].items() if callable(v)} if isinstance(proof.get("axioms"), dict) else {})}
    dom, bads, fn, max_pts = proof.get("domain"), proof.get("falsifying_inputs"), proof.get("fn"), int(proof.get("max_points", 50000))
    if not props or not isinstance(dom, (list, tuple, dict)) or not dom or (fn is not None and not callable(fn)):
        return fail(f"FORMAL_V4_INVALID_PROOF: '{name}' requires non-empty domain and callable property_fn/axioms")
    if not isinstance(bads, (list, tuple)) or not bads:
        return fail(f"FORMAL_V4_VACUOUS_PROPERTY: '{name}' requires non-empty falsifying_inputs witnesses")
    for pname, pfn in props.items():
        if not any(not bool(_invoke_point(pfn, bp)) for bp in bads):
            return fail(f"FORMAL_V4_VACUOUS_PROPERTY: property '{pname}' never returned False on falsifying_inputs")
    checked, outputs = 0, set()
    for pt in _expand_v4_domain(dom, bads):
        if (checked := checked + 1) > max_pts:
            return fail(f"FORMAL_V4_DOMAIN_LIMIT_EXCEEDED: exceeded max_points={max_pts}", domain_points_checked=checked)
        outputs.add(_freeze_state(_invoke_point(fn, pt))) if fn is not None else None
        for pname, pfn in props.items():
            if not bool(_invoke_point(pfn, pt)):
                return fail(f"FORMAL_V4_COUNTEREXAMPLE: property '{pname}' failed on point {pt!r}", counterexample={"point": repr(pt), "property": pname}, domain_points_checked=checked)
    if checked < 4:
        return fail(f"FORMAL_TRIVIAL_SEARCH_SPACE: V4 proof '{name}' requires domain_points_checked>=4 (got {checked})", domain_points_checked=checked)
    if fn is not None and len(outputs) < 2:
        return fail(f"FORMAL_V4_CONSTANT_IMAGE: V4 proof '{name}' fn produced <2 distinct outputs ({len(outputs)})", domain_points_checked=checked, distinct_outputs=len(outputs))
    return {"passed": True, "name": name, "kind": kind, "domain_points_checked": checked, "distinct_outputs": len(outputs) if fn is not None else None, "properties_checked": len(props), "falsifying_witnesses_checked": len(bads)}

def discover_builtin_proof_files(repo_root: Path, rigor: str, resolved_files: Sequence[str], *, formal_spec: Optional[str] = None) -> List[Path]:
    pref, repo_real, cands = ("v3_" if rigor.strip().upper() == "V3" else "v4_"), Path(os.path.realpath(str(repo_root))), []
    if formal_spec and str(formal_spec).strip():
        for raw in (x.strip() for x in str(formal_spec).split(",") if x.strip()):
            phys = Path(os.path.realpath(str(Path(raw) if Path(raw).is_absolute() else (repo_real / raw))))
            found = (sorted(phys.glob(f"{pref}*.py")) if phys.is_dir() else ([phys] if phys.is_file() and phys.suffix == ".py" else [])) if path_is_within(phys, repo_real, strict_allow=True)[0] else []
            if not found:
                return []
            cands.extend(found)
    else:
        for d in (repo_real / "formal", repo_real / "tests" / "formal"):
            cands.extend(sorted(d.glob(f"{pref}*.py"))) if (d.is_dir() and not d.is_symlink()) else None
        cands.extend(fp for rf in resolved_files if (fp := Path(os.path.realpath(str(repo_real / rf)))).is_file() and fp.suffix == ".py" and fp.name.startswith(pref))
    return [Path(rp) for rp in dict.fromkeys(os.path.realpath(str(p)) for p in cands) if Path(rp).is_file() and path_is_within(Path(rp), repo_real, strict_allow=True)[0]]

def execute_formal_in_isolation(rigor: str, proof_files: Sequence[Path], target_files: Sequence[Path], repo_root: Path, *, phase: str = "impl", timeout: int = 120) -> Dict[str, Any]:
    """Layers 3-5: AST-audit, snapshot repo, run isolated python3 -I worker & read private parent-owned report."""
    lvl, eff_phase = rigor.strip().upper(), (phase or "impl").strip().lower()
    backend, repo_real = ("builtin_python_bmc" if lvl == "V3" else "builtin_python_exhaustive"), Path(os.path.realpath(str(repo_root)))
    fail = lambda err, **kw: {"passed": False, "skipped": False, "rigor": lvl, "phase": eff_phase, "backend": backend, "error": err, **kw}
    p_paths, t_paths = [Path(os.path.realpath(str(p))) for p in proof_files], [Path(os.path.realpath(str(t))) for t in target_files]
    if not p_paths:
        return fail(f"FORMAL_PROOF_FILES_MISSING_{lvl}: no proof files provided")
    for pf in p_paths:
        if not pf.is_file():
            return fail(f"FORMAL_PROOF_FILE_NOT_FOUND: {pf}")
        if ast_viols := audit_formal_proof_ast(pf):
            return fail(ast_viols[0] if ast_viols[0].startswith("FORMAL_AST_") else f"FORMAL_AST_FORBIDDEN: {ast_viols[0]}", ast_violations=ast_viols)
    pre_sha, nonce = compute_repo_snapshot_sha(repo_real), secrets.token_hex(8)
    with tempfile.TemporaryDirectory(prefix="1gov-formal-") as tmp_dir:
        rep_out = Path(tmp_dir) / f"report-{nonce}.json"
        cmd = [sys.executable, "-I", str(Path(__file__).resolve()), "--rigor", lvl, "--phase", eff_phase, "--repo", str(repo_real), "--report-out", str(rep_out), "--nonce", nonce, "--proofs", *[str(p) for p in p_paths], *(["--targets", *[str(t) for t in t_paths]] if t_paths else [])]
        try:
            proc = subprocess.run(cmd, cwd=str(repo_real), env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")}, capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return fail(f"FORMAL_TIMEOUT_{lvl}: exceeded {timeout}s")
        post_sha = compute_repo_snapshot_sha(repo_real)
        if post_sha != pre_sha:
            return fail(f"FORMAL_PROOF_MUTATED_REPO: repo changed during {lvl} proof ({pre_sha[:12]} != {post_sha[:12]})")
        if not rep_out.is_file() or rep_out.is_symlink():
            return fail("FORMAL_REPORT_MISSING: isolated worker exited without writing private report", exit_code=proc.returncode, stderr=redact_secrets((proc.stderr or "")[-800:])[0])
        try:
            rep = json.loads(rep_out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return fail(f"FORMAL_REPORT_CORRUPT: {exc}")
    if not isinstance(rep, dict) or rep.get("nonce") != nonce:
        return fail("FORMAL_REPORT_NONCE_MISMATCH: untrusted worker report")
    if rep.get("passed") is True and proc.returncode != 0:
        return fail(f"FORMAL_WORKER_NONZERO_EXIT: worker exited {proc.returncode}", exit_code=proc.returncode)
    return {k: v for k, v in rep.items() if k != "nonce"} | {"skipped": False, "repo_snapshot_sha": post_sha}

def _worker_run_proofs(lvl: str, eff_phase: str, proof_paths: Sequence[Path], target_reals: Set[str]) -> Tuple[bool, Optional[str], List[Dict[str, Any]], Dict[str, int]]:
    attr_name, runner = ("V3_MODELS", run_builtin_v3_bmc) if lvl == "V3" else ("V4_PROOFS", run_builtin_v4_exhaustive)
    traced, pcache, results = {t: 0 for t in target_reals}, {}, []
    def _line_tr(frame: Any, event: str, _arg: Any) -> Any:
        if event == "line" and (rp := pcache.get(frame.f_code.co_filename, "")) in traced:
            traced[rp] += 1
        return _line_tr
    def _call_tr(frame: Any, event: str, _arg: Any) -> Any:
        if event != "call":
            return None
        fn = frame.f_code.co_filename
        rp = pcache[fn] if fn in pcache else pcache.setdefault(fn, "" if (not fn or fn.startswith("<")) else os.path.realpath(fn))
        return _line_tr if rp in traced else None
    for idx, pf in enumerate(proof_paths):
        if ast_viols := audit_formal_proof_ast(pf):
            return False, (ast_viols[0] if ast_viols[0].startswith("FORMAL_AST_") else f"FORMAL_AST_FORBIDDEN: {ast_viols[0]}"), results, traced
        spec = importlib.util.spec_from_file_location(f"_onegov_proof_{idx}", str(pf))
        if spec is None or spec.loader is None:
            return False, f"FORMAL_PROOF_LOAD_FAILED: {pf}", results, traced
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod.__name__] = mod
        spec.loader.exec_module(mod)
        decls = getattr(mod, attr_name, None)
        if not isinstance(decls, (list, tuple)) or not decls:
            return False, f"FORMAL_NO_PROOF_DECLARATIONS: '{pf.name}' must define non-empty {attr_name}", results, traced
        sys.settrace(_call_tr) if (eff_phase == "impl" and target_reals) else None
        try:
            for item in decls:
                results.append(res := runner(item))
                if not res.get("passed"):
                    return False, str(res.get("error") or f"FORMAL_{lvl}_FAILED"), results, traced
        finally:
            sys.settrace(None)
    if eff_phase == "impl" and (not target_reals or any(traced.get(t, 0) < 1 for t in target_reals)):
        names = ", ".join(Path(u).name for u in sorted(target_reals) if traced.get(u, 0) < 1) or "target_files"
        return False, f"FORMAL_TARGET_NOT_EXERCISED: impl-phase proof executed 0 lines in {names}", results, traced
    return True, None, results, traced
def _worker_main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="formal_engine.py", allow_abbrev=False)
    for fl, kw in (("--rigor", {"required": True}), ("--phase", {"default": "impl"}), ("--repo", {"required": True}), ("--report-out", {"required": True}), ("--nonce", {"default": ""}), ("--proofs", {"nargs": "+", "required": True}), ("--targets", {"nargs": "*", "default": []})):
        p.add_argument(fl, **kw)
    args = p.parse_args(argv)
    lvl, eff_phase, nonce = args.rigor.strip().upper(), args.phase.strip().lower(), args.nonce
    repo_real, rep_out = Path(os.path.realpath(args.repo)), Path(args.report_out)
    proof_paths, target_reals = [Path(os.path.realpath(x)) for x in args.proofs], {os.path.realpath(x) for x in args.targets}
    del p, args
    sys.argv[1:] = []
    for d in reversed([str(repo_real), *validate_v2_pythonpaths(repo_real, (), auto_src=True)[0]]):
        sys.path.insert(0, d) if d not in sys.path else None
    backend = "builtin_python_bmc" if lvl == "V3" else "builtin_python_exhaustive"
    try:
        ok, err, results, traced = _worker_run_proofs(lvl, eff_phase, proof_paths, target_reals)
    except Exception as exc:
        ok, err, results, traced = False, f"FORMAL_PROOF_EXEC_ERROR: {type(exc).__name__}: {exc}", [], {t: 0 for t in target_reals}
    metrics = ({"models_verified": len(results), "states_explored": sum(int(r.get("states_explored", 0)) for r in results), "transitions_verified": sum(int(r.get("transitions_verified", 0)) for r in results), "changed_transitions": sum(int(r.get("changed_transitions", 0)) for r in results), "targets_traced": sum(1 for c in traced.values() if c >= 1), "traced_lines_total": sum(traced.values())} if lvl == "V3" else {"proofs_verified": len(results), "domain_points_checked": sum(int(r.get("domain_points_checked", 0)) for r in results), "targets_traced": sum(1 for c in traced.values() if c >= 1), "traced_lines_total": sum(traced.values())})
    atomic_write_json(rep_out, {"passed": ok, "rigor": lvl, "phase": eff_phase, "backend": backend, "nonce": nonce, "metrics": metrics, "results": results, "proof_files": [str(x) for x in proof_paths], "target_files": sorted(target_reals), **({"error": err} if err else {})}, secret_policy="redact")
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(_worker_main())
