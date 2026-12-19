from __future__ import annotations

import argparse, ast, importlib.util, io, json, os, re, secrets, shutil, subprocess, sys, tempfile, tokenize
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    if (_ENG_DIR := str(Path(__file__).resolve().parents[1])) not in sys.path:
        sys.path.insert(0, _ENG_DIR)

from onegov import PLUGIN_ROOT
from onegov.common import atomic_write_json, glob_match, is_protected_governance_rel, norm_rel, redact_secrets, resolve_worktree_anchor
from onegov.receipt_auth import compute_repo_snapshot_sha
from onegov.formal_builtins import run_builtin_v3_bmc, run_builtin_v4_exhaustive
from onegov.platform_compat import is_windows, utf8_subprocess_kwargs
from onegov.targets import has_git_dir_part, path_is_within

_V3_TOOLS, _V4_TOOLS = ("tlc", "quint", "z3", "alloy"), ("lake", "lean", "coqchk", "kani")
TOOLCHAIN_ALIASES: Dict[str, Tuple[str, ...]] = {"tla-plus": ("tlc",), "lean4": ("lake", "lean"), "kani": ("kani", "cargo-kani")}
_SKIP_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv"})
_SELF_RIGOR_TARGETS: Dict[str, FrozenSet[str]] = {
    "V3": frozenset({"guard_cli_native", "merge_gates", "review_dispatch", "roles_flow", "router", "router_receipts", "verify_gates"}),
    "V4": frozenset({"budget", "budget_clock", "capsule", "common", "ecosystem", "glob_algebra", "handoff", "lint_rules", "public_hygiene", "public_hygiene_git", "receipt_auth", "roles_data", "roles_lease", "roles_session", "router_receipts", "session_attest", "spec_audit", "verify_dossier", "verify_evidence"}),
}
_EXPLICIT_SHADOW_STEMS = frozenset({"site", "runpy", "sitecustomize", "usercustomize", "unittest", "pytest", "doctest", "onegov", "encodings", "pkgutil", "zipimport", "importlib", "io", "codecs", "abc", "os", "sys", "builtins", "re", "json", "subprocess", "shutil", "tempfile", "pathlib", "hashlib", "hmac", "types", "typing", "functools", "itertools", "collections", "inspect", "traceback", "warnings", "logging", "argparse", "struct", "stat", "glob", "fnmatch", "time", "datetime", "threading", "signal", "ast", "gc"})
_FORBIDDEN_SHADOW_STEMS = frozenset(s.lower() for s in (_EXPLICIT_SHADOW_STEMS | frozenset(getattr(sys, "stdlib_module_names", frozenset()))))
_NOT_IMPL_NAME = "NotImplemented" + "Error"
_MARKER_COMMENT_RE = re.compile(r"\b(?:" + "TO" + "DO|" + "FIX" + r"ME)\b", re.I)
_SAFE_STDLIB = frozenset({"math", "itertools", "functools", "collections", "dataclasses", "enum", "typing", "re", "json", "copy", "fractions", "decimal", "bisect", "heapq", "statistics", "string", "datetime", "hashlib", "hmac", "struct", "zlib", "base64", "numbers", "abc"})
_ALL_STDLIB = _FORBIDDEN_SHADOW_STEMS | frozenset({"posix", "nt", "operator", "traceback", "linecache", "pdb", "bdb", "pty", "sqlite3", "tarfile", "zipfile", "gzip", "bz2", "lzma", "webbrowser", "platform", "sysconfig", "fileinput", "shelve", "dbm", "atexit", "faulthandler", "weakref", "mmap", "fcntl", "resource", "termios", "ctypes", "subprocess", "multiprocessing", "socket", "urllib", "http", "pickle", "marshal", "code", "concurrent", "asyncio", "types"})
_DISALLOWED_STDLIB, _BANNED_PKG_ROOTS = (_ALL_STDLIB - _SAFE_STDLIB), frozenset({"onegov", "mock", "pytest", "unittest"})
_BANNED_CALLS = frozenset({"exec", "eval", "compile", "__import__", "open", "getattr", "setattr", "delattr", "vars", "globals", "locals", "dir", "breakpoint", "input", "memoryview", "exit", "quit", "MagicMock", "patch", "attrgetter", "methodcaller"})
_BANNED_NAMES = _BANNED_CALLS | frozenset({"builtins", "__builtins__", "bltns", _NOT_IMPL_NAME})
_BANNED_ATTRS = _BANNED_CALLS | frozenset({"_exit", "_getframe", "f_locals", "f_globals", "f_back", "f_code", "gi_frame", "cr_frame", "ag_frame", "tb_frame", "stack", "trace", "modules", "system", "popen", "write_text", "write_bytes", "unlink", "remove", "replace", "currentframe", "get_objects", "get_referrers", "get_referents", "settrace", "setprofile", "bltns", "weakref", "os", "sys", "_os", "_sys", "inspect", "gc", "builtins", "importlib", "subprocess", "shutil", "pathlib", "io", "posix", "nt", "codecs", "traceback", "operator", "ctypes", "pickle", "marshal", "runpy", "types"})

def expand_formal_toolchains(rigor: str, policy: Dict[str, Any]) -> Tuple[List[str], Dict[str, str]]:
    lvl = rigor.strip().upper()
    opt = (policy.get("verification") or {}).get("optional_toolchains", {}) if isinstance(policy, dict) else {}
    raw = (_V3_TOOLS if lvl == "V3" else _V4_TOOLS) + tuple(opt.get("model_check" if lvl == "V3" else "formal_proof", []) or [])
    cands = list(dict.fromkeys(exp for item in raw if (tok := str(item or "").strip()) for exp in TOOLCHAIN_ALIASES.get(tok.lower(), (tok,))))
    return cands, {t: found for t in cands if (found := shutil.which(t))}
def resolve_formal_target_files(repo_root: Path, mods: Sequence[str]) -> Tuple[List[str], List[str]]:
    res_f, miss, all_f, repo_real = [], [], None, Path(os.path.realpath(str(repo_root)))
    for pat in mods:
        raw = str(pat or "").strip()
        if not raw or Path(raw).is_absolute() or (len(raw) >= 2 and raw[1] == ":") or raw.startswith(("/", "\\", "~")):
            miss.append(pat)
            continue
        try:
            n = norm_rel(raw, strict=True)
        except ValueError:
            miss.append(pat)
            continue
        if any(c in n for c in "*?["):
            if all_f is None:
                all_f = [norm_rel(str((Path(r) / f).relative_to(repo_real))) for r, ds, fs in os.walk(repo_real) for _ in [ds.__setitem__(slice(None), sorted(d for d in ds if d not in _SKIP_DIRS))] for f in sorted(fs)]
            hits = [f for f in all_f if glob_match(f, n)]
            res_f.extend(h for h in hits if h not in res_f) if hits else miss.append(pat)
        else:
            cand = repo_real / n
            if cand.exists() and not cand.is_symlink() and path_is_within(Path(os.path.realpath(str(cand))), repo_real, strict_allow=True)[0]:
                res_f.append(n) if n not in res_f else None
            else:
                miss.append(pat)
    return res_f, miss
def _resolve_v2_dir_phys(repo_real: Path, d: str, ns: str, runner_roots: Sequence[Path]) -> Tuple[Optional[Path], Optional[str]]:
    if Path(d).is_absolute() or ns.startswith("/") or (len(ns) >= 2 and ns[1] == ":"):
        if not runner_roots:
            return None, f"FORBIDDEN_V2_PYTHONPATH_ABSOLUTE: '{d}' must be repo-relative"
        cand = Path(d)
        if ".." in cand.parts:
            return None, f"FORBIDDEN_V2_PYTHONPATH_TRAVERSAL: '..' forbidden in '{d}'"
        if any(p.is_symlink() and str(p) not in ("/var", "/tmp", "/etc") for p in (cand, *cand.parents) if p != p.parent):
            return None, f"FORBIDDEN_V2_PYTHONPATH_SYMLINK: '{d}' traverses symlink"
        if not cand.is_dir():
            return None, f"FORBIDDEN_V2_PYTHONPATH_NOT_DIR: '{d}' is not an existing directory"
        phys = Path(os.path.realpath(str(cand)))
        if not any(path_is_within(phys, Path(os.path.realpath(str(rr))), strict_allow=True)[0] for rr in runner_roots):
            return None, f"FORBIDDEN_V2_PYTHONPATH_ABSOLUTE: '{d}' must be repo-relative or inside external harness"
        return (None, f"FORBIDDEN_V2_PYTHONPATH_PROTECTED: '{d}' touches protected governance path") if has_git_dir_part(phys) else (phys, None)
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
    return (None, f"FORBIDDEN_V2_PYTHONPATH_PROTECTED: '{d}' touches protected governance path") if (has_git_dir_part(phys) or (rel and is_protected_governance_rel(rel))) else (phys, None)
def _validate_one_v2_dir(repo_real: Path, raw_d: str, runner_roots: Sequence[Path] = ()) -> Tuple[Optional[str], Optional[str]]:
    d, ns = str(raw_d or "").strip(), str(raw_d or "").strip().replace("\\", "/")
    if not d or "\x00" in d:
        return None, "FORBIDDEN_V2_PYTHONPATH_INVALID: empty or NUL directory entry"
    if ns.startswith("~"):
        return None, f"FORBIDDEN_V2_PYTHONPATH_ABSOLUTE: '{d}' must be repo-relative"
    phys, rerr = _resolve_v2_dir_phys(repo_real, d, ns, runner_roots)
    if rerr or phys is None:
        return None, rerr
    try:
        for ent in sorted(phys.iterdir(), key=lambda x: x.name):
            nm = ent.name.lower()
            if ent.is_symlink():
                return None, f"FORBIDDEN_PYTHONPATH_SYMLINK_ENTRY: symlink '{ent.name}' forbidden inside '{d}'"
            if nm.endswith(".pth"):
                return None, f"FORBIDDEN_V2_PYTHONPATH_PTH: '{ent.name}' forbidden in '{d}'"
            if (ent.is_dir() or nm.endswith((".py", ".pyc", ".pyo", ".so", ".pyd"))) and nm.split(".", 1)[0] in _FORBIDDEN_SHADOW_STEMS:
                return None, f"FORBIDDEN_V2_PYTHONPATH_SHADOW: '{ent.name}' shadows startup/stdlib/runner module in '{d}'"
    except OSError as exc:
        return None, f"FORBIDDEN_V2_PYTHONPATH_UNREADABLE: {exc}"
    return str(phys), None
def validate_v2_pythonpaths(repo_root: Path, raw_dirs: Sequence[str], *, auto_src: bool = False, runner_extra_roots: Sequence[Path] = ()) -> Tuple[List[str], Optional[str]]:
    repo_real, items = Path(os.path.realpath(str(repo_root))), (raw_dirs.split(",") if isinstance(raw_dirs, str) else list(raw_dirs))
    if not items:
        if auto_src and (repo_real / "src").is_dir() and not (repo_real / "src").is_symlink():
            abs_src, err = _validate_one_v2_dir(repo_real, "src")
            return ([abs_src], None) if (abs_src and err is None) else ([], None)
        return [], None
    out: List[str] = []
    for raw in items:
        abs_p, err = _validate_one_v2_dir(repo_real, raw, runner_roots=runner_extra_roots)
        if err or abs_p is None:
            return [], err or "FORBIDDEN_V2_PYTHONPATH_INVALID"
        out.append(abs_p) if abs_p not in out else None
    return out, None
def _is_authentic_1gov_source_repo(repo_real: Path) -> bool:
    p_real, r_real = Path(os.path.realpath(str(PLUGIN_ROOT))), Path(os.path.realpath(str(repo_real)))
    if (r_real / "engine").is_symlink() or (r_real / "engine" / "onegov").is_symlink() or not (r_real / "engine" / "onegov" / "cli.py").is_file():
        return False
    if r_real == p_real:
        return True
    (p_anc, p_cg), (r_anc, r_cg) = resolve_worktree_anchor(p_real), resolve_worktree_anchor(r_real)
    return bool(p_cg is not None and r_cg is not None and p_cg == r_cg and p_anc == r_anc)
def _resolve_self_hosting_targets(repo_real: Path, target_reals: Iterable[str], lvl: str) -> Tuple[Set[str], FrozenSet[str]]:
    tset = {os.path.realpath(str(t)) for t in target_reals}
    if not tset or not _is_authentic_1gov_source_repo(repo_real):
        return tset, frozenset()
    eng_pkg = Path(os.path.realpath(str(repo_real / "engine" / "onegov")))
    if not eng_pkg.is_dir() or any(Path(t).parent != eng_pkg or Path(t).suffix != ".py" for t in tset):
        return tset, frozenset()
    stems, own, other = {Path(t).stem for t in tset}, _SELF_RIGOR_TARGETS.get(lvl, frozenset()), _SELF_RIGOR_TARGETS["V4" if lvl == "V3" else "V3"]
    if stems <= (_SELF_RIGOR_TARGETS["V3"] | _SELF_RIGOR_TARGETS["V4"]) and (stems & own) and (stems & other):
        tset = {t for t in tset if Path(t).stem in own}
    return tset, (frozenset(Path(t).stem for t in tset) | own | {"platform_compat"}) - {"formal_engine", "formal_builtins", "__init__"}
def _is_pass_ellip(stmt: ast.AST) -> bool:
    return isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
def _banned_import_root(root: str) -> bool:
    return root.startswith("_") or root.lower() in _BANNED_PKG_ROOTS or root.lower() in _DISALLOWED_STDLIB
def _is_allowed_self_mod(mod: str, allowed_self: FrozenSet[str]) -> bool:
    parts = mod.split(".")
    return bool(allowed_self) and len(parts) == 2 and parts[0] == "onegov" and parts[1] in allowed_self
def audit_formal_proof_ast(path: Path, *, allowed_self_targets: Sequence[str] = ()) -> List[str]:
    allowed_self = frozenset(str(x).strip() for x in allowed_self_targets if str(x).strip()) - {"formal_engine", "formal_builtins", "__init__"}
    try:
        src = Path(path).read_text(encoding="utf-8")
        viols = [f"FORMAL_AST_FORBIDDEN: unfinished marker comment at line {t.start[0]}" for t in tokenize.generate_tokens(io.StringIO(src).readline) if t.type == tokenize.COMMENT and _MARKER_COMMENT_RE.search(t.string)]
        tree = ast.parse(src, filename=str(path))
    except (OSError, tokenize.TokenError, SyntaxError) as exc:
        return [f"FORMAL_AST_PARSE_ERROR: {exc}"]
    for node in ast.walk(tree):
        ln = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            viols.extend(f"FORMAL_AST_FORBIDDEN: banned import '{a.name}' (line {ln})" for a in node.names if _banned_import_root(a.name.split(".")[0]) and not _is_allowed_self_mod(a.name, allowed_self))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if any(a.name == "*" for a in node.names):
                viols.append(f"FORMAL_AST_FORBIDDEN: wildcard import from '{mod}' (line {ln})")
            if mod == "__future__":
                viols.extend(f"FORMAL_AST_FORBIDDEN: banned __future__ import '{a.name}' (line {ln})" for a in node.names if a.name != "annotations")
            else:
                if mod and _banned_import_root(mod.split(".")[0]) and not (node.level == 0 and _is_allowed_self_mod(mod, allowed_self)):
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
def execute_formal_in_isolation(rigor: str, proof_files: Sequence[Path], target_files: Sequence[Path], repo_root: Path, *, phase: str = "impl", timeout: int = 120, precomputed_pre_sha: Optional[str] = None) -> Dict[str, Any]:
    lvl, eff_phase = rigor.strip().upper(), (phase or "impl").strip().lower()
    backend, repo_real = ("builtin_python_bmc" if lvl == "V3" else "builtin_python_exhaustive"), Path(os.path.realpath(str(repo_root)))
    fail = lambda err, **kw: {"passed": False, "skipped": False, "rigor": lvl, "phase": eff_phase, "backend": backend, "error": err, **kw}
    p_paths, t_paths = [Path(os.path.realpath(str(p))) for p in proof_files], [Path(os.path.realpath(str(t))) for t in target_files]
    if not p_paths:
        return fail(f"FORMAL_PROOF_FILES_MISSING_{lvl}: no proof files provided")
    _, allowed_self = _resolve_self_hosting_targets(repo_real, (str(t) for t in t_paths), lvl)
    for pf in p_paths:
        if not pf.is_file():
            return fail(f"FORMAL_PROOF_FILE_NOT_FOUND: {pf}")
        if ast_viols := audit_formal_proof_ast(pf, allowed_self_targets=allowed_self):
            return fail(ast_viols[0] if ast_viols[0].startswith("FORMAL_AST_") else f"FORMAL_AST_FORBIDDEN: {ast_viols[0]}", ast_violations=ast_viols)
    pre_sha, nonce = (precomputed_pre_sha or compute_repo_snapshot_sha(repo_real)), secrets.token_hex(8)
    with tempfile.TemporaryDirectory(prefix="1gov-formal-") as tmp_dir:
        tmp_p = Path(tmp_dir)
        sb_home, sb_tmp, ro_file = tmp_p / "home", tmp_p / "tmp", tmp_p / "ro_sentinel"
        sb_home.mkdir(parents=True, exist_ok=True)
        sb_tmp.mkdir(parents=True, exist_ok=True)
        ro_file.write_bytes(b"")
        rep_out = tmp_p / f"report-{nonce}.json"
        w_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb_home), "USERPROFILE": str(sb_home),
            "TMP": str(sb_tmp), "TEMP": str(sb_tmp), "TMPDIR": str(sb_tmp), "PYTHONUTF8": "1",
            "ONEGOV_FORMAL_TMP": str(sb_tmp), "ONEGOV_FORMAL_RO_STATE": str(ro_file / "blocked"),
        }
        if is_windows():
            for wk in ("SYSTEMROOT", "WINDIR"):
                if wv := os.environ.get(wk):
                    w_env[wk] = wv
        cmd = [sys.executable, "-I", str(Path(__file__).resolve()), "--rigor", lvl, "--phase", eff_phase, "--repo", str(repo_real), "--report-out", str(rep_out), "--nonce", nonce, "--pre-audited", "--proofs", *[str(p) for p in p_paths], *(["--targets", *[str(t) for t in t_paths]] if t_paths else [])]
        try:
            proc = subprocess.run(cmd, cwd=str(repo_real), env=w_env, capture_output=True, timeout=timeout, check=False, **utf8_subprocess_kwargs())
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
def _resolve_rp(fn: str, pcache: Dict[str, str]) -> str:
    if fn in pcache:
        return pcache[fn]
    return pcache.setdefault(fn, "" if (not fn or fn.startswith("<")) else os.path.realpath(fn))
def _open_formal_tracer(traced: Dict[str, int], pcache: Dict[str, str], active: bool) -> Tuple[Any, Any, Any]:
    if not active:
        noop = lambda: None
        return noop, noop, noop
    mon, tid = getattr(sys, "monitoring", None), None
    if mon is not None:
        for cand in range(5, -1, -1):
            if mon.get_tool(cand) is None:
                try:
                    mon.use_tool_id(cand, "1gov_formal")
                    tid = cand
                    break
                except ValueError:
                    continue
    if tid is not None:
        armed: List[Any] = []
        mon.restart_events()
        def _on_start(code: Any, _off: int) -> Any:
            if _resolve_rp(code.co_filename, pcache) in traced:
                armed.append(code)
                mon.set_local_events(tid, code, mon.events.LINE)
            return mon.DISABLE
        def _on_line(code: Any, _ln: int) -> Any:
            if (rp := _resolve_rp(code.co_filename, pcache)) in traced:
                traced[rp] += 1
            return mon.DISABLE
        mon.register_callback(tid, mon.events.PY_START, _on_start)
        mon.register_callback(tid, mon.events.LINE, _on_line)
        def _disarm_mon() -> None:
            mon.set_events(tid, 0)
            while armed:
                mon.set_local_events(tid, armed.pop(), 0)
        def _close_mon() -> None:
            try:
                _disarm_mon()
                mon.register_callback(tid, mon.events.PY_START, None)
                mon.register_callback(tid, mon.events.LINE, None)
            finally:
                mon.free_tool_id(tid)
        return (lambda: mon.set_events(tid, mon.events.PY_START)), _disarm_mon, _close_mon
    def _line_tr(frame: Any, event: str, _arg: Any) -> Any:
        if event == "line" and (rp := pcache.get(frame.f_code.co_filename, "")) in traced:
            traced[rp] += 1
            if all(v >= 1 for v in traced.values()):
                sys.settrace(None)
            return None
        return _line_tr
    def _call_tr(frame: Any, event: str, _arg: Any) -> Any:
        if event != "call":
            return None
        rp = _resolve_rp(frame.f_code.co_filename, pcache)
        if rp in traced and traced[rp] < 1:
            return _line_tr
        if all(v >= 1 for v in traced.values()):
            sys.settrace(None)
        return None
    return (lambda: sys.settrace(_call_tr) if any(v < 1 for v in traced.values()) else None), (lambda: sys.settrace(None)), (lambda: sys.settrace(None))
def _worker_run_proofs(lvl: str, eff_phase: str, proof_paths: Sequence[Path], target_reals: Set[str], allowed_self: FrozenSet[str] = frozenset(), *, pre_audited: bool = False) -> Tuple[bool, Optional[str], List[Dict[str, Any]], Dict[str, int]]:
    attr_name, runner = ("V3_MODELS", run_builtin_v3_bmc) if lvl == "V3" else ("V4_PROOFS", run_builtin_v4_exhaustive)
    traced, pcache, results = {t: 0 for t in target_reals}, {}, []
    arm_tr, disarm_tr, close_tr = _open_formal_tracer(traced, pcache, eff_phase == "impl" and bool(target_reals))
    try:
        for idx, pf in enumerate(proof_paths):
            if not pre_audited and (ast_viols := audit_formal_proof_ast(pf, allowed_self_targets=allowed_self)):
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
            arm_tr()
            try:
                for item in decls:
                    results.append(res := runner(item))
                    if not res.get("passed"):
                        return False, str(res.get("error") or f"FORMAL_{lvl}_FAILED"), results, traced
            finally:
                disarm_tr()
    finally:
        close_tr()
    if eff_phase == "impl" and (not target_reals or any(traced.get(t, 0) < 1 for t in target_reals)):
        names = ", ".join(Path(u).name for u in sorted(target_reals) if traced.get(u, 0) < 1) or "target_files"
        return False, f"FORMAL_TARGET_NOT_EXERCISED: impl-phase proof executed 0 lines in {names}", results, traced
    return True, None, results, traced
def _worker_main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="formal_engine.py", allow_abbrev=False)
    for fl, kw in (("--rigor", {"required": True}), ("--phase", {"default": "impl"}), ("--repo", {"required": True}), ("--report-out", {"required": True}), ("--nonce", {"default": ""}), ("--pre-audited", {"action": "store_true"}), ("--proofs", {"nargs": "+", "required": True}), ("--targets", {"nargs": "*", "default": []})):
        p.add_argument(fl, **kw)
    args = p.parse_args(argv)
    lvl, eff_phase, nonce, pre_aud = args.rigor.strip().upper(), args.phase.strip().lower(), args.nonce, bool(args.pre_audited)
    repo_real, rep_out = Path(os.path.realpath(args.repo)), Path(args.report_out)
    proof_paths, target_reals = [Path(os.path.realpath(x)) for x in args.proofs], {os.path.realpath(x) for x in args.targets}
    del p, args
    sys.argv[1:] = []
    eff_targets, allowed_self = _resolve_self_hosting_targets(repo_real, target_reals, lvl)
    extra_sys = ([str(repo_real / "engine")] if allowed_self else [])
    for d in reversed([*extra_sys, str(repo_real), *validate_v2_pythonpaths(repo_real, (), auto_src=True)[0]]):
        sys.path.insert(0, d) if d not in sys.path else None
    if allowed_self and (eng_pkg := os.path.realpath(str(repo_real / "engine" / "onegov"))) != os.path.realpath(str(PLUGIN_ROOT / "engine" / "onegov")):
        if "onegov" in sys.modules:
            sys.modules["onegov"].__path__, sys.modules["onegov"].PLUGIN_ROOT = [eng_pkg], repo_real
        for mk in [k for k in sys.modules if k.startswith("onegov.") and k not in ("onegov.formal_engine", "onegov.formal_builtins")]:
            sys.modules.pop(mk, None)
    backend = "builtin_python_bmc" if lvl == "V3" else "builtin_python_exhaustive"
    try:
        ok, err, results, traced = _worker_run_proofs(lvl, eff_phase, proof_paths, eff_targets, allowed_self, pre_audited=pre_aud)
    except Exception as exc:
        ok, err, results, traced = False, f"FORMAL_PROOF_EXEC_ERROR: {type(exc).__name__}: {exc}", [], {t: 0 for t in eff_targets}
    metrics = ({"models_verified": len(results), "states_explored": sum(int(r.get("states_explored", 0)) for r in results), "transitions_verified": sum(int(r.get("transitions_verified", 0)) for r in results), "changed_transitions": sum(int(r.get("changed_transitions", 0)) for r in results), "targets_traced": sum(1 for c in traced.values() if c >= 1), "traced_lines_total": sum(traced.values())} if lvl == "V3" else {"proofs_verified": len(results), "domain_points_checked": sum(int(r.get("domain_points_checked", 0)) for r in results), "targets_traced": sum(1 for c in traced.values() if c >= 1), "traced_lines_total": sum(traced.values())})
    atomic_write_json(rep_out, {"passed": ok, "rigor": lvl, "phase": eff_phase, "backend": backend, "nonce": nonce, "metrics": metrics, "results": results, "proof_files": [str(x) for x in proof_paths], "target_files": sorted(eff_targets), **({"error": err} if err else {})}, secret_policy="redact")
    return 0 if ok else 1
if __name__ == "__main__":
    raise SystemExit(_worker_main())
