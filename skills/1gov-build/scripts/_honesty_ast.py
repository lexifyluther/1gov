from __future__ import annotations

import ast
from bisect import bisect_left
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.common import norm_rel, redact_secrets, run_git

IGNORE_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "out", "target", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "coverage", ".worktrees", ".next", ".nuxt", ".1gov", ".1gov-runtime", ".claude", ".cursor", ".codex", ".gemini", ".agents", ".opencode", ".specify"}
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".sh"}
NOT_IMPL_NAME = "NotImplemented" + "Error"
PY_EXCEPT_PASS_RE = re.compile(r"^\s*except\b[^:]*:\s*(?:pass|\.\.\.)\s*(?:#.*)?$")
JS_TEST_RE = re.compile(r"\b(?:it|test)\s*\(\s*(['\"`])(.+?)\1")
GO_TEST_RE = re.compile(r"^\s*func\s+(Test\w+)\s*\(", re.M)
RS_TEST_RE = re.compile(r"#\[test\]\s*(?:async\s+)?fn\s+(\w+)")
GENERIC_ASSERT_RE = re.compile(r"\b(?:assert|expect|should|t\.Error\w*|t\.Fatal\w*|require\.\w+|assert_eq!|assert_ne!|assert!)\b")


def _norm_git_z_path(raw: str) -> str:
    s = re.sub(r"/{2,}", "/", raw.replace("\\", "/")).lstrip("/")
    return "/".join(seg for seg in s.split("/") if seg and seg != ".")


def _has_git_dir(repo: Path) -> bool:
    return any((d / ".git").exists() for d in (repo, *repo.parents))


def _submodule_paths(repo: Path, has_git: Optional[bool] = None) -> Set[str]:
    subs: Set[str] = set()
    gm = repo / ".gitmodules"
    if gm.is_file() and not gm.is_symlink():
        try:
            txt = gm.read_text(encoding="utf-8", errors="replace")
        except OSError:
            txt = ""
        subs.update(sp for m in re.finditer(r"(?m)^\s*path\s*=\s*(.+?)\s*$", txt) if (sp := _norm_git_z_path(m.group(1).strip().strip('"')).rstrip("/")))
    if _has_git_dir(repo) if has_git is None else has_git:
        st = run_git(repo, ["ls-files", "--stage", "-z"])
        if st.returncode == 0:
            subs.update(sp for ent in (st.stdout or "").split("\x00") if ent.startswith("160000 ") and "\t" in ent and (sp := _norm_git_z_path(ent.split("\t", 1)[1]).rstrip("/")))
    return subs


def _is_in_submodule(rel: str, subs: Set[str]) -> bool:
    return any(rel == sp or rel.startswith(sp + "/") for sp in subs)


def walk_code_files(repo: Path) -> List[str]:
    has_git = _has_git_dir(repo)
    subs = _submodule_paths(repo, has_git=has_git)
    if has_git:
        gp = run_git(repo, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
        if gp.returncode == 0:
            rels = {_norm_git_z_path(raw) for raw in (gp.stdout or "").split("\x00")}
            return sorted(
                r for r in rels
                if r and not _is_in_submodule(r, subs) and Path(r).suffix.strip().lower() in CODE_EXTS
                and not any(d in IGNORE_DIRS for d in r.split("/")[:-1]) and (repo / r).is_file() and not (repo / r).is_symlink()
            )
    out: List[str] = []
    for root, dirs, files in os.walk(repo):
        rel_r = _norm_git_z_path(str(Path(root).relative_to(repo))) if Path(root) != repo else ""
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS and not _is_in_submodule(f"{rel_r}/{d}" if rel_r else d, subs))
        out.extend(rel for fn in sorted(files) if Path(fn).suffix.strip().lower() in CODE_EXTS and (rel := _norm_git_z_path(str((Path(root) / fn).relative_to(repo)))) and not _is_in_submodule(rel, subs))
    return out


def add_v(bucket: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]], rid: str, law: str, rel: str, ln: int, snip: str, msg: str) -> None:
    if (rid, rel, ln) not in seen:
        seen.add((rid, rel, ln))
        bucket.append({"rule_id": rid, "law_ref": law, "file": redact_secrets(rel)[0], "line": ln, "snippet": redact_secrets(snip.strip()[:160])[0], "message": redact_secrets(msg)[0]})


def _py_funcs(tree: ast.AST) -> List[Tuple[str, int, int]]:
    out: List[Tuple[str, int, int]] = []
    def walk(node: ast.AST, pref: str = "") -> None:
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, ast.ClassDef):
                walk(ch, f"{pref}{ch.name}.")
            elif isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end = getattr(ch, "end_lineno", ch.lineno) or ch.lineno
                out.append((f"{pref}{ch.name}", ch.lineno, end - ch.lineno + 1))
                walk(ch, f"{pref}{ch.name}.")
    walk(tree)
    return out


def _is_pass_ellip(stmt: ast.AST) -> bool:
    return isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)


def _py_tautology(node: ast.AST) -> bool:
    if isinstance(node, ast.Assert):
        t = node.test
        return (isinstance(t, ast.Constant) and bool(t.value)) or (isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and isinstance(t.operand, ast.Constant) and not bool(t.operand.value)) or (isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], (ast.Eq, ast.Is, ast.LtE, ast.GtE)) and ast.dump(t.left) == ast.dump(t.comparators[0]))
    if isinstance(node, ast.Call):
        fn = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
        if fn in {"assertEqual", "assertEquals", "assertIs", "assertAlmostEqual", "distance"} and len(node.args) >= 2:
            return ast.dump(node.args[0]) == ast.dump(node.args[1])
        return bool(node.args and isinstance(node.args[0], ast.Constant) and ((fn == "assertTrue" and bool(node.args[0].value)) or (fn == "assertFalse" and not bool(node.args[0].value))))
    return False


_LEAF_AST = (ast.Name, ast.Constant, ast.expr_context, ast.operator, ast.boolop, ast.unaryop, ast.cmpop, ast.Import, ast.ImportFrom, ast.Pass, ast.Break, ast.Continue, ast.Global, ast.Nonlocal)
_CHECK_AST = (ast.ExceptHandler, ast.FunctionDef, ast.AsyncFunctionDef, ast.Assert, ast.Call)
_CHECK_STMT_AST = (ast.ExceptHandler, ast.FunctionDef, ast.AsyncFunctionDef)
_STMT_ATTRS = ("body", "handlers", "orelse", "finalbody", "cases")


def _iter_ast_children(node: ast.AST, stmt_only: bool = False) -> List[ast.AST]:
    out: List[ast.AST] = []
    if stmt_only:
        for attr in _STMT_ATTRS:
            if sub := getattr(node, attr, None):
                out.extend(sub)
        return out
    for fld in node._fields:
        val = getattr(node, fld, None)
        if isinstance(val, ast.AST):
            if not isinstance(val, _LEAF_AST):
                out.append(val)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, ast.AST) and not isinstance(item, _LEAF_AST):
                    out.append(item)
    return out


def scan_python_ast(
    rel: str, text: str, lines: List[str], added: Set[int], is_new: bool, old_text: Optional[str],
    max_fn: int, base_fns: Set[Tuple[str, str]], violations: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]],
) -> Tuple[List[Tuple[str, int, int]], Optional[Tuple[int, str, str]]]:
    sorted_added = sorted(added)
    n_added, n_lines = len(sorted_added), len(lines)
    all_added = bool(n_added and n_added >= n_lines and sorted_added[0] == 1 and sorted_added[-1] >= n_lines)
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        ln = int(exc.lineno or 1)
        add_v(violations, seen, "SYNTAX_ERROR", "LAW-12.2", rel, ln, lines[ln - 1] if 1 <= ln <= n_lines else "", f"Python syntax error: {exc.msg}")
        for aln in sorted_added:
            if 1 <= aln <= n_lines and PY_EXCEPT_PASS_RE.match(lines[aln - 1]):
                add_v(violations, seen, "HONESTY_SWALLOWED_ERROR", "LAW-11.1", rel, aln, lines[aln - 1], "Silent except: pass swallows errors")
        return [], (ln, str(exc.text or "").strip(), str(exc.msg))
    stmt_only = ("assert" not in text and "distance" not in text) or not n_added
    chk_types = _CHECK_STMT_AST if stmt_only else _CHECK_AST
    funcs: List[Tuple[str, int, int]] = []
    def in_added_span(node: ast.AST, ln: int) -> bool:
        if all_added:
            return True
        if not n_added:
            return False
        end = getattr(node, "end_lineno", 0) or ln
        idx = bisect_left(sorted_added, ln)
        return idx < n_added and sorted_added[idx] <= end
    stack: List[Tuple[ast.AST, str, Optional[ast.ClassDef], bool]] = [(tree, "", None, True)]
    while stack:
        node, pref, pcls, scope_ok = stack.pop()
        if n_added and isinstance(node, chk_types):
            ln = getattr(node, "lineno", 0)
            if ln and in_added_span(node, ln):
                snip = lines[ln - 1] if 1 <= ln <= n_lines else ""
                if isinstance(node, ast.ExceptHandler):
                    if len(node.body) == 1 and _is_pass_ellip(node.body[0]):
                        add_v(violations, seen, "HONESTY_SWALLOWED_ERROR", "LAW-11.1", rel, ln, snip, "Silent except handler swallows errors")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    is_abs = any((d.id if isinstance(d, ast.Name) else getattr(d, "attr", "")) == "abstractmethod" for d in node.decorator_list) or bool(pcls and any((b.id if isinstance(b, ast.Name) else getattr(b, "attr", "")) == "Protocol" for b in pcls.bases))
                    body = node.body[1:] if (node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)) else node.body
                    if not is_abs and len(body) == 1 and (_is_pass_ellip(body[0]) or (isinstance(body[0], ast.Raise) and body[0].exc is not None and NOT_IMPL_NAME in ast.dump(body[0].exc))):
                        add_v(violations, seen, "HONESTY_STUB_BODY", "LAW-11.1", rel, ln, snip, f"Stub function body in {node.name}()")
                elif _py_tautology(node):
                    add_v(violations, seen, "HONESTY_TAUTOLOGY_ASSERT", "LAW-11.2", rel, ln, snip, "Tautological always-true assertion")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if scope_ok:
                f_end = getattr(node, "end_lineno", node.lineno) or node.lineno
                funcs.append((f"{pref}{node.name}", node.lineno, f_end - node.lineno + 1))
            nxt_pref, child_cls, nxt_scope = (f"{pref}{node.name}." if scope_ok else pref), None, scope_ok
        elif isinstance(node, ast.ClassDef):
            nxt_pref, child_cls, nxt_scope = (f"{pref}{node.name}." if scope_ok else pref), node, scope_ok
        else:
            nxt_pref, child_cls, nxt_scope = pref, None, (scope_ok and isinstance(node, ast.Module))
        children = _iter_ast_children(node, stmt_only=stmt_only)
        for ch in reversed(children):
            stack.append((ch, nxt_pref, child_cls, nxt_scope))
    old_lens = {}
    if old_text is not None:
        try:
            old_lens = {q: fl for q, _, fl in _py_funcs(ast.parse(old_text))}
        except SyntaxError:
            old_lens = {}
    for qname, start, length in funcs:
        if length > max_fn and (rel, qname) not in base_fns and (is_new or qname not in old_lens or old_lens[qname] <= max_fn):
            add_v(violations, seen, "SIZE_NEW_FUNC_LIMIT", "LAW-11.3", rel, start, lines[start - 1] if 1 <= start <= n_lines else qname, f"Function {qname} has {length} lines (max {max_fn})")
    return funcs, None


def extract_tests_asserts(text: str, ext: str) -> Tuple[Set[str], int]:
    if ext == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            tests, asserts = set(), 0
            def walk_ta(node: ast.AST, pref: str, scope_ok: bool) -> None:
                nonlocal asserts
                if isinstance(node, ast.Assert) or (isinstance(node, ast.Call) and ((nm := (getattr(node.func, "attr", "") or getattr(node.func, "id", ""))).startswith("assert") or nm in {"raises", "fail"})):
                    asserts += 1
                if scope_ok and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name.startswith("test_"):
                        tests.add(f"{pref}{node.name}")
                    nxt_p, nxt_s = f"{pref}{node.name}.", True
                elif scope_ok and isinstance(node, ast.ClassDef):
                    nxt_p, nxt_s = f"{pref}{node.name}.", True
                else:
                    nxt_p, nxt_s = pref, (scope_ok and isinstance(node, ast.Module))
                for ch in ast.iter_child_nodes(node):
                    walk_ta(ch, nxt_p, nxt_s)
            walk_ta(tree, "", True)
            return tests, asserts
    return ({n for _, n in JS_TEST_RE.findall(text)} | set(GO_TEST_RE.findall(text)) | set(RS_TEST_RE.findall(text))), len(GENERIC_ASSERT_RE.findall(text))


def check_baseline(
    repo: Path, baseline: Dict[str, Any], max_f: int, max_fn: int,
    violations: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]], *,
    code_files: Optional[Sequence[str]] = None,
    pre_scanned: Optional[Dict[str, Tuple[int, Optional[List[Tuple[str, int, int]]], Optional[Tuple[int, str, str]]]]] = None,
) -> Dict[str, Any]:
    bf_paths = {norm_rel(x["path"] if isinstance(x, dict) else str(x)) for x in baseline.get("oversized_files", [])}
    bf_cnt, cur_f, cur_fn = int(baseline.get("oversized_files_count", len(bf_paths))), [], []
    files_iter = walk_code_files(repo) if code_files is None else code_files
    for rel in files_iter:
        is_py = Path(rel).suffix.strip().lower() == ".py"
        cached = pre_scanned.get(rel) if pre_scanned is not None else None
        if cached is not None:
            n_lines, py_fns, syn_err = cached
            if n_lines > max_f:
                cur_f.append((rel, n_lines))
            if is_py:
                if syn_err is not None:
                    add_v(violations, seen, "SYNTAX_ERROR", "LAW-12.2", rel, syn_err[0], syn_err[1], f"Python syntax error during baseline scan: {syn_err[2]}")
                elif py_fns is not None:
                    cur_fn.extend((rel, q, st, fl) for q, st, fl in py_fns if fl > max_fn)
            continue
        try:
            text = (repo / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        n_lines = len(text.splitlines())
        if n_lines > max_f:
            cur_f.append((rel, n_lines))
        if is_py:
            try:
                cur_fn.extend((rel, q, st, fl) for q, st, fl in _py_funcs(ast.parse(text)) if fl > max_fn)
            except SyntaxError as exc:
                add_v(violations, seen, "SYNTAX_ERROR", "LAW-12.2", rel, exc.lineno or 1, str(exc.text or "").strip(), f"Python syntax error during baseline scan: {exc.msg}")
    if len(cur_f) > bf_cnt:
        off = next((p for p, _ in cur_f if p not in bf_paths), cur_f[0][0])
        add_v(violations, seen, "SIZE_BASELINE_REGRESSION", "LAW-11.3", off, 1, f"oversized_files: {bf_cnt} -> {len(cur_f)}", f"Brownfield oversized file count increased ({bf_cnt} -> {len(cur_f)})")
    base_py_fn: Optional[int] = None
    if isinstance(baseline.get("oversized_functions"), list):
        bfn_set = {(norm_rel(str(x.get("path", ""))), str(x.get("name", ""))) for x in baseline["oversized_functions"] if isinstance(x, dict) and str(x.get("path", "")).endswith(".py")}
        base_py_fn = len(bfn_set)
        if len(cur_fn) > base_py_fn:
            rel, q, st, _ = next((t for t in cur_fn if (t[0], t[1]) not in bfn_set), cur_fn[0])
            add_v(violations, seen, "SIZE_BASELINE_REGRESSION", "LAW-11.3", rel, st, f"oversized_py_functions: {base_py_fn} -> {len(cur_fn)} ({q})", f"Brownfield oversized Python function count increased ({base_py_fn} -> {len(cur_fn)})")
    return {"baseline_oversized_files": bf_cnt, "current_oversized_files": len(cur_f), "baseline_oversized_py_functions": base_py_fn, "current_oversized_py_functions": len(cur_fn)}
