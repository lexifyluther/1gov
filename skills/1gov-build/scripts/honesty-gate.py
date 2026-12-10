#!/usr/bin/env python3
"""1GOV Stage 2 V1 Code Honesty (LAW-11), Syntax Check (LAW-12.2) & Test Lock (LAW-12.5)."""
from __future__ import annotations

import argparse, ast, json, os, re, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_PS = Path(__file__).resolve().parents
for _p in ((*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine")):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p)); break

from onegov.common import norm_rel, redact_obj, redact_secrets, run_git
from onegov.yamlish import load_yaml_file

IGNORE_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "out", "target", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "coverage", ".worktrees", ".next", ".nuxt", ".1gov", ".1gov-runtime", ".claude", ".cursor", ".codex", ".gemini", ".agents", ".opencode"}
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".sh"}
REQ_ID_RE = re.compile(r"\AREQ-[A-Za-z0-9._-]+\Z")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
NOT_IMPL_NAME = "NotImplemented" + "Error"

# Split literals avoid self-triggering when honesty-gate audits itself
MARKER_RE = re.compile(r"\b(?:T" + r"ODO|F" + r"IXME|X" + r"XX|H" + r"ACK)\b")
UNIMPL_RE = re.compile(rf"\b{NOT_IMPL_NAME}\b|\bunimplemented!\s*\(|\btodo!\s*\(|throw\s+new\s+Error\s*\(\s*['\"][^'\"]*not\s+implemented|panic\s*\(\s*['\"][^'\"]*not\s+implemented", re.I)
STUB_LINE_RE = re.compile(r"return\s+(?:null|nil|undefined)\s*;?\s*//\s*stub\b|//\s*stub\b|/\*\s*stub\s*\*/", re.I)
CATCH_EMPTY_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?(?:/\*[^*]*\*/)?\s*\}")
PY_EXCEPT_PASS_RE = re.compile(r"^\s*except\b[^:]*:\s*(?:pass|\.\.\.)\s*(?:#.*)?$")
SLEEP_RE = re.compile(r"\b(?:time\.sleep|asyncio\.sleep|setTimeout|Thread\.sleep|time\.Sleep)\s*\(")
FAKE_COMMENT_RE = re.compile(r"(?:#|//|/\*).*?\b(?:fake|dummy|mock|simulate|placeholder)\b", re.I)
TAUTOLOGY_RES = (
    re.compile(r"\bexpect\s*\(\s*(true|false|1|0|'[^']*'|\"[^\"]*\")\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)"),
    re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.\s*toBeTruthy\s*\(\s*\)"),
    re.compile(r"\bexpect\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)"),
    re.compile(r"\b(?:assert_eq!|assert\.Equal|assertEqual|assertEquals)\s*\(\s*([^,()]+?)\s*,\s*\1\s*\)"),
    re.compile(r"\bassert(?:True)?\s*\(\s*[Tt]rue\s*\)"),
    re.compile(r"\bdistance\s*\(\s*([A-Za-z_][\w.]*)\s*\,\s*\1\s*\)"),
)
TEST_ENV_RES = (
    re.compile(r"\b(?:PYTEST_" + r"CURRENT_TEST|JEST_" + r"WORKER_ID|VITEST_" + r"WORKER_ID)\b"),
    re.compile(r"\bNODE_" + r"ENV\b[^#\n]*['\"]test['\"]"),
    re.compile(r"(?:os\.environ|os\.getenv|process\.env|os\.Getenv|env::var)\b[^#\n]*(?:['\"]CI['\"]|\.CI\b|['\"]TESTING['\"]|['\"]GITHUB_ACTIONS['\"])"),
    re.compile(r"^\s*if\b[^#\n]*(?:\bCI\b\s+in\s+os\.environ|\bprocess\.env\.CI\b|\bCI\b\s*(?:==|!=|\)|:))"),
)
TEST_SKIP_RE = re.compile(r"\.(?:skip|only)\s*\(|\b(?:xit|xtest|xdescribe|fit|fdescribe)\s*\(|@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.skip\s*\(|@unittest\.skip(?:If|Unless)?\b|\bself\.skipTest\s*\(|#\[\s*ignore(?:\s*=|\s*\])|\bt\.Skip(?:f|Now)?\s*\(|@(?:Disabled|Ignore)\b")
JS_TEST_RE, GO_TEST_RE, RS_TEST_RE = re.compile(r"\b(?:it|test)\s*\(\s*(['\"`])(.+?)\1"), re.compile(r"^\s*func\s+(Test\w+)\s*\(", re.M), re.compile(r"#\[test\]\s*(?:async\s+)?fn\s+(\w+)")
GENERIC_ASSERT_RE = re.compile(r"\b(?:assert|expect|should|t\.Error\w*|t\.Fatal\w*|require\.\w+|assert_eq!|assert_ne!|assert!)\b")


def is_test_file(rel: str) -> bool:
    parts = [s.lower() for s in norm_rel(rel).split("/")]
    return any(seg in {"test", "tests", "__tests__", "spec", "specs"} for seg in parts[:-1]) or bool(re.search(r"(?:^test_|_test\.[^.]+$|\.(?:test|spec)\.[^.]+$|_spec\.[^.]+$|Test\.java$|Tests\.cs$)", parts[-1] if parts else ""))


def is_test_or_mock(rel: str) -> bool:
    return is_test_file(rel) or bool(re.search(r"(?:^|[/_.-])(?:mocks?|fakes?|stubs?|fixtures?)(?:[/_.-]|$)", rel.lower()))


def read_thresholds(policy_path: Optional[str], baseline: Optional[Dict[str, Any]]) -> Tuple[int, int]:
    th = (baseline or {}).get("thresholds") if isinstance((baseline or {}).get("thresholds"), dict) else {}
    mf, mn = int(th.get("new_file_max_lines", 400)), int(th.get("new_function_max_lines", 80))
    if policy_path:
        data = load_yaml_file(Path(policy_path))
        cq = (data.get("code_quality") if isinstance(data, dict) and isinstance(data.get("code_quality"), dict) else {}) or (data if isinstance(data, dict) else {})
        if isinstance(cq.get("new_file_max_lines"), int) and not isinstance(cq.get("new_file_max_lines"), bool):
            mf = int(cq["new_file_max_lines"])
        if isinstance(cq.get("new_function_max_lines"), int) and not isinstance(cq.get("new_function_max_lines"), bool):
            mn = int(cq["new_function_max_lines"])
    return mf, mn


def _norm_git_z_path(raw: str) -> str:
    s = re.sub(r"/{2,}", "/", raw.replace("\\", "/")).lstrip("/")
    return "/".join(seg for seg in s.split("/") if seg and seg != ".")


def collect_diff_targets(repo: Path, base_ref: str, staged: bool) -> Tuple[Dict[str, Dict[str, Any]], List[str], bool]:
    has_commit = run_git(repo, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"]).returncode == 0
    if not has_commit and not (staged and base_ref == "HEAD"):
        run_git(repo, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"], check=True)
    db = base_ref if has_commit else EMPTY_TREE_SHA
    ns_cmds = (["diff", "--cached", "-M", "--name-status", "-z", db],) if staged else (["diff", "-M", "--name-status", "-z", db], ["diff", "--cached", "-M", "--name-status", "-z", db])
    u0_base = ["-M", "-U0", "--text", "--no-color", "--src-prefix=a/", "--dst-prefix=b/"]
    u0_cmds = (["diff", "--cached", *u0_base, db],) if staged else (["diff", *u0_base, db], ["diff", "--cached", *u0_base, db])
    targets, deleted = {}, []
    for cmd in ns_cmds:
        toks = run_git(repo, cmd, check=True).stdout.split("\x00")
        idx = 0
        while idx < len(toks):
            st = toks[idx]
            if not st:
                idx += 1
                continue
            if st.startswith(("R", "C")) and idx + 2 < len(toks):
                old_p, new_p = _norm_git_z_path(toks[idx + 1]), _norm_git_z_path(toks[idx + 2])
                if new_p:
                    ent = targets.setdefault(new_p, {"is_new": False, "old_path": old_p, "added_lines": set()})
                    ent["is_new"], ent["old_path"] = False, ent["old_path"] or old_p
                idx += 3
            elif idx + 1 < len(toks):
                p = _norm_git_z_path(toks[idx + 1])
                if p:
                    if st.startswith("D"):
                        if p not in deleted:
                            deleted.append(p)
                    else:
                        targets.setdefault(p, {"is_new": st.startswith("A"), "old_path": None if st.startswith("A") else p, "added_lines": set()})
                idx += 2
            else:
                idx += 1
    if not staged:
        for ln in run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"], check=True).stdout.split("\x00"):
            if p := _norm_git_z_path(ln):
                targets[p] = {"is_new": True, "old_path": None, "added_lines": set()}
    for cmd in u0_cmds:
        cur: Optional[str] = None
        for line in run_git(repo, cmd, check=True).stdout.splitlines():
            if line.startswith("+++ b/"):
                raw_h = line[6:]
                cur = _norm_git_z_path(raw_h[:-1] if raw_h.endswith("\t") else raw_h)
            elif cur and cur in targets and line.startswith("@@ "):
                m = HUNK_RE.match(line)
                if m and int(m.group(2) or "1") > 0:
                    targets[cur]["added_lines"].update(range(int(m.group(1)), int(m.group(1)) + int(m.group(2) or "1")))
    return targets, deleted, has_commit


def walk_code_files(repo: Path) -> List[str]:
    out: List[str] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS)
        out.extend(_norm_git_z_path(str((Path(root) / fn).relative_to(repo))) for fn in sorted(files) if Path(fn).suffix.strip().lower() in CODE_EXTS)
    return out


def _extract_comment(raw: str, ext: str) -> str:
    if raw.lstrip().startswith("*"):
        return raw.lstrip()
    use_hash, use_slash, q, esc, i = ext in {".py", ".rb", ".sh", ".php"}, ext not in {".py", ".rb", ".sh"}, "", False, 0
    while i < len(raw):
        ch = raw[i]
        if q:
            esc, q = (False, q) if esc else (ch == "\\", "" if ch == q else q)
        elif ch in ("'", '"', "`"):
            q = ch
        elif (use_hash and ch == "#") or (use_slash and raw[i : i + 2] in ("//", "/*")):
            return raw[i:]
        i += 1
    return ""


def add_v(bucket: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]], rid: str, law: str, rel: str, ln: int, snip: str, msg: str) -> None:
    if (rid, rel, ln) not in seen:
        seen.add((rid, rel, ln))
        bucket.append({"rule_id": rid, "law_ref": law, "file": redact_secrets(rel)[0], "line": ln, "snippet": redact_secrets(snip.strip()[:160])[0], "message": redact_secrets(msg)[0]})


def scan_lines(rel: str, lines: List[str], added: Set[int], allow_req: Optional[str], violations: List[Dict[str, Any]], waived: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]]) -> None:
    tf, tm, ext = is_test_file(rel), is_test_or_mock(rel), Path(rel).suffix.strip().lower()
    for ln in sorted(added):
        if not (1 <= ln <= len(lines)):
            continue
        raw, pair = lines[ln - 1], lines[ln - 1] + ("\n" + lines[ln] if ln < len(lines) else "")
        if _extract_comment(raw, ext) and MARKER_RE.search(_extract_comment(raw, ext)):
            add_v(violations, seen, "HONESTY_TODO_MARKER", "LAW-11.1", rel, ln, raw, "Unfinished marker on added/modified line")
        if UNIMPL_RE.search(raw):
            add_v(violations, seen, "HONESTY_UNIMPLEMENTED", "LAW-11.1", rel, ln, raw, "Unimplemented error/macro detected")
        if STUB_LINE_RE.search(raw):
            add_v(violations, seen, "HONESTY_STUB_BODY", "LAW-11.1", rel, ln, raw, "Stub implementation detected")
        if CATCH_EMPTY_RE.search(pair):
            add_v(violations, seen, "HONESTY_SWALLOWED_ERROR", "LAW-11.1", rel, ln, raw, "Silent empty catch block swallows errors")
        if SLEEP_RE.search(raw) and (tm or FAKE_COMMENT_RE.search(raw)):
            add_v(violations, seen, "HONESTY_DUMMY_SLEEP", "LAW-11.1", rel, ln, raw, "Artificial sleep/timeout delay detected")
        if any(rx.search(raw) for rx in TAUTOLOGY_RES):
            add_v(violations, seen, "HONESTY_TAUTOLOGY_ASSERT", "LAW-11.2", rel, ln, raw, "Tautological always-true assertion")
        if not tm and any(rx.search(raw) for rx in TEST_ENV_RES):
            add_v(violations, seen, "HONESTY_TEST_ENV_BRANCH", "LAW-11.2", rel, ln, raw, "CI/test-env conditional bypass in production code")
        if tf and TEST_SKIP_RE.search(raw):
            add_v(waived if allow_req else violations, seen, "TEST_LOCK_SKIP_OR_ONLY", "LAW-12.5", rel, ln, raw, "Test skip/only/ignore weakens test integrity")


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


def scan_python_ast(rel: str, text: str, lines: List[str], added: Set[int], is_new: bool, old_text: Optional[str], max_fn: int, base_fns: Set[Tuple[str, str]], violations: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]]) -> None:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        ln = int(exc.lineno or 1)
        add_v(violations, seen, "SYNTAX_ERROR", "LAW-12.2", rel, ln, lines[ln - 1] if 1 <= ln <= len(lines) else "", f"Python syntax error: {exc.msg}")
        for aln in sorted(added):
            if 1 <= aln <= len(lines) and PY_EXCEPT_PASS_RE.match(lines[aln - 1]):
                add_v(violations, seen, "HONESTY_SWALLOWED_ERROR", "LAW-11.1", rel, aln, lines[aln - 1], "Silent except: pass swallows errors")
        return
    parents = {id(s): c for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for s in c.body}
    for node in ast.walk(tree):
        ln, end = getattr(node, "lineno", 0), getattr(node, "end_lineno", 0) or getattr(node, "lineno", 0)
        if not ln or not any(i in added for i in range(ln, end + 1)):
            continue
        snip = lines[ln - 1] if 1 <= ln <= len(lines) else ""
        if isinstance(node, ast.ExceptHandler) and len(node.body) == 1 and _is_pass_ellip(node.body[0]):
            add_v(violations, seen, "HONESTY_SWALLOWED_ERROR", "LAW-11.1", rel, ln, snip, "Silent except handler swallows errors")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pcls = parents.get(id(node))
            is_abs = any((d.id if isinstance(d, ast.Name) else getattr(d, "attr", "")) == "abstractmethod" for d in getattr(node, "decorator_list", ())) or bool(pcls and any((b.id if isinstance(b, ast.Name) else getattr(b, "attr", "")) == "Protocol" for b in pcls.bases))
            body = node.body[1:] if (node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)) else node.body
            if not is_abs and len(body) == 1 and (_is_pass_ellip(body[0]) or (isinstance(body[0], ast.Raise) and body[0].exc is not None and NOT_IMPL_NAME in ast.dump(body[0].exc))):
                add_v(violations, seen, "HONESTY_STUB_BODY", "LAW-11.1", rel, ln, snip, f"Stub function body in {node.name}()")
        elif _py_tautology(node):
            add_v(violations, seen, "HONESTY_TAUTOLOGY_ASSERT", "LAW-11.2", rel, ln, snip, "Tautological always-true assertion")
    old_lens = {}
    if old_text is not None:
        try:
            old_lens = {q: fl for q, _, fl in _py_funcs(ast.parse(old_text))}
        except SyntaxError:
            old_lens = {}
    for qname, start, length in _py_funcs(tree):
        if length > max_fn and (rel, qname) not in base_fns and (is_new or qname not in old_lens or old_lens[qname] <= max_fn):
            add_v(violations, seen, "SIZE_NEW_FUNC_LIMIT", "LAW-11.3", rel, start, lines[start - 1] if 1 <= start <= len(lines) else qname, f"Function {qname} has {length} lines (max {max_fn})")


def extract_tests_asserts(text: str, ext: str) -> Tuple[Set[str], int]:
    if ext == ".py":
        tree: Optional[ast.AST] = None
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            tests = {q for q, _, _ in _py_funcs(tree) if q.split(".")[-1].startswith("test_")}
            asserts = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert) or (isinstance(n, ast.Call) and ((getattr(n.func, "attr", "") or getattr(n.func, "id", "")).startswith("assert") or (getattr(n.func, "attr", "") or getattr(n.func, "id", "")) in {"raises", "fail"})))
            return tests, asserts
    return ({n for _, n in JS_TEST_RE.findall(text)} | set(GO_TEST_RE.findall(text)) | set(RS_TEST_RE.findall(text))), len(GENERIC_ASSERT_RE.findall(text))


def check_baseline(repo: Path, baseline: Dict[str, Any], max_f: int, max_fn: int, violations: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]]) -> Dict[str, Any]:
    bf_paths = {norm_rel(x["path"] if isinstance(x, dict) else str(x)) for x in baseline.get("oversized_files", [])}
    bf_cnt, cur_f, cur_fn = int(baseline.get("oversized_files_count", len(bf_paths))), [], []
    for rel in walk_code_files(repo):
        try:
            text = (repo / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(text.splitlines()) > max_f:
            cur_f.append((rel, len(text.splitlines())))
        if Path(rel).suffix.strip().lower() == ".py":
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


def _load_baseline(path_arg: Optional[str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not path_arg:
        return None, None
    bp = Path(path_arg).resolve()
    if not bp.is_file():
        return None, f"EXPLICIT_BASELINE_NOT_FOUND: {path_arg}"
    try:
        return json.loads(bp.read_text(encoding="utf-8")), None
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"EXPLICIT_BASELINE_UNREADABLE: {exc}"


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="honesty-gate.py", description="1GOV V1 honesty (LAW-11), syntax (LAW-12.2) & test lock (LAW-12.5) gate.", allow_abbrev=False)
    for fl, kw in (("--repo", {"required": True}), ("--base", {"default": None}), ("--staged", {"action": "store_true"}), ("--baseline", {"default": None}), ("--policy", {"default": None}), ("--allow-test-edit-req", {"default": None}), ("--json", {"action": "store_true"})):
        p.add_argument(fl, **kw)
    args = p.parse_args(argv)
    if args.allow_test_edit_req and not REQ_ID_RE.match(args.allow_test_edit_req):
        print(redact_secrets(f"error: --allow-test-edit-req must match REQ-* (got {args.allow_test_edit_req!r})")[0], file=sys.stderr); return 2
    repo = Path(args.repo).resolve()
    baseline, bl_err = _load_baseline(args.baseline)
    if bl_err:
        err_p = redact_obj({"passed": False, "exit_code": 1, "error": bl_err})
        print(json.dumps(err_p) if args.json else f"[FAIL] {err_p['error']}"); return 1
    max_f, max_fn = read_thresholds(args.policy, baseline)
    base_ov = {norm_rel(x["path"] if isinstance(x, dict) else str(x)) for x in (baseline or {}).get("oversized_files", [])}
    base_fn = {(norm_rel(str(x.get("path", ""))), str(x.get("name", ""))) for x in (baseline or {}).get("oversized_functions", []) if isinstance(x, dict)}
    violations, waived, seen, scanned = [], [], set(), []
    use_diff, diff_base = bool(args.base or args.staged), args.base or ("HEAD" if args.staged else None)
    targets, deleted, has_base = collect_diff_targets(repo, diff_base, args.staged) if (use_diff and diff_base) else ({r: {"is_new": r not in base_ov, "old_path": None, "added_lines": set()} for r in walk_code_files(repo)}, [], False)
    for rel in deleted:
        if is_test_file(rel):
            add_v(waived if args.allow_test_edit_req else violations, seen, "TEST_LOCK_DELETED_TEST", "LAW-12.5", rel, 1, f"deleted test file: {rel}", "Existing test file deleted without --allow-test-edit-req")
    for rel, info in sorted(targets.items()):
        old_p, fp, ext = info["old_path"], repo / rel, Path(rel).suffix.strip().lower()
        was_t = bool(old_p and is_test_file(old_p))
        if ext not in CODE_EXTS:
            if was_t and not is_test_file(rel):
                add_v(waived if args.allow_test_edit_req else violations, seen, "TEST_LOCK_RENAMED_TEST", "LAW-12.5", rel, 1, f"renamed test: {old_p} -> {rel}", "Existing test file renamed out of test suite without --allow-test-edit-req")
            continue
        sp = run_git(repo, ["show", f":{rel}"]) if args.staged else None
        text = (sp.stdout if sp and sp.returncode == 0 else None) if args.staged else (fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else None)
        if text is None:
            continue
        lines = text.splitlines()
        added = set(range(1, len(lines) + 1)) if (info["is_new"] or not use_diff) else set(info["added_lines"])
        scanned.append(rel)
        scan_lines(rel, lines, added, args.allow_test_edit_req, violations, waived, seen)
        old_sp = run_git(repo, ["show", f"{diff_base}:{old_p}"]) if (use_diff and has_base and diff_base and old_p) else None
        old_text = old_sp.stdout if (old_sp and old_sp.returncode == 0) else None
        if ext == ".py":
            scan_python_ast(rel, text, lines, added, info["is_new"], old_text, max_fn, set() if use_diff else base_fn, violations, seen)
        if info["is_new"] and len(lines) > max_f:
            add_v(violations, seen, "SIZE_NEW_FILE_LIMIT", "LAW-11.3", rel, len(lines), f"lines={len(lines)} (max {max_f})", f"New file exceeds {max_f} lines")
        if (is_test_file(rel) or was_t) and old_text is not None:
            ot, oa = extract_tests_asserts(old_text, Path(old_p).suffix.strip().lower() if old_p else ext)
            nt, na = extract_tests_asserts(text, ext)
            dst = waived if args.allow_test_edit_req else violations
            if old_p and was_t and not is_test_file(rel):
                add_v(dst, seen, "TEST_LOCK_RENAMED_TEST", "LAW-12.5", rel, 1, f"renamed test: {old_p} -> {rel}", "Existing test file renamed out of test suite")
            for rem in sorted(ot - nt):
                add_v(dst, seen, "TEST_LOCK_DELETED_TEST", "LAW-12.5", rel, 1, f"removed test: {rem}", f"Existing test '{rem}' deleted without --allow-test-edit-req")
            if na < oa:
                add_v(dst, seen, "TEST_LOCK_WEAKENED_ASSERTIONS", "LAW-12.5", rel, 1, f"assertions: {oa} -> {na}", "Assertion count decreased in existing test file")
    bl_sum = check_baseline(repo, baseline, max_f, max_fn, violations, seen) if baseline else None
    passed = not violations
    payload = redact_obj({"passed": passed, "exit_code": 0 if passed else 1, "repo": str(repo), "base_ref": diff_base, "staged": bool(args.staged), "scanned_files": scanned, "thresholds": {"new_file_max_lines": max_f, "new_function_max_lines": max_fn}, "allow_test_edit_req": args.allow_test_edit_req, "baseline_summary": bl_sum, "violation_count": len(violations), "violations": violations, "waived_test_edits": waived})
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"[{'PASS' if passed else 'FAIL'}] honesty-gate: {len(scanned)} file(s) scanned, {len(violations)} violation(s)")
        for v in violations:
            print(f"  - {v['rule_id']} ({v['law_ref']}) {v['file']}:{v['line']} | {v['message']} :: {v['snippet']}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
