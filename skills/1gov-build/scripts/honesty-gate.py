#!/usr/bin/env python3
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import tokenize
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_DIR = Path(__file__).resolve().parent
_PS = Path(__file__).resolve().parents
for _p in (_DIR, *([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if _p == _DIR or (_p / "onegov" / "common.py").is_file():
        if str(_p) not in sys.path:
            sys.path.insert(0, str(_p))
        if _p != _DIR:
            break

from _honesty_ast import (
    CODE_EXTS, GENERIC_ASSERT_RE, GO_TEST_RE, IGNORE_DIRS, JS_TEST_RE, NOT_IMPL_NAME,
    PY_EXCEPT_PASS_RE, RS_TEST_RE, _is_in_submodule, _is_pass_ellip, _norm_git_z_path,
    _py_funcs, _py_tautology, _submodule_paths, add_v, check_baseline, extract_tests_asserts,
    scan_python_ast, walk_code_files,
)
from onegov.common import norm_rel, redact_obj, redact_secrets, run_git
from onegov.yamlish import load_yaml_file

REQ_ID_RE = re.compile(r"\AREQ-[A-Za-z0-9._-]+\Z")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

_MARKER_TOKS = ("T" + "ODO", "F" + "IXME", "X" + "XX", "H" + "ACK")
MARKER_RE = re.compile(r"\b(?:T" + r"ODO|F" + r"IXME|X" + r"XX|H" + r"ACK)\b")
UNIMPL_RE = re.compile(rf"\b{NOT_IMPL_NAME}\b|\bunimplemented!\s*\(|\btodo!\s*\(|throw\s+new\s+Error\s*\(\s*['\"][^'\"]*not\s+implemented|panic\s*\(\s*['\"][^'\"]*not\s+implemented", re.I)
STUB_LINE_RE = re.compile(r"return\s+(?:null|nil|undefined)\s*;?\s*//\s*stub\b|//\s*stub\b|/\*\s*stub\s*\*/", re.I)
CATCH_EMPTY_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?(?:/\*[^*]*\*/)?\s*\}")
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


def collect_diff_targets(repo: Path, base_ref: str, staged: bool) -> Tuple[Dict[str, Dict[str, Any]], List[str], bool]:
    has_commit = run_git(repo, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"]).returncode == 0
    if not has_commit and not (staged and base_ref == "HEAD"):
        run_git(repo, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"], check=True)
    subs = _submodule_paths(repo)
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
                if new_p and not _is_in_submodule(new_p, subs) and not any(d in IGNORE_DIRS for d in new_p.split("/")[:-1]):
                    ent = targets.setdefault(new_p, {"is_new": False, "old_path": old_p, "added_lines": set()})
                    ent["is_new"], ent["old_path"] = False, ent["old_path"] or old_p
                idx += 3
            elif idx + 1 < len(toks):
                p = _norm_git_z_path(toks[idx + 1])
                if p and not _is_in_submodule(p, subs) and not any(d in IGNORE_DIRS for d in p.split("/")[:-1]):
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
            if (p := _norm_git_z_path(ln)) and not _is_in_submodule(p, subs) and not any(d in IGNORE_DIRS for d in p.split("/")[:-1]):
                targets[p] = {"is_new": True, "old_path": None, "added_lines": set()}
    for cmd in u0_cmds:
        cur: Optional[str] = None
        in_hdr = False
        for line in run_git(repo, cmd, check=True).stdout.splitlines():
            if line.startswith("diff --git "):
                cur, in_hdr = None, True
            elif in_hdr and line.startswith("+++ b/"):
                raw_h = line[6:]
                cur, in_hdr = _norm_git_z_path(raw_h[:-1] if raw_h.endswith("\t") else raw_h), False
            elif in_hdr and line.startswith("+++ /dev/null"):
                cur, in_hdr = None, False
            elif line.startswith("@@ "):
                in_hdr = False
                if cur and cur in targets:
                    m = HUNK_RE.match(line)
                    if m and int(m.group(2) or "1") > 0:
                        targets[cur]["added_lines"].update(range(int(m.group(1)), int(m.group(1)) + int(m.group(2) or "1")))
    return targets, deleted, has_commit


def _extract_comment(raw: str, ext: str) -> str:
    if ext not in {".py", ".rb", ".sh"} and raw.lstrip().startswith("*"):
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


def _py_comments_by_line(lines: List[str]) -> Optional[Dict[int, str]]:
    out: Dict[int, str] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO("\n".join(lines) + "\n").readline):
            if tok.type == tokenize.COMMENT:
                out[tok.start[0]] = out.get(tok.start[0], "") + tok.string
    except (tokenize.TokenError, IndentationError):
        return None
    return out


def scan_lines(rel: str, lines: List[str], added: Set[int], allow_req: Optional[str], violations: List[Dict[str, Any]], waived: List[Dict[str, Any]], seen: Set[Tuple[str, str, int]], *, full_text: Optional[str] = None) -> None:
    if not added:
        return
    tf, tm, ext, n_lines = is_test_file(rel), is_test_or_mock(rel), Path(rel).suffix.strip().lower(), len(lines)
    s_added = [ln for ln in sorted(added) if 1 <= ln <= n_lines]
    if not s_added:
        return
    txt = full_text if full_text is not None else "\n".join(lines)
    t_low = txt.lower()
    h_mark = any(t in txt for t in _MARKER_TOKS)
    h_unim = "implement" in t_low or "todo!" in t_low
    h_stub = ("//" in txt or "/*" in txt) and "stub" in t_low
    h_catch = ext != ".py" and "catch" in txt
    h_slp = "sleep" in txt or "Sleep" in txt or "setTimeout" in txt
    h_taut = "assert" in txt or "expect" in txt or "distance" in txt
    h_ci = not tm and ("CI" in txt or "TEST" in txt or "NODE_ENV" in txt or "JEST" in txt or "GITHUB_ACTIONS" in txt)
    if not (h_mark or h_unim or h_stub or h_catch or h_slp or h_taut or h_ci or tf):
        return
    py_cmts: Optional[Dict[int, str]] = None
    if ext == ".py":
        need_tok = h_mark and any("#" in (r := lines[ln - 1]) and any(t in r for t in _MARKER_TOKS) for ln in s_added)
        py_cmts = _py_comments_by_line(lines) if need_tok else {}
    for ln in s_added:
        raw = lines[ln - 1]
        if h_mark and any(t in raw for t in _MARKER_TOKS):
            cmt = py_cmts.get(ln, "") if py_cmts is not None else _extract_comment(raw, ext)
            if cmt and MARKER_RE.search(cmt):
                add_v(violations, seen, "HONESTY_TODO_MARKER", "LAW-11.1", rel, ln, raw, "Unfinished marker on added/modified line")
        if h_unim or h_stub:
            raw_low = raw.lower()
            if h_unim and ("implement" in raw_low or "todo!" in raw_low) and UNIMPL_RE.search(raw):
                add_v(violations, seen, "HONESTY_UNIMPLEMENTED", "LAW-11.1", rel, ln, raw, "Unimplemented error/macro detected")
            if h_stub and ("//" in raw or "/*" in raw) and "stub" in raw_low and STUB_LINE_RE.search(raw):
                add_v(violations, seen, "HONESTY_STUB_BODY", "LAW-11.1", rel, ln, raw, "Stub implementation detected")
        if h_catch and ("catch" in raw or (ln < n_lines and "catch" in lines[ln])):
            pair = raw + ("\n" + lines[ln] if ln < n_lines else "")
            if CATCH_EMPTY_RE.search(pair):
                add_v(violations, seen, "HONESTY_SWALLOWED_ERROR", "LAW-11.1", rel, ln, raw, "Silent empty catch block swallows errors")
        if h_slp and ("sleep" in raw or "Sleep" in raw or "setTimeout" in raw) and SLEEP_RE.search(raw) and (tm or FAKE_COMMENT_RE.search(raw)):
            add_v(violations, seen, "HONESTY_DUMMY_SLEEP", "LAW-11.1", rel, ln, raw, "Artificial sleep/timeout delay detected")
        if h_taut and ("assert" in raw or "expect" in raw or "distance" in raw) and any(rx.search(raw) for rx in TAUTOLOGY_RES):
            add_v(violations, seen, "HONESTY_TAUTOLOGY_ASSERT", "LAW-11.2", rel, ln, raw, "Tautological always-true assertion")
        if h_ci and ("CI" in raw or "TEST" in raw or "NODE_ENV" in raw or "JEST" in raw or "GITHUB_ACTIONS" in raw) and any(rx.search(raw) for rx in TEST_ENV_RES):
            add_v(violations, seen, "HONESTY_TEST_ENV_BRANCH", "LAW-11.2", rel, ln, raw, "CI/test-env conditional bypass in production code")
        if tf and TEST_SKIP_RE.search(raw):
            add_v(waived if allow_req else violations, seen, "TEST_LOCK_SKIP_OR_ONLY", "LAW-12.5", rel, ln, raw, "Test skip/only/ignore weakens test integrity")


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


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="honesty-gate.py", description="1GOV V1 honesty (LAW-11), syntax (LAW-12.2) & test lock (LAW-12.5) gate.", allow_abbrev=False)
    for fl, kw in (("--repo", {"required": True}), ("--base", {"default": None}), ("--staged", {"action": "store_true"}), ("--baseline", {"default": None}), ("--policy", {"default": None}), ("--allow-test-edit-req", {"default": None}), ("--json", {"action": "store_true"})):
        p.add_argument(fl, **kw)
    return p.parse_args(argv)


def evaluate_honesty(argv: Optional[Sequence[str]] = None, *, _parsed_args: Optional[argparse.Namespace] = None) -> Tuple[int, Dict[str, Any]]:
    args = _parse_args(argv) if _parsed_args is None else _parsed_args
    if args.allow_test_edit_req and not REQ_ID_RE.match(args.allow_test_edit_req):
        msg = redact_secrets(f"error: --allow-test-edit-req must match REQ-* (got {args.allow_test_edit_req!r})")[0]
        return 2, {"passed": False, "exit_code": 2, "error": msg}
    repo = Path(args.repo).resolve()
    baseline, bl_err = _load_baseline(args.baseline)
    if bl_err:
        return 1, redact_obj({"passed": False, "exit_code": 1, "error": bl_err})
    max_f, max_fn = read_thresholds(args.policy, baseline)
    base_ov = {norm_rel(x["path"] if isinstance(x, dict) else str(x)) for x in (baseline or {}).get("oversized_files", [])}
    base_fn = {(norm_rel(str(x.get("path", ""))), str(x.get("name", ""))) for x in (baseline or {}).get("oversized_functions", []) if isinstance(x, dict)}
    violations, waived, seen, scanned = [], [], set(), []
    use_diff, diff_base = bool(args.base or args.staged), args.base or ("HEAD" if args.staged else None)
    all_code_files: Optional[List[str]] = None
    if use_diff and diff_base:
        targets, deleted, has_base = collect_diff_targets(repo, diff_base, args.staged)
    else:
        all_code_files = walk_code_files(repo)
        targets, deleted, has_base = {r: {"is_new": r not in base_ov, "old_path": None, "added_lines": set()} for r in all_code_files}, [], False
    for rel in deleted:
        if is_test_file(rel):
            add_v(waived if args.allow_test_edit_req else violations, seen, "TEST_LOCK_DELETED_TEST", "LAW-12.5", rel, 1, f"deleted test file: {rel}", "Existing test file deleted without --allow-test-edit-req")
    pre_scanned: Dict[str, Tuple[int, Optional[List[Tuple[str, int, int]]], Optional[Tuple[int, str, str]]]] = {}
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
        scan_lines(rel, lines, added, args.allow_test_edit_req, violations, waived, seen, full_text=text)
        old_sp = run_git(repo, ["show", f"{diff_base}:{old_p}"]) if (use_diff and has_base and diff_base and old_p) else None
        old_text = old_sp.stdout if (old_sp and old_sp.returncode == 0) else None
        py_fns, syn_err = (scan_python_ast(rel, text, lines, added, info["is_new"], old_text, max_fn, set() if use_diff else base_fn, violations, seen) if ext == ".py" else (None, None))
        if not args.staged:
            pre_scanned[rel] = (len(lines), py_fns, syn_err)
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
    bl_sum = check_baseline(repo, baseline, max_f, max_fn, violations, seen, code_files=all_code_files, pre_scanned=pre_scanned) if baseline else None
    passed = not violations
    payload = redact_obj({"passed": passed, "exit_code": 0 if passed else 1, "repo": str(repo), "base_ref": diff_base, "staged": bool(args.staged), "scanned_files": scanned, "thresholds": {"new_file_max_lines": max_f, "new_function_max_lines": max_fn}, "allow_test_edit_req": args.allow_test_edit_req, "baseline_summary": bl_sum, "violation_count": len(violations), "violations": violations, "waived_test_edits": waived})
    return (0 if passed else 1), payload


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    rc, payload = evaluate_honesty(argv, _parsed_args=args)
    if rc == 2:
        print(payload["error"], file=sys.stderr)
        return 2
    if "scanned_files" not in payload:
        print(json.dumps(payload) if args.json else f"[FAIL] {payload['error']}")
        return rc
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"[{'PASS' if payload['passed'] else 'FAIL'}] honesty-gate: {len(payload['scanned_files'])} file(s) scanned, {payload['violation_count']} violation(s)")
        for v in payload["violations"]:
            print(f"  - {v['rule_id']} ({v['law_ref']}) {v['file']}:{v['line']} | {v['message']} :: {v['snippet']}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
