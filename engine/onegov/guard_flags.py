from __future__ import annotations

import os, re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set

from onegov.guard_git_flags import (
    FlagSpec, _ALLOW_DASH_VAL, _GIT_CONFIG_ACTIONS, _GIT_GLOBAL_SPEC, _GIT_RO_SPECS, _GIT_WRITE_SPECS,
    _PROTECTED_BRANCHES, _branch_cands, _inspect_git_push, _is_protected_branch, _short_has, _sp,
    check_arch_git_mutation, inspect_git_cmd, ro_validate_git, validate_positive_flags,
)
from onegov.targets import has_git_dir_part, is_glob_pattern, is_protected_governance_rel, path_is_within, validate_repo_cwd

_UNITTEST_MOD_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.]*\Z")
_NPM_WORKSPACE_PKG_RE = re.compile(r"\A(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_CHMOD_DASH_MODE_RE = re.compile(r"\A-[rwx]+\Z")
_FILE_SPEC = _sp("biIkLhN0v", "", "", ("--brief", "--mime", "--mime-type", "--mime-encoding", "--extension", "--dereference", "--no-dereference", "--keep-going", "--no-pad", "--print0", "--version"))
_SORT_SPEC = _sp("bdfgiMhnRrVcCusz", "", "kt", ("--reverse", "--unique", "--numeric-sort", "--version-sort", "--ignore-case", "--stable", "--check", "--zero-terminated", "--human-numeric-sort", "--general-numeric-sort", "--month-sort", "--dictionary-order", "--ignore-leading-blanks"), ("--key", "--field-separator"))
_RG_SPEC = _sp("iFnclLvHhqwxsoUpSPa", "", "eAfBCmgtTM", ("--ignore-case", "--smart-case", "--case-sensitive", "--fixed-strings", "--line-number", "--no-line-number", "--count", "--files-with-matches", "--files-without-match", "--files", "--invert-match", "--with-filename", "--no-filename", "--heading", "--no-heading", "--quiet", "--word-regexp", "--line-regexp", "--multiline", "--only-matching", "--json", "--vimgrep", "--stats", "--no-color", "--version", "--pcre2", "--text"), ("--regexp", "--glob", "--iglob", "--type", "--type-not", "--max-count", "--max-depth", "--context", "--before-context", "--after-context", "--sort", "--max-columns"), ("--color",))
_WRITE_VERB_SPECS: Dict[str, FlagSpec] = {
    "cp": _sp("rRpfvniHLPa", "", "", ("--recursive", "--force", "--verbose", "--no-clobber", "--interactive"), (), ("--preserve",)),
    "mv": _sp("fnvi", "", "", ("--force", "--no-clobber", "--verbose", "--interactive")),
    "rm": _sp("rRfvdi", "", "", ("--recursive", "--force", "--verbose", "--dir", "--interactive")),
    "mkdir": _sp("pv", "", "m", ("--parents", "--verbose"), ("--mode",)),
    "rmdir": _sp("pv", "", "", ("--parents", "--verbose", "--ignore-fail-on-non-empty")),
    "touch": _sp("acmh", "", "dt", ("--no-create",), ("--date",)),
    "tee": _sp("ai", "", "", ("--append", "--ignore-interrupts")),
    "truncate": _sp("c", "", "s", ("--no-create",), ("--size",)),
    "unlink": _sp(),
    "chmod": _sp("Rfv", "", "", ("--recursive", "--verbose", "--changes")),
    "chown": _sp("Rfv", "", "", ("--recursive", "--verbose", "--changes")),
}
_RUNNER_SPECS: Dict[str, FlagSpec] = {
    "unittest": _sp("vqfbc", "", "stpk", ("--verbose", "--quiet", "--failfast", "--buffer", "--catch", "--locals"), ("--start-directory", "--top-level-directory", "--pattern"), (), False, ("-s", "--start-directory", "-t", "--top-level-directory"), "unittest"),
    "pytest": _sp("qvxswl", "", "kmr", ("--quiet", "--verbose", "--exitfirst", "--no-header", "--no-summary", "--strict-markers", "--collect-only", "--version", "--ff", "--lf", "--failed-first", "--last-failed", "--disable-warnings", "--showlocals"), ("--tb", "--maxfail", "--durations", "--capture", "--color", "--timeout"), (), False, (), "pytest_paths"),
    "mypy": _sp("v", "", "", ("--strict", "--show-error-codes", "--no-error-summary", "--ignore-missing-imports", "--check-untyped-defs", "--disallow-untyped-defs", "--warn-unused-ignores", "--no-incremental", "--pretty", "--version"), ("--python-version", "--follow-imports"), (), False, (), "repo_paths"),
    "ruff": _sp("qv", "", "", ("--quiet", "--verbose", "--no-cache", "--statistics", "--exit-zero", "--version"), ("--select", "--ignore", "--extend-select", "--output-format"), (), False, (), "subcmd_then_paths"),
    "flake8": _sp("qv", "", "", ("--quiet", "--verbose", "--count", "--statistics", "--show-source", "--version"), ("--select", "--ignore", "--extend-ignore", "--max-line-length", "--format"), (), False, (), "repo_paths"),
    "tlc": _sp("v", "", "", ("--version", "-deadlock"), ("-workers",), (), False, (), "repo_paths"),
    "quint": _sp("v", "", "", ("--version",), ("--main", "--max-steps", "--max-samples", "--invariant"), (), False, (), "subcmd_then_paths"),
    "z3": _sp("v", "", "", ("--version", "-smt2", "-in", "-st"), (), (), False, (), "repo_paths"),
    "alloy": _sp("v", "", "", ("--version",), (), (), False, (), "repo_paths"),
    "lake": _sp("v", "", "", ("--version",), (), (), False, (), "subcmd_then_paths"),
    "lean": _sp("v", "", "", ("--version", "--check"), (), (), False, (), "repo_paths"),
    "coqchk": _sp("v", "", "", ("--version", "-silent"), (), (), False, (), "repo_paths"),
    "kani": _sp("v", "", "", ("--version", "--tests"), ("--harness",), (), False, (), "repo_paths"),
    "cargo-kani": _sp("v", "", "", ("--version", "--tests"), ("--harness",), (), False, (), "repo_paths"),
    "spin": _sp("avV", "", "", ("--version",), (), (), False, (), "repo_paths"),
    "cbmc": _sp("v", "", "", ("--version", "--bounds-check", "--pointer-check"), ("--unwind", "--function"), (), False, (), "repo_paths"),
    "dafny": _sp("v", "", "", ("--version",), (), (), False, (), "subcmd_then_paths"),
}
_FORMAL_SUBCMDS: Dict[str, Set[str]] = {"lake": {"build", "check"}, "quint": {"verify", "typecheck", "parse", "test"}, "dafny": {"verify"}}
_NPM_TEST_SPEC = _sp("sv", "", "w", ("--silent", "--verbose", "--no-color", "--if-present", "--workspaces", "--version"), ("--prefix", "--workspace"), ("--color", "--loglevel"), False, ("--prefix",))
_NPM_PASS_SPEC = _sp("vqbi", "", "tgR", ("--run", "--verbose", "--quiet", "--silent", "--bail", "--runInBand", "--ci", "--no-color", "--no-colors", "--no-cache", "--detectOpenHandles", "--forceExit", "--exit", "--parallel", "--json", "--listTests"), ("--reporter", "--reporters", "--grep", "--fgrep", "--testNamePattern", "--testPathPattern", "--test-name-pattern", "--timeout", "--testTimeout", "--maxWorkers", "--watchAll", "--color"))

def validate_runner_path_arg(exe: str, raw_arg: str, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], violations: List[str], *, allow_plugin_root: bool = False, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), only_extra_roots: bool = False) -> None:
    if not raw_arg:
        return
    if "\x00" in raw_arg or raw_arg.startswith("~"):
        return violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: '{exe} {raw_arg}' tilde/NUL path blocked (LAW-03.2)")
    if is_glob_pattern(raw_arg):
        return violations.append(f"FORBIDDEN_GLOB_IN_TARGET: globbed path arg '{raw_arg}' blocked on '{exe}'")
    if repo_root is None and not only_extra_roots:
        return
    repo_real, plug = (Path(os.path.realpath(str(repo_root))) if repo_root is not None else None), Path(__file__).resolve().parents[2]
    roots = [Path(os.path.realpath(str(r))) for r in extra_roots] if only_extra_roots else (([repo_real] if repo_real is not None else []) + [Path(os.path.realpath(str(r))) for r in (*extra_roots, *runner_extra_roots)] + ([Path(os.path.realpath(str(plug)))] if allow_plugin_root and (plug / "bin" / "1gov").is_file() else []))
    for base in (list(cur_cwds) if cur_cwds else ([repo_real] if repo_real is not None else [])):
        cand_log = Path(os.path.normpath(str(Path(raw_arg) if Path(raw_arg).is_absolute() else (base / raw_arg))))
        cand_real = Path(os.path.realpath(str(cand_log)))
        if has_git_dir_part(cand_real) or has_git_dir_part(cand_log) or not any(path_is_within(cand_real, ar, strict_allow=True)[0] for ar in roots):
            code = "FORBIDDEN_ARCHITECT_REPO_MUTATION" if only_extra_roots else "FORBIDDEN_OUTSIDE_REPO_SCRIPT"
            return violations.append(f"{code}: '{exe} {raw_arg}' escapes {'active spike workdir' if only_extra_roots else 'repo root'} (LAW-03.2)")
        if any(b == ".env" or b.startswith(".env.") or b.endswith((".pem", ".key")) or b.startswith("id_rsa") for b in (cand_log.name.lower(), cand_real.name.lower())):
            return violations.append(f"FORBIDDEN_SECRET_WRITE: '{exe} {raw_arg}' targets secret file (LAW-03.1)")
        if repo_real is not None:
            for p_c, flw in ((cand_real, True), (cand_log, False)):
                in_r, rel = path_is_within(p_c, repo_real, strict_allow=True, follow_symlinks=flw)
                if in_r and rel:
                    if is_protected_governance_rel(rel):
                        return violations.append(f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: '{exe} {raw_arg}' targets protected governance path (LAW-13.1)")
                    if "secrets" in rel.lower().split("/"):
                        return violations.append(f"FORBIDDEN_SECRET_WRITE: '{exe} {raw_arg}' targets secret path (LAW-03.1)")

def extract_npm_workspace_vals(args: Sequence[str]) -> List[str]:
    out, i, n = [], 0, len(args)
    while i < n and args[i] != "--":
        a = args[i]
        if a in ("-w", "--workspace") and i + 1 < n:
            out.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--workspace="):
            out.append(a.split("=", 1)[1])
        elif a.startswith("-w") and len(a) > 2:
            out.append(a[2:])
        i += 1
    return out
def validate_npm_workspace_arg(exe: str, val: str, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], violations: List[str], *, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), only_extra_roots: bool = False) -> None:
    if not val or "\x00" in val or val.startswith("~") or ".." in Path(val).parts or is_glob_pattern(val):
        return violations.append(f"FORBIDDEN_RUNNER_FLAG: invalid workspace '{val}' on '{exe}' (LAW-03.2)")
    if not _NPM_WORKSPACE_PKG_RE.match(val):
        validate_runner_path_arg(exe, val, repo_root, cur_cwds, violations, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, only_extra_roots=only_extra_roots)
def validate_npm_test_args(exe: str, args: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), only_extra_roots: bool = False) -> None:
    if args == ["--version"]:
        return
    pre, tail = (args[: args.index("--")], args[args.index("--") + 1 :]) if "--" in args else (args, [])
    pvals: List[str] = []
    pos = validate_positive_flags(exe, pre, _NPM_TEST_SPEC, violations, "FORBIDDEN_RUNNER_FLAG", path_vals_out=pvals)
    kw = {"extra_roots": extra_roots, "runner_extra_roots": runner_extra_roots, "only_extra_roots": only_extra_roots}
    [validate_runner_path_arg(exe, pv, repo_root, cur_cwds, violations, **kw) for pv in pvals]
    [validate_npm_workspace_arg(exe, wv, repo_root, cur_cwds, violations, **kw) for wv in extract_npm_workspace_vals(pre)]
    if pos != ["test"]:
        return violations.append(f"FORBIDDEN_NPM_SUBCMD: only '{exe} test' is allowlisted (LAW-03.2/LAW-13.1)")
    if "--" in tail:
        return violations.append(f"FORBIDDEN_RUNNER_FLAG: repeated '--' blocked on '{exe} test' (LAW-03.2)")
    tail_cwds = list(cur_cwds or ([Path(os.path.realpath(str(repo_root)))] if repo_root is not None else []))
    if pvals and tail_cwds:
        tail_cwds = [Path(os.path.realpath(str(Path(pv) if Path(pv).is_absolute() else (b / pv)))) for b in tail_cwds for pv in pvals]
    for p in validate_positive_flags(f"{exe} test --", tail, _NPM_PASS_SPEC, violations, "FORBIDDEN_RUNNER_FLAG"):
        violations.append(f"FORBIDDEN_RUNNER_FLAG: flag-like arg '{p}' blocked after '--' on '{exe} test'") if p.startswith("-") else validate_runner_path_arg(exe, p, repo_root, tail_cwds, violations, **kw)

def check_file_cmd_safe(toks: List[str], violations: List[str]) -> None:
    validate_positive_flags("file", toks[1:], _FILE_SPEC, violations, "FORBIDDEN_FILE_FLAG")
def check_rg_safe(toks: List[str], violations: List[str]) -> None:
    validate_positive_flags("rg", toks[1:], _RG_SPEC, violations, "FORBIDDEN_RG_FLAG")
def check_write_verb_flags(exe: str, toks: List[str], violations: List[str]) -> List[str]:
    spec = _WRITE_VERB_SPECS.get(exe)
    if spec is None:
        violations.append(f"FORBIDDEN_WRITE_VERB: '{exe}' not in positive write-verb allowlist (LAW-13.1)")
        return []
    if exe == "chmod":
        raw_a = toks[1:]
        m_i = next((k for k, t in enumerate(raw_a) if t == "--" or not t.startswith("-") or _CHMOD_DASH_MODE_RE.match(t)), len(raw_a))
        if m_i < len(raw_a) and _CHMOD_DASH_MODE_RE.match(raw_a[m_i]):
            validate_positive_flags(exe, raw_a[:m_i], spec, violations, "FORBIDDEN_WRITE_FLAG")
            return validate_positive_flags(exe, raw_a[m_i + 1 :], spec, violations, "FORBIDDEN_WRITE_FLAG")
    pos = validate_positive_flags(exe, toks[1:], spec, violations, "FORBIDDEN_WRITE_FLAG")
    return (pos[1:] if len(pos) >= 2 else []) if exe in ("chmod", "chown") else pos
