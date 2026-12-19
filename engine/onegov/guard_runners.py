from __future__ import annotations

import os, re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.common import resolve_worktree_anchor
from onegov.guard_flags import (
    _NPM_PASS_SPEC, _NPM_TEST_SPEC, _UNITTEST_MOD_RE, FlagSpec, _sp,
    validate_npm_test_args, validate_positive_flags, validate_runner_path_arg,
)
from onegov.platform_compat import safe_home_dir, strip_exe_suffix
from onegov.targets import has_git_dir_part, is_glob_pattern, path_is_within
from onegov.yamlish import load_yaml_file

_OS_ROOT_SYMLINK_ALIASES = frozenset({"/var", "/tmp", "/etc"})
_NPX_LEAD_FLAGS = frozenset({"--no-install", "--no", "-q", "--quiet"})
_VITEST_BLOCKED_SUBS = frozenset({"bench", "dev", "init", "watch", "preview", "ui", "typecheck"})
_REPORTER_FLAGS = frozenset({"--test-reporter", "--reporter", "--reporters", "--logger"})
_SHORT_R_EXES = frozenset({"mocha", "npm", "pnpm", "yarn", "npx"})
_SHORT_R_BOOLS = frozenset("biqv")
_SAFE_REPORTERS = frozenset({"spec", "tap", "dot", "json", "junit", "verbose", "default", "console", "trx", "html", "list", "line", "min", "nyan", "progress", "summary", "lcov", "text"})
_CARGO_LIBTEST_SPEC = _sp("q", "", "", ("--nocapture", "--exact", "--show-output", "--quiet", "--list", "--ignored", "--include-ignored"), ("--test-threads", "--color", "--format"))
_CARGO_CLIPPY_SPEC = _sp("", "", "DWAF", (), ("--deny", "--warn", "--allow", "--forbid"))
_SCRIPT_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9:._/@-]{0,127}\Z")
_PYTEST_SPEC = _sp("qvxswl", "", "kmr", ("--quiet", "--verbose", "--exitfirst", "--no-header", "--no-summary", "--strict-markers", "--collect-only", "--version", "--ff", "--lf", "--failed-first", "--last-failed", "--disable-warnings", "--showlocals"), ("--tb", "--maxfail", "--durations", "--capture", "--color", "--timeout"), (), False, (), "pytest_paths")
_GRADLE_SPEC = _sp("qi", "", "", ("--quiet", "--info", "--warn", "--offline", "--no-daemon", "--rerun-tasks", "--stacktrace", "--continue", "--version"), ("--tests", "--console", "--max-workers"), (), False, (), "goals_only")
_PLAYWRIGHT_V2_SPEC = _sp("x", "", "gj", ("--headed", "--list", "--quiet", "--pass-with-no-tests", "--fail-on-flaky-tests", "--forbid-only", "--ignore-snapshots", "--no-deps", "--only-changed", "--last-failed", "--version"), ("--project", "--grep", "--grep-invert", "--reporter", "--workers", "--retries", "--timeout", "--max-failures", "--shard", "--repeat-each", "--global-timeout"), (), False, (), "subcmd_paths")

NPX_ALLOWED_TEST_TOOLS: FrozenSet[str] = frozenset({"jest", "vitest", "mocha"})
V2_RUNNER_SUBCMDS: Dict[str, FrozenSet[str]] = {
    "npm": frozenset({"test"}), "npx": NPX_ALLOWED_TEST_TOOLS, "pnpm": frozenset({"test"}),
    "yarn": frozenset({"test"}), "cargo": frozenset({"test"}), "go": frozenset({"test"}),
    "mvn": frozenset({"test"}), "gradle": frozenset({"test"}), "gradlew": frozenset({"test"}),
    "dotnet": frozenset({"test"}), "mix": frozenset({"test"}), "zig": frozenset({"test"}),
    "make": frozenset({"test", "check"}), "bun": frozenset({"test"}), "deno": frozenset({"test"}),
    "playwright": frozenset({"test"}),
}
_DEV_BUILD_SUBCMDS: Dict[str, FrozenSet[str]] = {
    "cargo": frozenset({"check", "clippy", "build"}), "go": frozenset({"build", "vet"}),
    "pnpm": frozenset({"run"}), "yarn": frozenset({"run"}), "bun": frozenset({"run"}), "make": frozenset({"build"}),
}
V2_RUNNER_SPECS: Dict[str, FlagSpec] = {
    "pytest": _PYTEST_SPEC,
    "py.test": _PYTEST_SPEC,
    "unittest": _sp("vqfbc", "", "stpk", ("--verbose", "--quiet", "--failfast", "--buffer", "--catch", "--locals"), ("--start-directory", "--top-level-directory", "--pattern"), (), False, ("-s", "--start-directory", "-t", "--top-level-directory"), "unittest"),
    "npm": _NPM_TEST_SPEC,
    "npx": _sp("q", "", "", ("--no-install", "--no", "--quiet", "--version"), (), (), False, (), "npx_tool"),
    "pnpm": _sp("sv", "", "", ("--silent", "--verbose", "--no-color", "--run", "--bail", "--version"), ("--reporter", "--testNamePattern", "--testPathPattern", "--grep", "--timeout"), ("--color",), False, (), "subcmd_paths"),
    "yarn": _sp("sv", "", "", ("--silent", "--verbose", "--no-color", "--run", "--bail", "--ci", "--runInBand", "--version"), ("--reporter", "--testNamePattern", "--testPathPattern", "--grep", "--timeout", "--watchAll"), ("--color",), False, (), "subcmd_paths"),
    "cargo": _sp("qv", "", "pj", ("--quiet", "--verbose", "--lib", "--bins", "--tests", "--doc", "--workspace", "--all-targets", "--all-features", "--no-default-features", "--no-fail-fast", "--offline", "--locked", "--frozen", "--release", "--version"), ("--package", "--test", "--bin", "--features", "--jobs", "--color", "--profile"), (), False, (), "cargo_test"),
    "go": _sp("v", "", "", ("-race", "-short", "-failfast", "-json", "-v", "--version"), ("-run", "-skip", "-count", "-timeout", "-parallel", "-p", "-tags", "-cpu"), (), False, (), "subcmd_paths"),
    "ctest": _sp("QVN", "", "RECjL", ("--output-on-failure", "--verbose", "--extra-verbose", "--quiet", "--progress", "--stop-on-failure", "--rerun-failed", "--version", "-VV"), ("--test-dir", "--tests-regex", "--exclude-regex", "--label-regex", "--label-exclude", "--parallel", "--timeout", "--repeat", "--build-config", "--no-tests", "-LE"), (), False, ("--test-dir",), "repo_paths"),
    "mvn": _sp("qBeXo", "", "T", ("--quiet", "--batch-mode", "--errors", "--debug", "--offline", "--no-transfer-progress", "-ntp", "--fail-fast", "-ff", "--fail-at-end", "-fae", "--also-make", "-am", "--version"), ("--projects", "-pl", "--threads", "-Dtest"), (), False, (), "goals_only"),
    "gradle": _GRADLE_SPEC,
    "gradlew": _GRADLE_SPEC,
    "dotnet": _sp("", "", "vcf", ("--no-build", "--no-restore", "--nologo", "--blame", "--list-tests", "--no-dependencies", "--version"), ("--verbosity", "--configuration", "--framework", "--filter", "--logger", "--runtime"), (), False, (), "subcmd_paths"),
    "rspec": _sp("bcw", "", "ft", ("--fail-fast", "--backtrace", "--color", "--no-color", "--warnings", "--dry-run", "--profile", "--no-profile", "--version"), ("--format", "--example", "--tag", "--order", "--seed", "--exclude-pattern"), ("--fail-fast",), False, (), "colon_paths"),
    "jest": _sp("bi", "", "t", ("--ci", "--runInBand", "--bail", "--verbose", "--silent", "--no-cache", "--no-color", "--detectOpenHandles", "--forceExit", "--listTests", "--json", "--version"), ("--testNamePattern", "--testPathPattern", "--testPathIgnorePatterns", "--maxWorkers", "--testTimeout", "--reporters", "--watchAll", "--color"), (), False, (), "repo_paths"),
    "vitest": _sp("", "", "t", ("--run", "--bail", "--silent", "--no-color", "--no-file-parallelism", "--globals", "--hideSkippedTests", "--version"), ("--reporter", "--testNamePattern", "--testTimeout", "--pool", "--maxConcurrency", "--maxThreads", "--minThreads"), ("--bail",), False, (), "vitest_paths"),
    "mocha": _sp("bi", "", "gRt", ("--bail", "--exit", "--invert", "--no-colors", "--colors", "--color", "--no-color", "--parallel", "--check-leaks", "--forbid-only", "--forbid-pending", "--recursive", "--version"), ("--grep", "--fgrep", "--reporter", "--timeout", "--jobs", "--retries", "--slow"), (), False, (), "repo_paths"),
    "phpunit": _sp("v", "", "", ("--testdox", "--stop-on-failure", "--stop-on-error", "--stop-on-defect", "--fail-on-warning", "--fail-on-risky", "--no-progress", "--no-coverage", "--do-not-cache-result", "--display-warnings", "--version"), ("--filter", "--testsuite", "--group", "--exclude-group", "--colors"), (), False, (), "repo_paths"),
    "mix": _sp("", "", "", ("--trace", "--color", "--no-color", "--no-start", "--no-compile", "--no-deps-check", "--warnings-as-errors", "--stale", "--failed", "--raise", "--version"), ("--only", "--exclude", "--include", "--seed", "--max-cases", "--max-failures", "--timeout", "--formatter", "--slowest"), (), False, (), "subcmd_colon_paths"),
    "zig": _sp("", "", "", ("--version",), ("--test-filter", "--summary", "--color", "--name"), (), False, (), "subcmd_paths"),
    "make": _sp("sk", "", "j", ("--silent", "--quiet", "--keep-going", "--no-print-directory", "--version"), ("--jobs",), (), False, (), "goals_only"),
    "tox": _sp("qv", "", "", ("--quiet", "--verbose", "--no-provision", "--skip-missing-interpreters", "--parallel-live", "--version"), ("--env", "--parallel"), (), False, (), "tox_only"),
    "nox": _sp("v", "", "sk", ("--verbose", "--no-color", "--force-color", "--non-interactive", "--reuse-existing-virtualenvs", "--no-reuse-existing-virtualenvs", "--error-on-missing-interpreters", "--error-on-external-run", "--version"), ("--sessions", "--session", "--keywords", "--tags", "--python"), (), False, (), "no_pos"),
    "node": _sp("v", "", "", ("--test", "--test-only", "--test-force-exit", "--version"), ("--test-reporter", "--test-name-pattern", "--test-concurrency", "--test-timeout"), (), False, (), "repo_paths"),
    "bun": _sp("", "", "t", ("--bail", "--only", "--dots", "--concurrent", "--version"), ("--timeout", "--test-name-pattern", "--bail", "--rerun-each", "--max-concurrency", "--reporter"), ("--bail",), False, (), "subcmd_paths"),
    "deno": _sp("q", "", "", ("--quiet", "--no-check", "--fail-fast", "--doc", "--parallel", "--no-prompt", "--cached-only", "--version"), ("--filter", "--reporter", "--shuffle", "--fail-fast"), ("--fail-fast", "--shuffle"), False, (), "subcmd_paths"),
    "playwright": _PLAYWRIGHT_V2_SPEC,
}

def _has_non_os_symlink_ancestor(path: Path) -> bool:
    cur = path
    while cur != cur.parent:
        if cur.is_symlink() and str(cur) not in _OS_ROOT_SYMLINK_ALIASES:
            return True
        cur = cur.parent
    return False

def load_anchored_policy_pep420(repo_root: Path) -> Dict[str, Any]:
    try:
        main_root, _ = resolve_worktree_anchor(Path(repo_root))
        pol_path = main_root / ".1gov" / "policy.yaml"
        if pol_path.is_symlink() or not pol_path.is_file():
            return {}
        data = load_yaml_file(pol_path)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}

def resolve_external_harness_dir(policy: Optional[Dict[str, Any]], repo_root: Path) -> Tuple[Optional[Path], Optional[str]]:
    ver = policy.get("verification") if isinstance(policy, dict) else None
    raw = ver.get("external_test_harness_dir") if isinstance(ver, dict) else ""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, None
    if not isinstance(raw, str):
        return None, "INVALID_EXTERNAL_HARNESS_DIR: verification.external_test_harness_dir must be a string"
    s = raw.strip()
    if "\x00" in s:
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: NUL path forbidden: '{s}'"
    if s == "~" or s.startswith("~/"):
        s = str(Path(s).expanduser())
    elif s.startswith("~"):
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: user tilde path forbidden: '{s}'"
    elif s in ("$HOME", "${HOME}", "%USERPROFILE%", "$USERPROFILE") or s.startswith(("$HOME/", "${HOME}/", "$HOME\\", "${HOME}\\", "%USERPROFILE%/", "%USERPROFILE%\\", "$USERPROFILE/", "$USERPROFILE\\")):
        pfx = next(p for p in ("${HOME}", "$HOME", "%USERPROFILE%", "$USERPROFILE") if s.startswith(p))
        rest = s[len(pfx) :]
        if "$" in rest or "%" in rest:
            return None, f"INVALID_EXTERNAL_HARNESS_DIR: unexpected env var in '{s}'"
        s = str(safe_home_dir()) + rest
    elif "$" in s or "%" in s:
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: unexpected env var in '{s}'"
    cand = Path(s)
    if not cand.is_absolute() or ".." in cand.parts:
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: path must be canonical absolute: '{s}'"
    if cand.is_symlink() or _has_non_os_symlink_ancestor(cand):
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: symlink directory forbidden: '{s}'"
    if not cand.exists() or not cand.is_dir():
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: existing directory required: '{s}'"
    real_p = Path(os.path.realpath(str(cand)))
    if real_p == real_p.parent or real_p == Path(os.path.realpath(str(safe_home_dir()))):
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: overly broad root forbidden: '{s}'"
    if has_git_dir_part(cand) or has_git_dir_part(real_p):
        return None, f"INVALID_EXTERNAL_HARNESS_DIR: .git path forbidden: '{s}'"
    repo_real = Path(os.path.realpath(str(repo_root)))
    main_root, common_git = resolve_worktree_anchor(repo_real)
    for forbidden_root, label in ((repo_real, "repo_root"), (main_root, "main_worktree_root"), *(([(common_git, ".git")] if common_git is not None else []))):
        if path_is_within(real_p, forbidden_root)[0] or path_is_within(forbidden_root, real_p)[0]:
            return None, f"INVALID_EXTERNAL_HARNESS_DIR: '{s}' must be strictly outside {label}"
    return real_p, None

def resolve_runner_extra_roots(policy: Optional[Dict[str, Any]], repo_root: Path) -> Tuple[Tuple[Path, ...], Optional[str]]:
    hdir, err = resolve_external_harness_dir(policy, repo_root)
    return ((), err) if err else (((hdir,), None) if hdir is not None else ((), None))

def _check_cargo_test(toks: List[str], violations: List[str], *, allow_dev_build: bool = False) -> None:
    args = toks[1:]
    pre, tail = (args[: args.index("--")], args[args.index("--") + 1 :]) if "--" in args else (args, [])
    if "--" in tail:
        return violations.append("FORBIDDEN_RUNNER_FLAG: repeated '--' blocked on 'cargo' (LAW-03.2)")
    pos = validate_positive_flags("cargo", pre, V2_RUNNER_SPECS["cargo"], violations, "FORBIDDEN_RUNNER_FLAG")
    allowed = V2_RUNNER_SUBCMDS["cargo"] | (_DEV_BUILD_SUBCMDS["cargo"] if allow_dev_build else frozenset())
    if not pos or pos[0] not in allowed:
        return violations.append(f"FORBIDDEN_RUNNER_SUBCMD: 'cargo {pos[0] if pos else ''}' not in allowlist (LAW-03.2)")
    if pos[0] == "clippy":
        t_pos = validate_positive_flags("cargo clippy --", tail, _CARGO_CLIPPY_SPEC, violations, "FORBIDDEN_RUNNER_FLAG")
        if pos[1:] or t_pos:
            violations.append(f"FORBIDDEN_RUNNER_SUBCMD: unexpected positional on 'cargo clippy' (LAW-03.2)")
        return
    if pos[0] in ("check", "build"):
        if tail:
            violations.append(f"FORBIDDEN_RUNNER_FLAG: '--' blocked on 'cargo {pos[0]}' (LAW-03.2)")
        if pos[1:]:
            violations.append(f"FORBIDDEN_RUNNER_SUBCMD: unexpected positional on 'cargo {pos[0]}' (LAW-03.2)")
        return
    t_pos = validate_positive_flags("cargo test --", tail, _CARGO_LIBTEST_SPEC, violations, "FORBIDDEN_RUNNER_FLAG")
    violations.extend(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: unsafe cargo test filter '{flt}' (LAW-03.2)" for flt in (*pos[1:], *t_pos) if flt.startswith("-") or any(c in flt for c in ("/", "\\", "~", "\x00")) or ".." in flt or is_glob_pattern(flt))

def _check_v2_positionals(exe: str, spec: FlagSpec, pos: List[str], violations: List[str], *, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], extra_roots: Sequence[Path], runner_extra_roots: Sequence[Path], only_extra_roots: bool = False, allow_dev_build: bool = False) -> None:
    val_p, mode = (lambda raw: validate_runner_path_arg(exe, raw, repo_root, cur_cwds, violations, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, only_extra_roots=only_extra_roots)), spec.pos_path_mode
    allowed = (V2_RUNNER_SUBCMDS.get(exe, frozenset()) | (_DEV_BUILD_SUBCMDS.get(exe, frozenset()) if allow_dev_build else frozenset())) if exe in V2_RUNNER_SUBCMDS else frozenset()
    if mode == "goals_only":
        if not pos or not all(p in allowed for p in pos):
            violations.append(f"FORBIDDEN_RUNNER_SUBCMD: '{exe} {' '.join(pos)}' not in allowlist (LAW-03.2)")
    elif mode in ("subcmd_paths", "subcmd_colon_paths"):
        if not pos or pos[0] not in allowed:
            violations.append(f"FORBIDDEN_RUNNER_SUBCMD: '{exe} {pos[0] if pos else ''}' not in allowlist (LAW-03.2)")
        elif allow_dev_build and exe in ("pnpm", "yarn", "bun") and pos[0] == "run":
            if len(pos) < 2 or not _SCRIPT_NAME_RE.match(pos[1]) or ".." in pos[1] or pos[1].startswith("/"):
                violations.append(f"FORBIDDEN_RUNNER_SUBCMD: invalid '{exe} run' script spec (LAW-03.2)")
            else:
                [val_p(p) for p in pos[2:]]
        else:
            [val_p(re.sub(r":\d+$", "", p) if mode == "subcmd_colon_paths" else p) for p in pos[1:]]
    elif mode in ("pytest_paths", "colon_paths", "repo_paths"):
        [val_p(p.split("::", 1)[0] if mode == "pytest_paths" else (re.sub(r":\d+$", "", p) if mode == "colon_paths" else p)) for p in pos]
    elif mode == "unittest":
        for p in (pos[1:] if (pos and pos[0] == "discover") else pos):
            if any(ch in p for ch in ("/", "\\", "~", "*")) or p.startswith(".") or p.endswith(".py") or ".." in p:
                val_p(p)
            elif not _UNITTEST_MOD_RE.match(p):
                violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: invalid unittest target '{p}'")
    elif mode == "vitest_paths":
        rem = pos[1:] if (pos and pos[0] == "run") else pos
        if rem and rem[0] in _VITEST_BLOCKED_SUBS:
            return violations.append(f"FORBIDDEN_RUNNER_SUBCMD: 'vitest {rem[0]}' not in allowlist (LAW-03.2)")
        [val_p(p) for p in rem]
    elif mode == "tox_only" and pos and pos != ["run"]:
        violations.append(f"FORBIDDEN_RUNNER_SUBCMD: 'tox {' '.join(pos)}' not in allowlist (LAW-03.2)")
    elif mode == "no_pos" and pos:
        violations.append(f"FORBIDDEN_RUNNER_SUBCMD: unexpected positional '{pos[0]}' on '{exe}' (LAW-03.2)")

def validate_reporter_flags(exe: str, args: Sequence[str], violations: List[str]) -> None:
    def _chk(fl: str, val: str) -> None:
        low = val.strip().lower()
        if not low or any(t in low for t in (":", ";", "/", "\\", "..", "=", ".js", ".mjs", ".cjs", ".ts")) or low not in _SAFE_REPORTERS:
            violations.append(f"FORBIDDEN_RUNNER_REPORTER: '{exe} {fl} {val}' not in safe built-in reporter allowlist (LAW-03.2)")
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a in _REPORTER_FLAGS:
            _chk(a, args[i + 1] if i + 1 < n else "")
            i += 2
        elif a.startswith("--") and "=" in a:
            fl, val = a.split("=", 1)
            _chk(fl, val) if fl in _REPORTER_FLAGS else None
            i += 1
        elif exe in _SHORT_R_EXES and a.startswith("-") and not a.startswith("--") and "R" in a[1:]:
            step = 1
            for j, ch in enumerate(a[1:], 1):
                if ch == "R":
                    raw = a[j + 1 :] if j + 1 < len(a) else (args[i + 1] if i + 1 < n else "")
                    _chk("-R", raw[1:] if (j + 1 < len(a) and raw.startswith("=")) else raw)
                    step = 2 if (j + 1 == len(a) and i + 1 < n) else 1
                    break
                if ch not in _SHORT_R_BOOLS:
                    break
            i += step
        else:
            i += 1

def check_v2_runner_safe(exe: str, toks: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), only_extra_roots: bool = False, allow_dev_build: bool = False) -> None:
    exe = strip_exe_suffix(exe.lower())
    spec = V2_RUNNER_SPECS.get(exe)
    if spec is None:
        return violations.append(f"FORBIDDEN_RUNNER: '{exe}' not in positive V2 runner allowlist (LAW-03.2)")
    kw = {"repo_root": repo_root, "cur_cwds": cur_cwds, "extra_roots": extra_roots, "runner_extra_roots": runner_extra_roots, "only_extra_roots": only_extra_roots}
    validate_reporter_flags(exe, toks[1:], violations)
    if exe == "npm":
        return validate_npm_test_args("npm", toks[1:], violations, **kw)
    if exe == "npx":
        i = 1
        while i < len(toks) and toks[i].startswith("-"):
            if toks[i] not in _NPX_LEAD_FLAGS:
                return violations.append(f"FORBIDDEN_RUNNER_FLAG: 'npx' flag '{toks[i]}' not in allowlist (LAW-03.2)")
            i += 1
        nt = strip_exe_suffix(toks[i].lower()) if i < len(toks) else ""
        if i >= len(toks) or (nt not in NPX_ALLOWED_TEST_TOOLS and nt != "playwright"):
            return violations.append(f"FORBIDDEN_RUNNER_SUBCMD: 'npx {toks[i] if i < len(toks) else ''}' not in allowlist (LAW-03.2)")
        return check_v2_runner_safe(nt, [nt, *toks[i + 1 :]], violations, **kw)
    if exe == "cargo":
        return _check_cargo_test(toks, violations, allow_dev_build=allow_dev_build)
    if exe == "node" and "--test" not in toks[1 : next((k for k in range(1, len(toks)) if not toks[k].startswith("-")), len(toks))]:
        return violations.append("FORBIDDEN_RUNNER_SUBCMD: 'node' requires '--test' (LAW-03.2)")
    if exe in ("pnpm", "yarn", "bun") and "--" in toks[1:]:
        args = toks[1:]
        pre, tail = args[: args.index("--")], args[args.index("--") + 1 :]
        if "--" in tail:
            return violations.append(f"FORBIDDEN_RUNNER_FLAG: repeated '--' blocked on '{exe}' (LAW-03.2)")
        _check_v2_positionals(exe, spec, validate_positive_flags(exe, pre, spec, violations, "FORBIDDEN_RUNNER_FLAG"), violations, allow_dev_build=allow_dev_build, **kw)
        for p in validate_positive_flags(f"{exe} --", tail, _NPM_PASS_SPEC, violations, "FORBIDDEN_RUNNER_FLAG"):
            violations.append(f"FORBIDDEN_RUNNER_FLAG: flag-like arg '{p}' blocked after '--' on '{exe}'") if p.startswith("-") else validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, only_extra_roots=only_extra_roots)
        return
    if "--" in toks[1:]:
        return violations.append(f"FORBIDDEN_RUNNER_FLAG: '--' blocked on '{exe}' (LAW-03.2)")
    pvals: List[str] = []
    pos = validate_positive_flags(exe, toks[1:], spec, violations, "FORBIDDEN_RUNNER_FLAG", path_vals_out=pvals)
    [validate_runner_path_arg(exe, pv, repo_root, cur_cwds, violations, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, only_extra_roots=only_extra_roots) for pv in pvals]
    _check_v2_positionals(exe, spec, pos, violations, allow_dev_build=allow_dev_build, **kw)

def is_v2_test_invocation(exe: str, args: List[str]) -> bool:
    exe = strip_exe_suffix(exe.lower())
    if exe not in V2_RUNNER_SPECS or "--version" in args:
        return False
    r_viols: List[str] = []
    validate_reporter_flags(exe, args, r_viols)
    if r_viols:
        return False
    if exe == "node":
        fp = next((i for i, a in enumerate(args) if not a.startswith("-")), len(args))
        return "--test" in args[:fp]
    if exe == "npx":
        i = 0
        while i < len(args) and args[i] in _NPX_LEAD_FLAGS:
            i += 1
        if i >= len(args):
            return False
        return True if args[i] in NPX_ALLOWED_TEST_TOOLS else (args[i] == "playwright" and is_v2_test_invocation("playwright", args[i + 1 :]))
    if exe in V2_RUNNER_SUBCMDS:
        pre = args[: args.index("--")] if "--" in args else args
        viols: List[str] = []
        pos = validate_positive_flags(exe, pre, V2_RUNNER_SPECS[exe], viols, "IGNORED")
        return not viols and bool(pos) and pos[0] in V2_RUNNER_SUBCMDS[exe]
    return True

_ZERO_TEST_RES = (
    re.compile(r"\bRan\s+0\s+tests?\b", re.I), re.compile(r"\bcollected\s+0\s+items?\b", re.I),
    re.compile(r"\bno\s+tests?\s+(?:ran|were\s+found|executed|to\s+run)\b", re.I),
    re.compile(r"\[no\s+test\s+files\]", re.I), re.compile(r"\b0\s+(?:passed|passing|examples?)\b", re.I),
)
_UNITTEST_RAN_RE, _UNITTEST_SKIP_RE, _PYTEST_SKIP_RE = re.compile(r"\bRan\s+(\d+)\s+tests?\s+in\s+"), re.compile(r"(?m)^(?:OK|FAILED)\s*\([^)\n]*\bskipped=(\d+)\b"), re.compile(r"\b([1-9]\d*)\s+skipped\b")

def parse_runner_test_counts(combined: str) -> Tuple[Optional[int], int]:
    ut_skips, py_skips = sum(int(m) for m in _UNITTEST_SKIP_RE.findall(combined)), sum(int(m) for m in _PYTEST_SKIP_RE.findall(combined))
    if rs := re.findall(r"test result:\s*ok\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored", combined, re.I):
        return sum(int(p) for p, _, _ in rs), sum(int(ig) for _, _, ig in rs)
    if ut := [int(m) for m in _UNITTEST_RAN_RE.findall(combined)]:
        return max(0, sum(ut) - ut_skips), ut_skips
    if m := re.search(r"\b\d+%\s+tests\s+passed,\s*(\d+)\s+tests\s+failed\s+out\s+of\s+(\d+)\b", combined, re.I):
        return max(0, int(m.group(2)) - int(m.group(1))), 0
    if mv := re.findall(r"\bTests\s+run:\s*(\d+),\s*Failures:\s*(\d+)(?:,\s*Errors:\s*(\d+))?(?:,\s*Skipped:\s*(\d+))?", combined):
        tot, fl, er, sk = (int(x or 0) for x in mv[-1])
        return max(0, tot - fl - er - sk), sk
    if gr := re.findall(r"\b(\d+)\s+tests?\s+completed,\s*(\d+)\s+failed(?:,\s*(\d+)\s+skipped)?", combined, re.I):
        return sum(max(0, int(t) - int(f) - int(s or 0)) for t, f, s in gr), sum(int(s or 0) for _, _, s in gr)
    if dn := re.findall(r"\bFailed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+),\s*Total:\s*(\d+)", combined):
        return sum(int(p) for _, p, _, _ in dn), sum(int(s) for _, _, s, _ in dn)
    if dn2 := re.findall(r"(?m)^\s*Passed:\s*(\d+)\b", combined):
        return sum(int(p) for p in dn2), py_skips
    if rsp := re.findall(r"\b(\d+)\s+examples?,\s*(\d+)\s+failures?(?:,\s*(\d+)\s+pending)?", combined):
        tot, fl, pend = (int(x or 0) for x in rsp[-1])
        return max(0, tot - fl - pend), pend
    if m := re.search(r"\bOK\s*\(\s*(\d+)\s+tests?\b", combined):
        return int(m.group(1)), 0
    if m := re.search(r"\bTests:\s*(\d+),\s*Assertions:\s*\d+(?:,[^\n.]*?Skipped:\s*(\d+))?", combined):
        sk = int(m.group(2) or 0)
        return max(0, int(m.group(1)) - sk), sk
    if mx := re.findall(r"\b(\d+)\s+tests?,\s*(\d+)\s+failures?(?:,\s*(\d+)\s+skipped)?(?:\s*\((\d+)\s+excluded\))?", combined):
        tot, fl, sk, ex = (int(x or 0) for x in mx[-1])
        return max(0, tot - fl - sk - ex), sk + ex
    if m := re.search(r"\bAll\s+(\d+)\s+tests?\s+passed\b", combined):
        return int(m.group(1)), 0
    if m := re.search(r"\b(\d+)\s+passed;\s*(\d+)\s+skipped;\s*(\d+)\s+failed\b", combined):
        return int(m.group(1)), int(m.group(2))
    if np := re.findall(r"(?m)^(?:#|ℹ)\s*pass\s+(\d+)\b", combined):
        return sum(int(x) for x in np), sum(int(x) for x in re.findall(r"(?m)^(?:#|ℹ)\s*skipped\s+(\d+)\b", combined))
    if (bp := re.search(r"(?m)^\s*(\d+)\s+pass\b", combined)) and re.search(r"(?m)^\s*\d+\s+fail\b", combined):
        bs = re.search(r"(?m)^\s*(\d+)\s+skip\b", combined)
        return int(bp.group(1)), (int(bs.group(1)) if bs else 0)
    if deno := re.findall(r"\bok\s*\|\s*(\d+)\s+passed\s*\|\s*(\d+)\s+failed\b", combined):
        return sum(int(p) for p, _ in deno), py_skips
    if jt := re.findall(r"(?m)^\s*Tests:?\s+([^\n]*\b(\d+)\s+passed\b[^\n]*)", combined):
        return sum(int(p) for _, p in jt), sum(int(s) for ln, _ in jt for s in re.findall(r"\b(\d+)\s+skipped\b", ln))
    if gp := re.findall(r"\b(\d+)\s+passed\b", combined):
        return sum(int(x) for x in gp), py_skips
    if mp := re.findall(r"\b(\d+)\s+passing\b", combined):
        return sum(int(x) for x in mp), sum(int(x) for x in re.findall(r"\b(\d+)\s+pending\b", combined))
    if tp := re.findall(r"\b(\d+)\s+tests?\s+passed\b", combined, re.I):
        return sum(int(x) for x in tp), py_skips
    if go_p := len(re.findall(r"(?m)^---\s+PASS:", combined)):
        return go_p, len(re.findall(r"(?m)^---\s+SKIP:", combined))
    if go_ok := len(re.findall(r"(?m)^ok\s+\S+\s+(?:\d+(?:\.\d+)?(?:ms|s|µs|ns)|\(cached\))", combined)):
        return max(0, go_ok - len(re.findall(r"no tests to run", combined, re.I))), 0
    if gr_ev := len(re.findall(r"(?m)^.+>\s+.+\s+PASSED\s*$", combined)):
        return gr_ev, 0
    not_ok, tap_sk = len(re.findall(r"(?m)^not ok\b", combined)), len(re.findall(r"(?m)^ok\s+\d+[^\n]*#\s*skip\b", combined, re.I))
    if tap_ok := len(re.findall(r"(?m)^ok\s+\d+\b", combined)):
        return (max(0, tap_ok - tap_sk) if not_ok == 0 else 0), tap_sk
    if m := re.search(r"(?m)^1\.\.(\d+)\s*$", combined):
        return (max(0, int(m.group(1)) - tap_sk) if not_ok == 0 else 0), tap_sk
    if any(p.search(combined) for p in _ZERO_TEST_RES):
        return 0, ut_skips + py_skips
    return ((0, py_skips) if py_skips > 0 else (None, 0))
