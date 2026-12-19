from __future__ import annotations

import os, re, urllib.parse
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.guard_flags import _FORMAL_SUBCMDS, _NPM_TEST_SPEC, _RUNNER_SPECS, _SORT_SPEC, _UNITTEST_MOD_RE, FlagSpec, _sp, extract_npm_workspace_vals, validate_npm_test_args, validate_npm_workspace_arg, validate_positive_flags, validate_runner_path_arg
from onegov.guard_runners import NPX_ALLOWED_TEST_TOOLS, check_v2_runner_safe, validate_reporter_flags
from onegov.targets import decode_target_uri, has_git_dir_part, is_glob_pattern, is_protected_governance_rel, path_is_within

_NPX_LEAD_FLAGS, _PRINTF_FLAG_RE = frozenset({"--no-install", "--no", "-q", "--quiet"}), re.compile(r"\A(?:-[A-Za-z][A-Za-z0-9_]*|--[A-Za-z0-9][A-Za-z0-9_-]*)\Z")
_NPM_SCRIPT_RE, _NPM_PKG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9:._/@-]{0,127}\Z"), re.compile(r"\A(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*(?:@[A-Za-z0-9.^~>=<*_-]+)?\Z")
_NPM_BANNED_FLAGS = frozenset({"--script-shell", "--userconfig", "--globalconfig", "--unsafe-perm", "--registry", "--cache", "--cafile", "--shell", "--before"})
_NPM_TAIL_BANNED, _NPM_BARE_PATHS = frozenset({"-e", "--eval", "-p", "--print", "-r", "--require", "--import", "--loader", "--script-shell", "--userconfig", "--globalconfig"}), frozenset({".1gov", "roles", ".git", ".env", "secrets", "workflows", "schemas", "config"})
_NPM_DEV_SPEC = _sp("svDPEO", "", "w", ("--silent", "--verbose", "--no-color", "--if-present", "--no-audit", "--no-fund", "--prefer-offline", "--offline", "--ignore-scripts", "--legacy-peer-deps", "--save", "--save-dev", "--save-prod", "--save-exact", "--save-optional", "--no-save", "--omit-dev", "--production", "--dry-run", "--json", "--long", "--all", "--workspaces", "--include-workspace-root", "--version"), ("--prefix", "--workspace", "--omit", "--include", "--depth", "--loglevel"), ("--color", "--audit", "--fund"), False, ("--prefix",))
_NODE_TEST_SPEC = _sp("", "", "", ("--test", "--test-only", "--test-force-exit"), ("--test-reporter", "--test-name-pattern", "--test-concurrency", "--test-timeout"))
_JSON_TOOL_SPEC, _PY_COMPILE_SPEC = _sp("", "", "", ("--sort-keys", "--no-ensure-ascii", "--json-lines", "--no-indent", "--compact", "--tab"), ("--indent",)), _sp("q", "", "", ("--quiet",))
_RUFF_RO_B = ("--quiet", "--verbose", "--no-cache", "--statistics", "--exit-zero", "--diff", "--version")
_RUFF_VALS = ("--select", "--ignore", "--extend-select", "--output-format")
_RUFF_CHECK_RO, _RUFF_CHECK_DEV = _sp("qv", "", "", _RUFF_RO_B, _RUFF_VALS, (), False, (), "subcmd_then_paths"), _sp("qv", "", "", (*_RUFF_RO_B, "--fix", "--fix-only"), _RUFF_VALS, (), False, (), "subcmd_then_paths")
_RUFF_FORMAT_RO = _sp("qv", "", "", ("--quiet", "--verbose", "--no-cache", "--check", "--diff", "--version"), ("--line-length",), (), False, (), "subcmd_then_paths")
_FIND_FORBIDDEN_MUTATE, _FIND_FORBIDDEN_SYMLINK = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}), frozenset({"-H", "-L", "-follow"})
_FIND_BOOL_PREDS = frozenset({"-not", "!", "-and", "-a", "-or", "-o", "-print", "-print0", "-prune", "-empty", "-readable", "-writable", "-executable", "-depth", "-xdev", "-mount", "-true", "-false", "(", ")", "-d"})
_FIND_VAL_PREDS = frozenset({"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-type", "-maxdepth", "-mindepth", "-size", "-mtime", "-mmin", "-atime", "-ctime", "-newer", "-perm", "-links", "-regextype"})
_PLAYWRIGHT_DEV_SPEC = _sp("xu", "", "gjc", ("--headed", "--list", "--quiet", "--pass-with-no-tests", "--fail-on-flaky-tests", "--forbid-only", "--ignore-snapshots", "--no-deps", "--only-changed", "--last-failed", "--update-snapshots", "--trace", "--version"), ("--project", "--grep", "--grep-invert", "--reporter", "--workers", "--retries", "--timeout", "--max-failures", "--shard", "--repeat-each", "--global-timeout", "--output", "--config"), (), False, ("--output", "-c", "--config"), "subcmd_paths")
_TSX_SPEC = _sp("v", "", "", ("--no-cache", "--version"), ("--tsconfig",), (), False, ("--tsconfig",), "repo_paths")
_NPX_SPECS: Dict[str, Tuple[Optional[FlagSpec], FlagSpec, Optional[FrozenSet[str]], Optional[FrozenSet[str]], Tuple[str, ...]]] = {
    "tsc": (_sp("", "", "p", ("--noEmit", "--strict", "--skipLibCheck", "--pretty", "--noEmitOnError", "--listFiles", "--listFilesOnly", "--showConfig", "--version"), ("--project",), (), False, ("-p", "--project")), _sp("b", "", "p", ("--noEmit", "--build", "--strict", "--skipLibCheck", "--pretty", "--noEmitOnError", "--listFiles", "--listFilesOnly", "--showConfig", "--incremental", "--declaration", "--sourceMap", "--composite", "--force", "--clean", "--version"), ("--project", "--outDir", "--declarationDir", "--tsBuildInfoFile"), (), False, ("-p", "--project", "--outDir", "--declarationDir", "--tsBuildInfoFile")), None, None, ("--noEmit", "--version")),
    "eslint": (_sp("q", "", "f", ("--quiet", "--no-color", "--color", "--no-error-on-unmatched-pattern", "--no-inline-config", "--report-unused-disable-directives", "--version"), ("--format", "--max-warnings", "--ext", "--ignore-pattern")), _sp("q", "", "fco", ("--quiet", "--no-color", "--color", "--no-error-on-unmatched-pattern", "--no-inline-config", "--report-unused-disable-directives", "--fix", "--fix-dry-run", "--cache", "--version"), ("--format", "--max-warnings", "--ext", "--ignore-pattern", "--output-file", "--cache-location", "--config"), (), False, ("-o", "--output-file", "--cache-location", "-c", "--config")), None, None, ()),
    "biome": (_sp("", "", "", ("--no-errors-on-unmatched", "--staged", "--changed", "--verbose", "--version"), ("--reporter", "--max-diagnostics", "--diagnostic-level", "--colors", "--files-max-size")), _sp("", "", "", ("--no-errors-on-unmatched", "--staged", "--changed", "--verbose", "--write", "--unsafe", "--version"), ("--reporter", "--max-diagnostics", "--diagnostic-level", "--colors", "--files-max-size", "--config-path"), (), False, ("--config-path",)), frozenset({"check", "ci", "lint"}), frozenset({"check", "ci", "lint", "format"}), ()),
    "prettier": (_sp("cl", "", "", ("--check", "--list-different", "--no-color", "--no-error-on-unmatched-pattern", "--version"), ("--loglevel", "--parser")), _sp("clw", "", "", ("--check", "--list-different", "--write", "--no-color", "--no-error-on-unmatched-pattern", "--version"), ("--loglevel", "--parser", "--config", "--ignore-path"), (), False, ("--config", "--ignore-path")), None, None, ("--check", "-c", "-l", "--list-different", "--version")),
    "expo": (None, _sp("c", "", "p", ("--clear", "--json", "--non-interactive", "--offline", "--no-install", "--check", "--fix", "--localhost", "--dev-client", "--clean", "--version"), ("--platform", "--output-dir", "--port"), (), False, ("--output-dir",)), None, frozenset({"export", "start", "config", "doctor", "install", "prebuild"}), ()),
}
_BROWSER_BOOL_FLAGS = frozenset({"--dump-dom", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--disable-software-rasterizer", "--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-default-apps", "--no-first-run", "--mute-audio", "--hide-scrollbars", "--enable-logging", "--no-pdf-header-footer", "--version"})
_BROWSER_VAL_FLAGS, _BROWSER_OUT_FLAGS = frozenset({"--virtual-time-budget", "--window-size", "--force-device-scale-factor"}), frozenset({"--screenshot", "--print-to-pdf", "--user-data-dir"})
_HEADLESS_ONLY_BINS, _LOOPBACK_HOSTS = frozenset({"headless_shell", "chrome-headless-shell"}), frozenset({"127.0.0.1", "localhost", "::1", "0.0.0.0"})

def require_architect_spike_cwd(exe: str, cur_cwds: Sequence[Path], extra_roots: Sequence[Path], violations: List[str]) -> bool:
    e_reals = [Path(os.path.realpath(str(r))) for r in extra_roots]
    if not e_reals or not cur_cwds or not all(any(path_is_within(Path(os.path.realpath(str(c))), er, strict_allow=True)[0] for er in e_reals) for c in cur_cwds):
        violations.append(f"FORBIDDEN_ARCHITECT_REPO_MUTATION: architect may only execute '{exe}' inside active spike workdir (LAW-02.4)")
        return False
    return True

def _check_printf_safe(toks: Sequence[str], violations: List[str]) -> None:
    if len(toks) > 1 and (a := toks[1]).startswith("-") and a not in ("-", "--") and (a.startswith("-v") or bool(_PRINTF_FLAG_RE.match(a))):
        violations.append("FORBIDDEN_PRINTF_FLAG: printf flags (incl. -v) are blocked (LAW-03.2)")

def _check_ruff_safe(toks: List[str], violations: List[str], *, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], probe_only: bool, kw: Dict[str, object]) -> None:
    pre = toks[1 : toks.index("--", 1)] if "--" in toks[1:] else toks[1:]
    rsub = next((a for a in pre if not a.startswith("-")), "")
    if rsub == "format":
        pos = validate_positive_flags("ruff", toks[1:], _RUFF_FORMAT_RO, violations, "FORBIDDEN_RUNNER_FLAG")
        violations.append("FORBIDDEN_RUNNER_SUBCMD: 'ruff format' requires '--check' (LAW-13.1)") if "--check" not in pre else None
        [validate_runner_path_arg("ruff", p, repo_root, cur_cwds, violations, **kw) for p in pos[1:]]
    elif rsub == "check" or (not rsub and "--version" in toks[1:]):
        pos = validate_positive_flags("ruff", toks[1:], (_RUFF_CHECK_RO if probe_only else _RUFF_CHECK_DEV), violations, "FORBIDDEN_RUNNER_FLAG")
        [validate_runner_path_arg("ruff", p, repo_root, cur_cwds, violations, **kw) for p in pos[1:]]
    else:
        violations.append("FORBIDDEN_RUNNER_SUBCMD: only 'ruff check' or 'ruff format --check' is allowed (LAW-13.1)")

def check_dev_runner_safe(exe: str, toks: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False) -> None:
    if exe == "npm":
        return check_npm_safe(toks, violations, repo_root=repo_root, cur_cwds=cur_cwds, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, probe_only=probe_only, arch_spike_only=arch_spike_only)
    if exe == "sort":
        return None if validate_positive_flags("sort", toks[1:], _SORT_SPEC, violations, "FORBIDDEN_SORT_FLAG") is not None else None
    if exe == "printf":
        return _check_printf_safe(toks, violations)
    if arch_spike_only and not require_architect_spike_cwd(exe, cur_cwds or (), extra_roots, violations):
        return
    kw: Dict[str, object] = {"extra_roots": extra_roots, "runner_extra_roots": (() if arch_spike_only else runner_extra_roots), "only_extra_roots": arch_spike_only}
    if exe == "ruff":
        return _check_ruff_safe(toks, violations, repo_root=repo_root, cur_cwds=cur_cwds, probe_only=probe_only, kw=kw)
    if (spec := _RUNNER_SPECS.get(exe)) is None:
        return violations.append(f"FORBIDDEN_RUNNER: '{exe}' not in positive runner allowlist (LAW-03.2)")
    pvals: List[str] = []
    pos = validate_positive_flags(exe, toks[1:], spec, violations, "FORBIDDEN_RUNNER_FLAG", path_vals_out=pvals)
    [validate_runner_path_arg(exe, pv, repo_root, cur_cwds, violations, **kw) for pv in pvals]
    if exe in _FORMAL_SUBCMDS and pos and pos[0] not in _FORMAL_SUBCMDS[exe]:
        return violations.append(f"FORBIDDEN_RUNNER_SUBCMD: '{exe} {pos[0]}' not in allowlist (LAW-03.2/LAW-13.1)")
    violations.extend(f"FORBIDDEN_RUNNER_FLAG: z3 parameter assignment '{p}' is blocked (LAW-13.1)" for p in pos if exe == "z3" and "=" in p)
    mode = spec.pos_path_mode
    if mode == "pytest_paths":
        [validate_runner_path_arg(exe, p.split("::", 1)[0], repo_root, cur_cwds, violations, **kw) for p in pos]
    elif mode == "unittest":
        for p in (pos[1:] if (pos and pos[0] == "discover") else pos):
            validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, **kw) if (any(ch in p for ch in ("/", "\\", "~", "*")) or p.startswith(".") or p.endswith(".py") or ".." in p) else (violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: invalid unittest target '{p}'") if not _UNITTEST_MOD_RE.match(p) else None)
    elif mode == "repo_paths":
        [validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, **kw) for p in pos]
    elif mode == "subcmd_then_paths":
        [validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, **kw) for p in pos[1:] if exe != "lake" or any(ch in p for ch in ("/", "\\", ".", "~", "*"))]

def _scan_find_prefix(toks: Sequence[str], violations: Optional[List[str]] = None) -> Tuple[List[str], int]:
    i, n, roots = 1, len(toks), []
    while i < n and toks[i] in ("-P", "-H", "-L"):
        violations.append(f"FORBIDDEN_FIND_SYMLINK_FOLLOW: 'find {toks[i]}' symlink traversal is blocked (LAW-03.2)") if (violations is not None and toks[i] in ("-H", "-L")) else None
        i += 1
    while i < n and not toks[i].startswith("-") and toks[i] not in ("(", ")", "!", ","):
        roots.append(toks[i])
        i += 1
    return roots, i

def extract_find_roots(toks: Sequence[str]) -> List[str]:
    return _scan_find_prefix(toks)[0]

def check_find_safe(toks: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = ()) -> List[str]:
    roots, i = _scan_find_prefix(toks, violations)
    n = len(toks)
    [validate_runner_path_arg("find", r, repo_root, cur_cwds, violations, extra_roots=extra_roots) for r in (roots or ["."])]
    while i < n:
        a = toks[i]
        if a in _FIND_FORBIDDEN_MUTATE:
            violations.append(f"FORBIDDEN_FIND_EXEC_OR_MUTATE: 'find {a}' is blocked (LAW-03.2)")
            return roots or ["."]
        if a in _FIND_FORBIDDEN_SYMLINK:
            violations.append(f"FORBIDDEN_FIND_SYMLINK_FOLLOW: 'find {a}' symlink traversal is blocked (LAW-03.2)")
        elif a in _FIND_VAL_PREDS:
            if i + 1 >= n:
                violations.append(f"FORBIDDEN_FIND_FLAG: 'find {a}' missing required value (LAW-03.2)")
                break
            validate_runner_path_arg("find", toks[i + 1], repo_root, cur_cwds, violations, extra_roots=extra_roots) if a == "-newer" else None
            i += 2
            continue
        elif a not in _FIND_BOOL_PREDS:
            violations.append(f"FORBIDDEN_FIND_FLAG: 'find' predicate '{a}' not in read-only allowlist (LAW-03.2)")
        i += 1
    return roots or ["."]

def _is_npm_path_like(s: str) -> bool:
    return (low := s.lower()).startswith(("/", "~", "./", "../", "file:")) or "/" in s or "\\" in s or ".." in s or low in _NPM_BARE_PATHS or is_protected_governance_rel(s) or low.startswith((".env.", "id_rsa")) or low.endswith((".pem", ".key"))

def _validate_npm_tail_path(val: str, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], violations: List[str], kw: Dict[str, object]) -> None:
    if val.lower().startswith("file:"):
        dec, derr = decode_target_uri(val, force_uri=True)
        if derr or not dec:
            return violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: invalid URI arg '{val}' on 'npm run' (LAW-03.2)")
        val = dec
    validate_runner_path_arg("npm", val, repo_root, cur_cwds, violations, **kw)

def check_npm_safe(toks: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False) -> None:
    args = toks[1:]
    pre, tail = (args[: args.index("--")], args[args.index("--") + 1 :]) if "--" in args else (args, [])
    bad = False
    for a in pre:
        fl = a.split("=", 1)[0]
        if fl in ("-g", "--global") or a == "--location=global" or (a.startswith("-") and not a.startswith("--") and "g" in a[1:]):
            violations.append(f"FORBIDDEN_GLOBAL_NPM_INSTALL: '{a}' global npm mutation is blocked (LAW-03.2)")
            bad = True
        elif fl in _NPM_BANNED_FLAGS:
            violations.append(f"FORBIDDEN_RUNNER_FLAG: dangerous npm flag '{fl}' is blocked (LAW-03.2)")
            bad = True
    if bad or args in (["--version"], ["-v"]):
        return
    if probe_only:
        probe_pos = validate_positive_flags("npm", pre, _NPM_TEST_SPEC, [], "IGNORED")
        if probe_pos != ["test"]:
            return violations.append(f"FORBIDDEN_RUNTIME_PROBE_CMD: 'npm {probe_pos[0] if probe_pos else ''}' is blocked in runtime_probe (LAW-02.4)")
        validate_reporter_flags("npm", args, violations)
        return validate_npm_test_args("npm", args, violations, repo_root=repo_root, cur_cwds=cur_cwds, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots)
    if arch_spike_only and not require_architect_spike_cwd("npm", cur_cwds or (), extra_roots, violations):
        return
    pvals: List[str] = []
    pos = validate_positive_flags("npm", pre, _NPM_DEV_SPEC, violations, "FORBIDDEN_RUNNER_FLAG", path_vals_out=pvals)
    kw: Dict[str, object] = {"extra_roots": extra_roots, "runner_extra_roots": (() if arch_spike_only else runner_extra_roots), "only_extra_roots": arch_spike_only}
    [validate_runner_path_arg("npm", pv, repo_root, cur_cwds, violations, **kw) for pv in pvals]
    [validate_npm_workspace_arg("npm", wv, repo_root, cur_cwds, violations, **kw) for wv in extract_npm_workspace_vals(pre)]
    sub = pos[0].lower() if pos else ""
    if sub == "test":
        validate_reporter_flags("npm", args, violations)
        validate_npm_test_args("npm", args, violations, repo_root=repo_root, cur_cwds=cur_cwds, **kw)
    elif sub in ("install", "i", "ci"):
        violations.append(f"FORBIDDEN_RUNNER_FLAG: '--' blocked on 'npm {sub}' (LAW-03.2)") if tail else None
        for pkg in pos[1:]:
            validate_runner_path_arg("npm", pkg[5:], repo_root, cur_cwds, violations, **kw) if pkg.startswith("file:") else (violations.append(f"FORBIDDEN_RUNNER_FLAG: unsafe npm package spec '{pkg}' (LAW-03.2)") if not _NPM_PKG_RE.match(pkg) else None)
    elif sub in ("run", "run-script"):
        if len(pos) != 2 or not _NPM_SCRIPT_RE.match(pos[1]) or ".." in pos[1]:
            return violations.append(f"FORBIDDEN_RUNNER_SUBCMD: invalid 'npm {sub}' script spec (LAW-03.2)")
        violations.append("FORBIDDEN_RUNNER_FLAG: repeated '--' blocked on 'npm run' (LAW-03.2)") if "--" in tail else None
        validate_reporter_flags("npm", tail, violations)
        for ta in tail:
            if ta.split("=", 1)[0] in _NPM_TAIL_BANNED or (ta.startswith("-") and not ta.startswith("--") and len(ta) > 1 and any(ch in "epr" for ch in re.split(r"[=/\\.~]", ta[1:], maxsplit=1)[0])):
                violations.append(f"FORBIDDEN_RUNNER_FLAG: forbidden arg '{ta}' after '--' on 'npm run' (LAW-03.2)")
            elif ta.startswith("-") and "=" in ta and _is_npm_path_like(val := ta.split("=", 1)[1]):
                _validate_npm_tail_path(val, repo_root, cur_cwds, violations, kw)
            elif ta.startswith("-") and not ta.startswith("--") and len(ta) > 2:
                cands = dict.fromkeys(([ta[2:]] if _is_npm_path_like(ta[2:]) else []) + ([ta[ta.index("/") :]] if ("/" in ta and not ta[2:].startswith("./")) else []) + [sv for sep in (".", "~") if sep in ta[2:] and _is_npm_path_like(sv := ta[ta.index(sep, 2) :])])
                [_validate_npm_tail_path(cv, repo_root, cur_cwds, violations, kw) for cv in cands]
            elif not ta.startswith("-") and _is_npm_path_like(ta):
                _validate_npm_tail_path(ta, repo_root, cur_cwds, violations, kw)
    elif sub in ("root", "ls", "list"):
        violations.append(f"FORBIDDEN_RUNNER_FLAG: '--' blocked on 'npm {sub}' (LAW-03.2)") if tail else None
        violations.extend(f"FORBIDDEN_RUNNER_FLAG: invalid filter '{flt}' on 'npm {sub}' (LAW-03.2)" for flt in pos[1:] if not _NPM_PKG_RE.match(flt))
    else:
        violations.append(f"FORBIDDEN_RUNNER_SUBCMD: 'npm {sub}' not in allowlist (LAW-03.2)")

def _validate_npx_spec(tool: str, targs: List[str], spec: FlagSpec, violations: List[str], *, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], extra_roots: Sequence[Path], runner_extra_roots: Sequence[Path], only_extra_roots: bool, allowed_subs: Optional[FrozenSet[str]] = None) -> List[str]:
    pvals: List[str] = []
    pos = validate_positive_flags(tool, targs, spec, violations, "FORBIDDEN_RUNNER_FLAG", path_vals_out=pvals)
    kw = {"extra_roots": extra_roots, "runner_extra_roots": (() if only_extra_roots else runner_extra_roots), "only_extra_roots": only_extra_roots}
    [validate_runner_path_arg(tool, pv, repo_root, cur_cwds, violations, **kw) for pv in pvals]
    if allowed_subs is not None and ((pos and pos[0] not in allowed_subs) or (not pos and "--version" not in targs and "-v" not in targs)):
        violations.append(f"FORBIDDEN_RUNNER_SUBCMD: '{tool} {pos[0] if pos else ''}' not in allowlist (LAW-03.2)")
        return pos
    [validate_runner_path_arg(tool, p, repo_root, cur_cwds, violations, **kw) for p in (pos[1:] if allowed_subs is not None else pos)]
    return pos

def _check_tsx_safe(targs: List[str], has_in: bool, violations: List[str], *, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]], extra_roots: Sequence[Path], runner_extra_roots: Sequence[Path], arch_spike_only: bool) -> None:
    if has_in:
        return violations.append("FORBIDDEN_PIPED_INTERPRETER_EXEC: piped/stdin execution via 'tsx' is blocked (LAW-03.2)")
    kw = {"extra_roots": extra_roots, "runner_extra_roots": (() if arch_spike_only else runner_extra_roots), "only_extra_roots": arch_spike_only}
    i, n = 0, len(targs)
    while i < n and targs[i].startswith("-"):
        a = targs[i]
        if a == "--":
            i += 1
            break
        if a == "-":
            return violations.append("FORBIDDEN_PIPED_INTERPRETER_EXEC: piped/stdin execution via 'tsx' is blocked (LAW-03.2)")
        if a in ("--no-cache", "--version", "-v"):
            i += 1
        elif (a == "--tsconfig" and i + 1 < n and not targs[i + 1].startswith("-")) or a.startswith("--tsconfig="):
            validate_runner_path_arg("tsx", (a.split("=", 1)[1] if "=" in a else targs[i + 1]), repo_root, cur_cwds, violations, **kw)
            i += 1 if "=" in a else 2
        else:
            return violations.append(f"FORBIDDEN_RUNNER_FLAG: 'tsx' flag '{a}' not in allowlist (LAW-03.2)")
    if i >= n:
        violations.append("FORBIDDEN_NODE_REPL: bare 'tsx' invocation without script is blocked (LAW-03.2)") if ("--version" not in targs and "-v" not in targs) else None
    elif targs[i] in ("-", "watch"):
        violations.append("FORBIDDEN_PIPED_INTERPRETER_EXEC: piped/stdin execution via 'tsx' is blocked (LAW-03.2)" if targs[i] == "-" else "FORBIDDEN_RUNNER_SUBCMD: 'tsx watch' is blocked (LAW-03.2)")
    else:
        validate_runner_path_arg("tsx", targs[i], repo_root, cur_cwds, violations, **kw)
        [validate_runner_path_arg("tsx", ea, repo_root, cur_cwds, violations, extra_roots=extra_roots, only_extra_roots=True) for ea in targs[i + 1 :] if arch_spike_only and not ea.startswith("-") and (ea.startswith(("/", "~", "./", "../")) or "/" in ea or "\\" in ea)]

def check_npx_dev_safe(toks: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False, direct_bin: bool = False, has_in: bool = False) -> None:
    if direct_bin:
        tool, targs = Path(toks[0]).name.lower(), toks[1:]
    else:
        i = 1
        while i < len(toks) and toks[i].startswith("-"):
            if toks[i] not in _NPX_LEAD_FLAGS:
                return violations.append(f"FORBIDDEN_RUNNER_FLAG: 'npx' flag '{toks[i]}' not in allowlist (LAW-03.2)")
            i += 1
        if i >= len(toks):
            return violations.append("FORBIDDEN_RUNNER_SUBCMD: 'npx' missing tool name (LAW-03.2)")
        tool, targs = toks[i].lower(), toks[i + 1 :]
    kw = {"repo_root": repo_root, "cur_cwds": cur_cwds, "extra_roots": extra_roots, "runner_extra_roots": runner_extra_roots, "only_extra_roots": arch_spike_only}
    if tool in ("tsx", "expo") and probe_only:
        return violations.append(f"FORBIDDEN_RUNTIME_PROBE_CMD: '{tool}' is blocked in runtime_probe (LAW-02.4)")
    if arch_spike_only and not require_architect_spike_cwd(tool, cur_cwds or (), extra_roots, violations):
        return
    if tool in NPX_ALLOWED_TEST_TOOLS:
        return check_v2_runner_safe(tool, [tool, *targs], violations, **kw)
    if tool == "playwright":
        if probe_only:
            return check_v2_runner_safe("playwright", ["playwright", *targs], violations, **kw)
        validate_reporter_flags("playwright", targs, violations)
        return None if _validate_npx_spec("playwright", targs, _PLAYWRIGHT_DEV_SPEC, violations, **kw, allowed_subs=frozenset({"test"})) is not None else None
    if tool == "tsx":
        return _check_tsx_safe(targs, has_in, violations, repo_root=repo_root, cur_cwds=cur_cwds, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, arch_spike_only=arch_spike_only)
    if (cfg := _NPX_SPECS.get(tool)) is None:
        return violations.append(f"FORBIDDEN_RUNNER_SUBCMD: 'npx {tool}' not in allowlist (LAW-03.2)")
    ro_sp, dev_sp, ro_subs, dev_subs, req_ro = cfg
    pre_dd, req_sh = (targs[: targs.index("--")] if "--" in targs else targs), {r[1] for r in req_ro if len(r) == 2 and r[0] == "-" and r[1] != "-"}
    if probe_only and req_ro and not any(a in req_ro or (req_sh and a.startswith("-") and not a.startswith("--") and any(c in req_sh for c in a[1:])) for a in pre_dd):
        violations.append(f"FORBIDDEN_RUNTIME_PROBE_CMD: '{tool}' requires '{req_ro[0]}' in runtime_probe (LAW-02.4)")
    _validate_npx_spec(tool, targs, (ro_sp if (probe_only and ro_sp is not None) else dev_sp), violations, **kw, allowed_subs=(ro_subs if probe_only else dev_subs))

def _is_within_staging_evidence(raw_out: str, base: Path, state_dir: Optional[Path]) -> bool:
    if state_dir is None or not raw_out or "\x00" in raw_out or raw_out.startswith("~") or is_glob_pattern(raw_out):
        return False
    joined, raw_ev, real_ev = (Path(raw_out) if Path(raw_out).is_absolute() else (base / raw_out)), (Path(state_dir) / "staging_evidence"), (Path(os.path.realpath(str(state_dir))) / "staging_evidence")
    if ".." in joined.parts or joined.is_symlink() or raw_ev.is_symlink() or real_ev.is_symlink():
        return False
    lp, pp = Path(os.path.normpath(str(joined))), Path(os.path.realpath(str(joined)))
    in_p, rel_p = path_is_within(pp, real_ev, strict_allow=True)
    return bool(not lp.is_symlink() and in_p and rel_p and (path_is_within(lp, real_ev, strict_allow=True, follow_symlinks=False)[0] or path_is_within(lp, raw_ev, strict_allow=True, follow_symlinks=False)[0]))

def _validate_browser_target(target: str, bases: Sequence[Path], repo_root: Optional[Path], extra_roots: Sequence[Path], violations: List[str], read_check_fn: Optional[Callable[[str, Path], Optional[str]]]) -> None:
    low = target.lower()
    if low == "about:blank":
        return
    if low.startswith(("http://", "https://")):
        sp = urllib.parse.urlsplit(target)
        host = (sp.hostname or "").lower()
        if any(ord(c) < 32 or ord(c) > 126 for c in target) or "\\" in target or "@" in (sp.netloc or "") or sp.username is not None or host in ("0.0.0.0", "::", "") or host not in ("localhost", "127.0.0.1", "::1"):
            return violations.append(f"FORBIDDEN_BROWSER_TARGET: non-loopback or unsafe browser URL '{target}' is blocked (LAW-03.2)")
        return None
    is_file = low.startswith("file:")
    if ":" in target and not is_file:
        return violations.append(f"FORBIDDEN_BROWSER_TARGET: disallowed browser URI scheme '{target}' (LAW-03.2)")
    dec, derr = decode_target_uri(target, force_uri=is_file)
    if derr or not dec or dec.startswith("~"):
        return violations.append(f"FORBIDDEN_BROWSER_TARGET: invalid browser target '{target}' ({derr or 'empty'}) (LAW-03.2)")
    roots = ([Path(os.path.realpath(str(repo_root)))] if repo_root is not None else []) + [Path(os.path.realpath(str(r))) for r in extra_roots]
    for base in bases:
        if read_check_fn is not None and (rerr := read_check_fn(target, base)):
            return violations.append(rerr)
        cand = Path(dec) if Path(dec).is_absolute() else (base / dec)
        if has_git_dir_part(phys := Path(os.path.realpath(str(cand)))) or not any(path_is_within(phys, rt, strict_allow=True)[0] and path_is_within(Path(os.path.normpath(str(cand))), rt, strict_allow=True, follow_symlinks=False)[0] for rt in roots):
            return violations.append(f"FORBIDDEN_BROWSER_TARGET: browser file target '{target}' escapes repo root (LAW-03.2)")

def check_browser_cmd_safe(toks: List[str], violations: List[str], *, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False, read_check_fn: Optional[Callable[[str, Path], Optional[str]]] = None, write_check_fn: Optional[Callable[[str, Path], Optional[str]]] = None) -> None:
    if toks[1:] == ["--version"]:
        return
    bases = list(cur_cwds) if cur_cwds else ([Path(os.path.realpath(str(repo_root)))] if repo_root is not None else [])
    has_headless, out_targets, pos = Path(toks[0]).name.lower() in _HEADLESS_ONLY_BINS, [], []
    for a in toks[1:]:
        if a in ("--headless", "--headless=new", "--headless=old"):
            has_headless = True
        elif a in _BROWSER_BOOL_FLAGS or (a.startswith("--") and "=" in a and a.split("=", 1)[0] in _BROWSER_VAL_FLAGS and bool(a.split("=", 1)[1])):
            pass
        elif a.startswith("--") and (fl := a.split("=", 1)[0]) in _BROWSER_OUT_FLAGS:
            (out_targets.append(v) if (v := a.split("=", 1)[1]) else violations.append(f"FORBIDDEN_BROWSER_FLAG: '{fl}' empty output path (LAW-03.2)")) if "=" in a else (violations.append("FORBIDDEN_BROWSER_FLAG: '--user-data-dir' requires '=path' (LAW-03.2)") if fl == "--user-data-dir" else out_targets.append("screenshot.png" if fl == "--screenshot" else "output.pdf"))
        elif a.startswith("-"):
            violations.append(f"FORBIDDEN_BROWSER_FLAG: browser flag '{a}' not in headless allowlist (LAW-03.2)")
        else:
            pos.append(a)
    violations.append("FORBIDDEN_BROWSER_FLAG: browser invocation requires '--headless' (LAW-03.2)") if not has_headless else None
    for raw_out in out_targets:
        for base in bases:
            if _is_within_staging_evidence(raw_out, base, state_dir):
                continue
            if probe_only:
                violations.append(f"FORBIDDEN_BROWSER_FLAG: runtime_probe browser output '{raw_out}' must stay inside staging_evidence/ (LAW-02.4)")
            elif arch_spike_only or write_check_fn is None:
                validate_runner_path_arg("browser", raw_out, repo_root, [base], violations, extra_roots=extra_roots, only_extra_roots=arch_spike_only)
            elif werr := write_check_fn(raw_out, base):
                violations.append(f"FORBIDDEN_BROWSER_FLAG: {werr}")
    [_validate_browser_target(tgt, bases, repo_root, extra_roots, violations, read_check_fn) for tgt in pos]

def extract_python_json_tool_args(toks: Sequence[str]) -> Optional[List[str]]:
    for i, a in enumerate(toks[1:], 1):
        if a == "--" or not a.startswith("-"):
            return None
        if not a.startswith("--") and (m_j := next((j for j, ch in enumerate(a[1:], 1) if ch in "mcWX"), None)) is not None:
            mod = "" if a[m_j] != "m" else (a[m_j + 1 :] if m_j + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else ""))
            return validate_positive_flags("python -m json.tool", list(toks[i + 1 :] if m_j + 1 < len(a) else toks[i + 2 :]), _JSON_TOOL_SPEC, [], "IGNORED") if mod == "json.tool" else None
    return None

def check_python_stdlib_module_safe(mod: str, rest: List[str], violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False, read_check_fn: Optional[Callable[[str, Path], Optional[str]]] = None) -> None:
    if mod == "json.tool":
        pos = validate_positive_flags("python -m json.tool", rest, _JSON_TOOL_SPEC, violations, "FORBIDDEN_PYTHON_FLAG")
        if len(pos) > 1:
            return violations.append("FORBIDDEN_PYTHON_STDLIB_MUTATION: 'python -m json.tool' output file argument is blocked (LAW-03.2)")
        if pos:
            validate_runner_path_arg("python -m json.tool", pos[0], repo_root, cur_cwds, violations, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots)
            next((violations.append(rerr) for b in (list(cur_cwds) if cur_cwds else ([Path(os.path.realpath(str(repo_root)))] if repo_root is not None else [])) if read_check_fn is not None and (rerr := read_check_fn(pos[0], b))), None)
    elif mod == "py_compile":
        if probe_only or (arch_spike_only and not require_architect_spike_cwd("python -m py_compile", cur_cwds or (), extra_roots, violations)):
            return violations.append("FORBIDDEN_RUNTIME_PROBE_CMD: 'python -m py_compile' is blocked in runtime_probe (LAW-02.4)") if probe_only else None
        pos = validate_positive_flags("python -m py_compile", rest, _PY_COMPILE_SPEC, violations, "FORBIDDEN_PYTHON_FLAG")
        violations.append("FORBIDDEN_PYTHON_FLAG: 'python -m py_compile' requires at least one source file (LAW-03.2)") if not pos else [validate_runner_path_arg("python -m py_compile", p, repo_root, cur_cwds, violations, extra_roots=extra_roots, runner_extra_roots=() if arch_spike_only else runner_extra_roots, only_extra_roots=arch_spike_only) for p in pos]

def check_node_dev_safe(exe: str, toks: List[str], has_in: bool, violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False) -> None:
    if has_in or "-" in toks[1:]:
        return violations.append(f"FORBIDDEN_PIPED_INTERPRETER_EXEC: piped/stdin execution via '{exe}' is blocked (LAW-03.2)")
    first_pos = next((k for k in range(1, len(toks)) if not toks[k].startswith("-")), len(toks))
    kw = {"extra_roots": extra_roots, "runner_extra_roots": (() if arch_spike_only else runner_extra_roots), "only_extra_roots": arch_spike_only}
    if "--test" in toks[1:first_pos]:
        if (arch_spike_only and not require_architect_spike_cwd(exe, cur_cwds or (), extra_roots, violations)) or ("--" in toks[1:] and (violations.append("FORBIDDEN_NODE_FLAG: '--' blocked on 'node --test' (LAW-03.2)") or True)):
            return
        return None if [validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, **kw) for p in validate_positive_flags(exe, toks[1:], _NODE_TEST_SPEC, violations, "FORBIDDEN_NODE_FLAG")] is not None else None
    if probe_only or (arch_spike_only and not require_architect_spike_cwd(exe, cur_cwds or (), extra_roots, violations)):
        return violations.append(f"FORBIDDEN_RUNTIME_PROBE_CMD: '{exe}' is blocked in runtime_probe mode (LAW-02.4)") if probe_only else None
    i = 1
    while i < len(toks) and toks[i].startswith("-"):
        if toks[i] not in ("--check", "--version", "-v", "--no-warnings", "--enable-source-maps"):
            return violations.append(f"FORBIDDEN_NODE_FLAG: node flag '{toks[i]}' is blocked (LAW-03.2)")
        i += 1
    if i >= len(toks) and not any(a in ("--version", "-v") for a in toks[1:]):
        violations.append("FORBIDDEN_NODE_REPL: bare node invocation without script is blocked (LAW-03.2)")
    elif i < len(toks):
        validate_runner_path_arg(exe, toks[i], repo_root, cur_cwds, violations, **kw)
        [validate_runner_path_arg(exe, ea, repo_root, cur_cwds, violations, extra_roots=extra_roots, only_extra_roots=True) for ea in toks[i + 1 :] if arch_spike_only and not ea.startswith("-") and (ea.startswith(("/", "~", "./", "../")) or "/" in ea or "\\" in ea)]
