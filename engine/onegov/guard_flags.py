"""1GOV Layer 5 Frozen FlagSpec Allowlists & Total Runner Path Containment (PEP 420)."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.targets import has_git_dir_part, is_glob_pattern, path_is_within

_PROTECTED_BRANCHES = frozenset({"main", "master", "trunk", "release", "prod"})
_UNITTEST_MOD_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.]*\Z")
_ALLOW_DASH_VAL = frozenset({
    ("git commit", "-m"), ("git commit", "--message"), ("git merge", "-m"), ("git merge", "--message"),
    ("git tag", "-m"), ("git tag", "--message"), ("git log", "--grep"), ("git log", "-S"), ("git log", "-G"),
    ("git diff", "-S"), ("git diff", "-G"), ("rg", "-e"), ("rg", "--regexp"), ("truncate", "-s"), ("truncate", "--size"),
})


@dataclass(frozen=True)
class FlagSpec:
    bools: FrozenSet[str] = frozenset()
    opt_shorts: FrozenSet[str] = frozenset()
    val_shorts: FrozenSet[str] = frozenset()
    longs: FrozenSet[str] = frozenset()
    val_longs: FrozenSet[str] = frozenset()
    opt_longs: FrozenSet[str] = frozenset()
    allow_num_dash: bool = False
    path_val_flags: FrozenSet[str] = frozenset()
    pos_path_mode: str = "none"


def _sp(
    bs: str = "", os_s: str = "", vs: str = "", bl: Tuple[str, ...] = (), vl: Tuple[str, ...] = (),
    ol: Tuple[str, ...] = (), nd: bool = False, pv: Tuple[str, ...] = (), pm: str = "none",
) -> FlagSpec:
    return FlagSpec(frozenset(bs), frozenset(os_s), frozenset(vs), frozenset(bl), frozenset(vl), frozenset(ol), nd, frozenset(pv), pm)


def validate_positive_flags(
    exe: str, args: List[str], spec: FlagSpec, violations: List[str], err_code: str,
    *, path_vals_out: Optional[List[str]] = None,
) -> List[str]:
    """Validate EVERY flag strictly against FlagSpec; extract all 3 forms of path_val_flags."""
    pos, i, n = [], 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1 :])
            break
        if a.startswith("-") and len(a) > 1 and a in spec.val_longs:
            if i + 1 >= n:
                violations.append(f"{err_code}: '{exe}' flag '{a}' missing required value (LAW-03.2)")
                break
            nxt = args[i + 1]
            if nxt.startswith("-") and (exe, a) not in _ALLOW_DASH_VAL:
                violations.append(f"{err_code}: '{exe}' flag '{a}' cannot swallow flag-like arg '{nxt}' (LAW-03.2)")
                i += 1
                continue
            if path_vals_out is not None and a in spec.path_val_flags:
                path_vals_out.append(nxt)
            i += 2
            continue
        if a.startswith("-") and len(a) > 1 and (a in spec.longs or a in spec.opt_longs):
            i += 1
            continue
        if a.startswith("--"):
            if "=" in a:
                fl, val = a.split("=", 1)
                if fl not in spec.val_longs and fl not in spec.opt_longs:
                    violations.append(f"{err_code}: '{exe}' flag '{fl}' not in positive allowlist (LAW-03.2)")
                elif path_vals_out is not None and fl in spec.path_val_flags:
                    path_vals_out.append(val)
            else:
                violations.append(f"{err_code}: '{exe}' flag '{a}' not in positive allowlist (LAW-03.2)")
        elif a.startswith("-") and len(a) > 1:
            if spec.allow_num_dash and a[1:].isdigit():
                i += 1
                continue
            for j, ch in enumerate(a[1:], 1):
                if ch in spec.bools:
                    continue
                if ch in spec.opt_shorts:
                    break
                if ch in spec.val_shorts:
                    fl_s = f"-{ch}"
                    if j + 1 < len(a):
                        if path_vals_out is not None and fl_s in spec.path_val_flags:
                            path_vals_out.append(a[j + 1 :])
                    elif i + 1 < n:
                        nxt = args[i + 1]
                        if nxt.startswith("-") and (exe, fl_s) not in _ALLOW_DASH_VAL:
                            violations.append(f"{err_code}: '{exe}' flag '{fl_s}' cannot swallow flag-like arg '{nxt}' (LAW-03.2)")
                        else:
                            if path_vals_out is not None and fl_s in spec.path_val_flags:
                                path_vals_out.append(nxt)
                            i += 1
                    else:
                        violations.append(f"{err_code}: '{exe}' flag '{fl_s}' missing required value (LAW-03.2)")
                    break
                violations.append(f"{err_code}: '{exe}' short flag '-{ch}' in '{a}' not in allowlist (LAW-03.2)")
                break
        else:
            pos.append(a)
        i += 1
    return pos


_GIT_GLOBAL_SPEC = _sp("pP", "", "C", ("--no-pager", "--paginate", "--no-optional-locks", "--literal-pathspecs", "--version"))
_GIT_RO_SPECS: Dict[str, FlagSpec] = {
    "status": _sp("sbzvq", "u", "", ("--short", "--branch", "--long", "--verbose", "--quiet", "--null"), (), ("--porcelain", "--untracked-files", "--ignored")),
    "diff": _sp("puswbqzR", "UMC", "SG", ("--cached", "--staged", "--stat", "--numstat", "--shortstat", "--name-only", "--name-status", "--summary", "--no-index", "--no-color", "--quiet", "--exit-code", "--raw", "--patch", "--no-patch", "--ignore-all-space", "--ignore-space-change", "--check"), (), ("--unified", "--color", "--word-diff")),
    "log": _sp("pqvz", "", "nSG", ("--oneline", "--stat", "--numstat", "--name-only", "--name-status", "--graph", "--all", "--no-merges", "--merges", "--first-parent", "--reverse", "--follow", "--abbrev-commit", "--patch", "--no-patch", "--no-color"), ("--max-count", "--since", "--until", "--after", "--before", "--author", "--grep", "--date"), ("--pretty", "--format", "--decorate", "--color"), True),
    "show": _sp("sqp", "U", "", ("--stat", "--numstat", "--name-only", "--name-status", "--oneline", "--no-patch", "--patch", "--quiet", "--no-color"), (), ("--unified", "--pretty", "--format", "--color")),
    "rev-parse": _sp("q", "", "", ("--verify", "--abbrev-ref", "--show-toplevel", "--show-prefix", "--is-inside-work-tree", "--git-dir", "--symbolic", "--symbolic-full-name", "--quiet", "--all", "--branches", "--tags", "--head"), (), ("--short",)),
    "ls-files": _sp("cdmosukizv", "", "", ("--cached", "--deleted", "--modified", "--others", "--stage", "--unmerged", "--killed", "--ignored", "--exclude-standard", "--error-unmatch", "--full-name")),
    "ls-tree": _sp("drtlz", "", "", ("--name-only", "--name-status", "--full-tree", "--full-name", "--long"), (), ("--abbrev",)),
    "merge-base": _sp("a", "", "", ("--is-ancestor", "--all", "--fork-point", "--octopus", "--independent")),
    "blame": _sp("ltsnewpc", "", "L", ("--line-porcelain", "--porcelain", "--incremental", "--show-email", "--show-name", "--show-number")),
    "shortlog": _sp("nsec", "w", "", ("--numbered", "--summary", "--email", "--committer", "--all", "--no-merges")),
    "rev-list": _sp("", "", "n", ("--count", "--all", "--branches", "--tags", "--first-parent", "--no-merges", "--merges", "--reverse", "--parents", "--left-right", "--ancestry-path"), ("--max-count",)),
    "cat-file": _sp("tsep", "", "", ("--batch-check",)),
    "describe": _sp("a", "", "", ("--tags", "--always", "--exact-match", "--long", "--all"), ("--match",), ("--abbrev", "--dirty")),
    "name-rev": _sp("a", "", "", ("--name-only", "--tags", "--always", "--undefined", "--all"), ("--refs",)),
    "check-ignore": _sp("qvnz", "", "", ("--quiet", "--verbose", "--non-matching", "--no-index")),
    "branch": _sp("arvlq", "", "", ("--all", "--remotes", "--verbose", "--list", "--quiet", "--show-current", "--merged", "--no-merged"), ("--contains", "--no-contains", "--sort", "--format")),
    "tag": _sp("lv", "n", "", ("--list", "--verify", "--merged", "--no-merged"), ("--contains", "--no-contains", "--sort", "--format", "--points-at")),
    "config": _sp("lz", "", "", ("--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "--show-origin", "--show-scope", "--null", "--name-only")),
}
_GIT_WRITE_SPECS: Dict[str, FlagSpec] = {
    **_GIT_RO_SPECS,
    "add": _sp("uAvnNf", "", "", ("--all", "--update", "--verbose", "--dry-run", "--intent-to-add", "--force", "--renormalize")),
    "commit": _sp("aqvse", "", "m", ("--all", "--amend", "--no-edit", "--allow-empty", "--quiet", "--verbose", "--no-verbose", "--signoff", "--no-gpg-sign", "--dry-run", "--short", "--status"), ("--message",)),
    "checkout": _sp("qt", "", "b", ("--quiet", "--track", "--no-track", "--detach", "--orphan")),
    "switch": _sp("dqt", "", "c", ("--detach", "--quiet", "--track", "--no-track", "--orphan"), ("--create",)),
    "restore": _sp("SWq", "", "s", ("--staged", "--worktree", "--quiet"), ("--source",)),
    "branch": _sp("arvlqdDmMcCf", "", "", ("--all", "--remotes", "--verbose", "--list", "--quiet", "--show-current", "--merged", "--no-merged", "--delete", "--move", "--copy", "--force", "--track", "--no-track", "--unset-upstream"), ("--contains", "--no-contains", "--sort", "--format")),
    "tag": _sp("lva", "n", "m", ("--list", "--verify", "--merged", "--no-merged", "--annotate"), ("--contains", "--no-contains", "--sort", "--format", "--points-at", "--message")),
    "merge": _sp("qve", "", "m", ("--ff", "--no-ff", "--ff-only", "--squash", "--no-commit", "--commit", "--no-edit", "--edit", "--abort", "--continue", "--quiet", "--verbose", "--stat", "--no-stat"), ("--message",)),
    "rebase": _sp("qv", "", "", ("--continue", "--abort", "--skip", "--quiet", "--verbose", "--stat", "--no-stat", "--autosquash", "--autostash"), ("--onto",)),
    "cherry-pick": _sp("nxeq", "", "", ("--no-commit", "--continue", "--abort", "--skip", "--edit", "--quiet", "--ff")),
    "push": _sp("uqvfd", "", "", ("--set-upstream", "--quiet", "--verbose", "--dry-run", "--force", "--delete", "--tags", "--all", "--no-tags"), (), ("--force-with-lease", "--force-if-includes")),
    "fetch": _sp("aptqvf", "", "", ("--all", "--prune", "--tags", "--no-tags", "--quiet", "--verbose", "--dry-run", "--force"), ("--depth",)),
    "pull": _sp("qvr", "", "", ("--rebase", "--no-rebase", "--ff", "--ff-only", "--no-ff", "--quiet", "--verbose", "--tags", "--no-tags"), ("--depth",)),
    "mv": _sp("vnkf", "", "", ("--verbose", "--dry-run", "--force")),
    "rm": _sp("rfnq", "", "", ("--cached", "--recursive", "--force", "--dry-run", "--quiet", "--ignore-unmatch")),
    "reset": _sp("q", "", "", ("--soft", "--mixed", "--quiet")),
}
_GIT_CONFIG_ACTIONS = frozenset({"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l"})
_FILE_SPEC = _sp("biIkLhN0v", "", "", ("--brief", "--mime", "--mime-type", "--mime-encoding", "--extension", "--dereference", "--no-dereference", "--keep-going", "--no-pad", "--print0", "--version"))
_SORT_SPEC = _sp("bdfgiMhnRrVcCusz", "", "kt", ("--reverse", "--unique", "--numeric-sort", "--version-sort", "--ignore-case", "--stable", "--check", "--zero-terminated", "--human-numeric-sort", "--general-numeric-sort", "--month-sort", "--dictionary-order", "--ignore-leading-blanks"), ("--key", "--field-separator"))
_RG_SPEC = _sp("iFnclLvHhqwxsoUp", "", "eAfBCmgtT", ("--ignore-case", "--smart-case", "--case-sensitive", "--fixed-strings", "--line-number", "--no-line-number", "--count", "--files-with-matches", "--files-without-match", "--files", "--invert-match", "--with-filename", "--no-filename", "--heading", "--no-heading", "--quiet", "--word-regexp", "--line-regexp", "--multiline", "--only-matching", "--json", "--vimgrep", "--stats", "--no-color", "--version"), ("--regexp", "--glob", "--iglob", "--type", "--type-not", "--max-count", "--max-depth", "--context", "--before-context", "--after-context"), ("--color",))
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
    "pytest": _sp("qvxswl", "", "km", ("--quiet", "--verbose", "--exitfirst", "--no-header", "--no-summary", "--strict-markers", "--collect-only", "--version"), ("--tb", "--maxfail", "--durations", "--capture", "--color"), (), False, (), "pytest_paths"),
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


def validate_runner_path_arg(
    exe: str, raw_arg: str, repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]],
    violations: List[str], *, allow_plugin_root: bool = False, extra_roots: Sequence[Path] = (),
) -> None:
    """Enforce in-repo non-glob containment on runner/interpreter path args."""
    if not raw_arg:
        return
    if "\x00" in raw_arg or raw_arg.startswith("~"):
        violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: '{exe} {raw_arg}' tilde/NUL path blocked (LAW-03.2)")
        return
    if is_glob_pattern(raw_arg):
        violations.append(f"FORBIDDEN_GLOB_IN_TARGET: globbed path arg '{raw_arg}' blocked on '{exe}'")
        return
    if repo_root is None:
        return
    repo_real = Path(os.path.realpath(str(repo_root)))
    plug = Path(__file__).resolve().parents[2]
    roots = [repo_real, *(Path(os.path.realpath(str(r))) for r in extra_roots)] + ([Path(os.path.realpath(str(plug)))] if allow_plugin_root and (plug / "bin" / "1gov").is_file() else [])
    for base in (cur_cwds or [repo_real]):
        cand_real = Path(os.path.realpath(str(Path(raw_arg) if Path(raw_arg).is_absolute() else (base / raw_arg))))
        if has_git_dir_part(cand_real) or not any(path_is_within(cand_real, ar, strict_allow=True)[0] for ar in roots):
            violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: '{exe} {raw_arg}' escapes repo root (LAW-03.2)")
            return


def _is_protected_branch(
    ref: str, *, treat_implicit_as_protected: bool = False, strip_remote: bool = False
) -> bool:
    c = re.sub(r"/+", "/", ref.strip().lstrip("+").rstrip("/").lower())
    if treat_implicit_as_protected and c in ("", "head", "@"):
        return True
    for pref in ("refs/heads/", "refs/remotes/origin/"):
        if c.startswith(pref):
            c = c[len(pref) :]
    if c.startswith("refs/remotes/"):
        ps = c.split("/", 3)
        c = ps[3] if len(ps) == 4 else c
    elif strip_remote and "/" in c:
        c = c.split("/", 1)[1]
    return c in _PROTECTED_BRANCHES or c.startswith(("release/", "prod/"))


def _short_has(tok: str, chars: str) -> bool:
    return tok.startswith("-") and not tok.startswith("--") and any(c in tok[1:] for c in chars)


def _branch_cands(sargs: List[str], chars: str) -> List[str]:
    out: List[str] = []
    for a in sargs:
        if not a.startswith("-"):
            out.append(a)
        elif "=" in a:
            out.append(a.split("=", 1)[1])
        elif not a.startswith("--") and len(a) > 2:
            out.extend(a[k + 1 :] for k, ch in enumerate(a[1:], 1) if ch in chars and k + 1 < len(a))
    return out


def check_file_cmd_safe(toks: List[str], violations: List[str]) -> None:
    validate_positive_flags("file", toks[1:], _FILE_SPEC, violations, "FORBIDDEN_FILE_FLAG")


def check_rg_safe(toks: List[str], violations: List[str]) -> None:
    validate_positive_flags("rg", toks[1:], _RG_SPEC, violations, "FORBIDDEN_RG_FLAG")


def check_write_verb_flags(exe: str, toks: List[str], violations: List[str]) -> List[str]:
    spec = _WRITE_VERB_SPECS.get(exe)
    if spec is None:
        violations.append(f"FORBIDDEN_WRITE_VERB: '{exe}' not in positive write-verb allowlist (LAW-13.1)")
        return []
    pos = validate_positive_flags(exe, toks[1:], spec, violations, "FORBIDDEN_WRITE_FLAG")
    return (pos[1:] if len(pos) >= 2 else []) if exe in ("chmod", "chown") else pos


def _check_runner_positionals(
    exe: str, spec: FlagSpec, pos: List[str], repo_root: Optional[Path], cur_cwds: Optional[Sequence[Path]],
    violations: List[str], *, extra_roots: Sequence[Path] = (),
) -> None:
    if spec.pos_path_mode == "pytest_paths":
        for p in pos:
            validate_runner_path_arg(exe, p.split("::", 1)[0], repo_root, cur_cwds, violations, extra_roots=extra_roots)
    elif spec.pos_path_mode == "unittest":
        for p in (pos[1:] if (pos and pos[0] == "discover") else pos):
            if any(ch in p for ch in ("/", "\\", "~", "*")) or p.startswith(".") or p.endswith(".py") or ".." in p:
                validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, extra_roots=extra_roots)
            elif not _UNITTEST_MOD_RE.match(p):
                violations.append(f"FORBIDDEN_OUTSIDE_REPO_SCRIPT: invalid unittest target '{p}'")
    elif spec.pos_path_mode == "repo_paths":
        for p in pos:
            validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, extra_roots=extra_roots)
    elif spec.pos_path_mode == "subcmd_then_paths":
        for p in pos[1:]:
            if exe != "lake" or any(ch in p for ch in ("/", "\\", ".", "~", "*")):
                validate_runner_path_arg(exe, p, repo_root, cur_cwds, violations, extra_roots=extra_roots)


def check_dev_runner_safe(
    exe: str, toks: List[str], violations: List[str], *,
    repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (),
) -> None:
    if exe == "npm":
        if toks[1:] not in (["test"], ["--version"]):
            violations.append("FORBIDDEN_NPM_SUBCMD: only 'npm test' is allowlisted (LAW-03.2/LAW-13.1)")
        return
    if exe == "sort":
        validate_positive_flags("sort", toks[1:], _SORT_SPEC, violations, "FORBIDDEN_SORT_FLAG")
        return
    if exe == "printf":
        if any(a.startswith("-") and a != "--" for a in toks[1:]):
            violations.append("FORBIDDEN_PRINTF_FLAG: printf flags (incl. -v) are blocked (LAW-03.2)")
        return
    spec = _RUNNER_SPECS.get(exe)
    if spec is None:
        violations.append(f"FORBIDDEN_RUNNER: '{exe}' not in positive runner allowlist (LAW-03.2)")
        return
    pvals: List[str] = []
    pos = validate_positive_flags(exe, toks[1:], spec, violations, "FORBIDDEN_RUNNER_FLAG", path_vals_out=pvals)
    for pv in pvals:
        validate_runner_path_arg(exe, pv, repo_root, cur_cwds, violations, extra_roots=extra_roots)
    if exe == "ruff" and ((pos and pos[0] != "check") or (not pos and "--version" not in toks[1:])):
        violations.append("FORBIDDEN_RUNNER_SUBCMD: only 'ruff check' is allowed (LAW-13.1)")
        return
    if exe in _FORMAL_SUBCMDS and pos and pos[0] not in _FORMAL_SUBCMDS[exe]:
        violations.append(f"FORBIDDEN_RUNNER_SUBCMD: '{exe} {pos[0]}' not in allowlist (LAW-03.2/LAW-13.1)")
        return
    if exe == "z3":
        violations.extend(f"FORBIDDEN_RUNNER_FLAG: z3 parameter assignment '{p}' is blocked (LAW-13.1)" for p in pos if "=" in p)
    _check_runner_positionals(exe, spec, pos, repo_root, cur_cwds, violations, extra_roots=extra_roots)


def _inspect_git_push(sargs: List[str], pos: List[str], violations: List[str]) -> None:
    has_f = any(a.split("=", 1)[0] in ("--force", "--force-with-lease", "--force-if-includes") or _short_has(a, "f") for a in sargs)
    has_d = any(a == "--delete" or _short_has(a, "d") for a in sargs)
    f_all = any(a in ("--all", "--tags") for a in sargs)
    refs = pos[1:] if len(pos) >= 2 else (pos if has_d else [])
    for rs in refs:
        if rs in (":", "+:"):
            violations.append(f"FORBIDDEN_FORCE_PUSH: matching/empty refspec '{rs}' is blocked (LAW-03.2)")
        elif (rs.startswith(":") and _is_protected_branch(rs[1:], treat_implicit_as_protected=True)) or (has_d and _is_protected_branch(rs, treat_implicit_as_protected=True)):
            violations.append(f"FORBIDDEN_BRANCH_DELETE: deleting protected branch '{rs}' is blocked (LAW-03.2)")
        elif rs.startswith("+") and _is_protected_branch(rs.split(":", 1)[1] if ":" in rs else rs[1:], treat_implicit_as_protected=True):
            violations.append(f"FORBIDDEN_FORCE_PUSH: force refspec '{rs}' targets protected/HEAD branch (LAW-03.2)")
    if has_f and (f_all or not refs or any(_is_protected_branch(rs.split(":", 1)[-1], treat_implicit_as_protected=True) for rs in refs)):
        violations.append("FORBIDDEN_FORCE_PUSH: force-pushing protected/HEAD/default branch is blocked (LAW-03.2)")


def inspect_git_cmd(toks: List[str], violations: List[str], *, ro_only: bool = False) -> None:
    """Strict positive-allowlist Git global, subcommand, flag, pathspec & protected-branch guard."""
    i, n, gflags = 1, len(toks), []
    val_g = ("-C", "-c", "--git-dir", "--work-tree", "--config-env", "--exec-path", "--namespace", "--super-prefix")
    while i < n and toks[i].startswith("-"):
        t = toks[i]
        gflags.append(t)
        if t in val_g and "=" not in t and i + 1 < n:
            gflags.append(toks[i + 1])
            i += 2
        else:
            i += 1
    validate_positive_flags("git", gflags, _GIT_GLOBAL_SPEC, violations, "FORBIDDEN_GIT_HOOKS_BYPASS")
    if i >= n:
        return
    sub, sargs, specs = toks[i].lower(), toks[i + 1 :], (_GIT_RO_SPECS if ro_only else _GIT_WRITE_SPECS)
    if sub not in specs:
        violations.append(f"FORBIDDEN_GIT_SUBCMD: 'git {sub}' not in {'read-only ' if ro_only else ''}allowlist (LAW-03.2)")
        return
    pos = validate_positive_flags(f"git {sub}", sargs, specs[sub], violations, "FORBIDDEN_GIT_FLAG")
    pre_dd = sargs[: sargs.index("--")] if "--" in sargs else sargs
    if sub == "config":
        if not any(a in _GIT_CONFIG_ACTIONS or _short_has(a, "l") for a in pre_dd if a.startswith("-")) or len(pos) > 1:
            violations.append("FORBIDDEN_GIT_HOOKS_BYPASS: git config requires read-only action and <=1 key (LAW-03.2)")
        return
    if ro_only and sub in ("branch", "tag"):
        ok_f = ("-l", "--list", "--merged", "--no-merged") if sub == "branch" else ("-l", "--list", "-v", "--verify")
        if pos and not any(a in ok_f or _short_has(a, "l" if sub == "branch" else "lv") for a in pre_dd):
            violations.append(f"FORBIDDEN_READ_ONLY_GIT_MUTATION: read-only 'git {sub}' cannot mutate refs (LAW-02.4)")
        return
    if sub in ("rm", "mv", "restore", "checkout", "add") and any(p.startswith(":") for p in pos):
        violations.append(f"FORBIDDEN_GIT_PATHSPEC_MAGIC: pathspec magic ':...' blocked on 'git {sub}' (LAW-13.1)")
    if sub == "push":
        _inspect_git_push(pre_dd, pos, violations)
    elif sub == "branch":
        is_mv = any(a == "--move" or _short_has(a, "mM") for a in pre_dd)
        is_rem = any(a in ("--remotes", "--all") or _short_has(a, "ra") for a in pre_dd)
        is_mut = is_mv or any(a in ("--delete", "--copy", "--force") or _short_has(a, "dDcCf") for a in pre_dd)
        if is_mv and len(pos) < 2:
            violations.append("FORBIDDEN_BRANCH_DELETE: single-arg git branch -m renames current branch (LAW-03.2)")
        elif is_mut and any(_is_protected_branch(c, strip_remote=is_rem) for c in _branch_cands(sargs, "dDmMcC")):
            violations.append("FORBIDDEN_BRANCH_DELETE: mutating/deleting protected branch is blocked (LAW-03.2)")
