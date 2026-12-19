from __future__ import annotations

import os, re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.targets import path_is_within, validate_repo_cwd

_PROTECTED_BRANCHES = frozenset({"main", "master", "trunk", "release", "prod"})
_ALLOW_DASH_VAL = frozenset({
    ("git commit", "-m"), ("git commit", "--message"), ("git merge", "-m"), ("git merge", "--message"), ("git tag", "-m"), ("git tag", "--message"),
    ("git tag", "--sort"), ("git branch", "--sort"), ("git for-each-ref", "--sort"), ("git log", "--grep"), ("git log", "-S"), ("git log", "-G"),
    ("git log", "--format"), ("git diff", "-S"), ("git diff", "-G"), ("git grep", "-e"), ("git stash", "-m"), ("git stash", "--message"),
    ("rg", "-e"), ("rg", "--regexp"), ("truncate", "-s"), ("truncate", "--size"),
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
def _sp(bs: str = "", os_s: str = "", vs: str = "", bl: Tuple[str, ...] = (), vl: Tuple[str, ...] = (), ol: Tuple[str, ...] = (), nd: bool = False, pv: Tuple[str, ...] = (), pm: str = "none") -> FlagSpec:
    return FlagSpec(frozenset(bs), frozenset(os_s), frozenset(vs), frozenset(bl), frozenset(vl), frozenset(ol), nd, frozenset(pv), pm)
def validate_positive_flags(exe: str, args: List[str], spec: FlagSpec, violations: List[str], err_code: str, *, path_vals_out: Optional[List[str]] = None) -> List[str]:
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
            path_vals_out.append(nxt) if (path_vals_out is not None and a in spec.path_val_flags) else None
            i += 2
            continue
        if a.startswith("-") and len(a) > 1 and (a in spec.longs or a in spec.opt_longs):
            i += 1
            continue
        if a.startswith("--") or (a.startswith("-") and "=" in a and a.split("=", 1)[0] in (spec.val_longs | spec.opt_longs)):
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
                        path_vals_out.append(a[j + 1 :]) if (path_vals_out is not None and fl_s in spec.path_val_flags) else None
                    elif i + 1 < n:
                        nxt = args[i + 1]
                        if nxt.startswith("-") and (exe, fl_s) not in _ALLOW_DASH_VAL:
                            violations.append(f"{err_code}: '{exe}' flag '{fl_s}' cannot swallow flag-like arg '{nxt}' (LAW-03.2)")
                        else:
                            path_vals_out.append(nxt) if (path_vals_out is not None and fl_s in spec.path_val_flags) else None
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
    "diff": _sp("puswbqzR", "UMC", "SG", ("--cached", "--staged", "--stat", "--numstat", "--shortstat", "--name-only", "--name-status", "--summary", "--no-index", "--no-color", "--quiet", "--exit-code", "--raw", "--patch", "--no-patch", "--ignore-all-space", "--ignore-space-change", "--check", "--no-ext-diff"), ("--diff-filter",), ("--unified", "--color", "--word-diff")),
    "log": _sp("pqvzi", "", "nSG", ("--oneline", "--stat", "--numstat", "--name-only", "--name-status", "--graph", "--all", "--no-merges", "--merges", "--first-parent", "--reverse", "--follow", "--abbrev-commit", "--patch", "--no-patch", "--no-color", "--no-decorate", "--regexp-ignore-case"), ("--max-count", "--since", "--until", "--after", "--before", "--author", "--committer", "--grep", "--date", "--format"), ("--pretty", "--decorate", "--color", "--abbrev"), True),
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
    "config": _sp("lz", "", "", ("--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "--show-origin", "--show-scope", "--null", "--name-only", "--local")),
    "worktree": _sp("vz", "", "", ("--porcelain", "--verbose")),
    "grep": _sp("inlcwhqvEFGPzI", "", "efmABC", ("--ignore-case", "--line-number", "--files-with-matches", "--name-only", "--files-without-match", "--count", "--word-regexp", "--invert-match", "--quiet", "--extended-regexp", "--fixed-strings", "--basic-regexp", "--perl-regexp", "--null", "--cached", "--heading", "--break", "--full-name", "--show-function", "--function-context", "--only-matching", "--no-color", "--all-match", "--column"), ("--max-count", "--max-depth", "--context", "--before-context", "--after-context", "--file"), ("--color",)),
    "show-ref": _sp("qdsh", "", "", ("--head", "--heads", "--tags", "--dereference", "--verify", "--quiet", "--exists"), (), ("--hash", "--abbrev", "--exclude-existing")),
    "for-each-ref": _sp("", "", "", ("--ignore-case", "--no-color"), ("--format", "--sort", "--count", "--points-at", "--merged", "--no-merged", "--contains", "--no-contains"), ("--color",)),
    "version": _sp("", "", "", ("--build-options",)),
    "remote": _sp("vn", "", "", ("--verbose", "--push", "--all")),
    "stash": _sp("pq", "", "", ("--stat", "--patch", "--no-patch", "--no-color", "--oneline"), (), ("--pretty", "--format", "--color")),
    "reflog": _sp("pq", "", "n", ("--oneline", "--all", "--no-color", "--abbrev-commit"), ("--max-count", "--date"), ("--pretty", "--format", "--color"), True),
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
    "stash": _sp("pqku", "", "m", ("--stat", "--patch", "--no-patch", "--no-color", "--oneline", "--include-untracked", "--keep-index", "--staged"), ("--message",), ("--pretty", "--format", "--color")),
}
_GIT_CONFIG_ACTIONS = frozenset({"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l"})

def _is_protected_branch(ref: str, *, treat_implicit_as_protected: bool = False, strip_remote: bool = False) -> bool:
    c = re.sub(r"/+", "/", ref.strip().lstrip("+").rstrip("/").lower())
    if treat_implicit_as_protected and c in ("", "head", "@"):
        return True
    for pref in ("refs/heads/", "refs/remotes/origin/"):
        c = c[len(pref) :] if c.startswith(pref) else c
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
def _inspect_git_push(sargs: List[str], pos: List[str], violations: List[str], *, network_isolated: bool = False) -> None:
    if network_isolated:
        violations.append("FORBIDDEN_NETWORK_ISOLATED_GIT: 'git push' blocked when autonomy.network_isolated is true (LAW-01.1)")
        return
    has_f, has_d, f_all = any(a.split("=", 1)[0] in ("--force", "--force-with-lease", "--force-if-includes") or _short_has(a, "f") for a in sargs), any(a == "--delete" or _short_has(a, "d") for a in sargs), any(a in ("--all", "--tags") for a in sargs)
    refs = pos[1:] if len(pos) >= 2 else (pos if has_d else [])
    for rs in refs:
        dst_ref = rs.split(":", 1)[1] if ":" in rs else rs.lstrip("+")
        if rs in (":", "+:"):
            violations.append(f"FORBIDDEN_FORCE_PUSH: matching/empty refspec '{rs}' is blocked (LAW-03.2)")
        elif (rs.startswith(":") and _is_protected_branch(rs[1:], treat_implicit_as_protected=True)) or (has_d and _is_protected_branch(rs, treat_implicit_as_protected=True)):
            violations.append(f"FORBIDDEN_BRANCH_DELETE: deleting protected branch '{rs}' is blocked (LAW-03.2)")
        elif rs.startswith("+") and _is_protected_branch(dst_ref, treat_implicit_as_protected=True):
            violations.append(f"FORBIDDEN_FORCE_PUSH: force refspec '{rs}' targets protected/HEAD branch (LAW-03.2)")
        elif _is_protected_branch(dst_ref, treat_implicit_as_protected=False):
            violations.append(f"FORBIDDEN_PROTECTED_BRANCH_PUSH: direct push to protected branch '{rs}' is blocked (LAW-01.1/LAW-03.2)")
    if has_f and (f_all or not refs or any(_is_protected_branch(rs.split(":", 1)[-1], treat_implicit_as_protected=True) for rs in refs)):
        violations.append("FORBIDDEN_FORCE_PUSH: force-pushing protected/HEAD/default branch is blocked (LAW-03.2)")

def inspect_git_cmd(toks: List[str], violations: List[str], *, ro_only: bool = False, network_isolated: bool = False) -> None:
    i, n, gflags, val_g = 1, len(toks), [], ("-C", "-c", "--git-dir", "--work-tree", "--config-env", "--exec-path", "--namespace", "--super-prefix")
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
        return violations.append(f"FORBIDDEN_GIT_SUBCMD: 'git {sub}' not in {'read-only ' if ro_only else ''}allowlist (LAW-03.2)")
    pos = validate_positive_flags(f"git {sub}", sargs, specs[sub], violations, "FORBIDDEN_GIT_FLAG")
    pre_dd, pre_fl, k = (sargs[: sargs.index("--")] if "--" in sargs else sargs), [], 0
    while k < len(pre_dd):
        tk = pre_dd[k]
        if tk.startswith("-") and len(tk) > 1:
            pre_fl.append(tk)
            if tk in specs[sub].val_longs or (not tk.startswith("--") and tk[-1] in specs[sub].val_shorts and not any(c in specs[sub].val_shorts for c in tk[1:-1])):
                k += 2
                continue
        k += 1
    if sub == "worktree":
        return violations.append("FORBIDDEN_GIT_WORKTREE_MUTATION: only 'git worktree list' is allowed (LAW-03.2)") if pos != ["list"] else None
    if sub == "config":
        has_urlm, has_list = any(a == "--get-urlmatch" for a in pre_fl), any(a == "--list" or _short_has(a, "l") for a in pre_fl)
        ok_cfg = (len(pos) == 2) if has_urlm else ((len(pos) == 0) if has_list else (len(pos) == 1))
        return violations.append("FORBIDDEN_GIT_HOOKS_BYPASS: git config requires read-only action and <=1 key (LAW-03.2)") if (not ok_cfg or (has_urlm and has_list)) else None
    if sub == "remote":
        return violations.append(f"FORBIDDEN_GIT_SUBCMD: 'git remote {pos[0]}' not in allowlist (LAW-03.2)") if (pos and pos[0] not in ("get-url", "show")) else None
    if sub == "stash":
        ok_st = (bool(pos) and pos[0] in ("list", "show")) if ro_only else (not pos or pos[0] in ("list", "show", "push", "pop", "apply", "drop"))
        return violations.append(f"{'FORBIDDEN_READ_ONLY_GIT_MUTATION' if ro_only else 'FORBIDDEN_GIT_SUBCMD'}: 'git stash {' '.join(pos)}' blocked (LAW-02.4)") if not ok_st else None
    if sub == "reflog":
        return violations.append(f"{'FORBIDDEN_READ_ONLY_GIT_MUTATION' if ro_only else 'FORBIDDEN_GIT_SUBCMD'}: 'git reflog {pos[0]}' blocked (LAW-02.4)") if (pos and pos[0] != "show") else None
    if ro_only and sub in ("branch", "tag"):
        ok_f = ("-l", "--list", "--merged", "--no-merged") if sub == "branch" else ("-l", "--list", "-v", "--verify")
        return violations.append(f"FORBIDDEN_READ_ONLY_GIT_MUTATION: read-only 'git {sub}' cannot mutate refs (LAW-02.4)") if (pos and not any(a in ok_f or _short_has(a, "l" if sub == "branch" else "lv") for a in pre_fl)) else None
    if sub in ("rm", "mv", "restore", "checkout", "add") and any(p.startswith(":") for p in pos):
        violations.append(f"FORBIDDEN_GIT_PATHSPEC_MAGIC: pathspec magic ':...' blocked on 'git {sub}' (LAW-13.1)")
    if sub == "push":
        _inspect_git_push(pre_fl, pos, violations, network_isolated=network_isolated)
    elif network_isolated and sub in ("fetch", "pull"):
        violations.append(f"FORBIDDEN_NETWORK_ISOLATED_GIT: 'git {sub}' blocked when autonomy.network_isolated is true (LAW-01.1)")
    elif sub == "branch":
        is_mv, is_rem = any(a == "--move" or _short_has(a, "mM") for a in pre_fl), any(a in ("--remotes", "--all") or _short_has(a, "ra") for a in pre_fl)
        is_mut = is_mv or any(a in ("--delete", "--copy", "--force") or _short_has(a, "dDcCf") for a in pre_fl)
        if is_mv and len(pos) < 2:
            violations.append("FORBIDDEN_BRANCH_DELETE: single-arg git branch -m renames current branch (LAW-03.2)")
        elif is_mut and any(_is_protected_branch(c, strip_remote=is_rem) for c in _branch_cands(sargs, "dDmMcC")):
            violations.append("FORBIDDEN_BRANCH_DELETE: mutating/deleting protected branch is blocked (LAW-03.2)")
def ro_validate_git(toks: List[str], cwds: Set[Path], repo_real: Path, violations: List[str]) -> None:
    i, n, g_cwds, saw_ver = 1, len(toks), set(cwds), False
    while i < n and toks[i].startswith("-"):
        t = toks[i]
        if t in ("--no-pager", "-P", "--no-optional-locks", "--literal-pathspecs", "--version"):
            saw_ver |= t == "--version"
            i += 1
            continue
        cd_arg, step = (toks[i + 1], 2) if (t == "-C" and i + 1 < n) else ((t[2:], 1) if (t.startswith("-C") and len(t) > 2) else ("", 0))
        if not step:
            return violations.append(f"READ_ONLY_GIT_FLAG_FORBIDDEN: git global flag '{t}' blocked (LAW-02.4)")
        i, nxt_set = i + step, set()
        for c in g_cwds:
            nxt, cerr = validate_repo_cwd(cd_arg if (cd_arg.startswith("~") or Path(cd_arg).is_absolute()) else str(c / cd_arg), repo_real, require_exists=False)
            if cerr or nxt is None:
                return violations.append(f"READ_ONLY_GIT_FLAG_FORBIDDEN: git -C '{cd_arg}' ({cerr}) (LAW-02.4)")
            nxt_set.add(nxt)
        g_cwds = nxt_set
    if i >= n:
        violations.append("READ_ONLY_GIT_SUBCMD_FORBIDDEN: bare git invocation blocked (LAW-02.4)") if not saw_ver else None
    else:
        inspect_git_cmd(toks, violations, ro_only=True)
def check_arch_git_mutation(toks: List[str], cur: Set[Path], eff_spikes: Sequence[Path], c_dirs: Sequence[str], violations: List[str]) -> None:
    s_reals = [Path(os.path.realpath(str(r))) for r in eff_spikes]
    in_sp = bool(s_reals and cur) and all(any(path_is_within(Path(os.path.realpath(str(c))), sr, strict_allow=True)[0] for sr in s_reals) for c in cur)
    if in_sp and c_dirs:
        in_sp = all(any(path_is_within(Path(os.path.realpath(str(Path(cd) if Path(cd).is_absolute() else (c / cd)))), sr, strict_allow=True)[0] for sr in s_reals) for c in cur for cd in c_dirs)
    if not in_sp:
        ro_v: List[str] = []
        inspect_git_cmd(toks, ro_v, ro_only=True)
        if ro_v:
            violations.append("FORBIDDEN_ARCHITECT_REPO_MUTATION: architect cannot run mutating git command outside active spike workdir (LAW-02.4)")
