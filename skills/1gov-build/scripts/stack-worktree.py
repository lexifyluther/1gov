#!/usr/bin/env python3
"""1GOV Stacked Worktree & Write-Scope Intersection Manager (Python 3.9+ stdlib).
Distilled from pstack (MIT, Copyright 2026 Lauren Tan); see THIRD_PARTY_NOTICES.md.
"""
from __future__ import annotations

import argparse, contextlib, json, os, shutil, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_PS = Path(__file__).resolve().parents
for _p in ((*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine")):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p)); break

from onegov.common import (
    DEFAULT_FORBIDDEN_SCOPE, atomic_write_json, check_agent_out_path, collect_state_holds,
    glob_is_subset as _common_glob_is_subset, glob_match, is_agent_session,
    is_protected_governance_rel, norm_rel, path_is_within, redact_obj, resolve_repo_root,
    resolve_state_dir, run_git, utc_now_iso, validate_safe_id, worktree_is_held,
)
from onegov.roles_data import load_effective_capability, resolve_write_globs

PROTECTED_BRANCHES = {"main", "master", "trunk"}


def norm_glob(raw: str) -> str:
    g = norm_rel(raw.strip(), strict=True)
    if g.startswith("/"):
        raise ValueError(f"ABSOLUTE_GLOB_FORBIDDEN: glob must be repo-relative: {raw!r}")
    return g + "**" if g.endswith("/") else g


def parse_csv_globs(raw: Optional[str]) -> List[str]:
    return list(dict.fromkeys(g for item in (raw or "").split(",") for g in (norm_glob(item),) if g))


def glob_matches(pattern: str, path: str) -> bool:
    return glob_match(norm_rel(path, strict=True), norm_glob(pattern), dir_prefix=True)


def glob_is_subset(sub: str, sup: str) -> bool:
    return _common_glob_is_subset(norm_glob(sub), norm_glob(sup))


def _intersect_pair(role_g: str, task_g: str) -> Tuple[Optional[str], bool]:
    if glob_is_subset(task_g, role_g):
        return task_g, False
    if glob_is_subset(role_g, task_g):
        return role_g, True
    if role_g.endswith("/**") and ("/**/" in task_g or task_g.startswith("**/")):
        r_dir = role_g[:-3]
        t_pre, t_rest = ("", task_g[3:]) if task_g.startswith("**/") else task_g.split("/**/", 1)
        if not t_pre or r_dir == t_pre or r_dir.startswith(t_pre + "/"):
            return f"{r_dir}/**/{t_rest}", True
    return None, False


def compute_effective_scope(role_globs: Sequence[str], task_globs: Sequence[str], forbidden_globs: Sequence[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
    effective, clamped = [], []
    for t in task_globs:
        forb_hit = next((f for f in forbidden_globs if glob_is_subset(t, f)), None)
        if forb_hit:
            clamped.append({"pattern": t, "reason": "forbidden", "matched_rule": forb_hit}); continue
        exact, narrowed = False, []
        for r in role_globs:
            inter, was_clamped = _intersect_pair(r, t)
            if inter is None:
                continue
            if not was_clamped:
                exact = True; break
            if inter not in narrowed:
                narrowed.append(inter)
        cands = [t] if exact else narrowed
        if not cands:
            clamped.append({"pattern": t, "reason": "outside_role_scope"}); continue
        kept: List[str] = []
        for c in cands:
            sub_f = next((f for f in forbidden_globs if glob_is_subset(c, f)), None)
            if sub_f:
                clamped.append({"pattern": c, "reason": "forbidden", "matched_rule": sub_f}); continue
            kept.append(c)
            if c not in effective:
                effective.append(c)
            clamped.extend({"pattern": f, "reason": "carved_out_by_forbidden", "from_pattern": c} for f in forbidden_globs if glob_is_subset(f, c) and not glob_is_subset(c, f))
        if not exact and kept:
            clamped.append({"pattern": t, "reason": "clamped_to_role_scope", "clamped_to": kept})
    return effective, clamped


def parse_worktrees(repo: Path) -> List[Dict[str, Any]]:
    entries, cur = [], {}
    for line in run_git(repo, ["worktree", "list", "--porcelain"], check=True).stdout.splitlines() + [""]:
        if not line.strip():
            if cur.get("path"):
                entries.append(cur); cur = {}
        elif line.startswith("worktree "):
            cur["path"] = os.path.realpath(line[9:].strip())
        elif line.startswith("HEAD "):
            cur["head_sha"] = line[5:].strip()
        elif line.startswith("branch "):
            ref = line[7:].strip(); cur["branch"] = ref[11:] if ref.startswith("refs/heads/") else ref
        elif line == "detached":
            cur["branch"], cur["detached"] = None, True
    for idx, e in enumerate(entries):
        e["is_main"] = idx == 0
    return entries


def _verify_registered_worktree(repo: Path, cand: Path, branch: str) -> Optional[str]:
    if not cand.is_dir():
        return f"REGISTERED_WORKTREE_MISSING: directory '{cand}' for branch '{branch}' does not exist"
    top = run_git(cand, ["rev-parse", "--show-toplevel"])
    if top.returncode != 0 or os.path.realpath((top.stdout or "").strip()) != os.path.realpath(str(cand)):
        return f"REGISTERED_WORKTREE_INVALID: '{cand}' is not a valid git worktree checkout"
    c_cg, r_cg = run_git(cand, ["rev-parse", "--git-common-dir"]), run_git(repo, ["rev-parse", "--git-common-dir"])
    if c_cg.returncode != 0 or r_cg.returncode != 0:
        return f"REGISTERED_WORKTREE_IDENTITY_FAILED: cannot resolve git common dir for '{cand}'"
    c_p, r_p = Path((c_cg.stdout or "").strip()), Path((r_cg.stdout or "").strip())
    if os.path.realpath(str(c_p if c_p.is_absolute() else (cand / c_p))) != os.path.realpath(str(r_p if r_p.is_absolute() else (repo / r_p))):
        return f"REGISTERED_WORKTREE_REPO_MISMATCH: '{cand}' does not belong to '{repo}'"
    br = run_git(cand, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    if br.returncode != 0 or (br.stdout or "").strip() != branch:
        return f"REGISTERED_WORKTREE_BRANCH_MISMATCH: '{cand}' is not checked out on '{branch}'"
    return None


def classify_dirty(wt_path: Path) -> Tuple[str, bool, List[str]]:
    if not wt_path.is_dir():
        return "missing", False, []
    proc = run_git(wt_path, ["status", "--porcelain", "-z", "-uall"])
    if proc.returncode != 0:
        return "unavailable", False, []
    toks, i, n, tracked, files = (proc.stdout or "").split("\x00"), 0, 0, 0, []
    while i < len(toks):
        ent = toks[i]
        if len(ent) < 4:
            i += 1; continue
        xy, p = ent[:2], ent[3:]
        n += 1
        if xy != "??":
            tracked += 1
        files.append(norm_rel(p, strict=True))
        i += 2 if (xy[0] in ("R", "C") or xy[1] in ("R", "C")) else 1
    if not files:
        return "clean", True, []
    return (f"wip:{tracked}" if tracked else f"scratch:{n}"), False, files


def resolve_base_ref(repo: Path, requested: Optional[str]) -> Tuple[str, str]:
    if requested:
        return requested, run_git(repo, ["rev-parse", "--verify", f"{requested}^{{commit}}"], check=True).stdout.strip()
    br = run_git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    ref = br.stdout.strip() if br.returncode == 0 and br.stdout.strip() else "HEAD"
    return ref, run_git(repo, ["rev-parse", "--verify", "HEAD^{commit}"], check=True).stdout.strip()


def emit(payload: Dict[str, Any], as_json: bool, code: int = 0) -> int:
    safe_p = redact_obj(payload)
    if as_json:
        print(json.dumps(safe_p, indent=2))
    else:
        print(f"[{'PASS' if code == 0 else 'FAIL'}] {safe_p.get('command', 'stack-worktree')}: {safe_p.get('summary', safe_p.get('error', ''))}")
    return code


def cmd_prepare(args: argparse.Namespace) -> int:
    repo = resolve_repo_root(args.repo)
    validate_safe_id(args.task_id, "task_id")
    state_dir = resolve_state_dir(repo, args.state_dir)
    raw_role_g, task_g, forb_g = parse_csv_globs(args.role_scope), parse_csv_globs(args.task_scope), parse_csv_globs(args.forbidden)
    role_g, extra_forb = resolve_write_globs(raw_role_g, repo_root=repo)
    role_g = list(role_g)
    forb_g = list(dict.fromkeys([*forb_g, *extra_forb]))
    if is_agent_session():
        forb_g = list(dict.fromkeys([*forb_g, *parse_csv_globs(DEFAULT_FORBIDDEN_SCOPE)]))
        erole = (os.environ.get("ONEGOV_ROLE") or "").strip() or "scout"
        cap = load_effective_capability(erole, repo_root=repo, state_dir=state_dir)
        role_g = list(cap.write_scope)
        forb_g = list(dict.fromkeys([*forb_g, *cap.extra_forbidden]))
    effective, clamped = compute_effective_scope(role_g, task_g, forb_g)
    if not effective:
        return emit({"command": "prepare", "passed": False, "task_id": args.task_id, "error": "effective_write_scope_empty", "summary": "No writable paths remain after role/forbidden clamp.", "effective_write_scope": [], "forbidden": forb_g, "clamped_paths": clamped}, args.json, 1)
    (base_ref, base_sha), reused = resolve_base_ref(repo, args.base), False
    mf = state_dir / "tasks" / f"{args.task_id}.json"
    if is_agent_session() and mf.is_file():
        return emit({"command": "prepare", "passed": False, "task_id": args.task_id, "error": "TASK_METADATA_ALREADY_EXISTS_FORBIDDEN: agent cannot overwrite existing task scope/base_sha"}, args.json, 1)
    if args.tier in ("M", "L") or args.parallel:
        branch, mode = f"1gov/{args.task_id}", "isolated_worktree"
        wt_root = Path(args.worktree_root).resolve() if args.worktree_root else (state_dir / "worktrees")
        if args.worktree_root:
            if oerr := check_agent_out_path(wt_root, repo):
                return emit({"command": "prepare", "passed": False, "task_id": args.task_id, "error": oerr}, args.json, 1)
            if path_is_within(wt_root, repo)[0]:
                return emit({"command": "prepare", "passed": False, "task_id": args.task_id, "error": f"WORKTREE_ROOT_INSIDE_REPO_FORBIDDEN: '{wt_root}' must reside outside repo root (LAW-13.2)"}, args.json, 1)
        wt_root.mkdir(parents=True, exist_ok=True)
        wt_path, existing = Path(os.path.realpath(str(wt_root / args.task_id))), {w.get("branch"): w["path"] for w in parse_worktrees(repo) if w.get("branch")}
        if branch in existing:
            cand = Path(existing[branch])
            if werr := _verify_registered_worktree(repo, cand, branch):
                return emit({"command": "prepare", "passed": False, "task_id": args.task_id, "branch": branch, "worktree_path": str(cand), "error": werr}, args.json, 1)
            wt_path, reused = cand, True
        elif run_git(repo, ["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"]).returncode == 0:
            run_git(repo, ["worktree", "add", str(wt_path), branch], check=True)
        else:
            run_git(repo, ["worktree", "add", "-b", branch, str(wt_path), base_ref], check=True)
    else:
        br = run_git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"])
        branch = br.stdout.strip() if br.returncode == 0 else ""
        if (not branch or branch in PROTECTED_BRANCHES) and not args.allow_default_branch:
            return emit({"command": "prepare", "passed": False, "task_id": args.task_id, "tier": args.tier, "branch": branch or "(detached)", "error": "refused_default_branch", "effective_write_scope": effective, "clamped_paths": clamped}, args.json, 1)
        wt_path, mode = repo, "current_branch"
    meta = {"schema_version": "2.2", "task_id": args.task_id, "tier": args.tier, "parallel": bool(args.parallel), "mode": mode, "reused": reused, "repo_root": str(repo), "branch": branch, "worktree_path": os.path.realpath(str(wt_path)), "base_ref": base_ref, "base_sha": base_sha, "role_scope": role_g, "task_scope": task_g, "effective_write_scope": effective, "forbidden": forb_g, "clamped_paths": clamped, "updated_at_utc": utc_now_iso()}
    atomic_write_json(mf, redact_obj(meta))
    return emit({**meta, "command": "prepare", "passed": True, "state_file": str(mf), "summary": f"{mode} ready on {branch}"}, args.json, 0)


def cmd_verify_scope(args: argparse.Namespace) -> int:
    repo = resolve_repo_root(args.repo)
    base_ref, _ = resolve_base_ref(repo, args.base)
    eff, forb = parse_csv_globs(args.effective_scope), parse_csv_globs(args.forbidden)
    changed_set: Set[str] = set()
    for da in (["diff", "--name-status", "-z", base_ref], ["diff", "--cached", "--name-status", "-z", base_ref]):
        toks, idx = run_git(repo, da, check=True).stdout.split("\x00"), 0
        while idx < len(toks):
            st = toks[idx]
            if not st:
                idx += 1; continue
            if st.startswith(("R", "C")) and idx + 2 < len(toks):
                changed_set.update(p for p in (toks[idx + 1], toks[idx + 2]) if p and "\x00" not in p)
                idx += 3
            elif idx + 1 < len(toks):
                if toks[idx + 1]:
                    changed_set.add(toks[idx + 1])
                idx += 2
            else:
                idx += 1
    changed_set.update(ln for ln in run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"], check=True).stdout.split("\x00") if ln)
    changed, in_sc, out_sc, viols = sorted(changed_set), [], [], []
    for p in changed:
        if is_protected_governance_rel(p):
            out_sc.append(p); viols.append({"file": p, "reason": "forbidden", "matched_rule": "protected_governance"}); continue
        fr = next((f for f in forb if glob_matches(f, p) or glob_matches(f.lower(), p.lower())), None)
        if fr:
            out_sc.append(p); viols.append({"file": p, "reason": "forbidden", "matched_rule": fr})
        elif any(glob_matches(g, p) for g in eff):
            in_sc.append(p)
        else:
            out_sc.append(p); viols.append({"file": p, "reason": "outside_effective_scope"})
    return emit({"command": "verify-scope", "passed": not out_sc, "base_ref": base_ref, "checked_files": changed, "in_scope_files": in_sc, "out_of_scope_files": out_sc, "violations": viols, "summary": f"{len(changed)} checked; {len(out_sc)} out of scope"}, args.json, 0 if not out_sc else 1)


def cmd_stack_status(args: argparse.Namespace) -> int:
    repo = resolve_repo_root(args.repo)
    state_dir, (base_ref, _) = resolve_state_dir(repo, args.state_dir), resolve_base_ref(repo, args.base)
    meta_map, rows, unhealthy = collect_state_holds(state_dir)["tmap"], [], []
    for wt in parse_worktrees(repo):
        wt_p, meta = Path(wt["path"]), meta_map.get(wt["path"], {})
        dl, clean, dfiles = classify_dirty(wt_p)
        healthy = dl not in ("missing", "unavailable")
        if not healthy:
            unhealthy.append({"path": wt["path"], "dirty_state": dl})
        wb = meta.get("base_ref") or base_ref
        merged = bool(wt.get("head_sha")) and run_git(repo, ["merge-base", "--is-ancestor", wt["head_sha"], wb]).returncode == 0
        pid = None
        if healthy and not wt["is_main"]:
            df = run_git(wt_p, ["diff", f"{wb}..HEAD"], text=False)
            if df.returncode == 0 and df.stdout.strip():
                pp = run_git(wt_p, ["patch-id", "--stable"], input_bytes=df.stdout, text=False).stdout.decode("utf-8", errors="replace").strip().split()
                pid = pp[0] if pp else None
        rows.append({"path": wt["path"], "branch": wt.get("branch") or "(detached)", "head_sha": wt.get("head_sha", ""), "is_main": wt["is_main"], "healthy": healthy, "dirty_state": dl, "is_clean": clean, "dirty_file_count": len(dfiles), "merged_into_base": merged, "base_ref": wb, "patch_id": pid, "task_id": meta.get("task_id"), "tier": meta.get("tier"), "effective_write_scope": meta.get("effective_write_scope")})
    ok = not unhealthy
    return emit({"command": "stack-status", "passed": ok, **({"error": f"UNHEALTHY_WORKTREES: {len(unhealthy)} worktree(s) missing or unavailable"} if not ok else {}), "repo_root": str(repo), "state_dir": str(state_dir), "worktrees": rows, "summary": f"{len(rows)} worktree(s) active ({len(unhealthy)} unhealthy)"}, args.json, 0 if ok else 1)


def cmd_teardown(args: argparse.Namespace) -> int:
    repo, target = resolve_repo_root(args.repo), os.path.realpath(args.worktree)
    state_dir = resolve_state_dir(repo, args.state_dir)
    match = next((w for w in parse_worktrees(repo) if w["path"] == target), None)
    if not match or match["is_main"]:
        return emit({"command": "teardown", "passed": False, "error": "Refusing to teardown main worktree." if match else f"Worktree not registered: {args.worktree}"}, args.json, 1)
    st_holds = collect_state_holds(state_dir)
    holds = worktree_is_held(st_holds, target, branch=match.get("branch"), task_id=st_holds["tmap"].get(target, {}).get("task_id"))
    if holds:
        return emit({"command": "teardown", "passed": False, "worktree_path": target, "branch": match.get("branch"), "holds": holds, "error": "protected_worktree_held"}, args.json, 1)
    dl, clean, dfiles = classify_dirty(Path(target))
    if not clean and not args.force_clean:
        return emit({"command": "teardown", "passed": False, "worktree_path": target, "dirty_state": dl, "dirty_files": dfiles, "error": "dirty_worktree_refused"}, args.json, 1)
    run_git(repo, ["worktree", "remove", *(["--force"] if args.force_clean else []), target], check=True)
    if args.force_clean and os.path.exists(target):
        shutil.rmtree(target, ignore_errors=True)
    run_git(repo, ["worktree", "prune"])
    for fp in (state_dir / "tasks").glob("*.json") if (state_dir / "tasks").is_dir() else ():
        with contextlib.suppress(OSError, json.JSONDecodeError):
            if os.path.realpath(json.loads(fp.read_text(encoding="utf-8")).get("worktree_path", "")) == target:
                fp.unlink(missing_ok=True)
    return emit({"command": "teardown", "passed": True, "removed_worktree": target, "preserved_branch": match.get("branch"), "forced": bool(args.force_clean), "summary": f"Removed worktree {target}"}, args.json, 0)


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="stack-worktree.py", description="1GOV stacked worktree & write_scope manager.", allow_abbrev=False)
    sub, jf = p.add_subparsers(dest="subcmd", required=True), ("--json", {"action": "store_true"})
    specs = {
        "prepare": (("--repo", {"required": True}), ("--task-id", {"required": True}), ("--tier", {"required": True, "choices": ["S", "M", "L"]}), ("--parallel", {"action": "store_true"}), ("--base", {"default": None}), ("--worktree-root", {"default": None}), ("--state-dir", {"default": None}), ("--role-scope", {"required": True}), ("--task-scope", {"required": True}), ("--forbidden", {"default": ""}), ("--allow-default-branch", {"action": "store_true"}), jf),
        "verify-scope": (("--repo", {"required": True}), ("--base", {"required": True}), ("--effective-scope", {"required": True}), ("--forbidden", {"default": ""}), jf),
        "stack-status": (("--repo", {"required": True}), ("--state-dir", {"default": None}), ("--base", {"default": None}), jf),
        "teardown": (("--repo", {"required": True}), ("--worktree", {"required": True}), ("--state-dir", {"default": None}), ("--force-clean", {"action": "store_true"}), jf),
    }
    for name, fls in specs.items():
        sp = sub.add_parser(name, allow_abbrev=False)
        for fl, kw in fls:
            sp.add_argument(fl, **kw)
    args = p.parse_args(argv)
    try:
        return {"prepare": cmd_prepare, "verify-scope": cmd_verify_scope, "stack-status": cmd_stack_status, "teardown": cmd_teardown}[args.subcmd](args)
    except Exception as exc:
        return emit({"command": args.subcmd, "passed": False, "error": str(exc)}, getattr(args, "json", False), 1)


if __name__ == "__main__":
    sys.exit(main())
