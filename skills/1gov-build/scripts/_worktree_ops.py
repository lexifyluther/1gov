#!/usr/bin/env python3
from __future__ import annotations

import argparse, os, shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.common import (
    DEFAULT_FORBIDDEN_SCOPE, atomic_write_json, effective_session_role, is_agent_session,
    norm_rel, normalize_role_id, read_json, redact_obj, resolve_repo_root, resolve_state_dir,
    run_git, utc_now_iso, validate_safe_id,
)
from onegov.receipt_auth import verify_record_hmac
from onegov.roles_data import load_effective_capability

def _has_verified_v1_receipt(state_dir: Path, head_sha: str, task_id: str) -> bool:
    tdir, rp = state_dir / "telemetry", state_dir / "telemetry" / "gate_receipts.json"
    if tdir.is_symlink() or rp.is_symlink() or not rp.is_file():
        return False
    raw = read_json(rp, default=None)
    recs = raw.get("receipts") if isinstance(raw, dict) and isinstance(raw.get("receipts"), list) else []
    for rec in recs:
        if not isinstance(rec, dict) or str(rec.get("rigor") or "").strip().upper() != "V1":
            continue
        if rec.get("passed") is not True or bool(rec.get("skipped")) or str(rec.get("commit_sha") or "").strip() != head_sha:
            continue
        if not all(isinstance(rec.get(k), str) and rec[k].strip() for k in ("details_digest", "run_id", "recorded_at_utc")):
            continue
        rec_tid = str(rec.get("task_id") or "").strip()
        if (not rec_tid or rec_tid == task_id) and verify_record_hmac(rec, state_dir, sig_field="receipt_hmac")[0]:
            return True
    return False

def _cleanup_wave(repo: Path, wave_wt: Path, target_branch: str) -> None:
    if wave_wt.exists():
        run_git(repo, ["worktree", "remove", "--force", str(wave_wt)], timeout=30)
        shutil.rmtree(wave_wt, ignore_errors=True) if wave_wt.exists() else None
    run_git(repo, ["worktree", "prune"], timeout=30)
    if target_branch.startswith("1gov/") and run_git(repo, ["show-ref", "--verify", "--quiet", f"refs/heads/{target_branch}"]).returncode == 0:
        run_git(repo, ["branch", "-D", target_branch], timeout=30)

def _validate_target_branch(repo: Path, wave_id: str, raw_branch: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    tb = raw_branch or f"1gov/{wave_id}"
    if not tb.startswith("1gov/"):
        return tb, {"task_id": wave_id, "target_branch": tb, "error": f"FORBIDDEN_INTEGRATE_TARGET_BRANCH: '{tb}' must start with '1gov/'"}
    sfx = tb[5:]
    try:
        valid_sfx = bool(sfx) and "/" not in sfx and bool(validate_safe_id(sfx, "target_branch"))
    except ValueError:
        valid_sfx = False
    if not valid_sfx or run_git(repo, ["check-ref-format", "--branch", tb]).returncode != 0:
        return tb, {"task_id": wave_id, "target_branch": tb, "error": f"FORBIDDEN_INTEGRATE_TARGET_BRANCH: invalid branch '{tb}'"}
    return tb, None

def _validate_integrate_inputs(args: argparse.Namespace, repo: Path, state_dir: Path, sw: Any) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    if is_agent_session() and normalize_role_id(effective_session_role()) != "orchestrator":
        return None, {"error": f"FORBIDDEN_ROLE_1GOV_SUBCMD: role '{normalize_role_id(effective_session_role()) or 'scout'}' cannot run '1gov worktree integrate'"}
    wave_id, stage_id = validate_safe_id((args.task_id or "").strip(), "task_id"), validate_safe_id((args.stage_id or "").strip(), "stage_id")
    raw_a, raw_b = (getattr(args, "tasks", None) or "").strip(), (getattr(args, "source_tasks", None) or "").strip()
    parse_ids = lambda s: list(dict.fromkeys(validate_safe_id(t.strip(), "task_id") for t in s.split(",") if t.strip()))
    ids_a, ids_b = (parse_ids(raw_a) if raw_a else []), (parse_ids(raw_b) if raw_b else [])
    if ids_a and ids_b and ids_a != ids_b:
        return None, {"task_id": wave_id, "error": "CONFLICTING_SOURCE_TASKS_FLAGS: --tasks and --source-tasks differ"}
    source_tasks = ids_b or ids_a
    if wave_id in source_tasks or len(source_tasks) < 2:
        err = f"WAVE_SELF_REFERENCE_FORBIDDEN: '{wave_id}' cannot integrate itself" if wave_id in source_tasks else "INSUFFICIENT_WAVE_SOURCE_TASKS: integrate requires >= 2 distinct source tasks"
        return None, {"task_id": wave_id, "error": err}
    target_branch, berr = _validate_target_branch(repo, wave_id, (getattr(args, "target_branch", None) or "").strip())
    if berr:
        return None, berr
    wt_root, wave_meta = state_dir / "worktrees", state_dir / "tasks" / f"{wave_id}.json"
    wave_wt = (Path(os.path.realpath(str(wt_root))) if wt_root.exists() else wt_root) / wave_id
    br_exists = run_git(repo, ["show-ref", "--verify", "--quiet", f"refs/heads/{target_branch}"]).returncode == 0
    wt_reg = any(w.get("branch") == target_branch or os.path.realpath(str(w.get("path") or "")) == os.path.realpath(str(wave_wt)) for w in sw.parse_worktrees(repo))
    if br_exists or wt_reg or wave_wt.exists() or wave_wt.is_symlink() or wave_meta.exists() or wave_meta.is_symlink():
        return None, {"task_id": wave_id, "target_branch": target_branch, "worktree_path": str(wave_wt), "error": f"INTEGRATE_TARGET_EXISTS: target branch '{target_branch}' or worktree '{wave_wt}' already exists"}
    return {"wave_id": wave_id, "stage_id": stage_id, "tier": (getattr(args, "tier", None) or "L").strip().upper(), "source_tasks": source_tasks, "target_branch": target_branch, "wt_root": wt_root, "wave_wt": wave_wt, "wave_meta": wave_meta}, None

def _load_and_verify_source(repo: Path, state_dir: Path, src_tid: str, policy_forb: Sequence[str], sw: Any) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    mf = state_dir / "tasks" / f"{src_tid}.json"
    meta = read_json(mf, default=None) if (mf.is_file() and not mf.is_symlink()) else None
    if not isinstance(meta, dict):
        return None, {"source_task_id": src_tid, "error": f"WAVE_SOURCE_TASK_NOT_FOUND: missing or corrupt metadata '{src_tid}'"}
    branch = str(meta.get("branch") or "").strip()
    if branch != f"1gov/{src_tid}":
        return None, {"source_task_id": src_tid, "branch": branch, "error": f"WAVE_SOURCE_INVALID_BRANCH: expected '1gov/{src_tid}', got '{branch}'"}
    wt_raw = str(meta.get("worktree_path") or "").rstrip("\r\n")
    wt_path = Path(os.path.realpath(wt_raw)) if wt_raw else Path("")
    if werr := sw._verify_registered_worktree(repo, wt_path, branch):
        return None, {"source_task_id": src_tid, "worktree_path": str(wt_path), "error": f"DIRTY_SOURCE_WORKTREE_FORBIDDEN: {werr}"}
    dl, clean, dfiles = sw.classify_dirty(wt_path)
    if not clean:
        return None, {"source_task_id": src_tid, "worktree_path": str(wt_path), "dirty_state": dl, "dirty_files": dfiles, "error": f"DIRTY_SOURCE_WORKTREE_FORBIDDEN: source task '{src_tid}' is dirty ({dl})"}
    src_base = str(meta.get("base_sha") or "").strip()
    bp, hp = (run_git(repo, ["rev-parse", "--verify", f"{src_base}^{{commit}}"]) if src_base else None), run_git(repo, ["rev-parse", "--verify", f"refs/heads/{branch}^{{commit}}"])
    if bp is None or bp.returncode != 0 or hp.returncode != 0:
        return None, {"source_task_id": src_tid, "error": f"WAVE_SOURCE_BASE_NOT_ANCESTOR: cannot resolve base/head for '{src_tid}'"}
    src_base_sha, src_head_sha = bp.stdout.strip(), hp.stdout.strip()
    if run_git(repo, ["merge-base", "--is-ancestor", src_base_sha, src_head_sha]).returncode != 0:
        return None, {"source_task_id": src_tid, "base_sha": src_base_sha, "head_sha": src_head_sha, "error": f"WAVE_SOURCE_BASE_NOT_ANCESTOR: '{src_base_sha[:12]}' is not an ancestor of '{branch}'"}
    changed = sorted(sw.diff_changed_paths(repo, ["diff", "--name-status", "-z", src_base_sha, src_head_sha]))
    eff = [sw.norm_glob(str(g)) for g in (meta.get("effective_write_scope") if isinstance(meta.get("effective_write_scope"), list) else []) if str(g).strip()]
    forb = [sw.norm_glob(str(g)) for g in (meta.get("forbidden") if isinstance(meta.get("forbidden"), list) else []) if str(g).strip()]
    if not eff:
        return None, {"source_task_id": src_tid, "error": f"WAVE_SOURCE_SCOPE_VIOLATION: '{src_tid}' has empty effective_write_scope"}
    _, out_sc, viols = sw.evaluate_scope_paths(changed, eff, list(dict.fromkeys([*forb, *policy_forb])))
    if out_sc:
        return None, {"source_task_id": src_tid, "out_of_scope_files": out_sc, "violations": viols, "error": f"WAVE_SOURCE_SCOPE_VIOLATION: source task '{src_tid}' modified out-of-scope file(s)"}
    if not _has_verified_v1_receipt(state_dir, src_head_sha, src_tid):
        return None, {"source_task_id": src_tid, "head_sha": src_head_sha, "error": f"WAVE_SOURCE_MISSING_V1_RECEIPT: '{src_tid}' tip {src_head_sha[:12]} lacks passing HMAC V1 receipt"}
    return {"task_id": src_tid, "branch": branch, "base_ref": str(meta.get("base_ref") or "").strip(), "base_sha": src_base_sha, "head_sha": src_head_sha, "effective_write_scope": eff, "forbidden": forb, "changed_files": changed}, None

def _resolve_wave_base(repo: Path, sources: Sequence[Dict[str, Any]], req_base: Optional[str], sw: Any) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if req_base:
        ref_lbl, sha = sw.resolve_base_ref(repo, req_base)
        if any(run_git(repo, ["merge-base", "--is-ancestor", sha, s["head_sha"]]).returncode != 0 for s in sources):
            return None, None, f"WAVE_BASE_NOT_COMMON_ANCESTOR: '--base {req_base}' ({sha[:12]}) is not a common ancestor of all source tasks"
        return ref_lbl, sha, None
    uniq = list(dict.fromkeys(s["base_sha"] for s in sources))
    if len(uniq) == 1:
        sha = uniq[0]
        return (sources[0]["base_ref"] if len({s["base_ref"] for s in sources}) == 1 and sources[0]["base_ref"] else sha), sha, None
    mb = run_git(repo, ["merge-base", "--octopus", *uniq])
    sha = (mb.stdout or "").strip().splitlines()[0].strip() if mb.returncode == 0 and (mb.stdout or "").strip() else ""
    if not sha or any(run_git(repo, ["merge-base", "--is-ancestor", sha, s["head_sha"]]).returncode != 0 for s in sources):
        return None, None, "WAVE_BASE_RESOLUTION_FAILED: unable to resolve octopus merge-base across source tasks"
    return sha, sha, None

def cmd_rebase(args: argparse.Namespace, sw: Any) -> int:
    repo, tid = resolve_repo_root(args.repo), validate_safe_id(args.task_id, "task_id")
    mf = resolve_state_dir(repo, args.state_dir) / "tasks" / f"{tid}.json"
    meta = read_json(mf, default=None) if (mf.is_file() and not mf.is_symlink()) else None
    if not isinstance(meta, dict):
        return sw.emit({"command": "rebase", "passed": False, "task_id": tid, "error": f"TASK_METADATA_NOT_FOUND: {mf}" if not mf.is_file() else "CORRUPT_TASK_METADATA"}, args.json, 1)
    wt_raw, branch = str(meta.get("worktree_path") or "").rstrip("\r\n"), str(meta.get("branch") or "").strip()
    wt_path = Path(os.path.realpath(wt_raw)) if wt_raw else Path("")
    if werr := sw._verify_registered_worktree(repo, wt_path, branch):
        return sw.emit({"command": "rebase", "passed": False, "task_id": tid, "worktree_path": str(wt_path), "error": werr}, args.json, 1)
    dl, clean, dfiles = sw.classify_dirty(wt_path)
    if not clean:
        return sw.emit({"command": "rebase", "passed": False, "task_id": tid, "worktree_path": str(wt_path), "dirty_state": dl, "dirty_files": dfiles, "error": "DIRTY_WORKTREE_REFUSED_REBASE"}, args.json, 1)
    onto_ref, onto_sha = sw.resolve_base_ref(repo, (args.onto or "").strip() or str(meta.get("base_ref") or "").strip() or None)
    old_base_sha = str(meta.get("base_sha") or "").strip()
    if old_base_sha and old_base_sha != onto_sha and run_git(repo, ["merge-base", "--is-ancestor", old_base_sha, onto_sha]).returncode != 0:
        return sw.emit({"command": "rebase", "passed": False, "task_id": tid, "onto_ref": onto_ref, "onto_sha": onto_sha, "error": f"REBASE_TARGET_NOT_DESCENDANT: '{onto_ref}' is not a descendant of {old_base_sha[:12]}"}, args.json, 1)
    rb = run_git(wt_path, ["rebase", onto_sha], timeout=60)
    if rb.returncode != 0:
        cfiles = sorted(norm_rel(p) for p in (run_git(wt_path, ["diff", "--name-only", "--diff-filter=U", "-z"]).stdout or "").split("\x00") if p)
        run_git(wt_path, ["rebase", "--abort"], timeout=30)
        return sw.emit({"command": "rebase", "passed": False, "task_id": tid, "worktree_path": str(wt_path), "onto_ref": onto_ref, "onto_sha": onto_sha, "aborted": True, "conflict_files": cfiles, "error": "REBASE_CONFLICT_ABORTED", "stderr": (rb.stderr or "").strip()}, args.json, 1)
    new_head, prev_raw = run_git(wt_path, ["rev-parse", "HEAD"], check=True).stdout.rstrip("\r\n"), meta.get("rebased_from_base_sha")
    prev_hist = list(prev_raw) if isinstance(prev_raw, list) else ([str(prev_raw)] if prev_raw else [])
    prev_hist.append(old_base_sha) if (old_base_sha and old_base_sha != onto_sha) else None
    meta.update({"base_ref": onto_ref, "base_sha": onto_sha, "rebased_from_base_sha": prev_hist, "updated_at_utc": utc_now_iso()})
    atomic_write_json(mf, redact_obj(meta))
    return sw.emit({"command": "rebase", "passed": True, "task_id": tid, "branch": branch, "worktree_path": str(wt_path), "previous_base_sha": old_base_sha, "base_ref": onto_ref, "base_sha": onto_sha, "head_sha": new_head, "rebased_from_base_sha": prev_hist, "effective_write_scope": meta.get("effective_write_scope"), "summary": f"Rebased {branch} onto {onto_ref} ({onto_sha[:12]})"}, args.json, 0)

def _execute_wave_merge(repo: Path, cfg: Dict[str, Any], sources: Sequence[Dict[str, Any]], plan: Dict[str, Any], sw: Any, as_json: bool) -> int:
    cfg["wt_root"].mkdir(parents=True, exist_ok=True)
    wave_wt = Path(os.path.realpath(str(cfg["wt_root"]))) / cfg["wave_id"]
    add_p = run_git(repo, ["worktree", "add", "-b", cfg["target_branch"], str(wave_wt), plan["wave_base_sha"]], timeout=60)
    if add_p.returncode != 0:
        _cleanup_wave(repo, wave_wt, cfg["target_branch"])
        return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], "target_branch": cfg["target_branch"], "error": f"INTEGRATE_WORKTREE_ADD_FAILED: {(add_p.stderr or '').strip()}"}, as_json, 1)
    try:
        for s in sources:
            mg = run_git(wave_wt, ["merge", "--no-ff", "--no-edit", "-m", f"Merge {s['branch']} ({s['head_sha'][:12]}) into {cfg['target_branch']}", s["head_sha"]], timeout=60)
            if mg.returncode != 0:
                cfiles = sorted(norm_rel(p) for p in (run_git(wave_wt, ["diff", "--name-only", "--diff-filter=U", "-z"]).stdout or "").split("\x00") if p)
                run_git(wave_wt, ["merge", "--abort"], timeout=30)
                _cleanup_wave(repo, wave_wt, cfg["target_branch"])
                return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], "stage_id": cfg["stage_id"], "target_branch": cfg["target_branch"], "failed_source_task": s["task_id"], "aborted": True, "conflict_files": cfiles, "error": "INTEGRATE_CONFLICT_ABORTED", "stderr": (mg.stderr or "").strip()}, as_json, 1)
        wave_head = run_git(wave_wt, ["rev-parse", "HEAD"], check=True).stdout.rstrip("\r\n")
        _, post_out, post_viols = sw.evaluate_scope_paths(sorted(sw.diff_changed_paths(wave_wt, ["diff", "--name-status", "-z", plan["wave_base_sha"], wave_head])), plan["union_scope"], plan["merged_forb"])
        if post_out:
            _cleanup_wave(repo, wave_wt, cfg["target_branch"])
            return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], "stage_id": cfg["stage_id"], "target_branch": cfg["target_branch"], "aborted": True, "out_of_scope_files": post_out, "violations": post_viols, "error": f"WAVE_POST_MERGE_SCOPE_VIOLATION: {len(post_out)} out-of-scope file(s) in wave diff"}, as_json, 1)
        meta = {"schema_version": "2.3", "task_id": cfg["wave_id"], "stage_id": cfg["stage_id"], "tier": cfg["tier"], "parallel": True, "mode": "integrated_wave", "integrated_source_tasks": cfg["source_tasks"], "source_head_shas": {s["task_id"]: s["head_sha"] for s in sources}, "repo_root": str(repo), "branch": cfg["target_branch"], "worktree_path": os.path.realpath(str(wave_wt)), "base_ref": plan["base_lbl"], "base_sha": plan["wave_base_sha"], "wave_base_sha": plan["wave_base_sha"], "head_sha": wave_head, "target_role": "builder", "role_scope": plan["role_scope"], "task_scope": plan["raw_union"], "effective_write_scope": plan["union_scope"], "forbidden": plan["merged_forb"], "clamped_paths": plan["clamped"], "updated_at_utc": utc_now_iso()}
        atomic_write_json(cfg["wave_meta"], redact_obj(meta))
    except Exception:
        _cleanup_wave(repo, wave_wt, cfg["target_branch"])
        raise
    return sw.emit({**meta, "command": "integrate", "passed": True, "dry_run": False, "target_branch": cfg["target_branch"], "source_tasks": cfg["source_tasks"], "union_write_scope": plan["union_scope"], "changed_files_by_task": plan["changed_by_task"], "state_file": str(cfg["wave_meta"]), "summary": f"Integrated {len(sources)} tasks into {cfg['target_branch']} ({wave_head[:12]})"}, as_json, 0)

def cmd_integrate(args: argparse.Namespace, sw: Any) -> int:
    repo = resolve_repo_root(args.repo)
    state_dir = resolve_state_dir(repo, args.state_dir)
    cfg, ierr = _validate_integrate_inputs(args, repo, state_dir, sw)
    if ierr or cfg is None:
        return sw.emit({"command": "integrate", "passed": False, **(ierr or {"error": "INVALID_INTEGRATE_ARGS"})}, args.json, 1)
    bcap = load_effective_capability("builder", repo_root=repo, state_dir=state_dir)
    policy_forb = list(dict.fromkeys([*sw.parse_csv_globs(DEFAULT_FORBIDDEN_SCOPE), *(sw.norm_glob(x) for x in bcap.extra_forbidden)]))
    sources: List[Dict[str, Any]] = []
    for src_tid in cfg["source_tasks"]:
        sdoc, serr = _load_and_verify_source(repo, state_dir, src_tid, policy_forb, sw)
        if serr or sdoc is None:
            return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], **(serr or {"error": "WAVE_SOURCE_INVALID"})}, args.json, 1)
        sources.append(sdoc)
    owners: Dict[str, List[str]] = {}
    for s in sources:
        for p in s["changed_files"]:
            owners.setdefault(p, []).append(s["task_id"])
    changed_by_task = {s["task_id"]: s["changed_files"] for s in sources}
    if overlaps := [{"path": p, "tasks": tids} for p, tids in sorted(owners.items()) if len(tids) >= 2]:
        return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], "overlaps": overlaps, "changed_files_by_task": changed_by_task, "error": f"WAVE_SOURCE_FILE_OVERLAP: {len(overlaps)} colliding file path(s) across source tasks"}, args.json, 1)
    base_lbl, wave_base_sha, berr = _resolve_wave_base(repo, sources, getattr(args, "base", None), sw)
    if berr or not wave_base_sha:
        return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], "error": berr or "WAVE_BASE_RESOLUTION_FAILED"}, args.json, 1)
    merged_forb = list(dict.fromkeys([*sorted(set.intersection(*(set(s["forbidden"]) for s in sources))), *policy_forb]))
    raw_union = list(dict.fromkeys(g for s in sources for g in s["effective_write_scope"]))
    union_scope, clamped = sw.compute_effective_scope(list(bcap.write_scope), raw_union, merged_forb)
    if not union_scope:
        return sw.emit({"command": "integrate", "passed": False, "task_id": cfg["wave_id"], "error": "WAVE_EFFECTIVE_SCOPE_EMPTY", "forbidden": merged_forb, "clamped_paths": clamped}, args.json, 1)
    if getattr(args, "dry_run", False):
        return sw.emit({"command": "integrate", "passed": True, "dry_run": True, "task_id": cfg["wave_id"], "stage_id": cfg["stage_id"], "tier": cfg["tier"], "target_branch": cfg["target_branch"], "branch": cfg["target_branch"], "base_ref": base_lbl, "wave_base_sha": wave_base_sha, "source_tasks": cfg["source_tasks"], "union_write_scope": union_scope, "effective_write_scope": union_scope, "forbidden": merged_forb, "clamped_paths": clamped, "changed_files_by_task": changed_by_task, "summary": f"Dry-run integrate {len(sources)} tasks -> {cfg['target_branch']}"}, args.json, 0)
    plan = {"base_lbl": base_lbl, "wave_base_sha": wave_base_sha, "role_scope": list(bcap.write_scope), "raw_union": raw_union, "union_scope": union_scope, "merged_forb": merged_forb, "clamped": clamped, "changed_by_task": changed_by_task}
    return _execute_wave_merge(repo, cfg, sources, plan, sw, args.json)
