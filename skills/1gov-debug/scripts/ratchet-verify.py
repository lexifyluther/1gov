#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PS = Path(__file__).resolve().parents
for _p in (
    *([_PS[3] / "engine"] if len(_PS) > 3 else []),
    *([_PS[2] / "_shared"] if len(_PS) > 2 else []),
    Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine",
):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break

from onegov.common import (
    effective_session_role, file_sha256, has_git_dir_part, is_agent_session, is_protected_governance_rel,
    path_is_within, redact_obj, redact_secrets, resolve_effective_task_scope,
    resolve_repo_root, run_git, validate_state_dir,
)
from onegov.guard_cmd import check_destructive_command, exec_guarded_command
from onegov.guard_runners import load_anchored_policy_pep420, resolve_runner_extra_roots
from onegov.platform_compat import safe_home_dir
from onegov.roles_lease import resolve_session_role_lease
from onegov.roles_session import FORBIDDEN_SUBAGENT_ROLES, extract_session_identity, normalize_role_id

DEFECT_ID_RE = re.compile(r"\ADEF-[A-Za-z0-9._-]+\Z")
PROOF_KINDS = ("regression_test", "automated_rule")


def _trim(text: str, limit: int = 400) -> str:
    red = redact_secrets((text or "").strip())[0]
    return red if len(red) <= limit else (red[:limit] + "...[truncated]")


def _engine_pythonpath_env(work_root: Path, *, strip_engine: Optional[Path] = None) -> Optional[Dict[str, str]]:
    if not (work_root / "engine" / "onegov").is_dir():
        return None
    eng_p = str(Path(os.path.realpath(str(work_root / "engine"))))
    strip_r = os.path.realpath(str(strip_engine)) if strip_engine is not None else None
    kept = [
        p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep)
        if p and (strip_r is None or os.path.realpath(p) != strip_r) and os.path.realpath(p) != eng_p
    ]
    return {"PYTHONPATH": os.pathsep.join([eng_p, *kept]), "ONEGOV_ROOT": str(Path(os.path.realpath(str(work_root))))}


def run_cmd_checked(cmd: str, cwd: Path, timeout_sec: int, *, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    t0 = time.monotonic()
    env = {**os.environ, **extra_env} if extra_env else None
    try:
        proc = exec_guarded_command(cmd, cwd, timeout=timeout_sec, env=env)
        return {
            "timed_out": False, "exit_code": proc.returncode,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "stdout_snippet": _trim(proc.stdout), "stderr_snippet": _trim(proc.stderr),
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        return {
            "timed_out": True, "exit_code": -1, "duration_ms": int((time.monotonic() - t0) * 1000),
            "stdout_snippet": _trim(out), "stderr_snippet": f"COMMAND_TIMEOUT: exceeded {timeout_sec}s",
        }
    except ValueError as exc:
        return {
            "timed_out": False, "exit_code": 1, "duration_ms": int((time.monotonic() - t0) * 1000),
            "stdout_snippet": "", "stderr_snippet": _trim(str(exc)),
        }


def _resolve_auth_repo(cwd: Path, label: str, repo_arg: Optional[str]) -> Tuple[Optional[Path], Optional[str]]:
    cr = Path(os.path.realpath(str(cwd)))
    if has_git_dir_part(cr):
        return None, f"INVALID_RATCHET_CWD_PROTECTED ({label}): {cwd}"
    inst = next((p.parent for p in Path(__file__).resolve().parents if p.name.lower() in (".claude", ".cursor", ".codex", ".gemini", ".agents", ".opencode")), None)
    home_r = Path(os.path.realpath(str(safe_home_dir())))
    home_cfg_r = Path(os.path.realpath(str(safe_home_dir() / ".config")))
    inst_rr: Optional[Path] = None
    if inst is not None:
        inst_real = Path(os.path.realpath(str(inst)))
        if inst_real not in (home_r, home_cfg_r) and (inst_real / ".git").exists():
            inst_rr = Path(os.path.realpath(str(resolve_repo_root(str(inst_real)))))
    if repo_arg:
        req_rr = Path(os.path.realpath(str(resolve_repo_root(repo_arg))))
        if inst_rr is not None and not (path_is_within(req_rr, inst_rr, strict_allow=True)[0] and path_is_within(inst_rr, req_rr, strict_allow=True)[0]):
            return None, f"INVALID_RATCHET_REPO_ESCAPE ({label}): --repo '{repo_arg}' escapes installed repo"
        wt = run_git(req_rr, ["rev-parse", "--is-inside-work-tree"])
        if wt.returncode != 0 or (wt.stdout or "").strip() != "true":
            return None, f"INVALID_RATCHET_CWD_OUTSIDE_REPO ({label}): --repo '{repo_arg}' is not a git work tree"
        rr = req_rr
    elif inst_rr is not None:
        rr = inst_rr
    else:
        wt = run_git(cwd, ["rev-parse", "--is-inside-work-tree"])
        if wt.returncode != 0 or (wt.stdout or "").strip() != "true":
            return None, f"INVALID_RATCHET_CWD_OUTSIDE_REPO ({label}): {cwd} is not inside a git work tree"
        rr = Path(os.path.realpath(str(resolve_repo_root(str(cwd)))))
        if is_agent_session():
            cw = run_git(Path.cwd(), ["rev-parse", "--show-toplevel"])
            if cw.returncode == 0 and (cw.stdout or "").rstrip("\r\n"):
                crr = Path(os.path.realpath(cw.stdout.rstrip("\r\n")))
                if not path_is_within(cr, crr, strict_allow=True)[0]:
                    return None, f"INVALID_RATCHET_CWD_OUTSIDE_REPO ({label}): {cwd} escapes caller repo"
    inside, rel = path_is_within(cr, rr, strict_allow=True)
    if not inside or rel is None:
        return None, f"INVALID_RATCHET_CWD_OUTSIDE_REPO ({label}): {cwd}"
    if rel and is_protected_governance_rel(rel):
        return None, f"INVALID_RATCHET_CWD_PROTECTED ({label}): {cwd}"
    return rr, None


def _resolve_ratchet_role(sd: Path) -> Optional[str]:
    conv_id, root_id, is_sub = extract_session_identity()
    if is_sub:
        env_role = normalize_role_id(os.environ.get("ONEGOV_ROLE"))
        lres = resolve_session_role_lease(sd, conv_id=conv_id, root_conv_id=root_id, is_subagent=True, l1_role=env_role or None)
        rid = normalize_role_id(str(lres.get("role_id") or "")) if lres.get("passed") else ""
        if lres.get("passed") and lres.get("leased") and rid and rid not in FORBIDDEN_SUBAGENT_ROLES:
            return rid
        return "scout"
    return effective_session_role()


def _guard_cmd(cmd: str, label: str, cwd: Path, state_dir: Optional[Path], repo_arg: Optional[str] = None) -> List[str]:
    sd = state_dir or (safe_home_dir() / ".local" / "state" / "1gov")
    erole = _resolve_ratchet_role(sd)
    guard_role = "builder" if erole == "orchestrator" else erole
    repo_root, rerr = _resolve_auth_repo(cwd, label, repo_arg)
    if rerr or repo_root is None:
        return [rerr or f"INVALID_RATCHET_CWD_OUTSIDE_REPO ({label}): {cwd}"]
    serr, tsc, tfb = resolve_effective_task_scope(sd, use_env=True)
    if serr:
        return [f"{serr} ({label})"]
    pol = load_anchored_policy_pep420(repo_root)
    r_roots, herr = resolve_runner_extra_roots(pol, repo_root)
    if herr:
        return [f"{herr} ({label})"]
    res = check_destructive_command(
        cmd, repo_root, sd, role=guard_role, task_scope=tsc or None, task_forbidden=tfb or None,
        init_cwd=cwd, policy=pol, runner_extra_roots=r_roots,
    )
    return [f"DESTRUCTIVE_CMD_BLOCKED ({label}): {v}" for v in res.get("violations", [])]


def validate_inputs(args: argparse.Namespace) -> Tuple[Path, Optional[Path], str, List[str]]:
    errors: List[str] = []
    cwd = Path(args.cwd).resolve() if args.cwd else Path.cwd().resolve()
    state_dir = Path(args.state_dir).expanduser().resolve() if args.state_dir else None
    resolved_art: Optional[Path] = None
    if state_dir is not None and (s_err := validate_state_dir(state_dir)):
        errors.append(s_err)
    if not DEFECT_ID_RE.match(args.defect_id):
        errors.append(f"INVALID_DEFECT_ID: '{args.defect_id}' must match {DEFECT_ID_RE.pattern}")
    if not cwd.exists() or not cwd.is_dir():
        errors.append(f"INVALID_CWD: directory does not exist: {cwd}")
    if not args.artifact or len(args.artifact) > 260:
        errors.append("INVALID_ARTIFACT_REF: path must be 1..260 chars")
    else:
        cand = (Path(args.artifact) if Path(args.artifact).is_absolute() else (cwd / args.artifact)).resolve()
        if not cand.exists() or not cand.is_file():
            errors.append(f"MISSING_OR_INVALID_ARTIFACT: {cand}")
        else:
            resolved_art = cand
    use_ref = bool((args.pre_fix_ref or "").strip() or (args.test_cmd or "").strip())
    use_pair = bool((args.before_cmd or "").strip() or (args.after_cmd or "").strip())
    mode = "pre_fix_ref" if use_ref else "before_after"
    if use_ref and use_pair:
        errors.append("CONFLICTING_MODES: use either (--pre-fix-ref + --test-cmd) or (--before-cmd + --after-cmd)")
    elif use_ref:
        ref_val, test_val = (args.pre_fix_ref or "").strip(), (args.test_cmd or "").strip()
        if not ref_val or not test_val:
            errors.append("INCOMPLETE_PRE_FIX_MODE: both --pre-fix-ref and --test-cmd are required together")
        elif ref_val.startswith("-"):
            errors.append(f"INVALID_PRE_FIX_REF: git ref cannot start with '-': {ref_val}")
        if test_val:
            errors.extend(_guard_cmd(test_val, "--test-cmd", cwd, state_dir, getattr(args, "repo", None)))
    else:
        b_val, a_val = (args.before_cmd or "").strip(), (args.after_cmd or "").strip()
        if not b_val or not a_val:
            errors.append("EMPTY_COMMAND: require (--before-cmd and --after-cmd) or (--pre-fix-ref and --test-cmd)")
        for lbl, cv in (("--before-cmd", b_val), ("--after-cmd", a_val)):
            if cv:
                errors.extend(_guard_cmd(cv, lbl, cwd, state_dir, getattr(args, "repo", None)))
    if args.timeout <= 0:
        errors.append("INVALID_TIMEOUT: --timeout must be positive")
    return cwd, resolved_art, mode, errors


def run_pre_fix_worktree(cwd: Path, pre_fix_ref: str, test_cmd: str, timeout_sec: int) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    top = run_git(cwd, ["rev-parse", "--show-toplevel"])
    if top.returncode != 0 or not top.stdout.rstrip("\r\n"):
        return None, None, f"NOT_A_GIT_REPO: --pre-fix-ref requires a git repository at {cwd}"
    repo_root = Path(os.path.realpath(top.stdout.rstrip("\r\n")))
    rev = run_git(repo_root, ["rev-parse", "--verify", f"{pre_fix_ref}^{{commit}}"])
    if rev.returncode != 0 or not rev.stdout.strip():
        return None, None, f"INVALID_PRE_FIX_REF: cannot resolve git commit '{pre_fix_ref}'"
    commit_sha = rev.stdout.strip()
    inside, rel_s = path_is_within(Path(os.path.realpath(str(cwd))), repo_root, strict_allow=True)
    if not inside or rel_s is None:
        return None, None, f"INVALID_RATCHET_CWD_OUTSIDE_REPO: {cwd} escapes {repo_root}"
    rel_cwd = Path(rel_s) if rel_s else Path(".")
    tmp_root = Path(tempfile.mkdtemp(prefix="1gov-ratchet-wt-"))
    wt_dir = tmp_root / "wt"
    try:
        add_p = run_git(repo_root, ["worktree", "add", "--detach", str(wt_dir), commit_sha], timeout=60)
        if add_p.returncode != 0:
            return None, commit_sha, f"WORKTREE_ADD_FAILED: {(add_p.stderr or '').strip()}"
        wt_cwd = wt_dir / rel_cwd if rel_cwd != Path(".") else wt_dir
        if not wt_cwd.is_dir():
            return None, commit_sha, f"PRE_FIX_CWD_MISSING: subdir '{rel_cwd}' does not exist at {pre_fix_ref}"
        wt_env = _engine_pythonpath_env(wt_dir, strip_engine=repo_root / "engine")
        return run_cmd_checked(test_cmd, wt_cwd, timeout_sec, extra_env=wt_env), commit_sha, None
    finally:
        run_git(repo_root, ["worktree", "remove", "--force", str(wt_dir)])
        shutil.rmtree(tmp_root, ignore_errors=True)
        run_git(repo_root, ["worktree", "prune"])


def verify_ratchet(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    cwd, resolved_art, mode, errors = validate_inputs(args)
    if errors or resolved_art is None:
        return 1, {"passed": False, "defect_id": args.defect_id, "errors": errors}
    art_sha, pre_sha = file_sha256(resolved_art), None
    if mode == "pre_fix_ref":
        eff_b = eff_a = args.test_cmd.strip()
        before, pre_sha, wt_err = run_pre_fix_worktree(cwd, args.pre_fix_ref.strip(), eff_b, args.timeout)
        if wt_err or before is None:
            return 1, {"passed": False, "defect_id": args.defect_id, "errors": [wt_err or "PRE_FIX_RUN_FAILED"]}
    else:
        eff_b, eff_a = args.before_cmd.strip(), args.after_cmd.strip()
        before = run_cmd_checked(eff_b, cwd, args.timeout)
    if before["timed_out"]:
        return 1, {"passed": False, "defect_id": args.defect_id, "before_cmd": eff_b, "errors": [f"BEFORE_CMD_TIMEOUT: {before['stderr_snippet']}"], "before": before}
    if before["exit_code"] == 0:
        return 1, {"passed": False, "defect_id": args.defect_id, "before_cmd": eff_b, "errors": ["RATCHET_FALSE_PASS: pre-fix command exited 0; regression proof must fail before fix"], "before": before}
    after_env: Optional[Dict[str, str]] = None
    if mode == "pre_fix_ref":
        top = run_git(cwd, ["rev-parse", "--show-toplevel"])
        if top.returncode == 0 and (top.stdout or "").rstrip("\r\n"):
            after_env = _engine_pythonpath_env(Path(os.path.realpath(top.stdout.rstrip("\r\n"))))
    after = run_cmd_checked(eff_a, cwd, args.timeout, extra_env=after_env)
    if after["timed_out"]:
        return 1, {"passed": False, "defect_id": args.defect_id, "before_cmd": eff_b, "after_cmd": eff_a, "errors": [f"AFTER_CMD_TIMEOUT: {after['stderr_snippet']}"], "before": before, "after": after}
    if after["exit_code"] != 0:
        return 1, {"passed": False, "defect_id": args.defect_id, "before_cmd": eff_b, "after_cmd": eff_a, "errors": [f"RATCHET_FIX_FAILED: post-fix command exited {after['exit_code']}"], "before": before, "after": after}
    rp = {"defect_id": args.defect_id, "proof_kind": args.proof_kind, "artifact_ref": args.artifact, "failed_before_exit_code": before["exit_code"], "passed_after_exit_code": 0}
    payload: Dict[str, Any] = {"passed": True, "mode": mode, "ratchet_proof": rp, "ratchet_proofs": [rp], "artifact_sha256": art_sha, "before_cmd": eff_b, "after_cmd": eff_a, "before_duration_ms": before["duration_ms"], "after_duration_ms": after["duration_ms"], "errors": []}
    if mode == "pre_fix_ref":
        payload.update({"pre_fix_ref": args.pre_fix_ref.strip(), "pre_fix_sha": pre_sha})
    return 0, redact_obj(payload)


def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV Ratchet fail-before / pass-after proof verifier", allow_abbrev=False)
    for fl, kw in (
        ("--defect-id", {"required": True}), ("--proof-kind", {"required": True, "choices": PROOF_KINDS}),
        ("--artifact", {"required": True}), ("--before-cmd", {"default": ""}), ("--after-cmd", {"default": ""}),
        ("--pre-fix-ref", {"default": ""}), ("--test-cmd", {"default": ""}), ("--state-dir", {"default": None}),
        ("--repo", {"default": None}), ("--cwd", {"default": None}), ("--timeout", {"type": int, "default": 120}),
        ("--json", {"action": "store_true", "dest": "as_json"}),
    ):
        ap.add_argument(fl, **kw)
    args = ap.parse_args()
    code, payload = verify_ratchet(args)
    payload = redact_obj(payload)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(redact_secrets(f"[1gov-debug:ratchet] {'PASS' if code == 0 else 'FAIL'} defect={args.defect_id}")[0])
    return code


if __name__ == "__main__":
    sys.exit(main())
