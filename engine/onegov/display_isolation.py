from __future__ import annotations

import os, re, shutil, subprocess, sys
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from onegov.common import atomic_write_json, file_sha256, read_json, redact_obj, state_lock, utc_now_iso, validate_safe_id
from onegov.platform_compat import is_windows, utf8_env, utf8_subprocess_kwargs
from onegov.receipt_auth import compute_repo_snapshot_sha, sign_record, verify_record_hmac
from onegov.targets import path_is_within

DISPLAY_ISOLATION_LADDER: Tuple[str, ...] = ("headless_native", "virtual_display", "offscreen_env", "macos_gui_best_effort_warning", "host_fallback_documented")
OFFSCREEN_ENV: Dict[str, str] = {"QT_QPA_PLATFORM": "offscreen", "SDL_VIDEODRIVER": "dummy", "MPLBACKEND": "Agg", "PLAYWRIGHT_HEADLESS": "1", "MOZ_HEADLESS": "1", "PUPPETEER_HEADLESS": "new"}
ALLOWED_EXEC_WRAPPERS: FrozenSet[Tuple[str, ...]] = frozenset({("xvfb-run", "-a")})
_HEADED_OPTOUT_RE = re.compile(r"(?:^|\s)--headed(?:=|\s|$)|\b(?:playwright_headless|moz_headless|puppeteer_headless|headless)=(?:0|false)\b|\b(?:pwdebug|headed)=1\b")
_BROWSER_BIN_RE = re.compile(r"(?:^|[^a-z0-9])(?:google[\s-]chrome|chromium(?:-browser)?|chrome|firefox)(?:$|[^a-z0-9])")
_HEADLESS_FLAG_RE = re.compile(r"(?:^|\s)--?headless(?:=(?:new|old|true|1))?(?:\s|$)")
_BROWSER_RUNNER_RE = re.compile(r"(?:^|[^a-z0-9])(?:playwright|puppeteer)(?:$|[^a-z0-9])")
_OFFSCREEN_ENV_RE = re.compile(r"\b(?:qt_qpa_platform=offscreen|sdl_videodriver=dummy|mplbackend=agg)\b")
_OFFSCREEN_TK_RE = re.compile(r"(?:^|[^a-z0-9])(?:pyqt[56]?|pyside[26]?|pygame|matplotlib)(?:$|[^a-z0-9])")
_NON_OFFSCREEN_TK_RE = re.compile(r"\b(?:qt_qpa_platform=(?!offscreen\b)|sdl_videodriver=(?!dummy\b)|mplbackend=(?!agg\b))[a-z0-9_.-]+")
_MACOS_GUI_WARNING = (
    "macOS WindowServer has no virtual framebuffer (Xvfb) for native GUI apps; desktop disruption is NOT prevented. "
    "Pass --headless=new (Chrome), PLAYWRIGHT_HEADLESS=1 (Playwright), or Qt/SDL/Matplotlib offscreen flags for headless_native isolation."
)

def classify_probe_target(cmd: Optional[str]) -> str:
    raw = str(cmd or "").strip()
    if not raw:
        return "native_gui_or_unknown"
    low = raw.lower()
    if not _HEADED_OPTOUT_RE.search(low) and ((_BROWSER_BIN_RE.search(low) and _HEADLESS_FLAG_RE.search(low)) or _BROWSER_RUNNER_RE.search(low)):
        return "headless_browser"
    if _OFFSCREEN_ENV_RE.search(low) or (_OFFSCREEN_TK_RE.search(low) and not _NON_OFFSCREEN_TK_RE.search(low)):
        return "offscreen_toolkit"
    return "native_gui_or_unknown"

def _iso_envelope(mode: str, plat: str, injected: Dict[str, str], prefix: List[str], prevented: bool, notes: str) -> Dict[str, Any]:
    return {"mode": mode, "platform": plat, "injected_env": injected, "wrapper_prefix": prefix, "desktop_disruption_prevented": prevented, "notes": notes}

def build_display_isolation(
    platform: Optional[str] = None, which: Optional[Callable[[str], Optional[str]]] = None,
    env: Optional[Mapping[str, str]] = None, *, allow_offscreen: bool = True, cmd: Optional[str] = None,
) -> Dict[str, Any]:
    plat, finder, src_env = (platform or sys.platform).strip().lower(), (which or shutil.which), (os.environ if env is None else env)
    if (src_env.get("ONEGOV_FORCE_HOST_DISPLAY") or "").strip().lower() in ("1", "true", "yes"):
        return _iso_envelope("host_fallback_documented", plat, {}, [], False, "host_fallback_documented: ONEGOV_FORCE_HOST_DISPLAY forced host display")
    target = classify_probe_target(cmd)
    if target == "headless_browser":
        return _iso_envelope("headless_native", plat, dict(OFFSCREEN_ENV), [], True, "headless_native: explicit headless browser probe detected")
    opt_env = dict(OFFSCREEN_ENV) if allow_offscreen else {}
    if plat.startswith("linux"):
        if xvfb_run := finder("xvfb-run"):
            return _iso_envelope("virtual_display", plat, dict(OFFSCREEN_ENV), ["xvfb-run", "-a"], True, f"virtual_display active via xvfb-run -a ({xvfb_run})")
        if xvfb_bin := finder("Xvfb"):
            return _iso_envelope("virtual_display", plat, dict(OFFSCREEN_ENV), [], False, f"bare Xvfb detected ({xvfb_bin}) without xvfb-run; LAW-16 forbids background Xvfb daemons so desktop disruption is NOT prevented")
        if target == "offscreen_toolkit" and allow_offscreen:
            return _iso_envelope("offscreen_env", plat, dict(OFFSCREEN_ENV), [], True, "offscreen_env variables injected for offscreen toolkit probe")
        return _iso_envelope("host_fallback_documented", plat, opt_env, [], False, "host_fallback_documented: no xvfb-run or offscreen toolkit isolation active")
    if plat == "darwin":
        if target == "offscreen_toolkit" and allow_offscreen:
            return _iso_envelope("headless_native", plat, dict(OFFSCREEN_ENV), [], True, "headless_native: offscreen toolkit isolation active on macOS")
        return _iso_envelope("macos_gui_best_effort_warning", plat, opt_env, [], False, _MACOS_GUI_WARNING)
    return _iso_envelope("host_fallback_documented", plat, opt_env, [], False, "host_fallback_documented: no virtual display isolation active on this platform")

def resolve_display_isolation(platform_name: Optional[str] = None, env: Optional[Mapping[str, str]] = None, *, which: Optional[Callable[[str], Optional[str]]] = None, allow_offscreen: bool = True, cmd: Optional[str] = None) -> Dict[str, Any]:
    return build_display_isolation(platform=platform_name, which=which, env=env, allow_offscreen=allow_offscreen, cmd=cmd)

def _extract_seg_argv(seg: Any, base_env: Dict[str, str]) -> Tuple[List[str], Dict[str, str]]:
    inline_env, idx = {}, 0
    while idx < len(seg.words) and seg.words[idx].raw_assign_key is not None:
        k, v = seg.words[idx].text.split("=", 1)
        inline_env[k], idx = v, idx + 1
    return [w.text for w in seg.words[idx:]], utf8_env({**base_env, **inline_env})


def _resolve_seg_exe(argv0: str, path_env: Optional[str]) -> Optional[str]:
    if Path(argv0).is_file():
        return argv0
    return shutil.which(argv0, path=path_env)


def _run_windows_segments(segs: Sequence[Any], cwd: Path, base_env: Dict[str, str], timeout: int) -> subprocess.CompletedProcess:
    cur_cwd, pipe_in, last_rc = Path(cwd), None, 0
    out_buf: List[str] = []
    err_buf: List[str] = []
    prev_op = ""
    for seg in segs:
        if prev_op == "&&" and last_rc != 0:
            prev_op = seg.op_after
            continue
        if prev_op == "||" and last_rc == 0:
            prev_op = seg.op_after
            continue
        argv, merged_env = _extract_seg_argv(seg, base_env)
        if not argv:
            prev_op = seg.op_after
            continue
        if Path(argv[0]).name.lower() == "cd":
            tgt = Path(argv[1]) if len(argv) > 1 else Path(cwd)
            cur_cwd = tgt if tgt.is_absolute() else (cur_cwd / tgt).resolve()
            last_rc, pipe_in, prev_op = 0, None, seg.op_after
            continue
        exe_p = _resolve_seg_exe(argv[0], merged_env.get("PATH"))
        if not exe_p:
            err_buf.append(f"executable not found: {argv[0]}\n")
            last_rc, pipe_in, prev_op = 127, None, seg.op_after
            continue
        proc = subprocess.run([exe_p, *argv[1:]], cwd=str(cur_cwd), env=merged_env, input=pipe_in, shell=False, capture_output=True, timeout=timeout, check=False, **utf8_subprocess_kwargs())
        last_rc = proc.returncode
        err_buf.append(proc.stderr or "")
        if seg.op_after == "|":
            pipe_in = proc.stdout or ""
        else:
            pipe_in = None
            out_buf.append(proc.stdout or "")
        prev_op = seg.op_after
    return subprocess.CompletedProcess([str(s.words[0].text) for s in segs if s.words], last_rc, "".join(out_buf), "".join(err_buf))


def run_guarded_argv(
    segs: Sequence[Any], cmd: str, cwd: Path, *, timeout: int = 180,
    env: Optional[Dict[str, str]] = None, wrapper_prefix: Sequence[str] = (),
) -> subprocess.CompletedProcess:
    if isinstance(wrapper_prefix, (str, bytes)):
        raise ValueError(f"FORBIDDEN_EXEC_WRAPPER_PREFIX: {wrapper_prefix!r}")
    wp = tuple(str(x) for x in (wrapper_prefix or ()))
    if wp and wp not in ALLOWED_EXEC_WRAPPERS:
        raise ValueError(f"FORBIDDEN_EXEC_WRAPPER_PREFIX: {wp!r}")
    base_env, wp_argv = utf8_env(os.environ if env is None else env), []
    if wp:
        wp_exe = shutil.which(wp[0], path=base_env.get("PATH"))
        if not wp_exe:
            raise ValueError(f"MISSING_EXEC_WRAPPER_BINARY: {wp[0]}")
        wp_argv = [wp_exe, *wp[1:], "--"]
    if len(segs) == 1 and not segs[0].redirs and not segs[0].has_in_redir and segs[0].words and all(not (w.has_exp or w.has_brace or w.has_glob or w.text.startswith("~")) for w in segs[0].words):
        argv, merged_env = _extract_seg_argv(segs[0], base_env)
        if argv and Path(argv[0]).name.lower() != "cd" and (exe_p := _resolve_seg_exe(argv[0], merged_env.get("PATH"))):
            return subprocess.run([*wp_argv, exe_p, *argv[1:]], cwd=str(cwd), env=merged_env, shell=False, capture_output=True, timeout=timeout, check=False, **utf8_subprocess_kwargs())
    if is_windows() and not wp_argv:
        return _run_windows_segments(segs, cwd, base_env, timeout)
    return subprocess.run([*wp_argv, "/bin/sh", "-c", cmd], cwd=str(cwd), env=base_env, shell=False, capture_output=True, timeout=timeout, check=False, **utf8_subprocess_kwargs())

def _load_signed_json(
    sd: Path, path: Path, *, parents: Sequence[Path], sym_err: str, hmac_err: str,
    id_key: str = "", id_val: str = "", strict_hmac: bool = True,
) -> Optional[Dict[str, Any]]:
    if any(p.is_symlink() for p in (*parents, path)):
        raise ValueError(f"{sym_err}: '{path}' cannot be a symlink")
    if not path.is_file():
        return None
    doc = read_json(path, default=None)
    if not isinstance(doc, dict):
        raise ValueError(f"{hmac_err}: corrupt JSON in '{path}'")
    if strict_hmac or "hmac_signed" in doc or "receipt_hmac" in doc:
        ok, herr = verify_record_hmac(doc, sd, sig_field="receipt_hmac")
        if not ok or (id_key and str(doc.get(id_key) or "").strip() != id_val):
            raise ValueError(f"{hmac_err}: {herr or f'{id_key.upper()}_MISMATCH'}")
    return doc

def _sign_write_json(sd: Path, path: Path, doc: Dict[str, Any]) -> Dict[str, Any]:
    clean = redact_obj({k: v for k, v in doc.items() if k not in ("hmac_signed", "receipt_hmac")})
    clean["hmac_signed"], clean["receipt_hmac"] = True, sign_record(clean, sd)
    atomic_write_json(path, clean, secret_policy="redact")
    return clean

def _resolve_repro_path(repro_ref: str, repo: Optional[Path] = None) -> Optional[Path]:
    ref = str(repro_ref or "").strip()
    if not ref:
        return None
    rp = Path(ref)
    if rp.is_absolute():
        return rp if (not rp.is_symlink() and rp.is_file()) else None
    anchor = Path(repo).resolve() if repo is not None else Path.cwd().resolve()
    cand = anchor / rp
    if cand.is_symlink() or not cand.is_file():
        return None
    return cand if path_is_within(Path(os.path.realpath(str(cand))), Path(os.path.realpath(str(anchor))), strict_allow=True)[0] else None

def load_debug_progress(state_dir: Path, task_id: str) -> Optional[Dict[str, Any]]:
    sd, tid = Path(state_dir), validate_safe_id(task_id.strip(), "task_id")
    path = sd / "debug" / f"{tid}-progress.json"
    return _load_signed_json(sd, path, parents=(path.parent,), sym_err="DEBUG_PROGRESS_SYMLINK_FORBIDDEN", hmac_err="DEBUG_PROGRESS_HMAC_INVALID", id_key="task_id", id_val=tid, strict_hmac=True)

def _write_debug_progress_locked(
    sd: Path, tid: str, path: Path, prev: Dict[str, Any], *, phase: str,
    repo_snapshot_sha: Optional[str] = None, repro_spec_ref: Optional[str] = None,
    repro_spec_sha256: Optional[str] = None, active_round: Optional[int] = None,
    resumed_from_handoff_id: Optional[str] = None, repo: Optional[Path] = None, extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now, prev_repro = utc_now_iso(), str(prev.get("repro_spec_ref") or "").strip()
    base_sha = str(prev.get("repo_snapshot_sha") or "").strip() or str(repo_snapshot_sha or "").strip()
    repro = str(repro_spec_ref or "").strip() or prev_repro
    if repro_spec_sha256 is not None and str(repro_spec_sha256).strip():
        repro_sha = str(repro_spec_sha256).strip().lower()
    elif (rf := _resolve_repro_path(repro, repo)) is not None:
        repro_sha = file_sha256(rf)
    else:
        repro_sha = str(prev.get("repro_spec_sha256") or "").strip().lower() if (repro and repro == prev_repro) else ""
    doc: Dict[str, Any] = {
        "schema_version": "2.4", "task_id": tid, "phase": str(phase or "").strip(),
        "repo_snapshot_sha": base_sha, "repro_spec_ref": repro, "repro_spec_sha256": repro_sha,
        "active_round": max(1, int(active_round)) if active_round is not None else max(1, int(prev.get("active_round") or 1)),
        "resumed_from_handoff_id": str(resumed_from_handoff_id or "").strip() or str(prev.get("resumed_from_handoff_id") or "").strip(),
        "started_at_utc": str(prev.get("started_at_utc") or now), "updated_at_utc": now,
        "resume_count": int(prev.get("resume_count", 0)) + (1 if prev else 0),
        **({"extra": dict(extra)} if isinstance(extra, dict) else {}),
    }
    return _sign_write_json(sd, path, doc)

def save_debug_progress(
    state_dir: Path, task_id: str, *, phase: str, repo_snapshot_sha: Optional[str] = None,
    repro_spec_ref: Optional[str] = None, repro_spec_sha256: Optional[str] = None,
    active_round: Optional[int] = None, resumed_from_handoff_id: Optional[str] = None,
    repo: Optional[Path] = None, extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    sd, tid = Path(state_dir), validate_safe_id(task_id.strip(), "task_id")
    with state_lock(sd, f"debug-prog-{tid}"):
        return _write_debug_progress_locked(sd, tid, sd / "debug" / f"{tid}-progress.json", load_debug_progress(sd, tid) or {}, phase=phase, repo_snapshot_sha=repo_snapshot_sha, repro_spec_ref=repro_spec_ref, repro_spec_sha256=repro_spec_sha256, active_round=active_round, resumed_from_handoff_id=resumed_from_handoff_id, repo=repo, extra=extra)

record_debug_progress = save_debug_progress

def _next_debug_step(phase: str, repro_valid: bool, fraud_locked: bool) -> str:
    if fraud_locked:
        return "owner_unlock_required"
    if phase in ("sealed", "ratchet_verified", "owner_reset"):
        return {"sealed": "verify_or_merge", "ratchet_verified": "seal_debug_packet", "owner_reset": "resume_from_owner_reset"}[phase]
    if phase == "diagnosed":
        return "implement_fix_and_run_ratchet_verify" if repro_valid else "refresh_repro_spec_then_fix"
    return "complete_root_cause_diagnosis" if repro_valid else "capture_repro_spec_and_diagnose"

def resume_debug_progress(
    state_dir: Path, task_id: str, *, repo: Optional[Path] = None, handoff_id: Optional[str] = None,
) -> Dict[str, Any]:
    sd, tid = Path(state_dir), validate_safe_id(task_id.strip(), "task_id")
    prog_path, bf = sd / "debug" / f"{tid}-progress.json", sd / "breakers" / f"{tid}.json"
    with state_lock(sd, f"debug-prog-{tid}"):
        prog = load_debug_progress(sd, tid)
        if bf.parent.is_symlink() or bf.is_symlink():
            raise ValueError(f"BREAKER_STATE_SYMLINK_FORBIDDEN: '{bf}' cannot be a symlink")
        raw_b = read_json(bf, default=None) if bf.is_file() else None
        breaker = raw_b if isinstance(raw_b, dict) else {}
        processed_ids = [str(x).strip() for x in (breaker.get("processed_handoff_ids") or []) if str(x).strip()]
        tech_retries, fraud_locked, req_hid = int(breaker.get("tech_retries", 0) or 0), bool(breaker.get("fraud_locked", False)), str(handoff_id or "").strip()
        if req_hid and req_hid not in processed_ids:
            raise ValueError(f"DEBUG_RESUME_UNCOUNTED_HANDOFF_FORBIDDEN: '{req_hid}' is not recorded in breakers/{tid}.json")
        resumed = bool(prog is not None or breaker)
        if req_hid:
            prog = _write_debug_progress_locked(sd, tid, prog_path, prog or {}, phase=str((prog or {}).get("phase") or "snapshot"), active_round=max(1, int((prog or {}).get("active_round") or max(1, tech_retries))), resumed_from_handoff_id=req_hid, repo=repo)
        cur = prog or {}
        phase = str(cur.get("phase") or ("triaged" if resumed else "")).strip()
        repro_ref, exp_sha = str(cur.get("repro_spec_ref") or "").strip(), str(cur.get("repro_spec_sha256") or "").strip().lower()
        repro_file = _resolve_repro_path(repro_ref, repo)
        repro_valid = bool(repro_file is not None and (not exp_sha or file_sha256(repro_file) == exp_sha))
        saved_snap = str(cur.get("repo_snapshot_sha") or "").strip()
        live_snap = compute_repo_snapshot_sha(Path(repo)) if (resumed and repo is not None) else None
        eff_hid = str(cur.get("resumed_from_handoff_id") or (processed_ids[-1] if processed_ids else "")).strip()
        return {
            "resumed": resumed, "task_id": tid, "phase": phase, "active_round": max(1, int(cur.get("active_round") or max(1, tech_retries))),
            "repro_spec_ref": repro_ref, "repro_spec_sha256": exp_sha, "repro_valid": repro_valid,
            "resumed_from_handoff_id": eff_hid, "repo_snapshot_sha": saved_snap, "live_repo_snapshot_sha": live_snap,
            "repo_unchanged": ((live_snap == saved_snap) if (live_snap is not None and saved_snap) else None),
            "tech_retries": tech_retries, "fraud_locked": fraud_locked, "resume_count": int(cur.get("resume_count", 0)),
            "next_step": (_next_debug_step(phase, repro_valid, fraud_locked) if resumed else "start_debug_triage"),
        }

def load_capture_manifest(state_dir: Path, stage_id: str, round_num: Optional[int] = None) -> Optional[Dict[str, Any]]:
    sd, sid = Path(state_dir), validate_safe_id(stage_id.strip(), "stage_id")
    stg_root, stg_dir = sd / "staging_evidence", sd / "staging_evidence" / sid
    if round_num is not None and int(round_num) >= 1:
        rdir = stg_dir / f"round-{int(round_num):03d}"
        if (rdir / "capture-manifest.json").is_file() or (rdir / "capture-manifest.json").is_symlink():
            return _load_signed_json(sd, rdir / "capture-manifest.json", parents=(stg_root, stg_dir, rdir), sym_err="CAPTURE_MANIFEST_SYMLINK_FORBIDDEN", hmac_err="CAPTURE_MANIFEST_HMAC_INVALID", id_key="stage_id", id_val=sid, strict_hmac=True)
    return _load_signed_json(sd, stg_dir / "capture-manifest.json", parents=(stg_root, stg_dir), sym_err="CAPTURE_MANIFEST_SYMLINK_FORBIDDEN", hmac_err="CAPTURE_MANIFEST_HMAC_INVALID", id_key="stage_id", id_val=sid, strict_hmac=True)

def record_capture_manifest_entry(
    state_dir: Path, stage_id: str, round_num: int, *, acc_id: str,
    evidence_file: Path | str, sha256: str, size_bytes: int,
    artifact_role: str = "cli_output", viewport: Optional[str] = None, ui_state: str = "default",
    channel: str = "shell_capture", provenance_tier: str = "EP-1", host_facts_verified: bool = False,
    source_mtime_ns: Optional[int] = None, exit_code: Optional[int] = None, round_scoped: bool = False,
) -> Path:
    sd, sid, rnum = Path(state_dir), validate_safe_id(stage_id.strip(), "stage_id"), max(1, int(round_num))
    base_stg = sd / "staging_evidence" / sid
    stg_dir = (base_stg / f"round-{rnum:03d}") if round_scoped else base_stg
    ev_p, mpath = Path(evidence_file), stg_dir / "capture-manifest.json"
    if ev_p.is_symlink():
        raise ValueError(f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: symlink '{evidence_file}'")
    if ev_p.is_absolute():
        ev_real, stg_real = Path(os.path.realpath(str(ev_p))), Path(os.path.realpath(str(stg_dir)))
        if not path_is_within(ev_real, stg_real, strict_allow=True)[0]:
            raise ValueError(f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: '{evidence_file}' escapes '{stg_dir}'")
        rel_path = ev_real.relative_to(stg_real).as_posix()
    elif not (rel_path := ev_p.as_posix().lstrip("./")) or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise ValueError(f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: invalid relative evidence path '{evidence_file}'")
    now = utc_now_iso()
    with state_lock(sd, f"verify-prog-{sid}"):
        prev = load_capture_manifest(sd, sid, round_num=(rnum if round_scoped else None)) or {}
        artifacts = dict(prev.get("artifacts") or {}) if isinstance(prev.get("artifacts"), dict) else {}
        entry: Dict[str, Any] = {
            "acc_id": str(acc_id).strip(), "sha256": str(sha256).strip().lower(), "size_bytes": max(0, int(size_bytes)),
            "artifact_role": str(artifact_role or "cli_output").strip(), "ui_state": str(ui_state or "default").strip(),
            "channel": str(channel or "shell_capture").strip(), "provenance_tier": str(provenance_tier or "EP-1").strip(),
            "host_facts_verified": bool(host_facts_verified and provenance_tier == "EP-1"), "recorded_at_utc": now,
            **({"viewport": str(viewport).strip()} if viewport else {}),
            **({"source_mtime_ns": int(source_mtime_ns)} if source_mtime_ns is not None else {}),
            **({"exit_code": int(exit_code)} if exit_code is not None else {}),
        }
        artifacts[rel_path] = entry
        _sign_write_json(sd, mpath, {"schema_version": "2.4", "stage_id": sid, "round": rnum, "artifacts": artifacts, "updated_at_utc": now})
    return mpath
def record_verify_progress(
    state_dir: Path, stage_id: str, round_num: int, *, status: str, acc_id: Optional[str] = None,
    evidence_file: Optional[str] = None, sha256: Optional[str] = None, display_isolation: Optional[Dict[str, Any]] = None,
    commit_sha: Optional[str] = None, acc_sha: Optional[str] = None, capture_manifest_required: Optional[bool] = None,
    artifact_role: str = "cli_output", viewport: Optional[str] = None, ui_state: str = "default", provenance_tier: str = "EP-1",
) -> Dict[str, Any]:
    sd, sid, rnum, now = Path(state_dir), validate_safe_id(stage_id.strip(), "stage_id"), max(1, int(round_num)), utc_now_iso()
    path = sd / "verify" / sid / "rounds" / f"round-{rnum:03d}" / "progress.json"
    with state_lock(sd, f"verify-prog-{sid}"):
        prev = _load_signed_json(sd, path, parents=(path.parent,), sym_err="VERIFY_PROGRESS_SYMLINK_FORBIDDEN", hmac_err="VERIFY_PROGRESS_HMAC_INVALID", strict_hmac=True)
        doc: Dict[str, Any] = dict(prev) if isinstance(prev, dict) else {"schema_version": "2.4", "stage_id": sid, "round": rnum, "evidence": {}, "created_at_utc": now}
        doc.update({"schema_version": "2.4", "status": str(status or "").strip(), "updated_at_utc": now, "capture_manifest_required": bool(doc.get("capture_manifest_required") or capture_manifest_required)})
        doc.update({k: str(v).strip() for k, v in (("commit_sha", commit_sha), ("acc_sha", acc_sha)) if v})
        if isinstance(display_isolation, dict):
            doc["display_isolation"] = dict(display_isolation)
        ev = dict(doc.get("evidence") or {}) if isinstance(doc.get("evidence"), dict) else {}
        if acc_id and evidence_file and sha256:
            k_aid, item = str(acc_id).strip(), {"file": str(evidence_file).strip(), "sha256": str(sha256).strip().lower(), "artifact_role": artifact_role, "ui_state": ui_state, "provenance_tier": provenance_tier, "recorded_at_utc": now, **({"viewport": viewport} if viewport else {})}
            cur = ev.get(k_aid)
            lst = [x for x in (list(cur) if isinstance(cur, list) else ([cur] if isinstance(cur, dict) else [])) if not (isinstance(x, dict) and x.get("file") == item["file"])]
            ev[k_aid] = [*lst, item]
        doc["evidence"] = ev
        return _sign_write_json(sd, path, doc)
def resume_unsealed_verify_round(state_dir: Path, stage_id: str, commit_sha: str, acc_sha: str) -> Optional[Dict[str, Any]]:
    sd, sid = Path(state_dir), validate_safe_id(stage_id.strip(), "stage_id")
    rbase = sd / "verify" / sid / "rounds"
    round_dirs = sorted(p for p in rbase.glob("round-*") if p.is_dir()) if rbase.is_dir() else []
    if not round_dirs or (sd / "evidence" / sid / "rounds" / round_dirs[-1].name / "phase1-seal.json").is_file():
        return None
    latest = round_dirs[-1]
    prog = _load_signed_json(sd, latest / "progress.json", parents=(latest,), sym_err="VERIFY_PROGRESS_SYMLINK_FORBIDDEN", hmac_err="VERIFY_PROGRESS_HMAC_INVALID", strict_hmac=True)
    if not isinstance(prog, dict) or (prog.get("commit_sha") and str(prog["commit_sha"]).strip() != str(commit_sha).strip()) or (prog.get("acc_sha") and str(prog["acc_sha"]).strip() != str(acc_sha).strip()):
        return None
    valid_ev, recapture = {}, []
    for aid, info in sorted((prog.get("evidence") if isinstance(prog.get("evidence"), dict) else {}).items()):
        items = info if isinstance(info, list) else ([info] if isinstance(info, dict) else [])
        ok_items = [it for it in items if isinstance(it, dict) and (fp := Path(str(it.get("file") or ""))).is_file() and not fp.is_symlink() and (exp := str(it.get("sha256") or "").strip().lower()) and file_sha256(fp) == exp]
        (valid_ev.__setitem__(str(aid), info) if (items and len(ok_items) == len(items)) else recapture.append(str(aid)))
    return {"resumed": True, "stage_id": sid, "round": int(prog.get("round", 1)), "round_dir": latest.name, "valid_evidence": valid_ev, "re_capture_required_acc_ids": recapture, "display_isolation": prog.get("display_isolation"), "capture_manifest_required": bool(prog.get("capture_manifest_required", False))}
__all__ = ["ALLOWED_EXEC_WRAPPERS", "DISPLAY_ISOLATION_LADDER", "OFFSCREEN_ENV", "build_display_isolation", "classify_probe_target", "load_capture_manifest", "load_debug_progress", "record_capture_manifest_entry", "record_debug_progress", "record_verify_progress", "resolve_display_isolation", "resume_debug_progress", "resume_unsealed_verify_round", "run_guarded_argv", "save_debug_progress"]
