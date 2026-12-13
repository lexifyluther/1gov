from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from onegov.budget import record_budget_usage
from onegov.budget_clock import load_budget_ledger, uncommitted_other, write_budget_ledger
from onegov.common import (
    format_utc, is_int, is_num, parse_utc, read_json, resolve_worktree_anchor, run_git,
    state_lock, utc_now, validate_safe_id,
)

GOVERNED_TELEMETRY_CMDS = frozenset({
    "gate", "worktree", "capsule", "handoff", "breaker", "ratchet", "review",
    "verify", "merge", "converge", "codemap", "spike", "lint",
})
EXCLUDED_TELEMETRY_CMDS = frozenset({
    "install", "uninstall", "bind", "init", "preflight", "status", "profile",
    "skill-smoke", "budget", "roles", "inbox", "waiver", "ecosystem", "guard-cmd",
})
DEFAULT_USD_PER_1K_TOKENS = 0.006


def _safe_tid(raw: Any) -> Optional[str]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return validate_safe_id(raw.strip(), "task_id")
    except ValueError:
        return None


def _has_real_policy(repo: Optional[Path]) -> bool:
    if repo is None:
        return False
    rp = Path(repo)
    if not rp.exists():
        return False
    cands = [rp]
    try:
        anchor, _ = resolve_worktree_anchor(rp)
    except OSError:
        anchor = rp
    if anchor != rp:
        cands.append(anchor)
    for root in cands:
        gdir, pfile = root / ".1gov", root / ".1gov" / "policy.yaml"
        if gdir.is_dir() and not gdir.is_symlink() and pfile.is_file() and not pfile.is_symlink():
            return True
    return False


def _is_governed_invocation(source: str, cmd: str, action: str) -> bool:
    src, c, a = source.strip().lower(), cmd.strip().lower(), action.strip().lower()
    if src in ("guard_tool", "guard-tool"):
        return True
    if c in EXCLUDED_TELEMETRY_CMDS:
        return False
    if c == "workflow":
        return a == "next"
    if c in GOVERNED_TELEMETRY_CMDS:
        return True
    return src in ("capsule", "capsule_build") and not c


def resolve_telemetry_task_id(
    state_dir: Path, *, explicit_task_id: Optional[str] = None, payload: Optional[Dict[str, Any]] = None,
    stage_id: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    if tid := _safe_tid(explicit_task_id):
        return tid
    if isinstance(payload, dict):
        for cand in (
            payload.get("task_id"),
            (payload.get("handoff") or {}).get("task_id") if isinstance(payload.get("handoff"), dict) else None,
            (payload.get("body") or {}).get("task_id") if isinstance(payload.get("body"), dict) else None,
        ):
            if tid := _safe_tid(cand):
                return tid
    env_src = os.environ if env is None else env
    if tid := _safe_tid(env_src.get("ONEGOV_TASK_ID")):
        return tid
    bp = Path(state_dir) / "telemetry" / "budgets.json"
    if bp.is_file() and not bp.is_symlink():
        doc = read_json(bp, default=None)
        res = doc.get("reservations") if isinstance(doc, dict) and isinstance(doc.get("reservations"), dict) else {}
        active_keys = [
            k for k, v in res.items()
            if isinstance(v, dict) and is_num(v.get("reserved_usd", 0.0)) and float(v.get("reserved_usd", 0.0)) > 0.0
        ]
        if len(active_keys) == 1:
            if tid := _safe_tid(active_keys[0]):
                return tid
    for sc in (stage_id, (payload.get("stage_id") if isinstance(payload, dict) else None), env_src.get("ONEGOV_STAGE_ID")):
        if tid := _safe_tid(sc):
            return tid
    return None


def estimate_step_usage(
    source: str, *, payload: Optional[Dict[str, Any]] = None, raw_text: str = "",
    policy: Optional[Dict[str, Any]] = None, payload_bytes: int = 0, tool_steps_delta: int = 1,
) -> Tuple[int, int, float]:
    pol = policy if isinstance(policy, dict) else {}
    bpol = pol.get("budgets") if isinstance(pol.get("budgets"), dict) else {}
    spol = pol.get("size_caps") if isinstance(pol.get("size_caps"), dict) else {}
    raw_rate = bpol.get("estimated_usd_per_1k_tokens", DEFAULT_USD_PER_1K_TOKENS)
    rate = float(raw_rate) if (is_num(raw_rate) and float(raw_rate) > 0.0) else DEFAULT_USD_PER_1K_TOKENS
    cap_max = max(300, int(spol.get("context_capsule_max_tokens", 16000)))
    src = str(source or "").strip().lower()
    if is_int(payload_bytes) and int(payload_bytes) > 0:
        nbytes = int(payload_bytes)
    elif raw_text:
        nbytes = len(str(raw_text).encode("utf-8", errors="replace"))
    elif isinstance(payload, dict):
        nbytes = len(json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8"))
    else:
        nbytes = 0
    cap_tok = None
    if isinstance(payload, dict):
        if is_int(payload.get("estimated_tokens")) and int(payload["estimated_tokens"]) > 0:
            cap_tok = int(payload["estimated_tokens"])
        elif isinstance(payload.get("capsule"), dict) and is_int(payload["capsule"].get("estimated_tokens")) and int(payload["capsule"]["estimated_tokens"]) > 0:
            cap_tok = int(payload["capsule"]["estimated_tokens"])
    if src in ("capsule", "capsule_build") or (cap_tok is not None and isinstance(payload, dict) and payload.get("command") == "capsule"):
        tok_d = max(1, min(cap_max, cap_tok)) if cap_tok is not None else max(300, min(cap_max, 300 + (nbytes // 4)))
    elif src in ("guard_tool", "guard-tool"):
        tok_d = max(250, min(8000, 250 + (nbytes // 4)))
    else:
        tok_d = max(300, min(12000, 300 + (nbytes // 4)))
    steps_d = max(1, int(tool_steps_delta)) if is_int(tool_steps_delta) else 1
    cost_d = max(1e-6, round((tok_d / 1000.0) * rate, 6))
    return steps_d, tok_d, cost_d


def record_auto_step_telemetry(
    repo: Path, state_dir: Path, policy: Optional[Dict[str, Any]], *, source: str,
    cmd: str = "", command: str = "", action: str = "", explicit_task_id: Optional[str] = None,
    task_id: Optional[str] = None, stage_id: Optional[str] = None, payload: Optional[Dict[str, Any]] = None,
    raw_text: str = "", payload_bytes: int = 0, tool_steps_delta: int = 1, env: Optional[Mapping[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    eff_cmd = (cmd or command or "").strip().lower()
    eff_act = (action or "").strip().lower()
    if not eff_act and " " in eff_cmd:
        parts = eff_cmd.split(None, 1)
        eff_cmd, eff_act = parts[0], parts[1].strip()
    if not _is_governed_invocation(source, eff_cmd, eff_act):
        return None
    sd = Path(state_dir)
    if not sd.is_dir() or sd.is_symlink():
        return None
    if not _has_real_policy(repo) and not (sd / "telemetry" / "budgets.json").is_file():
        return None
    eff_tid = explicit_task_id if (explicit_task_id is not None and str(explicit_task_id).strip()) else task_id
    resolved = resolve_telemetry_task_id(sd, explicit_task_id=eff_tid, payload=payload, stage_id=stage_id, env=env)
    if not resolved:
        return None
    eff_src = "capsule_build" if (eff_cmd == "capsule" and eff_act in ("", "build")) else source
    stp_d, tok_d, cost_d = estimate_step_usage(
        eff_src, payload=payload, raw_text=raw_text, policy=policy,
        payload_bytes=payload_bytes, tool_steps_delta=tool_steps_delta,
    )
    rec = record_budget_usage(
        sd, resolved, tokens_delta=tok_d, cost_usd_delta=cost_d, tool_steps_delta=stp_d,
        repo_root=Path(repo) if repo is not None else None, auto_step=True,
    )
    return {
        "recorded": True, "task_id": resolved, "source": eff_src, "tool_steps_delta": stp_d,
        "tokens_delta": tok_d, "cost_usd_delta": cost_d, "session_cost_usd": rec["session_cost_usd"], "task": rec["task"],
    }


def _collect_runtime_signals(repo: Path, state_dir: Path, now_dt: dt.datetime) -> Tuple[bool, Set[str], Dict[str, dt.datetime], Set[str], Dict[str, Dict[str, Any]]]:
    wt_proc = run_git(Path(repo), ["worktree", "list", "--porcelain"])
    wt_ok = wt_proc.returncode == 0
    wt_paths = {os.path.realpath(ln[9:].rstrip("\r\n")) for ln in (wt_proc.stdout or "").splitlines() if ln.startswith("worktree ")} if wt_ok else set()
    merged: Dict[str, dt.datetime] = {}
    mc_doc = read_json(Path(state_dir) / "telemetry" / "merge_clearances.json", default={})
    for c in (mc_doc.get("clearances") or []) if isinstance(mc_doc, dict) else ():
        if isinstance(c, dict) and isinstance(c.get("task_id"), str) and c["task_id"].strip():
            try:
                mdt = parse_utc(c.get("issued_at_utc"))
                tid_c = c["task_id"].strip()
                if tid_c not in merged or mdt > merged[tid_c]:
                    merged[tid_c] = mdt
            except ValueError:
                continue
    spikes: Set[str] = set()
    sdir = Path(state_dir) / "scratch"
    if sdir.is_dir() and not sdir.is_symlink():
        for mp in sorted(sdir.glob("*/spike-meta.json")):
            if mp.is_symlink() or not mp.is_file():
                continue
            meta = read_json(mp, default=None)
            if not isinstance(meta, dict):
                continue
            try:
                if now_dt < parse_utc(meta.get("expires_at_utc")):
                    spikes.add(str(meta.get("task_id") or mp.parent.name).strip())
            except ValueError:
                continue
    tmetas: Dict[str, Dict[str, Any]] = {}
    tdir = Path(state_dir) / "tasks"
    if tdir.is_dir() and not tdir.is_symlink():
        for fp in sorted(tdir.glob("*.json")):
            if fp.is_symlink() or not fp.is_file():
                continue
            td = read_json(fp, default=None)
            if isinstance(td, dict):
                tmetas[str(td.get("task_id") or fp.stem).strip()] = td
    return wt_ok, wt_paths, merged, spikes, tmetas


def _worktree_live_and_dirty(meta: Dict[str, Any], wt_ok: bool, wt_paths: Set[str]) -> Tuple[bool, bool]:
    wt_raw = str(meta.get("worktree_path") or "").rstrip("\r\n")
    if not wt_raw:
        return False, False
    wt_real = os.path.realpath(wt_raw)
    wt_p = Path(wt_real)
    if not wt_p.is_dir() or (wt_ok and wt_real not in wt_paths):
        return False, False
    st = run_git(wt_p, ["status", "--porcelain"])
    return True, (st.returncode == 0 and bool((st.stdout or "").strip()))


def _keep_reservation(
    tid: str, r: Any, *, exclude_tid: Optional[str], now_dt: dt.datetime, stale_hours: float,
    wt_ok: bool, wt_paths: Set[str], merged: Dict[str, dt.datetime], spikes: Set[str], tmetas: Dict[str, Dict[str, Any]],
) -> bool:
    if exclude_tid and tid == exclude_tid:
        return True
    if not isinstance(r, dict) or not is_num(r.get("reserved_usd", 0.0)) or float(r.get("reserved_usd", 0.0)) <= 0.0:
        return False
    res_dt: Optional[dt.datetime] = None
    try:
        res_dt = parse_utc(r.get("reserved_at_utc"))
    except ValueError:
        res_dt = None
    if tid in merged and (res_dt is None or merged[tid] >= res_dt):
        return False
    if tid in spikes:
        return True
    meta, has_wt = tmetas.get(tid), bool(r.get("has_worktree"))
    r_mode = str(r.get("mode") or "").strip()
    m_mode = str(meta.get("mode") or "").strip() if isinstance(meta, dict) else ""
    eff_mode = m_mode or r_mode
    if (has_wt or eff_mode in ("isolated_worktree", "integrated_wave", "current_branch")) and meta is None:
        return False
    age_h = max(0.0, (now_dt - res_dt).total_seconds() / 3600.0) if res_dt is not None else 0.0
    if eff_mode in ("isolated_worktree", "integrated_wave"):
        live, dirty = _worktree_live_and_dirty(meta, wt_ok, wt_paths)
        if not live:
            return False
        return dirty if age_h >= stale_hours else True
    if eff_mode == "current_branch":
        if meta is None or str(meta.get("status") or "").strip().lower() == "archived":
            return False
        return age_h < stale_hours
    return age_h < stale_hours


def discover_active_task_ids(
    repo: Path, state_dir: Path, *, reservations: Optional[Dict[str, Any]] = None,
    stale_hours: float = 24.0, exclude_task_id: Optional[str] = None, now_utc: Optional[str] = None,
) -> Set[str]:
    sd, now_dt = Path(state_dir), (parse_utc(now_utc) if now_utc else utc_now())
    exc_tid = _safe_tid(exclude_task_id)
    wt_ok, wt_paths, merged, spikes, tmetas = _collect_runtime_signals(Path(repo), sd, now_dt)
    res_map = reservations
    if res_map is None:
        bp = sd / "telemetry" / "budgets.json"
        if bp.is_file() and not bp.is_symlink():
            doc = read_json(bp, default=None)
            res_map = doc.get("reservations") if isinstance(doc, dict) and isinstance(doc.get("reservations"), dict) else {}
        else:
            res_map = {}
    active: Set[str] = set()
    for tid, r in res_map.items():
        if _keep_reservation(tid, r, exclude_tid=exc_tid, now_dt=now_dt, stale_hours=float(stale_hours), wt_ok=wt_ok, wt_paths=wt_paths, merged=merged, spikes=spikes, tmetas=tmetas):
            active.add(tid)
    if reservations is None:
        active.update(spikes)
        if exc_tid:
            active.add(exc_tid)
        for tid, meta in tmetas.items():
            if tid not in res_map and tid not in merged and str(meta.get("mode") or "") in ("isolated_worktree", "integrated_wave"):
                if _worktree_live_and_dirty(meta, wt_ok, wt_paths)[0]:
                    active.add(tid)
    return active


def reconcile_orphan_reservations(
    state_dir: Path, repo: Path, *, active_task_ids: Optional[Sequence[str]] = None,
    stale_hours: float = 24.0, exclude_task_id: Optional[str] = None, now_utc: Optional[str] = None,
) -> Dict[str, Any]:
    if not is_num(stale_hours) or float(stale_hours) < 0.0:
        raise ValueError(f"INVALID_STALE_HOURS: stale_hours={stale_hours!r} must be >= 0.0")
    sh = float(stale_hours)
    sd, path = Path(state_dir), Path(state_dir) / "telemetry" / "budgets.json"
    if not path.is_file():
        return {"reconciled": True, "passed": True, "session_cost_usd": 0.0, "uncommitted_reserved_usd": 0.0, "total_committed_plus_reserved_usd": 0.0, "pruned_task_ids": [], "active_reservations": 0, "stale_hours": sh}
    with state_lock(sd, "budgets"):
        if not path.is_file():
            return {"reconciled": True, "passed": True, "session_cost_usd": 0.0, "uncommitted_reserved_usd": 0.0, "total_committed_plus_reserved_usd": 0.0, "pruned_task_ids": [], "active_reservations": 0, "stale_hours": sh}
        scost, tasks, reservations = load_budget_ledger(path)
        if active_task_ids is not None:
            keep_ids = {validate_safe_id(str(t).strip(), "task_id") for t in active_task_ids if str(t).strip()}
            if exclude_task_id and str(exclude_task_id).strip():
                keep_ids.add(validate_safe_id(str(exclude_task_id).strip(), "task_id"))
        else:
            keep_ids = discover_active_task_ids(Path(repo), sd, reservations=reservations, stale_hours=sh, exclude_task_id=exclude_task_id, now_utc=now_utc)
        pruned: List[str] = []
        for tid in list(reservations):
            r = reservations[tid]
            bad = (not isinstance(r, dict)) or (not is_num(r.get("reserved_usd", 0.0))) or float(r.get("reserved_usd", 0.0)) <= 0.0
            if bad or tid not in keep_ids:
                reservations.pop(tid, None)
                pruned.append(tid)
        if pruned:
            write_budget_ledger(path, scost, tasks, reservations, format_utc(utc_now()))
        uncommitted = uncommitted_other(reservations, tasks, "")
    return {
        "reconciled": True, "passed": True, "session_cost_usd": scost,
        "uncommitted_reserved_usd": uncommitted, "total_committed_plus_reserved_usd": round(scost + uncommitted, 6),
        "pruned_task_ids": pruned, "active_reservations": len(reservations), "stale_hours": sh,
    }


__all__ = [
    "DEFAULT_USD_PER_1K_TOKENS", "EXCLUDED_TELEMETRY_CMDS", "GOVERNED_TELEMETRY_CMDS",
    "discover_active_task_ids", "estimate_step_usage", "reconcile_orphan_reservations",
    "record_auto_step_telemetry", "resolve_telemetry_task_id",
]
