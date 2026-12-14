from __future__ import annotations

import datetime as dt, os, re, secrets
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.common import atomic_write_json, format_utc, parse_utc, read_json, state_lock, utc_now, validate_safe_id
from onegov.receipt_auth import HMAC_KEY_FILENAME, load_receipt_hmac_key, sign_record, verify_record_hmac
from onegov.roles_session import FORBIDDEN_SUBAGENT_ROLES, normalize_role_id
from onegov.targets import path_is_within

_OWNER_SINGLE: FrozenSet[str] = frozenset({"init", "bind", "install", "uninstall", "unlock-fraud", "set-owner-unlock-token"})
_OWNER_PAIRS: FrozenSet[Tuple[str, str]] = frozenset({
    ("breaker", "unlock-fraud"), ("breaker", "reset"), ("breaker", "reset-tech"), ("waiver", "add"), ("inbox", "resolve"),
    ("roles", "trust"), ("profile", "set"), ("budget", "pause"), ("budget", "resume"),
})
_ONE_WORD: FrozenSet[str] = _OWNER_SINGLE | frozenset({"preflight", "skill-smoke", "guard-cmd", "guard-tool", "status"})
_BOOL_FLAGS: FrozenSet[str] = frozenset({
    "--allow-default-branch", "--apply-append", "--blind-to-builder-logs", "--build-capsule", "--build-index", "--check", "--check-anti-salami",
    "--check-counter-metrics", "--check-parallel-contracts", "--check-traceability", "--classify-error", "--classify-risk", "--cleanup-spike-scratch",
    "--clear-infra", "--confirm-unsigned-waivers", "--dry-run", "--emit-roi", "--enforce-fraud-breaker", "--enforce-timeout",
    "--force", "--force-clean", "--full-repo", "--hash-evidence", "--help", "--impl-phase", "--incremental", "--inject-traps",
    "--interactive-owner", "--isolated-scratch", "--json", "--mark-resolved", "--markdown", "--no-capsule", "--no-strict-quality",
    "--owner-approved", "--parallel", "--probe", "--public-release-check", "--purge-state", "--quarantine-on-fraud", "--reap-children",
    "--record-s-merge", "--remove-bin", "--require-fail-before-pass", "--require-five-whys", "--require-signing-key", "--rerun-gates",
    "--resolve-formal-labels", "--safe-gc", "--scan-secrets", "--snapshot-baseline", "--spec-phase", "--staged", "--stdin", "--strict",
    "--strict-quality", "--strip-narrative", "--sync-progress", "--use-default-policy", "--verbose", "--verify-all-gates",
    "--verify-maker-checker", "--verify-mandatory-skills", "--verify-scopes", "--verify-waivers", "--verify-write-scope", "--version", "--with-git-hook", "-h", "-v",
})
_BASE_1GOV: FrozenSet[Tuple[str, ...]] = frozenset({
    ("preflight",), ("workflow", "state"), ("guard-cmd",), ("roles", "check"), ("status",), ("profile", "get"), ("lint", "check"),
})
_OP_1GOV: FrozenSet[Tuple[str, ...]] = _BASE_1GOV | frozenset({("handoff", "seal"), ("budget", "check")})
ROLE_1GOV_RBAC: Dict[str, FrozenSet[Tuple[str, ...]]] = {
    "orchestrator": _OP_1GOV | frozenset({
        ("gate", "run"), ("skill-smoke",), ("index", "build"), ("codemap", "refresh"), ("spike", "prepare"), ("spike", "check"),
        ("worktree", "prepare"), ("worktree", "verify-scope"), ("worktree", "status"), ("worktree", "teardown"),
        ("worktree", "rebase"), ("worktree", "integrate"), ("capsule", "build"), ("breaker", "evaluate"), ("breaker", "list"), ("breaker", "resume"),
        ("review", "dispatch"), ("verify", "prepare-phase1"), ("verify", "seal-phase1"), ("verify", "verify-seal"),
        ("verify", "finalize"), ("verify", "ingest-evidence"), ("merge", "precheck"), ("merge", "complete"), ("converge", "finalize"), ("converge", "assess"),
        ("inbox", "list"), ("inbox", "add"), ("waiver", "list"), ("waiver", "verify"), ("ecosystem", "check"), ("ecosystem", "discover"),
        ("budget", "record"), ("budget", "extend"), ("budget", "reconcile"), ("session", "bind-role"),
        ("workflow", "next"), ("roles", "sync-doc"),
    }),
    "architect": _OP_1GOV | frozenset({("gate", "run"), ("index", "build"), ("codemap", "refresh"), ("spike", "prepare"), ("spike", "check"), ("worktree", "status"), ("inbox", "list"), ("ecosystem", "discover"), ("converge", "assess")}),
    "builder": _OP_1GOV | frozenset({("gate", "run"), ("worktree", "verify-scope"), ("worktree", "status"), ("ratchet", "verify"), ("breaker", "evaluate"), ("breaker", "list"), ("breaker", "resume"), ("inbox", "list")}),
    "debugger": _OP_1GOV | frozenset({("gate", "run"), ("codemap", "refresh"), ("worktree", "status"), ("breaker", "evaluate"), ("breaker", "list"), ("breaker", "resume"), ("inbox", "list"), ("ecosystem", "discover")}),
    "verifier": _OP_1GOV | frozenset({("verify", "capture"), ("verify", "ingest-evidence"), ("verify", "register-brief"), ("verify", "record-visual-audit"), ("verify", "seal-phase1"), ("verify", "verify-seal"), ("verify", "finalize"), ("worktree", "status"), ("inbox", "list"), ("roles", "sync-doc"), ("skill-smoke",), ("ecosystem", "discover")}),
    "reviewer": _BASE_1GOV | frozenset({("gate", "run"), ("worktree", "status"), ("inbox", "list"), ("ecosystem", "discover"), ("converge", "assess")}),
    "scout": frozenset(),
    "arbitrator": frozenset(),
}

_PLAIN_SUBCMD_RE = re.compile(r"\A[a-z0-9][a-z0-9-]*\Z")
_SESSION_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}\Z")
_MIN_TTL_MIN, _MAX_TTL_MIN, _DEFAULT_TTL_MIN, _MAX_PENDING_LEASES = 1, 240, 60, 128

def is_pure_1gov_help_or_version(args: Sequence[str]) -> Optional[str]:
    rem = [str(a) for a in args if a != "--json"]
    if rem == ["--version"]:
        return "__version__"
    if rem in (["--help"], ["-h"]) or (rem and rem[-1] in ("--help", "-h") and 2 <= len(rem) <= 3 and all(_PLAIN_SUBCMD_RE.match(t) for t in rem[:-1])):
        return "__help__"
    return None

def extract_1gov_sub_pos(args: Sequence[str]) -> Tuple[List[str], Optional[str]]:
    if hv := is_pure_1gov_help_or_version(args):
        return [hv], None
    i, n = 0, len(args)
    while i < n and args[i].startswith("-"):
        if args[i] != "--json":
            return [], f"FORBIDDEN_1GOV_LEADING_FLAG: leading flag '{args[i]}' before subcommand blocked"
        i += 1
    if i >= n:
        return [], None
    sub, j = args[i], i + 1
    if sub in _ONE_WORD:
        return [sub], None
    while j < n:
        if args[j] == "--":
            return ([sub, args[j + 1]] if j + 1 < n else [sub]), None
        if not args[j].startswith("-"):
            return [sub, args[j]], None
        j += 1 if ("=" in args[j] or args[j] in _BOOL_FLAGS) else 2
    return [sub], None

def check_1gov_role_rbac(base_role_id: str, sub_pos: Sequence[str], args: Sequence[str] = ()) -> Optional[str]:
    brid = normalize_role_id(base_role_id)
    if not sub_pos:
        return f"FORBIDDEN_1GOV_SUBCMD: empty 1gov subcommand for '{brid}'"
    if tuple(sub_pos) in (("__help__",), ("__version__",)):
        if args and is_pure_1gov_help_or_version(args) != sub_pos[0]:
            return f"FORBIDDEN_1GOV_SUBCMD: non-pure help/version query blocked for '{brid}'"
        return None if brid in ROLE_1GOV_RBAC else f"FORBIDDEN_ROLE_1GOV_SUBCMD: unknown role '{brid}'"
    sub, act = sub_pos[0], (sub_pos[1] if len(sub_pos) >= 2 else "")
    if sub in _OWNER_SINGLE or (act and (sub, act) in _OWNER_PAIRS):
        return f"FORBIDDEN_OWNER_ONLY_COMMAND: '1gov {' '.join(sub_pos[:2])}' is Owner-only (LAW-05/13.1/15)"
    if (sub, act) == ("roles", "sync-doc") and not any(a == "--check" and (k == 0 or not args[k - 1].startswith("--") or "=" in args[k - 1] or args[k - 1] in _BOOL_FLAGS) for k, a in enumerate(args)):
        return "FORBIDDEN_OWNER_ONLY_COMMAND: '1gov roles sync-doc' without --check is Owner-only"
    allowed = ROLE_1GOV_RBAC.get(brid, frozenset())
    if not ((sub,) in allowed or (act and (sub, act) in allowed)):
        return f"FORBIDDEN_ROLE_1GOV_SUBCMD: role '{brid}' cannot run '1gov {' '.join(sub_pos[:2])}'"
    pre_dd = list(args[: args.index("--")]) if "--" in args else list(args)
    if any(a == "--no-strict-quality" or a.startswith("--no-strict-quality=") for a in pre_dd):
        return "FORBIDDEN_OWNER_ONLY_FLAG: '--no-strict-quality' requires Owner session (REQ-M1-02)"
    if (sub, act) == ("budget", "reconcile") and any(a in ("--active-task-ids", "--stale-hours") or a.startswith(("--active-task-ids=", "--stale-hours=")) for a in pre_dd):
        return "FORBIDDEN_OWNER_ONLY_FLAG: '--active-task-ids' and '--stale-hours' require Owner session (REQ-M1-09)"
    if (sub, act) == ("converge", "assess") and brid != "orchestrator" and any(a == "--apply-append" or a.startswith("--apply-append=") for a in pre_dd):
        return f"FORBIDDEN_ROLE_FLAG: '--apply-append' requires orchestrator role (not '{brid}')"
    return None

def _lease_file_path(state_dir: Path) -> Tuple[Path, Optional[str]]:
    sdir, lp = Path(state_dir) / "sessions", Path(state_dir) / "sessions" / "role-leases.json"
    return (lp, "ROLE_LEASE_HMAC_INVALID: sessions dir or role-leases.json cannot be a symlink") if (sdir.is_symlink() or lp.is_symlink()) else (lp, None)

def _is_entry_active(entry: Any, now: dt.datetime) -> bool:
    if not isinstance(entry, dict) or not (rid := normalize_role_id(entry.get("role_id"))) or rid in FORBIDDEN_SUBAGENT_ROLES:
        return False
    try:
        return now < parse_utc(entry.get("expires_at_utc"))
    except ValueError:
        return False

def _load_leases_locked(state_dir: Path, now: dt.datetime) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    lp, perr = _lease_file_path(state_dir)
    if perr:
        return None, perr
    if not lp.exists():
        return {"schema_version": "2.3", "bound_sessions": {}, "pending_delegations": []}, None
    try:
        doc = read_json(lp, default=None) if lp.is_file() else None
    except (OSError, ValueError) as exc:
        return None, f"ROLE_LEASE_HMAC_INVALID: cannot parse role-leases.json ({exc})"
    if not isinstance(doc, dict):
        return None, "ROLE_LEASE_HMAC_INVALID: role-leases.json missing, non-file, or non-object"
    ok_hmac, herr = verify_record_hmac(doc, state_dir, sig_field="receipt_hmac")
    if not ok_hmac:
        return None, f"ROLE_LEASE_HMAC_INVALID: {herr}"
    raw_b, raw_p = doc.get("bound_sessions"), doc.get("pending_delegations")
    if not isinstance(raw_b, dict) or not isinstance(raw_p, list):
        return None, "ROLE_LEASE_HMAC_INVALID: malformed bound_sessions or pending_delegations"
    bound = {k: dict(v) for k, v in raw_b.items() if isinstance(k, str) and _is_entry_active(v, now)}
    pend = [dict(v) for v in raw_p if _is_entry_active(v, now)][-_MAX_PENDING_LEASES:]
    return {"schema_version": "2.3", "bound_sessions": bound, "pending_delegations": pend}, None

def _save_leases_locked(state_dir: Path, doc: Dict[str, Any], now: dt.datetime) -> Path:
    lp, perr = _lease_file_path(state_dir)
    if perr:
        raise ValueError(perr)
    lp.parent.mkdir(parents=True, exist_ok=True)
    body = {"schema_version": "2.3", "updated_at_utc": format_utc(now), "bound_sessions": dict(doc.get("bound_sessions") or {}), "pending_delegations": list(doc.get("pending_delegations") or [])[-_MAX_PENDING_LEASES:]}
    atomic_write_json(lp, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="reject")
    return lp

def _validate_lease_params(
    role_id: str, *, session_id: str = "", parent_session_id: str = "",
    task_id: str = "", stage_id: str = "", ttl_min: int = _DEFAULT_TTL_MIN,
) -> Tuple[str, str, str, str, str, Optional[str]]:
    norm = normalize_role_id(role_id)
    if not norm:
        return "", "", "", "", "", "INVALID_ROLE_LEASE_ROLE: empty target role_id"
    if norm in FORBIDDEN_SUBAGENT_ROLES:
        return "", "", "", "", "", f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent lease cannot target role '{norm}'"
    if isinstance(ttl_min, bool) or not isinstance(ttl_min, int) or not (_MIN_TTL_MIN <= ttl_min <= _MAX_TTL_MIN):
        return "", "", "", "", "", f"INVALID_ROLE_LEASE_TTL: ttl_min must be integer {_MIN_TTL_MIN}..{_MAX_TTL_MIN}"
    sid, pid, tid, stg = (session_id or "").strip(), (parent_session_id or "").strip(), (task_id or "").strip(), (stage_id or "").strip()
    for lbl, val in (("session_id", sid), ("parent_session_id", pid)):
        if val and (not _SESSION_ID_RE.match(val) or ".." in val):
            return "", "", "", "", "", f"INVALID_SESSION_ID: malformed {lbl} '{val}'"
    try:
        validate_safe_id(norm, "role_id")
        if tid:
            validate_safe_id(tid, "task_id")
        if stg:
            validate_safe_id(stg, "stage_id")
    except ValueError as exc:
        return "", "", "", "", "", f"INVALID_ROLE_LEASE_ROLE: {exc}" if "ROLE_ID" in str(exc) else str(exc)
    return norm, sid, pid, tid, stg, None

def _bound_entry(sid: str, pid: str, role_id: str, tid: str, stg: str, source: str, now: dt.datetime, expires_iso: str) -> Dict[str, Any]:
    return {"session_id": sid, "parent_session_id": pid, "role_id": role_id, "task_id": tid, "stage_id": stg, "source": source, "bound_at_utc": format_utc(now), "expires_at_utc": expires_iso}

def _pop_matching_pending(doc: Dict[str, Any], rid: str, norm: str) -> Tuple[str, str]:
    pend = doc["pending_delegations"]
    cands = ([i for i, p in enumerate(pend) if str(p.get("parent_session_id") or "").strip() == rid] if rid else []) + [i for i, p in enumerate(pend) if not str(p.get("parent_session_id") or "").strip()]
    for idx in cands:
        if normalize_role_id(pend[idx].get("role_id")) == norm:
            popped = pend.pop(idx)
            return str(popped.get("task_id") or ""), str(popped.get("stage_id") or "")
    return "", ""

def record_pending_delegation(
    state_dir: Path, role_id: str, *, parent_session_id: str = "",
    task_id: str = "", stage_id: str = "", ttl_min: int = _DEFAULT_TTL_MIN, now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    norm, _, pid, tid, stg, verr = _validate_lease_params(role_id, parent_session_id=parent_session_id, task_id=task_id, stage_id=stage_id, ttl_min=ttl_min)
    if verr:
        return {"passed": False, "error": verr}
    sd, now = Path(state_dir), now_utc or utc_now()
    with state_lock(sd, "role_leases"):
        doc, lerr = _load_leases_locked(sd, now)
        if lerr or doc is None:
            return {"passed": False, "error": lerr or "ROLE_LEASE_HMAC_INVALID"}
        entry = {
            "lease_id": secrets.token_hex(8), "parent_session_id": pid, "role_id": norm, "task_id": tid,
            "stage_id": stg, "created_at_utc": format_utc(now), "expires_at_utc": format_utc(now + dt.timedelta(minutes=ttl_min)),
        }
        doc["pending_delegations"].append(entry)
        lp = _save_leases_locked(sd, doc, now)
    return {"passed": True, "kind": "pending", "lease": entry, "lease_path": str(lp)}

def bind_session_role(
    state_dir: Path, role_id: str, *, session_id: str = "", parent_session_id: str = "",
    task_id: str = "", stage_id: str = "", ttl_min: int = _DEFAULT_TTL_MIN, source: str = "explicit_bind", now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    if not (session_id or "").strip():
        return record_pending_delegation(state_dir, role_id, parent_session_id=parent_session_id, task_id=task_id, stage_id=stage_id, ttl_min=ttl_min, now_utc=now_utc)
    norm, sid, pid, tid, stg, verr = _validate_lease_params(role_id, session_id=session_id, parent_session_id=parent_session_id, task_id=task_id, stage_id=stage_id, ttl_min=ttl_min)
    if verr:
        return {"passed": False, "error": verr}
    sd, now = Path(state_dir), now_utc or utc_now()
    with state_lock(sd, "role_leases"):
        doc, lerr = _load_leases_locked(sd, now)
        if lerr or doc is None:
            return {"passed": False, "error": lerr or "ROLE_LEASE_HMAC_INVALID"}
        if existing := doc["bound_sessions"].get(sid):
            ex_role = normalize_role_id(existing.get("role_id"))
            if ex_role != norm:
                return {"passed": False, "error": f"ROLE_LEASE_IMMUTABLE_CONFLICT: session '{sid}' already bound to '{ex_role}'"}
            return {"passed": True, "kind": "bound", "already_bound": True, "lease": existing, "lease_path": str(_lease_file_path(sd)[0])}
        p_tid, p_stg = _pop_matching_pending(doc, pid, norm)
        entry = _bound_entry(sid, pid, norm, tid or p_tid, stg or p_stg, source, now, format_utc(now + dt.timedelta(minutes=ttl_min)))
        doc["bound_sessions"][sid] = entry
        lp = _save_leases_locked(sd, doc, now)
    return {"passed": True, "kind": "bound", "already_bound": False, "lease": entry, "lease_path": str(lp)}

def _lease_res(passed: bool, role_id: str, source: str, *, leased: bool = False, lease: Optional[Dict[str, Any]] = None, error: Optional[str] = None) -> Dict[str, Any]:
    return {"passed": passed, "leased": leased, "role_id": role_id, "source": source, "lease": lease, "task_id": str((lease or {}).get("task_id") or ""), "stage_id": str((lease or {}).get("stage_id") or ""), "error": error}

def _match_pending(pending: Sequence[Dict[str, Any]], rid: str) -> List[int]:
    if rid and (direct := [i for i, p in enumerate(pending) if str(p.get("parent_session_id") or "").strip() == rid]):
        return direct
    return [i for i, p in enumerate(pending) if not str(p.get("parent_session_id") or "").strip()]

def _resolve_l1_pin(sd: Path, doc: Dict[str, Any], cid: str, rid: str, norm_l1: str, ttl_min: int, now: dt.datetime) -> Dict[str, Any]:
    try:
        validate_safe_id(norm_l1, "role_id")
    except ValueError as exc:
        return _lease_res(False, "scout", "invalid_l1_role", error=f"INVALID_ROLE_LEASE_ROLE: {exc}")
    tid, stg = _pop_matching_pending(doc, rid, norm_l1)
    clamped = max(_MIN_TTL_MIN, min(_MAX_TTL_MIN, int(ttl_min)))
    entry = _bound_entry(cid, rid, norm_l1, tid, stg, "l1_envelope", now, format_utc(now + dt.timedelta(minutes=clamped)))
    if cid:
        doc["bound_sessions"][cid] = entry
        _save_leases_locked(sd, doc, now)
        return _lease_res(True, norm_l1, "l1_pinned", leased=True, lease=entry)
    return _lease_res(True, norm_l1, "l1_envelope", leased=True, lease=entry)

def resolve_session_role_lease(
    state_dir: Path, *, conv_id: Optional[str] = None, root_conv_id: Optional[str] = None,
    is_subagent: bool = True, l1_role: Optional[str] = None, ttl_min: int = _DEFAULT_TTL_MIN, now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    sd, now = Path(state_dir), now_utc or utc_now()
    cid, rid, norm_l1 = (conv_id or "").strip(), (root_conv_id or "").strip(), normalize_role_id(l1_role)
    for lbl, val in (("conv_id", cid), ("root_conv_id", rid)):
        if val and (not _SESSION_ID_RE.match(val) or ".." in val):
            return _lease_res(False, "scout", "invalid_session_id", error=f"INVALID_SESSION_ID: malformed {lbl} '{val}'")
    if is_subagent and norm_l1 in FORBIDDEN_SUBAGENT_ROLES:
        return _lease_res(False, "scout", "forbidden_l1_role", error=f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent cannot assume role '{norm_l1}'")
    lp, perr = _lease_file_path(sd)
    if perr:
        return _lease_res(False, "scout", "hmac_error", error=perr)
    if not lp.exists() and not norm_l1:
        return _lease_res(True, "scout", "unleased_fallback")
    with state_lock(sd, "role_leases"):
        doc, lerr = _load_leases_locked(sd, now)
        if lerr or doc is None:
            return _lease_res(False, "scout", "hmac_error", error=lerr or "ROLE_LEASE_HMAC_INVALID")
        if cid and cid in doc["bound_sessions"]:
            b_ent = doc["bound_sessions"][cid]
            b_role = normalize_role_id(b_ent.get("role_id"))
            if is_subagent and b_role in FORBIDDEN_SUBAGENT_ROLES:
                return _lease_res(False, "scout", "forbidden_bound_role", error=f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: bound role '{b_role}' forbidden")
            return _lease_res(True, b_role, "bound_lease", leased=True, lease=b_ent)
        if norm_l1:
            return _resolve_l1_pin(sd, doc, cid, rid, norm_l1, ttl_min, now)
        matched = _match_pending(doc["pending_delegations"], rid)
        distinct = sorted({normalize_role_id(doc["pending_delegations"][i].get("role_id")) for i in matched})
        if len(distinct) > 1:
            return _lease_res(False, "scout", "ambiguous_pending", error=f"AMBIGUOUS_CONCURRENT_SUBAGENT_ROLES: pending roles {distinct} under parent '{rid or '<any>'}'")
        if len(distinct) == 1:
            picked = doc["pending_delegations"].pop(matched[0])
            p_role = normalize_role_id(picked.get("role_id"))
            entry = _bound_entry(cid, rid or str(picked.get("parent_session_id") or ""), p_role, str(picked.get("task_id") or ""), str(picked.get("stage_id") or ""), "pending_claim", now, str(picked.get("expires_at_utc") or ""))
            if cid:
                doc["bound_sessions"][cid] = entry
            _save_leases_locked(sd, doc, now)
            return _lease_res(True, p_role, "pending_claimed", leased=True, lease=entry)
    return _lease_res(True, "scout", "unleased_fallback")

def write_spike_meta(state_dir: Path, task_id: str, *, repo_root: Path, timeout_min: int = 30, now_utc: Optional[dt.datetime] = None) -> Dict[str, Any]:
    sd, safe_tid = Path(state_dir), validate_safe_id(task_id.strip(), "task_id")
    scratch_root, scratch, work_dir = sd / "scratch", sd / "scratch" / safe_tid, sd / "scratch" / safe_tid / "work"
    if any(p.is_symlink() for p in (scratch_root, scratch, work_dir, scratch / "spike-meta.json")):
        raise ValueError("SPIKE_SCRATCH_SYMLINK_FORBIDDEN: spike path cannot be a symlink")
    work_dir.mkdir(parents=True, exist_ok=True)
    now, mins = now_utc or utc_now(), max(1, int(timeout_min))
    body: Dict[str, Any] = {"task_id": safe_tid, "repo_root": os.path.realpath(str(repo_root)), "scratch_dir": str(scratch), "work_dir": str(work_dir), "timeout_min": mins, "isolated_scratch": True, "enforce_timeout": True, "started_at_utc": format_utc(now), "expires_at_utc": format_utc(now + dt.timedelta(minutes=mins))}
    signed = {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}
    atomic_write_json(scratch / "spike-meta.json", signed, secret_policy="redact")
    return signed

def _validate_spike_base(sd: Path, sd_real: Path, base: Path, *, has_key: bool, now: dt.datetime, repo_real: Optional[Path] = None) -> Optional[Path]:
    meta_p, work_p = base / "spike-meta.json", base / "work"
    if base.is_symlink() or not base.is_dir() or meta_p.is_symlink() or not meta_p.is_file() or work_p.is_symlink() or not work_p.is_dir():
        return None
    try:
        tid = validate_safe_id(base.name, "task_id")
        meta = read_json(meta_p, default=None)
    except (OSError, ValueError):
        return None
    work_real = Path(os.path.realpath(str(work_p)))
    if not path_is_within(work_real, sd_real, strict_allow=True)[0] or not isinstance(meta, dict) or meta.get("enforce_timeout") is not True:
        return None
    if ("isolated_scratch" in meta and meta.get("isolated_scratch") is not True) or ("task_id" in meta and str(meta.get("task_id") or "").strip() != tid):
        return None
    if repo_real is not None and "repo_root" in meta and (not (rr := str(meta.get("repo_root") or "").strip()) or Path(os.path.realpath(rr)) != repo_real):
        return None
    if (has_key or ("hmac_signed" in meta) or ("receipt_hmac" in meta)) and not verify_record_hmac(meta, sd, sig_field="receipt_hmac")[0]:
        return None
    try:
        return work_real if now < parse_utc(meta.get("expires_at_utc")) else None
    except ValueError:
        return None

def resolve_active_spike_workdirs(state_dir: Path, task_id: str = "", *, repo_root: Optional[Path] = None, now_utc: Optional[dt.datetime] = None) -> Tuple[Path, ...]:
    sd, scratch_root = Path(state_dir), Path(state_dir) / "scratch"
    if (sd / HMAC_KEY_FILENAME).is_symlink() or scratch_root.is_symlink() or not scratch_root.is_dir():
        return ()
    sd_real, repo_real = Path(os.path.realpath(str(sd))), (Path(os.path.realpath(str(repo_root))) if repo_root is not None else None)
    has_key, now, raw_tid = load_receipt_hmac_key(sd) is not None, now_utc or utc_now(), (task_id or "").strip()
    if raw_tid:
        try:
            hit = _validate_spike_base(sd, sd_real, scratch_root / validate_safe_id(raw_tid, "task_id"), has_key=has_key, now=now, repo_real=repo_real)
        except ValueError:
            return ()
        return (hit,) if hit is not None else ()
    found: List[Path] = []
    for cand in sorted(scratch_root.iterdir(), key=lambda p: p.name):
        if (hit := _validate_spike_base(sd, sd_real, cand, has_key=has_key, now=now, repo_real=repo_real)) is not None and hit not in found:
            found.append(hit)
    return tuple(found)

def resolve_active_spike_workdir(state_dir: Path, task_id: str = "") -> Optional[Path]:
    hits = resolve_active_spike_workdirs(state_dir, task_id)
    return hits[0] if hits else None

__all__ = [
    "ROLE_1GOV_RBAC", "_BASE_1GOV", "_BOOL_FLAGS", "_ONE_WORD", "_OP_1GOV", "_OWNER_PAIRS", "_OWNER_SINGLE",
    "bind_session_role", "check_1gov_role_rbac", "extract_1gov_sub_pos", "is_pure_1gov_help_or_version",
    "record_pending_delegation", "resolve_active_spike_workdir", "resolve_active_spike_workdirs",
    "resolve_session_role_lease", "write_spike_meta",
]
