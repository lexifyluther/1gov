from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple, Union

from onegov.common import atomic_write_json, read_json, state_lock, utc_now_iso
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.roles_session import detect_native_cli, extract_session_identity, normalize_role_id

HOOK_ATTESTED_CLIS: FrozenSet[str] = frozenset({"claude-code", "gemini-cli", "antigravity"})
CLI_ENV_ATTESTED_CLIS: FrozenSet[str] = frozenset({"codex", "opencode", "cursor"})
TIER_LABELS: Dict[str, str] = {"MC-1": "hook_attested", "MC-2": "cli_env_attested", "MC-3": "ci_headless_unverified"}
TIER_RANK: Dict[str, int] = {"MC-1": 1, "MC-2": 2, "MC-3": 3}

_CHECKER_ROLES: FrozenSet[str] = frozenset({"reviewer", "verifier"})
_MAX_SESSIONS = 200
_EXTRA_SESSION_ENV_KEYS: Tuple[str, ...] = (
    "CLAUDE_SESSION_ID", "GEMINI_SESSION_ID", "OPENCODE_SESSION_ID",
    "CODEX_THREAD_ID", "CURSOR_TRACE_ID", "ONEGOV_SESSION_ID",
)


def tier_satisfies_policy(actual_tier: str, min_tier: str) -> bool:
    return isinstance(actual_tier, str) and isinstance(min_tier, str) and actual_tier in TIER_RANK and min_tier in TIER_RANK and TIER_RANK[actual_tier] <= TIER_RANK[min_tier]


def resolve_runtime_session_id(env: Optional[Mapping[str, str]] = None, payload: Optional[Mapping[str, Any]] = None) -> str:
    src = os.environ if env is None else env
    conv_id, _, _ = extract_session_identity(env=src, payload=payload)
    if conv_id:
        return conv_id
    return next((val for k in _EXTRA_SESSION_ENV_KEYS if (val := (src.get(k) or "").strip())), "")


def _attest_file_path(state_dir: Union[str, Path]) -> Tuple[Path, Optional[str]]:
    sdir, ap = Path(state_dir) / "sessions", Path(state_dir) / "sessions" / "session-attestations.json"
    if sdir.is_symlink() or ap.is_symlink():
        return ap, "SESSION_ATTESTATION_HMAC_INVALID: sessions dir or session-attestations.json cannot be a symlink"
    return ap, None


def _is_hook_rec(rec: Optional[Mapping[str, Any]]) -> bool:
    return isinstance(rec, Mapping) and str(rec.get("host_cli") or "").strip().lower() in HOOK_ATTESTED_CLIS


def _conv_of(rec: Optional[Mapping[str, Any]], fallback: str) -> str:
    cid = str(rec.get("conversation_id") or rec.get("session_id") or "").strip() if isinstance(rec, Mapping) else ""
    return cid or fallback


def _lookup_attestation(attestations: Mapping[str, Dict[str, Any]], ident: str) -> Optional[Dict[str, Any]]:
    if not ident:
        return None
    if ident in attestations:
        return attestations[ident]
    matches = [ent for ent in attestations.values() if str(ent.get("conversation_id") or "").strip() == ident]
    return next((e for e in matches if e.get("saw_write") is True), matches[0]) if matches else None


def load_verified_attestations(state_dir: Union[str, Path]) -> Tuple[Optional[Dict[str, Dict[str, Any]]], Optional[str]]:
    sd = Path(state_dir)
    ap, perr = _attest_file_path(sd)
    if perr:
        return None, perr
    if not ap.exists():
        return {}, None
    if not ap.is_file():
        return None, "SESSION_ATTESTATION_HMAC_INVALID: session-attestations.json is not a regular file"
    try:
        doc = read_json(ap, default=None)
    except (OSError, ValueError) as exc:
        return None, f"SESSION_ATTESTATION_HMAC_INVALID: cannot parse session-attestations.json ({exc})"
    if not isinstance(doc, dict):
        return None, "SESSION_ATTESTATION_HMAC_INVALID: session-attestations.json must be a JSON object"
    ok_outer, oerr = verify_record_hmac(doc, sd, sig_field="receipt_hmac")
    if not ok_outer:
        return None, f"SESSION_ATTESTATION_HMAC_INVALID: envelope {oerr}"
    raw_sessions = doc.get("sessions")
    if not isinstance(raw_sessions, dict):
        return None, "SESSION_ATTESTATION_HMAC_INVALID: malformed sessions table"
    verified: Dict[str, Dict[str, Any]] = {}
    for key, entry in raw_sessions.items():
        if not isinstance(key, str) or not key.strip() or not isinstance(entry, dict):
            return None, "SESSION_ATTESTATION_HMAC_INVALID: malformed session attestation entry"
        if str(entry.get("session_id") or "").strip() != key:
            return None, f"SESSION_ATTESTATION_HMAC_INVALID: key mismatch for '{key}'"
        ok_ent, eerr = verify_record_hmac(entry, sd, sig_field="receipt_hmac")
        if not ok_ent:
            return None, f"SESSION_ATTESTATION_HMAC_INVALID: entry '{key}' {eerr}"
        verified[key] = dict(entry)
    return verified, None


def record_session_attestation(
    state_dir: Union[str, Path], *, host_cli: str, session_id: str, conversation_id: str = "",
    role_id: str = "", pid: int = 0, is_write: bool = False, tool_name: str = "",
) -> Optional[Dict[str, Any]]:
    sid, cli = str(session_id or "").strip(), str(host_cli or "").strip().lower()
    if not state_dir or not sid or not cli:
        return None
    sd = Path(state_dir)
    ap, perr = _attest_file_path(sd)
    if perr:
        raise ValueError(perr)
    conv_in, role_in = str(conversation_id or "").strip(), normalize_role_id(role_id)
    pid_i = int(pid) if isinstance(pid, int) and not isinstance(pid, bool) and pid >= 0 else 0
    tname = str(tool_name or "").strip()
    with state_lock(sd, "session_attestations"):
        sessions, lerr = load_verified_attestations(sd)
        if lerr or sessions is None:
            raise ValueError(lerr or "SESSION_ATTESTATION_HMAC_INVALID")
        prev = sessions.get(sid)
        prev_d = prev or {}
        eff_conv = conv_in or str(prev_d.get("conversation_id") or "").strip() or sid
        eff_role = role_in or normalize_role_id(str(prev_d.get("role_id") or ""))
        peer_wrote = any(ent.get("saw_write") is True for ent in sessions.values() if str(ent.get("host_cli") or "").strip().lower() == cli and _conv_of(ent, "") == eff_conv)
        eff_wrote = bool(prev_d.get("saw_write") or is_write or peer_wrote)
        unsynced_peers = eff_wrote and any(
            sk != sid and str(ent.get("host_cli") or "").strip().lower() == cli and _conv_of(ent, "") == eff_conv and ent.get("saw_write") is not True
            for sk, ent in sessions.items()
        )
        if (
            prev is not None
            and not unsynced_peers
            and str(prev.get("host_cli") or "").strip().lower() == cli
            and str(prev.get("conversation_id") or "").strip() == eff_conv
            and normalize_role_id(str(prev.get("role_id") or "")) == eff_role
            and bool(prev.get("saw_write")) == eff_wrote
        ):
            return dict(prev)
        now_iso = utc_now_iso()
        if eff_wrote:
            for sk, ent in list(sessions.items()):
                if sk != sid and str(ent.get("host_cli") or "").strip().lower() == cli and _conv_of(ent, "") == eff_conv and ent.get("saw_write") is not True:
                    upd = {k: v for k, v in ent.items() if k not in ("hmac_signed", "receipt_hmac")}
                    upd["saw_write"] = True
                    sessions[sk] = {**upd, "hmac_signed": True, "receipt_hmac": sign_record(upd, sd)}
        entry_body: Dict[str, Any] = {
            "session_id": sid, "conversation_id": eff_conv, "host_cli": cli, "role_id": eff_role,
            "pid": pid_i, "saw_write": eff_wrote, "tool_name": tname, "attested_at_utc": now_iso,
        }
        entry = {**entry_body, "hmac_signed": True, "receipt_hmac": sign_record(entry_body, sd)}
        sessions.pop(sid, None)
        sessions[sid] = entry
        if len(sessions) > _MAX_SESSIONS:
            sessions = dict(sorted(sessions.items(), key=lambda kv: (str(kv[1].get("attested_at_utc") or ""), kv[0]))[-_MAX_SESSIONS:])
        ap.parent.mkdir(parents=True, exist_ok=True)
        doc_body = {"schema_version": "2.4", "updated_at_utc": now_iso, "sessions": sessions}
        atomic_write_json(ap, {**doc_body, "hmac_signed": True, "receipt_hmac": sign_record(doc_body, sd)}, secret_policy="reject")
        return entry


def classify_anti_spoof(
    *, phase: str, cur_role: str, cur_saw_write: bool, matches_maker: bool, matches_checker: bool,
    maker_hook: bool = False, checker_hook: bool = False, same_conv: bool = False, checker_wrote: bool = False,
) -> Optional[str]:
    if phase not in ("prepare", "seal") or not isinstance(cur_role, str) or not all(isinstance(v, bool) for v in (cur_saw_write, matches_maker, matches_checker, maker_hook, checker_hook, same_conv, checker_wrote)):
        return "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): invalid anti-spoof arguments"
    if same_conv or (matches_maker and matches_checker):
        return "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): maker_session and checker_session resolve to the same attested conversation"
    if checker_wrote:
        return "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): checker_session performed write operations and cannot act as checker"
    role = normalize_role_id(cur_role)
    if role == "orchestrator":
        if matches_checker:
            return "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): orchestrator session cannot act as checker"
        if cur_saw_write:
            if phase == "prepare":
                return None if (matches_maker or maker_hook) else "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): write-performing orchestrator requires an attested maker session at prepare"
            return None if checker_hook else "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF, LAW-14.1): write-performing orchestrator requires a distinct verified non-writing checker attestation at seal"
        return None
    if cur_saw_write:
        if matches_checker:
            return "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): write-performing session cannot act as checker"
        if not matches_maker:
            return "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): write-performing session cannot fabricate distinct maker/checker session IDs"
        if phase == "seal":
            tag = "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF, LAW-14.1)" if not checker_hook else "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1)"
            return f"{tag}: write-performing session cannot seal maker-checker verification"
        return None
    if phase == "seal":
        if role in _CHECKER_ROLES:
            return None if (matches_checker and not matches_maker) else "MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): read-only checker session must match checker_session and differ from maker_session"
        return f"MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): role '{role}' cannot fabricate or seal maker-checker sessions"
    if matches_checker or not matches_maker:
        return f"MAKER_CHECKER_HOOK_SPOOF_BLOCKED (LAW-14.1): non-orchestrator role '{role}' cannot spoof maker/checker sessions"
    return None


def _resolve_assurance_tier(phase_n: str, host_cli: Optional[str], *, maker_hook: bool, checker_hook: bool, cur_orch: bool, has_active_hook_writes: bool) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if host_cli in HOOK_ATTESTED_CLIS:
        if phase_n == "seal":
            if not checker_hook:
                return None, None, f"MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF (LAW-14.1): hook-attested CLI '{host_cli}' requires a distinct verified non-writing checker attestation at seal"
            return "MC-1", None, None
        if not (maker_hook or cur_orch):
            return None, None, f"MAKER_CHECKER_UNATTESTED_SESSION (MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF, LAW-14.1): hook-attested CLI '{host_cli}' has no verified HMAC attestation in session-attestations.json"
        return "MC-1", None, None
    if maker_hook and checker_hook:
        return "MC-1", None, None
    if phase_n == "seal" and has_active_hook_writes:
        return None, None, "MAKER_CHECKER_TIER_DOWNGRADE_FORBIDDEN (MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF, LAW-14.1): active hook-attested write session exists; refusing silent MC-3 downgrade without verified non-writing checker attestation"
    if host_cli in CLI_ENV_ATTESTED_CLIS:
        return "MC-2", "cli_lacks_native_hook_session_attestation", None
    return "MC-3", "no_native_cli_session_metadata", None


def evaluate_maker_checker_assurance(
    state_dir: Optional[Union[str, Path]], maker_session: str, checker_session: str, *,
    policy: Optional[Mapping[str, Any]] = None, env: Optional[Mapping[str, str]] = None,
    payload: Optional[Mapping[str, Any]] = None, phase: str = "prepare",
    min_tier_override: Optional[str] = None, prepared_assurance_tier: Optional[str] = None,
) -> Dict[str, Any]:
    maker, checker, phase_n = str(maker_session or "").strip(), str(checker_session or "").strip(), str(phase or "prepare").strip().lower()
    sec = policy.get("security") if isinstance(policy, Mapping) and isinstance(policy.get("security"), Mapping) else {}
    raw_min = min_tier_override if min_tier_override is not None else sec.get("min_maker_checker_tier")
    min_tier = str(raw_min).strip().upper() if raw_min is not None and str(raw_min).strip() else "MC-3"
    prep_tier = str(prepared_assurance_tier).strip().upper() if prepared_assurance_tier and str(prepared_assurance_tier).strip() else None
    src_env = os.environ if env is None else env
    host_cli = detect_native_cli(src_env)
    fail = lambda err, tier=None, m_att=False, c_att=False, deg=None: {
        "passed": False, "error": err, "maker_checker_verified": False,
        "assurance_tier": tier, "assurance_label": TIER_LABELS.get(tier) if tier else None,
        "min_policy_tier": min_tier, "host_cli": host_cli, "phase": phase_n,
        "maker_attested": m_att, "checker_attested": c_att, "degraded_reason": deg,
    }
    if not maker or not checker or maker == checker:
        return fail("MAKER_CHECKER_VIOLATION (LAW-14.1): maker_session and checker_session must be non-empty and distinct")
    if phase_n not in ("prepare", "seal"):
        return fail(f"INVALID_MAKER_CHECKER_PHASE: unsupported phase '{phase}'")
    if min_tier not in TIER_RANK:
        return fail(f"INVALID_MIN_MAKER_CHECKER_TIER: unsupported tier '{min_tier}'")
    if prep_tier is not None and prep_tier not in TIER_RANK:
        return fail(f"INVALID_PREPARED_ASSURANCE_TIER: unsupported tier '{prep_tier}'")
    attestations: Dict[str, Dict[str, Any]] = {}
    if state_dir is not None:
        loaded, aerr = load_verified_attestations(state_dir)
        if aerr or loaded is None:
            return fail(aerr or "SESSION_ATTESTATION_HMAC_INVALID")
        attestations = loaded
    cur_conv = resolve_runtime_session_id(src_env, payload)
    maker_rec, checker_rec = _lookup_attestation(attestations, maker), _lookup_attestation(attestations, checker)
    cur_rec = _lookup_attestation(attestations, cur_conv) if cur_conv else None
    maker_conv, checker_conv = _conv_of(maker_rec, maker), _conv_of(checker_rec, checker)
    maker_hook = _is_hook_rec(maker_rec)
    checker_role = normalize_role_id(str((checker_rec or {}).get("role_id") or ""))
    checker_hook = _is_hook_rec(checker_rec) and (checker_role in _CHECKER_ROLES) and (checker_rec.get("saw_write") is False) and (checker_conv != maker_conv)
    same_conv = maker_rec is not None and checker_rec is not None and maker_conv == checker_conv
    checker_wrote = checker_rec is not None and checker_rec.get("saw_write") is True
    cur_rec_conv = _conv_of(cur_rec, cur_conv) if cur_rec is not None else cur_conv
    cur_role, cur_saw_write = normalize_role_id(str((cur_rec or {}).get("role_id") or "")), bool(cur_rec is not None and cur_rec.get("saw_write") is True)
    matches_checker = cur_rec is not None and ((checker == cur_conv) or (checker_conv == cur_rec_conv))
    matches_maker = cur_rec is not None and ((maker == cur_conv) or (maker_conv == cur_rec_conv))
    cur_orch = _is_hook_rec(cur_rec) and cur_role == "orchestrator" and (not matches_checker) and ((not cur_saw_write) or maker_hook or matches_maker)
    if (same_conv or checker_wrote or cur_rec is not None) and (spoof_err := classify_anti_spoof(phase=phase_n, cur_role=(cur_role if cur_rec is not None else "orchestrator"), cur_saw_write=(cur_saw_write if cur_rec is not None else False), matches_maker=matches_maker, matches_checker=matches_checker, maker_hook=maker_hook, checker_hook=checker_hook, same_conv=same_conv, checker_wrote=checker_wrote)):
        return fail(spoof_err, m_att=maker_hook, c_att=checker_hook)
    scoped_hook_write = (prep_tier == "MC-1") or (maker_rec is not None and _is_hook_rec(maker_rec) and maker_rec.get("saw_write") is True) or (checker_rec is not None and _is_hook_rec(checker_rec) and checker_rec.get("saw_write") is True) or any(_is_hook_rec(e) and e.get("saw_write") is True for e in attestations.values())
    tier, deg_reason, terr = _resolve_assurance_tier(phase_n, host_cli, maker_hook=maker_hook, checker_hook=checker_hook, cur_orch=cur_orch, has_active_hook_writes=scoped_hook_write)
    if terr or tier is None:
        return fail(terr or "MAKER_CHECKER_UNATTESTED_CHECKER_SPOOF", m_att=maker_hook, c_att=checker_hook)
    if phase_n == "seal" and prep_tier is not None and TIER_RANK[tier] > TIER_RANK[prep_tier]:
        return fail(f"MAKER_CHECKER_TIER_DOWNGRADE_FORBIDDEN (LAW-14.1): cannot downgrade assurance from prepared '{prep_tier}' to '{tier}' at seal", tier=tier, m_att=maker_hook, c_att=checker_hook, deg=deg_reason)
    if not tier_satisfies_policy(tier, min_tier):
        return fail(f"MAKER_CHECKER_TIER_BELOW_POLICY (MAKER_CHECKER_ASSURANCE_BELOW_MIN, LAW-14.1): tier '{tier}' ({TIER_LABELS[tier]}) is weaker than required policy minimum '{min_tier}'", tier=tier, m_att=maker_hook, c_att=checker_hook, deg=deg_reason)
    return {
        "passed": True, "error": None, "maker_checker_verified": True,
        "assurance_tier": tier, "assurance_label": TIER_LABELS[tier],
        "min_policy_tier": min_tier, "host_cli": host_cli, "phase": phase_n,
        "maker_attested": maker_hook, "checker_attested": checker_hook, "degraded_reason": deg_reason,
    }


__all__ = [
    "CLI_ENV_ATTESTED_CLIS", "HOOK_ATTESTED_CLIS", "TIER_LABELS", "TIER_RANK",
    "classify_anti_spoof", "evaluate_maker_checker_assurance", "load_verified_attestations",
    "record_session_attestation", "resolve_runtime_session_id", "tier_satisfies_policy",
]
