from __future__ import annotations

import json
import os
from enum import Enum
from typing import Any, FrozenSet, Mapping, Optional, Tuple

CORE_ROLE_IDS: Tuple[str, ...] = (
    "orchestrator",
    "architect",
    "scout",
    "builder",
    "debugger",
    "reviewer",
    "verifier",
    "arbitrator",
)

FORBIDDEN_SUBAGENT_ROLES: FrozenSet[str] = frozenset({"orchestrator", "owner"})


class SessionKind(str, Enum):
    HUMAN_OWNER = "human_owner"
    DELEGATED_ROLE = "delegated_role"
    EXPLICIT_UNLABELED_AGENT = "explicit_unlabeled_agent"
    NATIVE_CLI_TOP_LEVEL_AGENT = "native_cli_top_level_agent"


NATIVE_CLI_ENV_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("CLAUDECODE", "claude-code"),
    ("CLAUDE_CODE_ENTRYPOINT", "claude-code"),
    ("ANTIGRAVITY_AGENT", "antigravity"),
    ("ANTIGRAVITY_CONVERSATION_ID", "antigravity"),
    ("ANTIGRAVITY_TRAJECTORY_ID", "antigravity"),
    ("ANTIGRAVITY_SOURCE_METADATA", "antigravity"),
    ("GEMINI_CLI", "gemini-cli"),
    ("CURSOR_AGENT", "cursor"),
    ("CURSOR_TRACE_ID", "cursor"),
    ("CODEX_CI", "codex"),
    ("CODEX_SANDBOX", "codex"),
    ("CODEX_THREAD_ID", "codex"),
    ("OPENCODE", "opencode"),
    ("OPENCODE_SESSION_ID", "opencode"),
)

NATIVE_CLI_ENV_KEYS: FrozenSet[str] = frozenset(k for k, _ in NATIVE_CLI_ENV_MARKERS)
OFFICIAL_CLIS: FrozenSet[str] = frozenset(cli for _, cli in NATIVE_CLI_ENV_MARKERS)
_EXTRA_CLI_AGENT_ENV_KEY = "ONEGOV_CLI_AGENT"
_FALSY_ENV_VALUES: FrozenSet[str] = frozenset({"", "0", "false", "no", "off"})
_CONV_KEYS: Tuple[str, ...] = ("conversationId", "conversation_id", "sessionId", "session_id")
_ROOT_KEYS: Tuple[str, ...] = (
    "rootConversationId",
    "root_conversation_id",
    "parentConversationId",
    "parent_conversation_id",
    "rootSessionId",
    "root_session_id",
    "parentSessionId",
    "parent_session_id",
)
_TRUSTED_META_KEYS: Tuple[str, ...] = ("sourceMetadata", "source_metadata", "metadata")


def _env_truthy(raw: Optional[str]) -> bool:
    return (raw or "").strip().lower() not in _FALSY_ENV_VALUES


def _clean_session_id(raw: Any) -> Optional[str]:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, (str, int)):
        s = str(raw).strip()
        return s if s else None
    return None


def _parse_meta_dict(raw: Any) -> Optional[Mapping[str, Any]]:
    if isinstance(raw, Mapping):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _ids_from_meta(meta: Optional[Mapping[str, Any]]) -> Tuple[Optional[str], Optional[str], bool]:
    if not isinstance(meta, Mapping):
        return None, None, False
    cid = next((v for k in _CONV_KEYS if (v := _clean_session_id(meta.get(k)))), None)
    rid = next((v for k in _ROOT_KEYS if (v := _clean_session_id(meta.get(k)))), None)
    sub_flag = (meta.get("is_subagent") is True) or (meta.get("isSubagent") is True)
    for mk in _TRUSTED_META_KEYS:
        sub_m = _parse_meta_dict(meta.get(mk))
        if sub_m is None:
            continue
        cid = cid or next((v for k in _CONV_KEYS if (v := _clean_session_id(sub_m.get(k)))), None)
        rid = rid or next((v for k in _ROOT_KEYS if (v := _clean_session_id(sub_m.get(k)))), None)
        sub_flag = sub_flag or (sub_m.get("is_subagent") is True) or (sub_m.get("isSubagent") is True)
    return cid, rid, sub_flag


def extract_session_identity(
    env: Optional[Mapping[str, str]] = None,
    payload: Optional[Mapping[str, Any]] = None,
) -> Tuple[Optional[str], Optional[str], bool]:
    src = os.environ if env is None else env
    m_cid, m_rid, m_sub = _ids_from_meta(_parse_meta_dict(src.get("ANTIGRAVITY_SOURCE_METADATA")))
    e_cid = m_cid or _clean_session_id(src.get("ANTIGRAVITY_CONVERSATION_ID"))
    e_rid = m_rid or _clean_session_id(src.get("ANTIGRAVITY_ROOT_CONVERSATION_ID"))
    p_cid, p_rid, p_sub = _ids_from_meta(payload) if isinstance(payload, Mapping) else (None, None, False)
    conv_id = e_cid or p_cid
    root_id = e_rid or p_rid
    is_sub = bool(
        (e_cid and e_rid and e_cid != e_rid)
        or (p_cid and p_rid and p_cid != p_rid)
        or (conv_id and root_id and conv_id != root_id)
        or m_sub
        or p_sub
    )
    return conv_id, root_id, is_sub


def is_subagent_session(
    env: Optional[Mapping[str, str]] = None,
    payload: Optional[Mapping[str, Any]] = None,
) -> bool:
    return extract_session_identity(env, payload)[2]


def normalize_role_id(raw: Optional[str]) -> str:
    s = (raw or "").strip().lower()
    if not s:
        return ""
    while s.startswith("1gov-") and len(s) > 5:
        s = s[5:]
    return s


def detect_native_cli(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    src = os.environ if env is None else env
    for key, cli_name in NATIVE_CLI_ENV_MARKERS:
        if _env_truthy(src.get(key)):
            return cli_name
    extra_raw = src.get(_EXTRA_CLI_AGENT_ENV_KEY)
    if _env_truthy(extra_raw):
        cleaned = (extra_raw or "").strip().lower()
        return cleaned if cleaned in OFFICIAL_CLIS else "cli-agent"
    return None


def classify_session(
    env: Optional[Mapping[str, str]] = None,
    explicit_role: Optional[str] = None,
    *,
    is_subagent: Optional[bool] = None,
) -> Tuple[SessionKind, Optional[str], Optional[str]]:
    src = os.environ if env is None else env
    cli = detect_native_cli(src)
    env_role = normalize_role_id(src.get("ONEGOV_ROLE"))
    exp_role = normalize_role_id(explicit_role)
    sess_flag = _env_truthy(src.get("ONEGOV_AGENT_SESSION"))
    _, _, env_sub = extract_session_identity(src)
    if env_sub or is_subagent:
        if env_role:
            if env_role in FORBIDDEN_SUBAGENT_ROLES:
                return SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", cli
            return SessionKind.DELEGATED_ROLE, env_role, cli
        if sess_flag:
            return SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", cli
        if exp_role:
            if exp_role in FORBIDDEN_SUBAGENT_ROLES:
                return SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", cli
            return SessionKind.DELEGATED_ROLE, exp_role, cli
        return SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", cli
    if env_role and env_role != "owner":
        return SessionKind.DELEGATED_ROLE, env_role, cli
    if sess_flag:
        return SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", cli
    if exp_role and exp_role != "owner":
        return SessionKind.DELEGATED_ROLE, exp_role, cli
    if cli is not None:
        return SessionKind.NATIVE_CLI_TOP_LEVEL_AGENT, "orchestrator", cli
    return SessionKind.HUMAN_OWNER, None, None


def is_agent_session_env(
    env: Optional[Mapping[str, str]] = None,
    explicit_role: Optional[str] = None,
) -> bool:
    return classify_session(env, explicit_role)[0] != SessionKind.HUMAN_OWNER


def effective_session_role_env(
    env: Optional[Mapping[str, str]] = None,
    explicit_role: Optional[str] = None,
) -> Optional[str]:
    return classify_session(env, explicit_role)[1]


effective_session_role = effective_session_role_env
is_agent_session = is_agent_session_env

__all__ = [
    "CORE_ROLE_IDS",
    "FORBIDDEN_SUBAGENT_ROLES",
    "NATIVE_CLI_ENV_KEYS",
    "NATIVE_CLI_ENV_MARKERS",
    "OFFICIAL_CLIS",
    "SessionKind",
    "classify_session",
    "detect_native_cli",
    "effective_session_role",
    "effective_session_role_env",
    "extract_session_identity",
    "is_agent_session",
    "is_agent_session_env",
    "is_subagent_session",
    "normalize_role_id",
]
