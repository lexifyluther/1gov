from __future__ import annotations

import re, shlex, shutil, subprocess
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from onegov.common import is_agent_session, is_int, normalize_role_id, redact_secrets
from onegov.platform_compat import strip_exe_suffix, utf8_subprocess_kwargs
from onegov.roles_session import detect_native_cli
from onegov.schema_check import validate_against_schema

SIDE_EFFECT_RANK: Dict[str, int] = {"read_only": 0, "workspace_write": 1, "external_side_effect": 2}
RED_LINE_ACTIONS: FrozenSet[str] = frozenset({"deploy_prod", "publish_prod", "delete_prod_data", "drop_prod_db", "exfiltrate_secret", "bypass_gate", "kubectl_apply_prod"})
_BLIND_CHECKER_ROLES: FrozenSet[str] = frozenset({"reviewer", "verifier", "arbitrator"})
_DELIM_NORM_RE, _PART_SPLIT_RE, _SEG_SPLIT_RE = re.compile(r"[-./\s]+"), re.compile(r"[\s=,;:]+|__+"), re.compile(r"[/.]+")
_DESTRUCTIVE_TARGET_RE = re.compile(r"(?:\brm\b(?=[^\n]*(?:-[a-z]*r|--recursive))[^\n]*\s+/(?:\*|\s|$)|\bgit\s+push\b[^\n]*(?:\s(?:--force|--force-with-lease|-f)\b|\s\+[^\s]+)|\bdrop\s+(?:database|table|schema)\b|\btruncate\s+table\b|\bmkfs\.[a-z0-9]+\b|\bdd\s+[^\n]*\bof=/dev/)", re.I)
_FALLBACK_MODES = {"degrade_to_core", "warn_and_skip", "block_and_ask_owner"}
_UNSAFE_SHELL_RE = re.compile(r"[;&|`$><\n\r]")
_BLOCKED_PROBE_EXES = {
    "sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32",
    "python", "python2", "python3", "pypy", "pypy3",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "rm", "mv", "dd", "curl", "wget",
    "eval", "exec", "env", "xargs", "sudo", "su", "chmod", "chown", "tee", "nc", "ncat", "socat", "ssh", "scp",
    "rsync", "make", "gmake", "cmake", "just", "rake", "npm", "yarn", "pnpm", "cargo", "go", "awk", "sed", "find",
    "open", "osascript", "sqlite3",
}
_BLOCKED_INTERP_RE = re.compile(r"^(?:python|ruby|perl|php|node|bash|zsh|sh|powershell|pwsh|cmd)\d*(?:\.\d+)*$")
_SAFE_PROBE_ARGS = {"--version", "-v", "-V", "--help", "-h", "--status", "--ping", "--health", "--check"}


def _norm_token(text: str) -> str:
    return _DELIM_NORM_RE.sub("_", text.strip().lower()).strip("_")

def _matches_red_line_text(text: str) -> bool:
    if _norm_token(text) in RED_LINE_ACTIONS:
        return True
    parts = [p for p in _PART_SPLIT_RE.split(text) if p]
    norms = [_norm_token(p) for p in parts]
    for part, norm in zip(parts, norms):
        if norm in RED_LINE_ACTIONS or (("/" in part or "." in part) and any(_norm_token(s) in RED_LINE_ACTIONS for s in _SEG_SPLIT_RE.split(part))):
            return True
    return any("_".join(norms[i : i + w]) in RED_LINE_ACTIONS for w in (2, 3) for i in range(len(norms) - w + 1))

def _is_red_line_slot(slot: Any) -> bool:
    if not isinstance(slot, dict):
        return False
    if slot.get("red_line") is True:
        return True
    cands: List[str] = [v for k in ("slot_id", "display_name") if isinstance((v := slot.get(k)), str)]
    if isinstance(tags := slot.get("capability_tags"), list):
        cands.extend(t for t in tags if isinstance(t, str))
    inv = slot.get("invocation") if isinstance(slot.get("invocation"), dict) else {}
    if isinstance(tgt := inv.get("target"), str):
        cands.append(tgt)
    for raw_args in (slot.get("args_template"), inv.get("args_template")):
        if isinstance(raw_args, list) and (sargs := [a for a in raw_args if isinstance(a, str)]):
            cands.extend([*sargs, " ".join(sargs), *([" ".join([tgt, *sargs])] if isinstance(tgt, str) else [])])
    return any(_matches_red_line_text(c) or bool(_DESTRUCTIVE_TARGET_RE.search(c)) for c in cands)


def validate_slot_descriptor(slot: Dict[str, Any]) -> List[str]:
    if not isinstance(slot, dict):
        return ["slot: must be an object"]
    errors = validate_against_schema(slot, "ecosystem-slot.schema.json")
    if isinstance(ap := slot.get("availability_probe"), str) and len(ap.strip()) < 2:
        errors.append("availability_probe: must contain >= 2 non-whitespace characters")
    return list(dict.fromkeys(errors))


def check_slot_permission(
    slot: Dict[str, Any], role_max_side_effect: str, policy: Dict[str, Any], owner_approved: bool = False,
    *, role_id: str = "", base_role_id: str = "", blind_active: bool = False,
) -> Dict[str, Any]:
    slot_id, slot_cls = (str(slot.get("slot_id") or ""), str(slot.get("side_effect_class") or "")) if isinstance(slot, dict) else ("", "")
    base = {"slot_id": slot_id, "side_effect_class": slot_cls, "role_max_side_effect": role_max_side_effect}
    if _is_red_line_slot(slot):
        return {"allowed": False, **base, "reason": "PHYSICAL_RED_LINE_FORBIDDEN"}
    if errors := validate_slot_descriptor(slot):
        return {"allowed": False, **base, "reason": "INVALID_SLOT_DESCRIPTOR", "errors": errors}
    if role_max_side_effect not in SIDE_EFFECT_RANK:
        return {"allowed": False, **base, "reason": "INVALID_ROLE_MAX_SIDE_EFFECT"}
    if slot_cls not in SIDE_EFFECT_RANK:
        return {"allowed": False, **base, "reason": f"INVALID_SIDE_EFFECT_CLASS: {slot_cls}"}
    if SIDE_EFFECT_RANK[slot_cls] > SIDE_EFFECT_RANK[role_max_side_effect]:
        return {"allowed": False, **base, "reason": f"SIDE_EFFECT_EXCEEDS_ROLE_CAP: {slot_cls} > {role_max_side_effect}"}
    if slot_cls in ("read_only", "workspace_write"):
        return {"allowed": True, **base, "reason": "ALLOWED"}
    eff_role = (role_id or "").strip()
    core_role = (base_role_id or "").strip() or eff_role
    if blind_active and core_role in _BLIND_CHECKER_ROLES:
        return {"allowed": False, **base, "reason": "BLIND_ROLE_EXTERNAL_FORBIDDEN"}
    eco = policy.get("ecosystem") if isinstance(policy, dict) else None
    raw_allow = eco.get("allowed_external_side_effect_slots") if isinstance(eco, dict) else None
    allowlist = {str(x) for x in raw_allow} if isinstance(raw_allow, (list, tuple, set, frozenset)) else set()
    non_blind = core_role not in _BLIND_CHECKER_ROLES
    allow_plain = non_blind and (slot_id in allowlist)
    allow_scoped = non_blind and ((bool(eff_role) and f"{eff_role}:{slot_id}" in allowlist) or (bool(core_role) and f"{core_role}:{slot_id}" in allowlist))
    eff_owner = bool(owner_approved) and (not is_agent_session())
    if not (allow_plain or allow_scoped or eff_owner):
        rsn = "AGENT_SELF_APPROVAL_FORBIDDEN" if (owner_approved and is_agent_session()) else "EXTERNAL_SIDE_EFFECT_NOT_ALLOWLISTED"
        return {"allowed": False, **base, "reason": rsn}
    return {"allowed": True, **base, "reason": "ALLOWED"}


def probe_slot_availability(slot: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    slot_id = str(slot.get("slot_id", "unknown")) if isinstance(slot, dict) else "unknown"
    eco = policy.get("ecosystem", {}) if isinstance(policy, dict) else {}
    default_fb = str(eco.get("missing_slot_default_behavior", "degrade_to_core"))
    fb = str(slot.get("fallback_mode") or default_fb) if isinstance(slot, dict) else default_fb
    fb = fb if fb in _FALLBACK_MODES else default_fb
    probe = str(slot.get("availability_probe", "")).strip() if isinstance(slot, dict) else ""
    def _res(ok: bool, detail: str) -> Dict[str, Any]:
        return {"available": ok, "slot_id": slot_id, "fallback_action": None if ok else fb, "detail": detail}
    if not probe:
        return _res(False, "empty_probe")
    if probe.startswith("cli_host:"):
        parts = probe.split(":")
        target_cli = parts[1].strip().lower() if len(parts) >= 2 else ""
        active = (detect_native_cli() or "").strip().lower()
        ok = bool(target_cli) and (target_cli == "*" or active == target_cli)
        return _res(ok, f"cli_host={active or 'none'} expected={target_cli}")
    if probe.startswith("path:"):
        ok = Path(probe[5:].strip()).expanduser().exists()
        return _res(ok, f"path_exists={ok}")
    if _UNSAFE_SHELL_RE.search(probe):
        return _res(False, "unsafe_probe_syntax")
    try:
        argv = shlex.split(probe)
    except ValueError as exc:
        return _res(False, f"parse_error:{exc}")
    if not argv:
        return _res(False, "empty_argv")
    exe = argv[0]
    if Path(exe).name.lower() == "which" and len(argv) == 2:
        exe, argv = argv[1], [argv[1]]
    if "/" in exe or "\\" in exe:
        return _res(False, f"blocked_path_probe_executable:{exe}")
    base = strip_exe_suffix(Path(exe).name.lower())
    if base in _BLOCKED_PROBE_EXES or _BLOCKED_INTERP_RE.match(base):
        return _res(False, f"blocked_probe_executable:{Path(exe).name}")
    if not (found := shutil.which(exe)):
        return _res(False, f"executable_not_found:{exe}")
    if len(argv) == 1:
        return _res(True, f"executable_found:{found}")
    if len(argv) > 3 or any(arg not in _SAFE_PROBE_ARGS for arg in argv[1:]):
        return _res(False, f"unsafe_probe_args:{argv[1:]}")
    raw_to = slot.get("timeout_sec", 10) if isinstance(slot, dict) else 10
    timeout_sec = max(1, min(int(raw_to) if is_int(raw_to) else 10, 15))
    try:
        proc = subprocess.run([found, *argv[1:]], capture_output=True, timeout=timeout_sec, check=False, **utf8_subprocess_kwargs())
        return _res(True, (proc.stdout or proc.stderr or "ok").strip()[:200]) if proc.returncode == 0 else _res(False, f"exit_code={proc.returncode}")
    except (subprocess.SubprocessError, OSError) as exc:
        return _res(False, f"{type(exc).__name__}:{exc}")


_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_MCP_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]*\Z")
_MCP_TOKEN_SPLIT_RE = re.compile(r"[_:\-.]+")
_MCP_SECRET_TOKENS: FrozenSet[str] = frozenset({
    "secret", "secrets", "credential", "credentials", "cred", "creds",
    "token", "tokens", "env", "dotenv", "apikey", "secretkey", "privatekey",
    "accesskey", "password", "passwords", "passwd", "passphrase",
    "private", "privkey", "keychain", "vault", "kms", "hsm", "ssm",
    "keymanager", "secretsmanager", "awssecrets",
    "cookie", "cookies", "ssh", "kubeconfig", "pem", "oauth", "bearer", "jwt",
})
_MCP_SECRET_COMPOUNDS: FrozenSet[str] = frozenset({
    "key_manager", "secret_manager", "secrets_manager", "aws_secrets",
    "api_key", "api_keys", "access_key", "access_keys", "secret_key", "secret_keys",
    "private_key", "private_keys", "ssh_key", "ssh_keys",
    "auth_token", "session_token", "env_var", "env_vars", "client_secret",
    "signing_key", "encryption_key", "master_key", "kms_key", "service_account",
})
_MCP_MUTATING_TOKENS: FrozenSet[str] = frozenset({
    "write", "edit", "update", "create", "delete", "del", "remove", "rm", "drop",
    "put", "post", "patch", "set", "unset", "add", "append", "insert", "upsert",
    "save", "store", "commit", "push", "publish", "unpublish", "deploy", "apply",
    "exec", "execute", "run", "eval", "shell", "cmd", "command", "spawn",
    "start", "stop", "kill", "restart", "cancel", "close", "open",
    "install", "uninstall", "rotate", "revoke", "mint", "send", "notify", "email", "sms",
    "upload", "import", "migrate", "reset", "clear", "purge", "truncate",
    "chmod", "chown", "rename", "move", "mv", "copy", "cp", "archive", "restore", "rollback",
    "approve", "reject", "resolve", "assign", "unassign", "trigger", "invoke", "call",
    "mutate", "modify", "change", "generate", "build", "render", "export", "download", "pull",
    "fork", "branch", "merge", "tag", "comment", "reply", "sign", "unlock", "lock",
    "enable", "disable", "switch", "use", "login", "logout", "auth", "connect", "bind", "unbind",
    "record", "log", "pay", "charge", "refund", "transfer", "buy", "purchase",
})
_MCP_RO_EXACT: FrozenSet[str] = frozenset({
    "whoami", "ping", "health", "healthcheck", "status", "version", "info",
    "metadata", "schema", "capabilities", "help",
    "search", "query", "fetch", "inspect", "list", "read", "get",
})
_MCP_RO_PREFIXES: Tuple[str, ...] = (
    "get_", "list_", "read_", "search_", "find_", "query_", "fetch_", "lookup_",
    "inspect_", "describe_", "show_", "view_", "check_", "count_", "preview_",
    "analyze_", "audit_", "compare_", "trace_", "observe_", "discover_",
    "verify_", "validate_", "stat_", "status_",
)
_MCP_BLIND_CONTAM_TOKENS: FrozenSet[str] = frozenset({
    "comment", "comments", "pr", "prs", "review", "reviews", "reviewer",
    "discussion", "discussions", "thread", "threads", "note", "notes",
    "narrative", "persuasion", "rationale", "handoff", "handoffs",
    "logs", "logfile", "transcript", "transcripts", "chat", "chats",
    "message", "messages", "conversation", "conversations", "feedback",
})
_MCP_BLIND_CONTAM_COMPOUNDS: FrozenSet[str] = frozenset({
    "pull_request", "pull_requests", "merge_request", "merge_requests",
    "code_review", "build_log", "test_log", "audit_log", "change_log",
})


def _parse_mcp_server_method(tool_name: str) -> Optional[Tuple[str, str]]:
    if not isinstance(tool_name, str) or not tool_name or ".." in tool_name or not _MCP_NAME_RE.match(tool_name):
        return None
    if tool_name.lower().startswith("mcp__"):
        parts = tool_name.split("__")
        if len(parts) < 3 or any(not p for p in parts):
            return None
        server, method = parts[1], "_".join(parts[2:])
    elif ":" in tool_name:
        server, method = tool_name.split(":", 1)
        if not server or not method or ":" in method:
            return None
    else:
        return None
    if not (server[0].isalnum() and method[0].isalnum()):
        return None
    return server, method


def _split_mcp_tokens(text: str) -> Tuple[str, Tuple[str, ...]]:
    split_camel = _CAMEL_RE.sub("_", text)
    tokens = tuple(t for t in _MCP_TOKEN_SPLIT_RE.split(split_camel.lower()) if t)
    return "_".join(tokens), tokens


def _has_token_compound(tokens: Tuple[str, ...], targets: FrozenSet[str]) -> bool:
    return any("_".join(tokens[i : i + w]) in targets for w in (2, 3) for i in range(len(tokens) - w + 1))


def _matches_mcp_secret(tokens: Tuple[str, ...]) -> bool:
    return any(t in _MCP_SECRET_TOKENS for t in tokens) or _has_token_compound(tokens, _MCP_SECRET_COMPOUNDS)


def _matches_mcp_blind_contam(tokens: Tuple[str, ...]) -> bool:
    return any(t in _MCP_BLIND_CONTAM_TOKENS for t in tokens) or _has_token_compound(tokens, _MCP_BLIND_CONTAM_COMPOUNDS)


def _has_mcp_mutating_token(tokens: Tuple[str, ...]) -> bool:
    for idx, tok in enumerate(tokens):
        if tok in _MCP_MUTATING_TOKENS:
            if tok in ("pull", "merge") and idx + 1 < len(tokens) and tokens[idx + 1] in ("request", "requests"):
                continue
            return True
    return False


def classify_auto_discovered_mcp_tool(
    tool_name: str,
    policy: Optional[Dict[str, Any]],
    *,
    role_id: str = "",
    base_role_id: str = "",
    blind_active: bool = False,
) -> Tuple[bool, str]:
    eco = policy.get("ecosystem") if isinstance(policy, dict) else None
    if isinstance(eco, dict) and "auto_discover_read_only_slots" in eco and eco.get("auto_discover_read_only_slots") is not True:
        return False, "AUTO_DISCOVER_READ_ONLY_DISABLED"
    parsed = _parse_mcp_server_method(tool_name)
    if parsed is None:
        return False, "INVALID_MCP_TOOL_NAME"
    server_raw, method_raw = parsed
    server_norm, server_tokens = _split_mcp_tokens(server_raw)
    method_norm, method_tokens = _split_mcp_tokens(method_raw)
    if not server_tokens or not method_tokens:
        return False, "INVALID_MCP_TOOL_NAME"
    if (
        _matches_red_line_text(tool_name)
        or _matches_red_line_text(server_norm)
        or _matches_red_line_text(method_norm)
        or _has_token_compound(server_tokens, RED_LINE_ACTIONS)
        or _has_token_compound(method_tokens, RED_LINE_ACTIONS)
    ):
        return False, "PHYSICAL_RED_LINE_FORBIDDEN"
    if _matches_mcp_secret(server_tokens) or _matches_mcp_secret(method_tokens):
        return False, "FORBIDDEN_MCP_SECRET_READ"
    if _has_mcp_mutating_token(method_tokens):
        return False, "UNMAPPED_EXTERNAL_MCP_TOOL"
    if not (method_norm in _MCP_RO_EXACT or method_norm.startswith(_MCP_RO_PREFIXES)):
        return False, "UNMAPPED_EXTERNAL_MCP_TOOL"
    eff_role = normalize_role_id(role_id) if role_id else ""
    core_role = normalize_role_id(base_role_id) if base_role_id else eff_role
    if core_role == "arbitrator":
        return False, "FORBIDDEN_ARBITRATOR_MCP_READ"
    is_blind = (core_role == "reviewer") or (blind_active and (core_role in _BLIND_CHECKER_ROLES or not core_role))
    if is_blind and (_matches_mcp_blind_contam(server_tokens) or _matches_mcp_blind_contam(method_tokens)):
        return False, "FORBIDDEN_BLIND_MCP_CONTAMINATION"
    return True, "AUTO_DISCOVERED_READ_ONLY"


__all__ = [
    "SIDE_EFFECT_RANK", "RED_LINE_ACTIONS", "validate_slot_descriptor",
    "check_slot_permission", "probe_slot_availability", "classify_auto_discovered_mcp_tool", "redact_secrets",
]
