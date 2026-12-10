"""Open Ecosystem Slot validation, permission guard & safe probes (LAW-01, LAW-02, LAW-03, LAW-17)."""
from __future__ import annotations

import re, shlex, shutil, subprocess
from pathlib import Path
from typing import Any, Dict, FrozenSet, List

from onegov.common import is_agent_session, is_int, redact_secrets
from onegov.schema_check import validate_against_schema

SIDE_EFFECT_RANK: Dict[str, int] = {"read_only": 0, "workspace_write": 1, "external_side_effect": 2}
RED_LINE_ACTIONS: FrozenSet[str] = frozenset({"deploy_prod", "publish_prod", "delete_prod_data", "drop_prod_db", "exfiltrate_secret", "bypass_gate", "kubectl_apply_prod"})
_BLIND_CHECKER_ROLES: FrozenSet[str] = frozenset({"reviewer", "verifier", "arbitrator"})
_DELIM_NORM_RE, _PART_SPLIT_RE, _SEG_SPLIT_RE = re.compile(r"[-./\s]+"), re.compile(r"[\s=,;:]+|__+"), re.compile(r"[/.]+")
_DESTRUCTIVE_TARGET_RE = re.compile(r"(?:\brm\b(?=[^\n]*(?:-[a-z]*r|--recursive))[^\n]*\s+/(?:\*|\s|$)|\bgit\s+push\b[^\n]*(?:\s(?:--force|--force-with-lease|-f)\b|\s\+[^\s]+)|\bdrop\s+(?:database|table|schema)\b|\btruncate\s+table\b|\bmkfs\.[a-z0-9]+\b|\bdd\s+[^\n]*\bof=/dev/)", re.I)
_FALLBACK_MODES = {"degrade_to_core", "warn_and_skip", "block_and_ask_owner"}
_UNSAFE_SHELL_RE = re.compile(r"[;&|`$><\n\r]")
_BLOCKED_PROBE_EXES = {
    "sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "python", "python2", "python3", "pypy", "pypy3",
    "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "pwsh", "rm", "mv", "dd", "curl", "wget",
    "eval", "exec", "env", "xargs", "sudo", "su", "chmod", "chown", "tee", "nc", "ncat", "socat", "ssh", "scp",
    "rsync", "make", "gmake", "cmake", "just", "rake", "npm", "yarn", "pnpm", "cargo", "go", "awk", "sed", "find",
    "open", "osascript", "sqlite3",
}
_BLOCKED_INTERP_RE = re.compile(r"^(?:python|ruby|perl|php|node|bash|zsh|sh)\d*(?:\.\d+)*$")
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
    """Validate an ecosystem slot descriptor directly against schemas/ecosystem-slot.schema.json."""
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
    """Enforce Red Line guard & Boolean Subset-Product Lattice at pre_action (LAW-01/02/17)."""
    slot_id, slot_cls = (str(slot.get("slot_id") or ""), str(slot.get("side_effect_class") or "")) if isinstance(slot, dict) else ("", "")
    base = {"slot_id": slot_id, "side_effect_class": slot_cls, "role_max_side_effect": role_max_side_effect}
    if _is_red_line_slot(slot):
        return {"allowed": False, **base, "reason": "PHYSICAL_RED_LINE_FORBIDDEN"}
    if errors := validate_slot_descriptor(slot):
        return {"allowed": False, **base, "reason": "INVALID_SLOT_DESCRIPTOR", "errors": errors}
    if role_max_side_effect not in SIDE_EFFECT_RANK:
        return {"allowed": False, **base, "reason": "INVALID_ROLE_MAX_SIDE_EFFECT"}
    if slot_cls == "read_only":
        return {"allowed": True, **base, "reason": "ALLOWED"}
    if slot_cls == "workspace_write":
        return {"allowed": True, **base, "reason": "ALLOWED"} if role_max_side_effect == "workspace_write" else {"allowed": False, **base, "reason": f"SIDE_EFFECT_EXCEEDS_ROLE_CAP: {slot_cls} > {role_max_side_effect}"}
    if slot_cls != "external_side_effect":
        return {"allowed": False, **base, "reason": f"INVALID_SIDE_EFFECT_CLASS: {slot_cls}"}
    eff_role = (role_id or "").strip()
    core_role = (base_role_id or "").strip() or eff_role
    if blind_active and core_role in _BLIND_CHECKER_ROLES:
        return {"allowed": False, **base, "reason": "BLIND_ROLE_EXTERNAL_FORBIDDEN"}
    eco = policy.get("ecosystem") if isinstance(policy, dict) else None
    raw_allow = eco.get("allowed_external_side_effect_slots") if isinstance(eco, dict) else None
    allowlist = {str(x) for x in raw_allow} if isinstance(raw_allow, (list, tuple, set, frozenset)) else set()
    non_blind = core_role not in _BLIND_CHECKER_ROLES
    allow_plain = non_blind and (slot_id in allowlist) and (role_max_side_effect != "read_only" or core_role == "orchestrator")
    allow_scoped = non_blind and ((bool(eff_role) and f"{eff_role}:{slot_id}" in allowlist) or (bool(core_role) and f"{core_role}:{slot_id}" in allowlist))
    eff_owner = bool(owner_approved) and (not is_agent_session())
    if not (allow_plain or allow_scoped or eff_owner):
        rsn = "AGENT_SELF_APPROVAL_FORBIDDEN" if (owner_approved and is_agent_session()) else "EXTERNAL_SIDE_EFFECT_NOT_ALLOWLISTED"
        return {"allowed": False, **base, "reason": rsn}
    return {"allowed": True, **base, "reason": "ALLOWED"}


def probe_slot_availability(slot: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    """Run availability_probe safely with blocked-exe guard & read-only probe args (LAW-17.3)."""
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
    base = Path(exe).name.lower()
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
        proc = subprocess.run([found, *argv[1:]], capture_output=True, text=True, timeout=timeout_sec, check=False)
        return _res(True, (proc.stdout or proc.stderr or "ok").strip()[:200]) if proc.returncode == 0 else _res(False, f"exit_code={proc.returncode}")
    except (subprocess.SubprocessError, OSError) as exc:
        return _res(False, f"{type(exc).__name__}:{exc}")


__all__ = ["SIDE_EFFECT_RANK", "RED_LINE_ACTIONS", "validate_slot_descriptor", "check_slot_permission", "probe_slot_availability", "redact_secrets"]
