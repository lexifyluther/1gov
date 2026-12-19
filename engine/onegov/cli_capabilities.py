from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import read_json, resolve_worktree_anchor
from onegov.ecosystem import check_slot_permission, probe_slot_availability
from onegov.platform_compat import safe_home_dir
from onegov.roles_data import load_role_capability
from onegov.roles_project import is_project_slot_trusted
from onegov.roles_render import HOOK_FILTERED_CLIS
from onegov.roles_session import detect_native_cli
from onegov.yamlish import load_yaml_file

_BROWSER_MCP_KWS = ("playwright", "browser", "puppeteer", "chrome", "devtools")


def _is_authentic_plugin_repo(repo: Path) -> bool:
    p_real, r_real = Path(os.path.realpath(str(PLUGIN_ROOT))), Path(os.path.realpath(str(repo)))
    if (r_real / "config").is_symlink() or not (r_real / "engine" / "onegov" / "cli.py").is_file():
        return False
    if r_real == p_real:
        return True
    (p_anc, p_cg), (r_anc, r_cg) = resolve_worktree_anchor(p_real), resolve_worktree_anchor(r_real)
    return bool(p_cg is not None and r_cg is not None and p_cg == r_cg and p_anc == r_anc)


def _load_builtin_native_slots(repo: Path) -> List[Dict[str, Any]]:
    cands = [Path(repo) / "config" / "native-slots.yaml", Path(PLUGIN_ROOT) / "config" / "native-slots.yaml"] if _is_authentic_plugin_repo(repo) else [Path(PLUGIN_ROOT) / "config" / "native-slots.yaml"]
    for fp in cands:
        if fp.is_file() and not fp.is_symlink():
            doc = load_yaml_file(fp)
            if isinstance(doc, dict) and isinstance(doc.get("slots"), list):
                return [s for s in doc["slots"] if isinstance(s, dict)]
    return []


def _load_project_trusted_slots(repo: Path, state_dir: Path) -> List[Dict[str, Any]]:
    sdir = Path(repo) / ".1gov" / "slots"
    if not sdir.is_dir() or sdir.is_symlink():
        return []
    out: List[Dict[str, Any]] = []
    for fp in sorted(sdir.iterdir()):
        if not fp.is_file() or fp.is_symlink() or fp.suffix.lower() not in (".yaml", ".yml", ".json"):
            continue
        trusted, _ = is_project_slot_trusted(repo, state_dir, fp)
        if not trusted:
            continue
        try:
            doc = json.loads(fp.read_text(encoding="utf-8")) if fp.suffix.lower() == ".json" else load_yaml_file(fp)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict) and doc.get("slot_id"):
            out.append({**doc, "_source": "project_trusted"})
    return out


def load_native_slots(repo: Path, state_dir: Path, policy: Mapping[str, Any]) -> List[Dict[str, Any]]:
    eco = policy.get("ecosystem") if isinstance(policy.get("ecosystem"), Mapping) else {}
    if eco.get("cli_native_enabled") is False:
        return []
    disabled = {str(x).strip().lower() for x in (eco.get("disabled_cli_native_slots") or []) if str(x).strip()}
    by_id: Dict[str, Dict[str, Any]] = {}
    for slot in _load_builtin_native_slots(repo):
        sid = str(slot.get("slot_id") or "").strip()
        if sid and sid.lower() not in disabled:
            by_id[sid] = {**slot, "_source": "builtin"}
    for slot in _load_project_trusted_slots(repo, state_dir):
        sid = str(slot.get("slot_id") or "").strip()
        if sid and sid.lower() not in disabled:
            by_id[sid] = slot
    return list(by_id.values())


def _probe_mcp_browser_config(repo: Path, host_cli: str) -> Tuple[bool, str]:
    h = safe_home_dir()
    cands: List[Path] = [Path(repo) / ".mcp.json"]
    if host_cli == "claude-code":
        cands.append(h / ".claude.json")
    elif host_cli == "cursor":
        cands.extend([Path(repo) / ".cursor" / "mcp.json", h / ".cursor" / "mcp.json"])
    for fp in cands:
        if not fp.is_file() or fp.is_symlink():
            continue
        try:
            doc = read_json(fp, default=None)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        servers = doc.get("mcpServers") if isinstance(doc.get("mcpServers"), dict) else {}
        for sname in servers:
            if any(kw in str(sname).lower() for kw in _BROWSER_MCP_KWS):
                return True, f"mcp_browser_configured:{fp.name}:{sname}"
    return False, "mcp_browser_not_configured"


def _probe_core_fallback(fallback_chain: Sequence[str]) -> Optional[str]:
    for item in fallback_chain:
        s = str(item or "").strip()
        if s == "core:playwright_headless" and (shutil.which("playwright") or shutil.which("npx")):
            return s
        if s == "core:chrome_headless" and any(shutil.which(b) for b in ("google-chrome", "chromium", "chromium-browser", "chrome")):
            return s
        if s in ("core:read_search", "core:none"):
            return s
    return str(fallback_chain[0]) if fallback_chain else None


def _compute_slot_roles(slot: Dict[str, Any], repo: Path, policy: Dict[str, Any], hook_filtered: bool) -> List[str]:
    nb = slot.get("native_binding") if isinstance(slot.get("native_binding"), dict) else {}
    decl = [str(r).strip() for r in (nb.get("allowed_roles") or []) if str(r).strip()]
    tags = {str(t).strip().lower() for t in (slot.get("capability_tags") or []) if str(t).strip()}
    sub_t = str(nb.get("subagent_type") or "").strip().lower()
    pkind = str(slot.get("provider_kind") or "").strip()
    auth: List[str] = []
    for role_id in decl:
        if role_id == "arbitrator":
            continue
        try:
            cap = load_role_capability(role_id, policy=policy, repo_root=repo)
        except (ValueError, FileNotFoundError):
            continue
        if role_id != "orchestrator":
            if pkind == "cli_native_subagent" and sub_t and sub_t not in (cap.allowed_native_subagents or ()):
                continue
            if pkind == "cli_native_subagent" and not hook_filtered:
                continue
            cap_tags = {t.lower() for t in (cap.allowed_native_capability_tags or ())}
            if tags and not (cap_tags & tags):
                continue
        blind = role_id in ("reviewer", "verifier") and bool((nb.get("guard_constraints") or {}).get("blind_barrier", False))
        clean_slot = {k: v for k, v in slot.items() if not str(k).startswith("_")}
        perm = check_slot_permission(clean_slot, cap.side_effect_class, policy, role_id=role_id, base_role_id=cap.base_role_id, blind_active=blind)
        if perm.get("allowed"):
            auth.append(role_id)
    return auth


def _slot_execution_mode(slot: Mapping[str, Any], active_cli: str, available: bool, hook_filtered: bool, proxy_mode: str) -> str:
    if not available:
        return "core_headless"
    nb = slot.get("native_binding") if isinstance(slot.get("native_binding"), Mapping) else {}
    sub_t = str(nb.get("subagent_type") or "").strip().lower()
    pkind = str(slot.get("provider_kind") or "").strip()
    if pkind == "mcp_server":
        return "mcp_browser"
    if pkind == "cli_native_subagent" and sub_t == "browser":
        if active_cli == "antigravity":
            return "orchestrator_blind_proxy" if proxy_mode == "fallback_only" else "core_headless"
        return "direct_verifier_native" if hook_filtered else "core_headless"
    return "direct_native_tool"


def discover_cli_capabilities(
    repo: Path, state_dir: Path, policy: Dict[str, Any], *, cli_override: Optional[str] = None, role_filter: Optional[str] = None,
) -> Dict[str, Any]:
    active_cli = (cli_override or detect_native_cli() or "none").strip().lower()
    hook_filtered = active_cli in HOOK_FILTERED_CLIS
    ver = policy.get("verification") if isinstance(policy.get("verification"), Mapping) else {}
    proxy_mode = str(ver.get("browser_proxy_mode") or "fallback_only").strip()
    prov_cap = "EP-1" if active_cli == "antigravity" else ("EP-2" if hook_filtered else "EP-3")
    raw_slots = load_native_slots(repo, state_dir, policy)
    out_slots: List[Dict[str, Any]] = []
    for slot in raw_slots:
        nb = slot.get("native_binding") if isinstance(slot.get("native_binding"), dict) else {}
        host_cli = str(nb.get("host_cli") or "*").strip().lower()
        if active_cli != "none" and host_cli not in ("*", active_cli):
            continue
        pkind = str(slot.get("provider_kind") or "").strip()
        if pkind == "mcp_server":
            avail, detail = _probe_mcp_browser_config(repo, active_cli)
        elif str(slot.get("availability_probe") or "").startswith("cli_host:"):
            target_c = str(slot["availability_probe"]).split(":")[1].strip().lower()
            avail, detail = (target_c == "*" or active_cli == target_c), f"cli_host={active_cli}"
        else:
            pr = probe_slot_availability(slot, policy)
            avail, detail = bool(pr.get("available")), str(pr.get("detail") or "")
        auth_roles = _compute_slot_roles(slot, repo, policy, hook_filtered)
        if role_filter and role_filter.strip().lower() not in [r.lower() for r in auth_roles]:
            continue
        fb_chain = list(nb.get("fallback_chain") or [])
        exec_mode = _slot_execution_mode(slot, active_cli, avail, hook_filtered, proxy_mode)
        out_slots.append({
            "slot_id": str(slot.get("slot_id") or ""),
            "display_name": str(slot.get("display_name") or ""),
            "provider_kind": pkind,
            "host_cli": host_cli,
            "capability_tags": list(slot.get("capability_tags") or []),
            "available": avail,
            "probe_detail": detail,
            "authorized_roles": auth_roles,
            "execution_mode": exec_mode,
            "fallback_chain": fb_chain,
            "resolved_fallback": (None if avail else _probe_core_fallback(fb_chain)),
            "source": str(slot.get("_source") or "builtin"),
        })
    return {
        "passed": True, "active_cli": active_cli, "hook_filtered_cli": hook_filtered,
        "browser_proxy_mode": proxy_mode, "provenance_capability": prov_cap,
        "cli_native_enabled": bool((policy.get("ecosystem") or {}).get("cli_native_enabled", True)),
        "slots": out_slots,
    }


__all__ = ["discover_cli_capabilities", "load_native_slots"]
