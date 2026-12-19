from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov import VERSION
from onegov.common import (
    atomic_write_json, file_sha256, hmac_sha256_hex, load_signing_key,
    resolve_state_dir, resolve_worktree_anchor,
)
from onegov.integrity_checks import (
    _SAFE_EXCLUDE_LINES, _exclude_overlaps_protected, _read_exclude_lines,
    _verify_git_tier_b, _verify_tier_a,
)
from onegov.integrity_rules import is_safe_repo_hooks_path as _is_safe_repo_hooks_path
from onegov.jsonc import loads_jsonc
from onegov.platform_compat import safe_home_dir
from onegov.roles_data import ROLE_ORDER
from onegov.shared_consts import (
    CLI_ADAPTERS, _MANAGED_PRE_COMMIT_MARKER, _MANAGED_PRE_PUSH_MARKER,
    global_cli_adapters, project_cli_configs, resolve_git_hooks_dir,
)

_SIGNING_ENV_KEYS = ("ONEGOV_WAIVER_SIGNING_KEY", "ONEGOV_SEAL_SIGNING_KEY")
_KNOWN_HOOK_DIRS = (".claude/hooks", ".codex/hooks", ".cursor/hooks", ".gemini/hooks", ".1gov-runtime/hooks", ".agents/plugins/1gov/hooks")


def _default_key_file() -> Path:
    return safe_home_dir() / ".config" / "1gov" / "waiver.key"


def _canonical_default_state_dir(main_root: Path) -> Path:
    digest = hashlib.sha256(os.path.realpath(str(main_root)).encode("utf-8")).hexdigest()[:12]
    return Path(os.path.realpath(str(safe_home_dir() / ".local" / "state" / "1gov" / digest)))


def canonical_global_manifest_path(home: Optional[Path] = None) -> Path:
    h = (home or safe_home_dir()).expanduser()
    return Path(os.path.realpath(str(h / ".local" / "state" / "1gov" / "global"))) / "runtime_manifest.json"


def _snapshot_hooks_dir(hdir: Optional[Path]) -> Dict[str, str]:
    if hdir is None or hdir.is_symlink() or not hdir.is_dir():
        return {}
    return {p.name: file_sha256(p) for p in sorted(hdir.iterdir()) if not p.name.endswith(".sample") and p.is_file() and not p.is_symlink()}


def write_runtime_manifest(
    target_root: Path, state_dir: Path, *, version: str,
    tier_a_files: Sequence[Tuple[Path, bool]], shared_dirs: Sequence[Path], ide_hooks: Sequence[Dict[str, Any]],
    scope: str = "project", allowed_hooks_path: Optional[str] = None,
) -> Path:
    main_root, common_git = (Path(os.path.realpath(str(target_root))), None) if scope == "global" else resolve_worktree_anchor(target_root)
    ta_map = {str(p): {"sha256": file_sha256(p), "allow_symlink": bool(allow_sym)} for fp, allow_sym in tier_a_files for p in (Path(fp),) if p.is_file() and (allow_sym or not p.is_symlink())}
    sd_map = {
        str(sp): {f.name: file_sha256(f) for f in sorted(sp.iterdir()) if not f.name.startswith(".") and f.name != "__pycache__" and f.is_file() and not f.is_symlink()}
        for sdir in shared_dirs for sp in (Path(sdir),) if sp.is_dir() and not sp.is_symlink()
    }
    git_hooks_snap: Optional[Dict[str, str]] = None
    sealed_hdir: Optional[Path] = None
    eff_hp = allowed_hooks_path
    if scope != "global" and common_git is not None:
        hdir, local_hp, is_custom = resolve_git_hooks_dir(main_root)
        if is_custom and local_hp and _is_safe_repo_hooks_path(local_hp, main_root, local_hp, False):
            eff_hp = local_hp.rstrip("/")
            sealed_hdir = hdir
            git_hooks_snap = _snapshot_hooks_dir(hdir)
        else:
            sealed_hdir = common_git / "hooks"
            git_hooks_snap = _snapshot_hooks_dir(sealed_hdir)
    base_excl = [ln for ln in _read_exclude_lines(common_git) if ln not in _SAFE_EXCLUDE_LINES and not _exclude_overlaps_protected(ln) and not ln.endswith((".py", ".sh"))]
    body: Dict[str, Any] = {
        "schema": "1gov-runtime-manifest-v1", "scope": scope, "version": version, "main_root": str(main_root),
        "common_git_dir": str(common_git) if common_git else None, "allowed_hooks_path": eff_hp,
        "hooks_dir": str(sealed_hdir) if sealed_hdir is not None else None,
        "tier_a_files": ta_map, "git_hooks": git_hooks_snap, "shared_dirs": sd_map,
        "ide_hooks": list(ide_hooks), "allowed_exclude_lines": sorted(set(base_excl)),
    }
    key = load_signing_key(_SIGNING_ENV_KEYS, _default_key_file(), "ONEGOV_WAIVER_KEY_FILE")
    doc = {**body, "hmac_signed": True, "manifest_hmac": hmac_sha256_hex(body, key)} if key else {**body, "hmac_signed": False}
    mp = Path(os.path.realpath(str(state_dir))) / "runtime_manifest.json"
    atomic_write_json(mp, doc, secret_policy="reject")
    return mp


def _hooks_present(main_root: Path, common_git: Optional[Path]) -> bool:
    for rel in _KNOWN_HOOK_DIRS:
        hd = main_root / rel
        if any((hd / fn).exists() for fn in ("1gov-pre-tool-guard.py", "1gov-pre-commit.sh", "1gov-pre-push.sh")):
            return True
    cand_dirs = [d for d in (common_git / "hooks" if common_git is not None else None, resolve_git_hooks_dir(main_root)[0]) if d is not None]
    for gdir in dict.fromkeys(cand_dirs):
        for name, marker in (("pre-commit", _MANAGED_PRE_COMMIT_MARKER), ("pre-push", _MANAGED_PRE_PUSH_MARKER)):
            hp = gdir / name
            if hp.is_file() and not hp.is_symlink() and marker in hp.read_text(encoding="utf-8", errors="replace"):
                return True
    return False


def _check_plugin_enablement(rec: Dict[str, Any], violations: List[str]) -> None:
    pm_str = rec.get("plugin_manifest")
    if not pm_str:
        return
    pm = Path(pm_str)
    if pm.is_symlink() or not pm.is_file():
        violations.append(f"IDE_HOOK_ENTRY_TAMPERED: plugin manifest missing/symlink '{pm}' (LAW-13.1)")
        return
    try:
        pdoc = loads_jsonc(pm.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        violations.append(f"IDE_HOOK_ENTRY_TAMPERED: invalid plugin manifest '{pm}' (LAW-13.1)")
        return
    if isinstance(pdoc, dict) and pdoc.get("disabled") is True:
        violations.append(f"IDE_HOOKS_DISABLED_TAMPER: plugin disabled in '{pm}' (LAW-13.1)")
    cfg_root = pm.parent.parent.parent / "config.json"
    if cfg_root.is_symlink():
        violations.append(f"IDE_HOOK_ENTRY_TAMPERED: plugin host config cannot be symlink '{cfg_root}' (LAW-13.1)")
    elif cfg_root.is_file():
        try:
            cdoc = loads_jsonc(cfg_root.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: invalid plugin host config '{cfg_root}' (LAW-13.1)")
            return
        pl = (cdoc.get("plugins") or {}).get(pm.parent.name) if isinstance(cdoc, dict) and isinstance(cdoc.get("plugins"), dict) else None
        if isinstance(pl, dict) and pl.get("enabled") is False:
            violations.append(f"IDE_HOOKS_DISABLED_TAMPER: plugin '{pm.parent.name}' disabled in '{cfg_root}' (LAW-13.1)")


def _verify_ide_hooks(doc: Dict[str, Any], main_root: Path, violations: List[str]) -> None:
    records = doc.get("ide_hooks") or []
    cfg_cache: Dict[Path, Optional[Dict[str, Any]]] = {}
    check_paths: Set[Path] = {Path(r["config_path"]) for r in records if isinstance(r, dict) and r.get("config_path")}
    for extra_c in (main_root / ".claude" / "settings.local.json", main_root / ".claude" / "settings.json", safe_home_dir() / ".claude" / "settings.local.json"):
        if extra_c.exists() or extra_c.is_symlink():
            check_paths.add(extra_c)
    for cp in sorted(check_paths):
        cfg_cache[cp] = None
        if cp.is_symlink() or not cp.is_file():
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: IDE config missing/symlink '{cp}' (LAW-13.1)")
            continue
        try:
            parsed = loads_jsonc(cp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: invalid JSON in IDE config '{cp}' (LAW-13.1)")
            continue
        if not isinstance(parsed, dict):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: IDE config is not JSON object '{cp}' (LAW-13.1)")
            continue
        if parsed.get("disableAllHooks") or parsed.get("allowManagedHooksOnly"):
            violations.append(f"IDE_HOOKS_DISABLED_TAMPER: hooks disabled in '{cp}' (LAW-13.1)")
        cfg_cache[cp] = parsed
    for rec in records:
        if not isinstance(rec, dict) or not rec.get("config_path"):
            continue
        _check_plugin_enablement(rec, violations)
        data = cfg_cache.get(Path(rec["config_path"]))
        if data is None:
            continue
        ev, matcher, cmd, hname = rec.get("event", ""), rec.get("matcher"), rec.get("command", ""), rec.get("hook_name")
        req_type = bool(rec.get("require_command_type", False))
        if hname:
            box = data.get(hname)
            if not isinstance(box, dict):
                violations.append(f"IDE_HOOK_ENTRY_TAMPERED: missing named hook '{hname}' in '{rec['config_path']}' (LAW-13.1)")
                continue
            if box.get("enabled") is False:
                violations.append(f"IDE_HOOKS_DISABLED_TAMPER: hook '{hname}' disabled in '{rec['config_path']}' (LAW-13.1)")
            entries = box.get(ev)
        else:
            entries = (data.get("hooks") or {}).get(ev) if isinstance(data.get("hooks"), dict) else None
        if not isinstance(entries, list):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: missing event '{ev}' in '{rec['config_path']}' (LAW-13.1)")
            continue
        matched = any(
            isinstance(ent, dict) and (
                (matcher is None and ent.get("command") == cmd) or (
                    matcher is not None and ent.get("matcher") == matcher and isinstance(ent.get("hooks"), list)
                    and any(isinstance(h, dict) and h.get("command") == cmd and (not req_type or h.get("type") == "command") for h in ent["hooks"])
                )
            )
            for ent in entries
        )
        if not matched:
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: expected 1GOV hook entry missing/modified in '{rec['config_path']}' ({ev}) (LAW-13.1)")


def _verify_single_manifest(mp: Path, main_root: Path, repo_real: Path, common_git: Optional[Path], violations: List[str]) -> None:
    if mp.is_symlink():
        violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: manifest '{mp}' cannot be a symlink (LAW-13.1)")
        return
    try:
        doc = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: unreadable manifest '{mp}': {exc} (LAW-13.1)")
        return
    if not isinstance(doc, dict) or doc.get("schema") != "1gov-runtime-manifest-v1":
        violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: invalid manifest schema in '{mp}' (LAW-13.1)")
        return
    key, sig = load_signing_key(_SIGNING_ENV_KEYS, _default_key_file(), "ONEGOV_WAIVER_KEY_FILE"), doc.get("manifest_hmac")
    if key and not sig:
        violations.append(f"RUNTIME_MANIFEST_HMAC_MISSING: signing key configured but '{mp}' is unsigned (LAW-13.1)")
    elif doc.get("hmac_signed") is True and not sig:
        violations.append(f"RUNTIME_MANIFEST_HMAC_MISSING: '{mp}' declares hmac_signed=true but manifest_hmac was stripped (LAW-13.1)")
    elif not key and sig:
        violations.append(f"RUNTIME_MANIFEST_KEY_MISSING: '{mp}' is HMAC-signed but signing key is missing (LAW-13.1)")
    elif key and sig:
        body = {k: v for k, v in doc.items() if k not in ("hmac_signed", "manifest_hmac")}
        if not hmac.compare_digest(hmac_sha256_hex(body, key), str(sig)):
            violations.append(f"RUNTIME_MANIFEST_HMAC_MISMATCH: invalid HMAC signature in '{mp}' (LAW-13.1)")
    _verify_tier_a(doc, main_root, common_git, violations)
    _verify_ide_hooks(doc, main_root, violations)
    _verify_git_tier_b(doc, main_root, repo_real, common_git, violations)


def verify_runtime_integrity(repo: Path, state_dir: Path) -> Dict[str, Any]:
    repo_real = Path(os.path.realpath(str(repo)))
    main_root, common_git = resolve_worktree_anchor(repo_real)
    caller_sd = Path(os.path.realpath(str(state_dir)))
    default_sd = _canonical_default_state_dir(main_root)
    caller_mp, default_mp, global_mp = caller_sd / "runtime_manifest.json", default_sd / "runtime_manifest.json", canonical_global_manifest_path()
    found = list(dict.fromkeys(p for p in (caller_mp, default_mp) if p.is_symlink() or p.is_file()))
    via_global = os.environ.get("ONEGOV_GLOBAL_HOOK") == "1"
    if via_global:
        if not global_mp.is_symlink() and not global_mp.is_file():
            return {"gate_id": "v1-runtime-integrity", "passed": False, "bound": True, "violations": ["RUNTIME_MANIFEST_MISSING_TAMPER: global 1GOV hook active but global runtime_manifest.json is missing (LAW-13.1)"]}
        found = list(dict.fromkeys([*found, global_mp]))
    elif not found and (global_mp.is_symlink() or global_mp.is_file()) and (caller_sd == default_sd or (main_root / ".1gov" / "policy.yaml").exists()):
        found = [global_mp]
    present = _hooks_present(main_root, common_git)
    if not found and not present:
        return {"gate_id": "v1-runtime-integrity", "passed": True, "bound": False, "violations": []}
    if not found and present:
        return {"gate_id": "v1-runtime-integrity", "passed": False, "bound": True, "violations": ["RUNTIME_MANIFEST_MISSING_TAMPER: 1GOV hooks installed but runtime_manifest.json is missing (LAW-13.1)"]}
    violations: List[str] = []
    for mp in found:
        _verify_single_manifest(mp, main_root, repo_real, common_git, violations)
    dedup = list(dict.fromkeys(violations))
    return {"gate_id": "v1-runtime-integrity", "passed": not dedup, "bound": True, "manifests": [str(p) for p in found], "violations": dedup}


def refresh_remaining_manifest(
    root: Path, remaining_clis: Sequence[str], p_root: Path,
    *, scope: str = "project", state_dir_override: Optional[str] = None, home: Optional[Path] = None,
) -> Optional[Path]:
    clis = [c for c in remaining_clis if c in CLI_ADAPTERS]
    if not clis:
        return None
    is_global, hroot = (scope == "global"), (home or safe_home_dir()).expanduser().resolve()
    t_root, pr = (hroot if is_global else Path(root).resolve()), Path(p_root).resolve()
    if is_global:
        sd = Path(state_dir_override).resolve() if state_dir_override else canonical_global_manifest_path(hroot).parent
        adapters = global_cli_adapters(hroot)
        rem_cfgs = {os.path.realpath(str(adapters[c]["config_path"])) for c in clis if "config_path" in adapters[c]}
    else:
        sd = resolve_state_dir(resolve_worktree_anchor(t_root)[0], state_dir_override)
        adapters = {cn: {k: t_root / v for k, v in cfg.items()} for cn, cfg in CLI_ADAPTERS.items()}
        pcfg = project_cli_configs(t_root)
        rem_cfgs = {os.path.realpath(str(pcfg[c])) for c in clis if c in pcfg}
    prev_doc: Dict[str, Any] = {}
    mp = Path(os.path.realpath(str(sd))) / "runtime_manifest.json"
    if mp.is_file() and not mp.is_symlink():
        try:
            loaded = json.loads(mp.read_text(encoding="utf-8"))
            prev_doc = loaded if isinstance(loaded, dict) else {}
        except (OSError, json.JSONDecodeError):
            prev_doc = {}
    ide_hooks = [r for r in (prev_doc.get("ide_hooks") or []) if isinstance(r, dict) and r.get("config_path") and os.path.realpath(str(r["config_path"])) in rem_cfgs and Path(r["config_path"]).is_file()]
    pbin = pr / "bin" / "1gov"
    tier_a: List[Tuple[Path, bool]] = ([(pbin, True)] if pbin.is_file() else []) + [(pr / "roles" / f"{r}.yaml", False) for r in ROLE_ORDER]
    shared_dirs, seen_h = [], set()
    for cn in clis:
        cfg = adapters[cn]
        adir, sdir, hdir = cfg["agents_dir"], cfg["skills_dir"], cfg["hooks_dir"]
        tier_a.extend((adir / f"1gov-{r}.md", False) for r in ROLE_ORDER)
        shared_dirs.extend([sdir / "_shared" / "onegov", sdir / "_shared" / "roles"])
        if cn == "antigravity" and "plugin_dir" in cfg:
            pdir = cfg["plugin_dir"]
            tier_a.extend([(pdir / "plugin.json", False), (pdir / "rules" / "AGENTS.md", False)])
            if (phdir := pdir / "hooks") not in seen_h:
                seen_h.add(phdir)
                tier_a.append((phdir / "1gov-pre-tool-guard.py", False))
        if hdir not in seen_h:
            seen_h.add(hdir)
            proj_sh = [] if is_global else [(hdir / "1gov-pre-commit.sh", False), (hdir / "1gov-pre-push.sh", False)]
            tier_a.extend(proj_sh + [(hdir / "1gov-pre-tool-guard.py", False)])
    return write_runtime_manifest(t_root, sd, version=str(prev_doc.get("version") or VERSION), tier_a_files=tier_a, shared_dirs=list(dict.fromkeys(shared_dirs)), ide_hooks=ide_hooks, scope=scope, allowed_hooks_path=prev_doc.get("allowed_hooks_path"))
