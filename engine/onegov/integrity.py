"""1GOV Layer 5 Barrier B+ Dual-Tier Runtime Integrity Manifest & Verifier (Engine-Only)."""
from __future__ import annotations

import hashlib, hmac, json, os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.binder_specs import ALL_LEGACY_CLI_EXCLUDES, ALL_SCOPED_CLI_EXCLUDES, _MANAGED_PRE_COMMIT_MARKER, resolve_git_hooks_dir
from onegov.common import (
    atomic_write_json, file_sha256, hmac_sha256_hex, load_signing_key,
    paths_overlap, resolve_worktree_anchor, run_git,
)
from onegov.integrity_rules import (
    is_dangerous_git_key as _is_dangerous_git_key, is_safe_attr_line as _is_safe_attr_line,
    is_safe_repo_hooks_path as _is_safe_repo_hooks_path, is_suspicious_global_exclude as _is_suspicious_global_exclude,
)
from onegov.jsonc import loads_jsonc
from onegov.targets import (
    PROTECTED_FILES, PROTECTED_PREFIXES, is_protected_governance_ancestor, is_protected_governance_rel,
)

_SIGNING_ENV_KEYS = ("ONEGOV_WAIVER_SIGNING_KEY", "ONEGOV_SEAL_SIGNING_KEY")
_DEFAULT_KEY_FILE = Path.home() / ".config" / "1gov" / "waiver.key"
_KNOWN_HOOK_DIRS = (".claude/hooks", ".cursor/hooks", ".gemini/hooks", ".1gov-runtime/hooks", ".agents/plugins/1gov/hooks")
_MANAGED_CLI_EXCLUDES = ALL_SCOPED_CLI_EXCLUDES | ALL_LEGACY_CLI_EXCLUDES
_SAFE_EXCLUDE_LINES = _MANAGED_CLI_EXCLUDES | frozenset({".DS_Store", "Thumbs.db", ".idea/", ".vscode/", "*.swp", "*.swo", "*~"})


def _canonical_default_state_dir(main_root: Path) -> Path:
    digest = hashlib.sha256(os.path.realpath(str(main_root)).encode("utf-8")).hexdigest()[:12]
    return Path(os.path.realpath(str(Path.home() / ".local" / "state" / "1gov" / digest)))


def canonical_global_manifest_path(home: Optional[Path] = None) -> Path:
    h = (home or Path.home()).expanduser()
    return Path(os.path.realpath(str(h / ".local" / "state" / "1gov" / "global"))) / "runtime_manifest.json"


def _exclude_overlaps_protected(pattern: str) -> bool:
    p = pattern.strip().lstrip("/").rstrip("/")
    if not p or p in ("*", "**", "*.*", "**/*") or is_protected_governance_rel(p) or is_protected_governance_ancestor(p):
        return True
    if any(paths_overlap(p, pf, literal_right=True) for pf in PROTECTED_FILES):
        return True
    return any(paths_overlap(p, f"{pp}**") or paths_overlap(p, pp.rstrip("/"), literal_right=True) for pp in PROTECTED_PREFIXES)


def _read_exclude_lines(common_git: Optional[Path]) -> List[str]:
    if common_git is None or not (ex_p := common_git / "info" / "exclude").is_file():
        return []
    return [ln.strip() for ln in ex_p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _snapshot_hooks_dir(hdir: Optional[Path]) -> Dict[str, str]:
    if hdir is None or hdir.is_symlink() or not hdir.is_dir():
        return {}
    return {p.name: file_sha256(p) for p in sorted(hdir.iterdir()) if not p.name.endswith(".sample") and p.is_file() and not p.is_symlink()}


def write_runtime_manifest(
    target_root: Path, state_dir: Path, *, version: str,
    tier_a_files: Sequence[Tuple[Path, bool]], shared_dirs: Sequence[Path], ide_hooks: Sequence[Dict[str, Any]],
    scope: str = "project", allowed_hooks_path: Optional[str] = None,
) -> Path:
    """Write Barrier B+ dual-tier runtime_manifest.json (+ optional HMAC) to external state_dir."""
    main_root, common_git = (Path(os.path.realpath(str(target_root))), None) if scope == "global" else resolve_worktree_anchor(target_root)
    ta_map = {str(p): {"sha256": file_sha256(p), "allow_symlink": bool(allow_sym)} for fp, allow_sym in tier_a_files for p in (Path(fp),) if p.is_file() and (allow_sym or not p.is_symlink())}
    sd_map = {
        str(sp): {f.name: file_sha256(f) for f in sorted(sp.iterdir()) if not f.name.startswith(".") and f.name != "__pycache__" and f.is_file() and not f.is_symlink()}
        for sdir in shared_dirs for sp in (Path(sdir),) if sp.is_dir() and not sp.is_symlink()
    }
    git_hooks_snap: Optional[Dict[str, str]] = None
    eff_hp = allowed_hooks_path
    if scope != "global" and common_git is not None:
        hdir, local_hp, is_custom = resolve_git_hooks_dir(main_root)
        if is_custom and local_hp and _is_safe_repo_hooks_path(local_hp, main_root, local_hp, False):
            eff_hp = local_hp.strip().rstrip("/")
            git_hooks_snap = _snapshot_hooks_dir(hdir)
        else:
            git_hooks_snap = _snapshot_hooks_dir(common_git / "hooks")
    base_excl = [ln for ln in _read_exclude_lines(common_git) if ln not in _SAFE_EXCLUDE_LINES and not _exclude_overlaps_protected(ln) and not ln.endswith((".py", ".sh"))]
    body: Dict[str, Any] = {
        "schema": "1gov-runtime-manifest-v1", "scope": scope, "version": version, "main_root": str(main_root),
        "common_git_dir": str(common_git) if common_git else None, "allowed_hooks_path": eff_hp,
        "tier_a_files": ta_map, "git_hooks": git_hooks_snap, "shared_dirs": sd_map,
        "ide_hooks": list(ide_hooks), "allowed_exclude_lines": sorted(set(base_excl)),
    }
    key = load_signing_key(_SIGNING_ENV_KEYS, _DEFAULT_KEY_FILE, "ONEGOV_WAIVER_KEY_FILE")
    doc = {**body, "hmac_signed": True, "manifest_hmac": hmac_sha256_hex(body, key)} if key else {**body, "hmac_signed": False}
    mp = Path(os.path.realpath(str(state_dir))) / "runtime_manifest.json"
    atomic_write_json(mp, doc, secret_policy="reject")
    return mp


def _hooks_present(main_root: Path, common_git: Optional[Path]) -> bool:
    for rel in _KNOWN_HOOK_DIRS:
        hd = main_root / rel
        if (hd / "1gov-pre-tool-guard.py").exists() or (hd / "1gov-pre-commit.sh").exists():
            return True
    if common_git is not None and (pc := common_git / "hooks" / "pre-commit").is_file():
        return _MANAGED_PRE_COMMIT_MARKER in pc.read_text(encoding="utf-8", errors="replace")
    return False


def _verify_tier_a(doc: Dict[str, Any], main_root: Path, common_git: Optional[Path], violations: List[str]) -> None:
    for p_str, meta in (doc.get("tier_a_files") or {}).items():
        p = Path(p_str)
        if not isinstance(meta, dict):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: malformed Tier A record '{p_str}'")
        elif (not meta.get("allow_symlink") and p.is_symlink()) or not p.is_file() or file_sha256(p) != meta.get("sha256"):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: Tier A file tampered/missing '{p_str}' (B1)")
    for sdir_str, exp_map in (doc.get("shared_dirs") or {}).items():
        sp = Path(sdir_str)
        if sp.is_symlink() or not sp.is_dir() or not isinstance(exp_map, dict):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: shared dir tampered/missing '{sdir_str}' (B1)")
            continue
        cur_files = {f.name: f for f in sp.iterdir() if not f.name.startswith(".") and f.name != "__pycache__"}
        if set(cur_files.keys()) != set(exp_map.keys()):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: unexpected/missing file in '{sdir_str}' (B1)")
            continue
        for fn, sha in exp_map.items():
            fp = cur_files[fn]
            if fp.is_symlink() or not fp.is_file() or file_sha256(fp) != sha:
                violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: shared file tampered '{fp}' (B1)")
    exp_hooks = doc.get("git_hooks")
    if doc.get("scope") == "global" or common_git is None or exp_hooks is None:
        return
    if not isinstance(exp_hooks, dict):
        violations.append("RUNTIME_INTEGRITY_TAMPER_DETECTED: malformed git_hooks record in manifest (B1)")
        return
    hdir = (main_root / str(doc["allowed_hooks_path"])) if doc.get("allowed_hooks_path") else (common_git / "hooks")
    if hdir.is_symlink() or not hdir.is_dir():
        violations.append("RUNTIME_INTEGRITY_TAMPER_DETECTED: git hooks dir missing or symlinked (B1)")
        return
    cur_hooks = {p.name: p for p in hdir.iterdir() if not p.name.endswith(".sample")}
    for name in sorted(set(cur_hooks) - set(exp_hooks)):
        code = "UNEXPECTED_PRE_COMMIT_BACKUP_INJECTED" if name == "pre-commit.user-backup" else "UNEXPECTED_GIT_HOOK_INJECTED"
        violations.append(f"{code}: unexpected git hook '{name}' injected after bind (B1)")
    for name, sha in exp_hooks.items():
        hp = cur_hooks.get(name)
        if hp is None or hp.is_symlink() or not hp.is_file() or file_sha256(hp) != sha:
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: git hook tampered/missing '{name}' (B1)")


def _check_plugin_enablement(rec: Dict[str, Any], violations: List[str]) -> None:
    pm_str = rec.get("plugin_manifest")
    if not pm_str:
        return
    pm = Path(pm_str)
    if pm.is_symlink() or not pm.is_file():
        violations.append(f"IDE_HOOK_ENTRY_TAMPERED: plugin manifest missing/symlink '{pm}' (B1)")
        return
    try:
        pdoc = loads_jsonc(pm.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        violations.append(f"IDE_HOOK_ENTRY_TAMPERED: invalid plugin manifest '{pm}' (B1)")
        return
    if isinstance(pdoc, dict) and pdoc.get("disabled") is True:
        violations.append(f"IDE_HOOKS_DISABLED_TAMPER: plugin disabled in '{pm}' (B1)")
    cfg_root = pm.parent.parent.parent / "config.json"
    if cfg_root.is_symlink():
        violations.append(f"IDE_HOOK_ENTRY_TAMPERED: plugin host config cannot be symlink '{cfg_root}' (B1)")
    elif cfg_root.is_file():
        try:
            cdoc = loads_jsonc(cfg_root.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: invalid plugin host config '{cfg_root}' (B1)")
            return
        pl = (cdoc.get("plugins") or {}).get(pm.parent.name) if isinstance(cdoc, dict) and isinstance(cdoc.get("plugins"), dict) else None
        if isinstance(pl, dict) and pl.get("enabled") is False:
            violations.append(f"IDE_HOOKS_DISABLED_TAMPER: plugin '{pm.parent.name}' disabled in '{cfg_root}' (B1)")


def _verify_ide_hooks(doc: Dict[str, Any], main_root: Path, violations: List[str]) -> None:
    records = doc.get("ide_hooks") or []
    cfg_cache: Dict[Path, Optional[Dict[str, Any]]] = {}
    check_paths: Set[Path] = {Path(r["config_path"]) for r in records if isinstance(r, dict) and r.get("config_path")}
    for extra_c in (main_root / ".claude" / "settings.local.json", main_root / ".claude" / "settings.json", Path.home() / ".claude" / "settings.local.json"):
        if extra_c.exists() or extra_c.is_symlink():
            check_paths.add(extra_c)
    for cp in sorted(check_paths):
        cfg_cache[cp] = None
        if cp.is_symlink() or not cp.is_file():
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: IDE config missing/symlink '{cp}' (B1)")
            continue
        try:
            parsed = loads_jsonc(cp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: invalid JSON in IDE config '{cp}' (B1)")
            continue
        if not isinstance(parsed, dict):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: IDE config is not JSON object '{cp}' (B1)")
            continue
        if parsed.get("disableAllHooks") or parsed.get("allowManagedHooksOnly"):
            violations.append(f"IDE_HOOKS_DISABLED_TAMPER: hooks disabled in '{cp}' (B1)")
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
                violations.append(f"IDE_HOOK_ENTRY_TAMPERED: missing named hook '{hname}' in '{rec['config_path']}' (B1)")
                continue
            if box.get("enabled") is False:
                violations.append(f"IDE_HOOKS_DISABLED_TAMPER: hook '{hname}' disabled in '{rec['config_path']}' (B1)")
            entries = box.get(ev)
        else:
            entries = (data.get("hooks") or {}).get(ev) if isinstance(data.get("hooks"), dict) else None
        if not isinstance(entries, list):
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: missing event '{ev}' in '{rec['config_path']}' (B1)")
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
            violations.append(f"IDE_HOOK_ENTRY_TAMPERED: expected 1GOV hook entry missing/modified in '{rec['config_path']}' ({ev}) (B1)")


def _scan_gitattributes_file(fp: Path, label: str, violations: List[str]) -> None:
    if fp.is_symlink():
        violations.append(f"GIT_ATTRIBUTES_DIFF_SUPPRESSED_TAMPER: '{label}' cannot be a symlink (B1)")
        return
    if not fp.is_file():
        return
    for raw in fp.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = raw.strip().split()
        if len(parts) < 2 or parts[0].startswith("#") or _is_safe_attr_line(parts[0], parts[1:]):
            continue
        for tok in parts[1:]:
            tl = tok.lower()
            if tl in ("-diff", "!diff", "binary") or tl.startswith(("diff=", "filter=")):
                violations.append(f"GIT_ATTRIBUTES_DIFF_SUPPRESSED_TAMPER: disallowed attribute '{tok}' in '{label}' (B1)")
                break


def _verify_git_attributes(roots: Sequence[Path], common_git: Path, violations: List[str]) -> None:
    _scan_gitattributes_file(common_git / "info" / "attributes", ".git/info/attributes", violations)
    seen: Set[str] = set()
    for root in dict.fromkeys(roots):
        ls = run_git(root, ["ls-files", "--cached", "--others", "-z", "--", ":(icase).gitattributes", ":(icase)**/.gitattributes"])
        if ls.returncode != 0:
            continue
        for rel in (ls.stdout or "").split("\x00"):
            if rel and (key := os.path.normpath(str(fp := root / rel))) not in seen:
                seen.add(key)
                _scan_gitattributes_file(fp, rel, violations)


def _verify_git_tier_b(doc: Dict[str, Any], main_root: Path, repo_real: Path, common_git: Optional[Path], violations: List[str]) -> None:
    if common_git is None:
        return
    if (common_git / "config").is_symlink():
        violations.append("GIT_CONFIG_DANGEROUS_KEY_TAMPER: .git/config cannot be a symlink (B1)")
    if (common_git / "info").is_symlink() or (common_git / "info" / "exclude").is_symlink():
        violations.append("GIT_EXCLUDE_HIDING_FILES_TAMPER: .git/info/exclude cannot be a symlink (B1)")
    is_global, allowed_hp = (doc.get("scope") == "global"), doc.get("allowed_hooks_path")
    cfg_calls: List[Tuple[str, List[str]]] = [("local", ["config", "--file", str(common_git / "config"), "--no-includes", "--list", "--null"])]
    wt_cfgs = [common_git / "config.worktree"] + (sorted((common_git / "worktrees").glob("*/config.worktree")) if (common_git / "worktrees").is_dir() else [])
    cfg_calls.extend((str(cw), ["config", "--file", str(cw), "--no-includes", "--list", "--null"]) for cw in wt_cfgs if cw.is_file())
    for label, gargs in cfg_calls:
        proc = run_git(main_root, gargs)
        if proc.returncode != 0:
            violations.append(f"GIT_CONFIG_DANGEROUS_KEY_TAMPER: failed reading git config ({label}) (B1)")
            continue
        for item in (proc.stdout or "").split("\x00"):
            if item:
                k_name, _, k_val = item.partition("\n")
                if _is_dangerous_git_key(k_name, k_val, main_root=main_root, allowed_hp=allowed_hp, is_global=is_global):
                    violations.append(f"GIT_CONFIG_DANGEROUS_KEY_TAMPER: dangerous git config key '{k_name}' in {label} (B1)")
    allowed_ex = _SAFE_EXCLUDE_LINES | {str(x).strip() for x in (doc.get("allowed_exclude_lines") or []) if str(x).strip()}
    for ln in _read_exclude_lines(common_git):
        if is_global:
            if ln not in _SAFE_EXCLUDE_LINES and (_exclude_overlaps_protected(ln) or _is_suspicious_global_exclude(ln)):
                violations.append(f"GIT_EXCLUDE_HIDING_FILES_TAMPER: disallowed exclude line '{ln}' in info/exclude (B1)")
        elif ln not in _MANAGED_CLI_EXCLUDES and (ln not in allowed_ex or _exclude_overlaps_protected(ln)):
            violations.append(f"GIT_EXCLUDE_HIDING_FILES_TAMPER: disallowed exclude line '{ln}' in info/exclude (B1)")
    _verify_git_attributes([main_root, repo_real], common_git, violations)


def _verify_single_manifest(mp: Path, main_root: Path, repo_real: Path, common_git: Optional[Path], violations: List[str]) -> None:
    try:
        doc = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: unreadable manifest '{mp}': {exc} (B1)")
        return
    if not isinstance(doc, dict) or doc.get("schema") != "1gov-runtime-manifest-v1":
        violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: invalid manifest schema in '{mp}' (B1)")
        return
    key, sig = load_signing_key(_SIGNING_ENV_KEYS, _DEFAULT_KEY_FILE, "ONEGOV_WAIVER_KEY_FILE"), doc.get("manifest_hmac")
    if key and not sig:
        violations.append(f"RUNTIME_MANIFEST_HMAC_MISSING: signing key configured but '{mp}' is unsigned (B1)")
    elif not key and sig:
        violations.append(f"RUNTIME_MANIFEST_KEY_MISSING: '{mp}' is HMAC-signed but signing key is missing (B1)")
    elif key and sig:
        body = {k: v for k, v in doc.items() if k not in ("hmac_signed", "manifest_hmac")}
        if not hmac.compare_digest(hmac_sha256_hex(body, key), str(sig)):
            violations.append(f"RUNTIME_MANIFEST_HMAC_MISMATCH: invalid HMAC signature in '{mp}' (B1)")
    _verify_tier_a(doc, main_root, common_git, violations)
    _verify_ide_hooks(doc, main_root, violations)
    _verify_git_tier_b(doc, main_root, repo_real, common_git, violations)


def verify_runtime_integrity(repo: Path, state_dir: Path) -> Dict[str, Any]:
    """Fail-closed Barrier B+ runtime integrity verifier with dual + global manifest lookup (B1/B2)."""
    repo_real = Path(os.path.realpath(str(repo)))
    main_root, common_git = resolve_worktree_anchor(repo_real)
    caller_sd = Path(os.path.realpath(str(state_dir)))
    default_sd = _canonical_default_state_dir(main_root)
    caller_mp, default_mp, global_mp = caller_sd / "runtime_manifest.json", default_sd / "runtime_manifest.json", canonical_global_manifest_path()
    found = list(dict.fromkeys(p for p in (caller_mp, default_mp) if p.is_file()))
    via_global = os.environ.get("ONEGOV_GLOBAL_HOOK") == "1"
    if via_global:
        if not global_mp.is_file():
            return {"gate_id": "v1-runtime-integrity", "passed": False, "bound": True, "violations": ["RUNTIME_MANIFEST_MISSING_TAMPER: global 1GOV hook active but global runtime_manifest.json is missing (B1/B2)"]}
        found = list(dict.fromkeys([*found, global_mp]))
    elif not found and global_mp.is_file() and (caller_sd == default_sd or (main_root / ".1gov" / "policy.yaml").exists()):
        found = [global_mp]
    present = _hooks_present(main_root, common_git)
    if not found and not present:
        return {"gate_id": "v1-runtime-integrity", "passed": True, "bound": False, "violations": []}
    if not found and present:
        return {"gate_id": "v1-runtime-integrity", "passed": False, "bound": True, "violations": ["RUNTIME_MANIFEST_MISSING_TAMPER: 1GOV hooks installed but runtime_manifest.json is missing (B1/B2)"]}
    violations: List[str] = []
    for mp in found:
        _verify_single_manifest(mp, main_root, repo_real, common_git, violations)
    dedup = list(dict.fromkeys(violations))
    return {"gate_id": "v1-runtime-integrity", "passed": not dedup, "bound": True, "manifests": [str(p) for p in found], "violations": dedup}
