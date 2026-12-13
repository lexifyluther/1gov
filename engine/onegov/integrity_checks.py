from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.common import file_sha256, paths_overlap, run_git
from onegov.integrity_rules import (
    is_dangerous_git_key as _is_dangerous_git_key, is_safe_attr_line as _is_safe_attr_line,
    is_safe_repo_hooks_path as _is_safe_repo_hooks_path, is_suspicious_global_exclude as _is_suspicious_global_exclude,
)
from onegov.shared_consts import ALL_LEGACY_CLI_EXCLUDES, ALL_SCOPED_CLI_EXCLUDES, resolve_git_hooks_dir
from onegov.targets import (
    PROTECTED_FILES, PROTECTED_PREFIXES, is_protected_governance_ancestor, is_protected_governance_rel,
)

_MANAGED_CLI_EXCLUDES = ALL_SCOPED_CLI_EXCLUDES | ALL_LEGACY_CLI_EXCLUDES
_SAFE_EXCLUDE_LINES = _MANAGED_CLI_EXCLUDES | frozenset({".DS_Store", "Thumbs.db", ".idea/", ".vscode/", "*.swp", "*.swo", "*~"})
_UNEXPECTED_HOOK_CODES: Dict[str, str] = {
    "pre-commit.user-backup": "UNEXPECTED_PRE_COMMIT_BACKUP_INJECTED",
    "pre-push.user-backup": "UNEXPECTED_PRE_PUSH_BACKUP_INJECTED",
}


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


def _verify_git_hooks(doc: Dict[str, Any], main_root: Path, common_git: Optional[Path], violations: List[str]) -> None:
    exp_hooks = doc.get("git_hooks")
    if doc.get("scope") == "global" or common_git is None or exp_hooks is None:
        return
    if not isinstance(exp_hooks, dict):
        violations.append("RUNTIME_INTEGRITY_TAMPER_DETECTED: malformed git_hooks record in manifest (LAW-13.1)")
        return
    sealed_raw = doc.get("hooks_dir")
    hdir = Path(str(sealed_raw)) if sealed_raw else ((main_root / str(doc["allowed_hooks_path"])) if doc.get("allowed_hooks_path") else (common_git / "hooks"))
    cur_hdir, _, _ = resolve_git_hooks_dir(main_root)
    if cur_hdir is not None and os.path.realpath(str(cur_hdir)) != os.path.realpath(str(hdir)):
        violations.append(f"GIT_CONFIG_DANGEROUS_KEY_TAMPER: effective git hooks dir '{cur_hdir}' differs from sealed '{hdir}' (LAW-13.1)")
    if hdir.is_symlink() or not hdir.is_dir():
        violations.append("RUNTIME_INTEGRITY_TAMPER_DETECTED: git hooks dir missing or symlinked (LAW-13.1)")
        return
    cur_hooks = {p.name: p for p in hdir.iterdir() if not p.name.endswith(".sample")}
    for name in sorted(set(cur_hooks) - set(exp_hooks)):
        code = _UNEXPECTED_HOOK_CODES.get(name, "UNEXPECTED_GIT_HOOK_INJECTED")
        violations.append(f"{code}: unexpected git hook '{name}' injected after bind (LAW-13.1)")
    for name, sha in exp_hooks.items():
        hp = cur_hooks.get(name)
        if hp is None or hp.is_symlink() or not hp.is_file() or file_sha256(hp) != sha:
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: git hook tampered/missing '{name}' (LAW-13.1)")


def _verify_tier_a(doc: Dict[str, Any], main_root: Path, common_git: Optional[Path], violations: List[str]) -> None:
    for p_str, meta in (doc.get("tier_a_files") or {}).items():
        p = Path(p_str)
        if not isinstance(meta, dict):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: malformed Tier A record '{p_str}' (LAW-13.1)")
        elif (not meta.get("allow_symlink") and p.is_symlink()) or not p.is_file() or file_sha256(p) != meta.get("sha256"):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: Tier A file tampered/missing '{p_str}' (LAW-13.1)")
    for sdir_str, exp_map in (doc.get("shared_dirs") or {}).items():
        sp = Path(sdir_str)
        if sp.is_symlink() or not sp.is_dir() or not isinstance(exp_map, dict):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: shared dir tampered/missing '{sdir_str}' (LAW-13.1)")
            continue
        cur_files = {f.name: f for f in sp.iterdir() if not f.name.startswith(".") and f.name != "__pycache__"}
        if set(cur_files.keys()) != set(exp_map.keys()):
            violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: unexpected/missing file in '{sdir_str}' (LAW-13.1)")
            continue
        for fn, sha in exp_map.items():
            fp = cur_files[fn]
            if fp.is_symlink() or not fp.is_file() or file_sha256(fp) != sha:
                violations.append(f"RUNTIME_INTEGRITY_TAMPER_DETECTED: shared file tampered '{fp}' (LAW-13.1)")
    _verify_git_hooks(doc, main_root, common_git, violations)


def _scan_gitattributes_file(fp: Path, label: str, violations: List[str]) -> None:
    if fp.is_symlink():
        violations.append(f"GIT_ATTRIBUTES_DIFF_SUPPRESSED_TAMPER: '{label}' cannot be a symlink (LAW-13.1)")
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
                violations.append(f"GIT_ATTRIBUTES_DIFF_SUPPRESSED_TAMPER: disallowed attribute '{tok}' in '{label}' (LAW-13.1)")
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
        violations.append("GIT_CONFIG_DANGEROUS_KEY_TAMPER: .git/config cannot be a symlink (LAW-13.1)")
    if (common_git / "info").is_symlink() or (common_git / "info" / "exclude").is_symlink():
        violations.append("GIT_EXCLUDE_HIDING_FILES_TAMPER: .git/info/exclude cannot be a symlink (LAW-13.1)")
    is_global, allowed_hp = (doc.get("scope") == "global"), doc.get("allowed_hooks_path")
    cfg_calls: List[Tuple[str, List[str]]] = [("local", ["config", "--file", str(common_git / "config"), "--no-includes", "--list", "--null"])]
    wt_cfgs = [common_git / "config.worktree"] + (sorted((common_git / "worktrees").glob("*/config.worktree")) if (common_git / "worktrees").is_dir() else [])
    cfg_calls.extend((str(cw), ["config", "--file", str(cw), "--no-includes", "--list", "--null"]) for cw in wt_cfgs if cw.is_file())
    for label, gargs in cfg_calls:
        proc = run_git(main_root, gargs)
        if proc.returncode != 0:
            violations.append(f"GIT_CONFIG_DANGEROUS_KEY_TAMPER: failed reading git config ({label}) (LAW-13.1)")
            continue
        for item in (proc.stdout or "").split("\x00"):
            if item:
                k_name, _, k_val = item.partition("\n")
                if _is_dangerous_git_key(k_name, k_val, main_root=main_root, allowed_hp=allowed_hp, is_global=is_global):
                    violations.append(f"GIT_CONFIG_DANGEROUS_KEY_TAMPER: dangerous git config key '{k_name}' in {label} (LAW-13.1)")
    _, eff_hp, _ = resolve_git_hooks_dir(main_root)
    if eff_hp and not _is_safe_repo_hooks_path(eff_hp, main_root, allowed_hp, is_global):
        violations.append(f"GIT_CONFIG_DANGEROUS_KEY_TAMPER: dangerous effective git config key 'core.hooksPath' ('{eff_hp}') (LAW-13.1)")
    allowed_ex = _SAFE_EXCLUDE_LINES | {str(x).strip() for x in (doc.get("allowed_exclude_lines") or []) if str(x).strip()}
    for ln in _read_exclude_lines(common_git):
        if is_global:
            if ln not in _SAFE_EXCLUDE_LINES and (_exclude_overlaps_protected(ln) or _is_suspicious_global_exclude(ln)):
                violations.append(f"GIT_EXCLUDE_HIDING_FILES_TAMPER: disallowed exclude line '{ln}' in info/exclude (LAW-13.1)")
        elif ln not in _MANAGED_CLI_EXCLUDES and (ln not in allowed_ex or _exclude_overlaps_protected(ln)):
            violations.append(f"GIT_EXCLUDE_HIDING_FILES_TAMPER: disallowed exclude line '{ln}' in info/exclude (LAW-13.1)")
    _verify_git_attributes([main_root, repo_real], common_git, violations)
