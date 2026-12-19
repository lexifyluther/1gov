from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT, VERSION
from onegov.binder_specs import (
    ANTIGRAVITY_HOOK_KEY, CLI_ADAPTERS, _EXCLUDE_MARKER, _HOOK_NEEDLE,
    global_cli_adapters, legacy_exclude_entries, scoped_exclude_entries, strip_hook_entries,
)
from onegov.common import atomic_write_text, resolve_state_dir, run_git
from onegov.integrity import (
    _canonical_default_state_dir, canonical_global_manifest_path,
    refresh_remaining_manifest, resolve_worktree_anchor,
)
from onegov.jsonc import loads_jsonc
from onegov.platform_compat import is_windows, safe_home_dir
from onegov.roles_data import ROLE_ORDER
from onegov.roles_render import SUPPORTED_CLIS
from onegov.shared_consts import (
    _MANAGED_PRE_COMMIT_MARKER, _MANAGED_PRE_PUSH_MARKER, project_cli_configs,
    resolve_cli_list, resolve_git_hooks_dir, write_user_json,
)
from onegov.targets import path_is_within


def _prune_empty_dirs(paths: List[Path], stop_at: Path) -> None:
    stop = stop_at.resolve()
    for p in sorted(set(paths), key=lambda x: len(x.parts), reverse=True):
        cur = p
        while cur != stop and stop in cur.parents:
            if not cur.is_dir() or cur.is_symlink():
                break
            try:
                cur.rmdir()
            except OSError:
                break
            cur = cur.parent


def _ide_cfg_targets(scope: str, root: Path, home: Optional[Path]) -> List[Tuple[str, Path, Optional[str], Tuple[str, ...]]]:
    if scope == "global":
        gad = global_cli_adapters(home)
        return [
            ("claude-code", gad["claude-code"]["config_path"], None, ("PreToolUse",)),
            ("codex", gad["codex"]["config_path"], None, ("PreToolUse",)),
            ("cursor", gad["cursor"]["config_path"], None, ("beforeShellExecution", "beforeMCPExecution")),
            ("gemini-cli", gad["gemini-cli"]["config_path"], None, ("BeforeTool",)),
            ("antigravity", gad["antigravity"]["config_path"], ANTIGRAVITY_HOOK_KEY, ("PreToolUse",)),
        ]
    pcfg = project_cli_configs(root)
    return [
        ("claude-code", pcfg["claude-code"], None, ("PreToolUse",)),
        ("codex", pcfg["codex"], None, ("PreToolUse",)),
        ("cursor", pcfg["cursor"], None, ("beforeShellExecution", "beforeMCPExecution")),
        ("gemini-cli", pcfg["gemini-cli"], None, ("BeforeTool",)),
        ("antigravity", pcfg["antigravity"], ANTIGRAVITY_HOOK_KEY, ("PreToolUse",)),
    ]


def _unwire_ide_configs(scope: str, root: Path, clis: List[str], dry_run: bool, home: Optional[Path]) -> List[str]:
    cleaned: List[str] = []
    for cn, cfg_p, hname, events in _ide_cfg_targets(scope, root, home):
        if cn not in clis or not cfg_p.is_file() or cfg_p.is_symlink():
            continue
        raw = cfg_p.read_text(encoding="utf-8")
        if _HOOK_NEEDLE not in raw and (not hname or hname not in raw):
            continue
        data = loads_jsonc(raw)
        if not isinstance(data, dict):
            continue
        changed = False
        if hname:
            if hname in data:
                data.pop(hname, None)
                changed = True
        elif isinstance(data.get("hooks"), dict):
            hooks = dict(data["hooks"])
            for ev in events:
                if isinstance(hooks.get(ev), list):
                    nxt = strip_hook_entries(hooks[ev])
                    if nxt != hooks[ev]:
                        changed = True
                    if nxt:
                        hooks[ev] = nxt
                    else:
                        hooks.pop(ev, None)
            if changed:
                if hooks:
                    data["hooks"] = hooks
                else:
                    data.pop("hooks", None)
        if changed:
            if not dry_run:
                if not data or (cn == "cursor" and set(data.keys()) == {"version"}):
                    cfg_p.unlink()
                else:
                    write_user_json(cfg_p, data)
            cleaned.append(str(cfg_p))
    return cleaned


def _any_other_project_hooks_remain(root: Path) -> bool:
    for cfg in CLI_ADAPTERS.values():
        if (root / cfg["hooks_dir"] / "1gov-pre-tool-guard.py").is_file():
            return True
        if "plugin_dir" in cfg and (root / cfg["plugin_dir"] / "hooks" / "1gov-pre-tool-guard.py").is_file():
            return True
    return False


def _is_managed_git_hook(hdir: Optional[Path], root: Path, hook_name: str, marker: str) -> bool:
    hp = (hdir / hook_name) if hdir is not None else (root / ".git" / "hooks" / hook_name)
    return hp.is_file() and not hp.is_symlink() and marker in hp.read_text(encoding="utf-8", errors="replace")


def _restore_git_hook(root: Path, hook_name: str, marker: str, legacy: str, dry_run: bool) -> Dict[str, Any]:
    if not (root / ".git").exists():
        return {"removed": False, "restored_backup": False}
    hdir, _, _ = resolve_git_hooks_dir(root)
    if hdir is None:
        return {"removed": False, "restored_backup": False}
    hf, bf = hdir / hook_name, hdir / f"{hook_name}.user-backup"
    removed, restored = False, False
    if hf.is_file() and not hf.is_symlink():
        txt = hf.read_text(encoding="utf-8", errors="replace")
        if marker in txt or legacy in txt:
            removed = True
            if not dry_run:
                hf.unlink()
                if bf.is_file() and not bf.is_symlink():
                    os.replace(str(bf), str(hf))
                    restored = True
            elif bf.is_file() and not bf.is_symlink():
                restored = True
    return {"removed": removed, "restored_backup": restored, "hook": str(hf)}


def _clean_git_excludes(root: Path, clis: List[str], dry_run: bool) -> bool:
    pr = run_git(root, ["rev-parse", "--git-path", "info/exclude"])
    raw_ex = (pr.stdout or "").rstrip("\r\n")
    if pr.returncode != 0 or not raw_ex.strip():
        return False
    ex_p = Path(raw_ex)
    ex_p = ex_p if ex_p.is_absolute() else (root / ex_p).resolve()
    if not ex_p.is_file() or ex_p.is_symlink():
        return False
    lines = ex_p.read_text(encoding="utf-8", errors="replace").splitlines()
    if _EXCLUDE_MARKER not in {ln.strip() for ln in lines}:
        return False
    drop = set(scoped_exclude_entries(clis)) | set(legacy_exclude_entries(clis))
    all_managed = set(scoped_exclude_entries(SUPPORTED_CLIS)) | set(legacy_exclude_entries(SUPPORTED_CLIS))
    if not _any_other_project_hooks_remain(root):
        drop.add(".1gov-runtime/")
    else:
        drop.discard(".1gov-runtime/")
    user_lines, kept_managed, in_block = [], [], False
    for ln in lines:
        s = ln.strip()
        if s == _EXCLUDE_MARKER:
            in_block = True
            continue
        if in_block:
            if not s:
                in_block = False
                continue
            if s in drop:
                continue
            if s in all_managed:
                kept_managed.append(s)
                continue
            in_block = False
        user_lines.append(ln)
    while user_lines and not user_lines[-1].strip():
        user_lines.pop()
    out = list(user_lines)
    if kept_managed:
        if out:
            out.append("")
        out.append(_EXCLUDE_MARKER)
        out.extend(sorted(set(kept_managed)))
    if not dry_run:
        atomic_write_text(ex_p, ("\n".join(out) + "\n") if out else "", secret_policy="reject")
    return True


def _is_safe_purge_state_dir(sd: Path, main_root: Path, home: Path) -> bool:
    sd_r, h_r = sd.resolve(), home.resolve()
    tmp_r = Path(tempfile.gettempdir()).resolve()
    if sd_r == sd_r.parent or sd_r in (Path("/").resolve(), Path("/tmp").resolve(), tmp_r, h_r) or path_is_within(sd_r, main_root)[0]:
        return False
    default_base = (h_r / ".local" / "state" / "1gov").resolve()
    if default_base in sd_r.parents:
        return True
    return any((sd_r / mk).exists() for mk in ("runtime_manifest.json", "checkpoints", "handoffs", "telemetry", "breakers"))


def _remove_cli_artifacts(cfg: Dict[str, Path], cn: str, dry_run: bool, removed: List[str], prune: List[Path], keep_shared_hooks: bool) -> None:
    adir, sdir, hdir = cfg["agents_dir"], cfg["skills_dir"], cfg["hooks_dir"]
    if adir.is_dir() and not adir.is_symlink():
        for rid in ROLE_ORDER:
            if (af := adir / f"1gov-{rid}.md").is_file() or af.is_symlink():
                removed.append(str(af))
                if not dry_run:
                    af.unlink()
    if sdir.is_dir() and not sdir.is_symlink():
        for sitem in sorted(sdir.iterdir()):
            if sitem.name == "1gov" or sitem.name.startswith("1gov-"):
                removed.append(str(sitem))
                if not dry_run:
                    shutil.rmtree(sitem) if (sitem.is_dir() and not sitem.is_symlink()) else sitem.unlink()
        sh_dir = sdir / "_shared"
        if sh_dir.is_dir() and not sh_dir.is_symlink():
            for sub in ("onegov", "roles", "THIRD_PARTY_NOTICES.md"):
                if (sp := sh_dir / sub).exists() or sp.is_symlink():
                    removed.append(str(sp))
                    if not dry_run:
                        shutil.rmtree(sp) if (sp.is_dir() and not sp.is_symlink()) else sp.unlink()
            prune.append(sh_dir)
    if not keep_shared_hooks and hdir.is_dir() and not hdir.is_symlink():
        for hf in (hdir / "1gov-pre-commit.sh", hdir / "1gov-pre-push.sh", hdir / "1gov-pre-tool-guard.py"):
            if hf.is_file() or hf.is_symlink():
                removed.append(str(hf))
                if not dry_run:
                    hf.unlink()
    if cn == "antigravity" and "plugin_dir" in cfg:
        pdir = cfg["plugin_dir"]
        if pdir.is_dir() and not pdir.is_symlink():
            for pf in (pdir / "plugin.json", pdir / "hooks.json", pdir / "rules" / "AGENTS.md", pdir / "hooks" / "1gov-pre-tool-guard.py"):
                if (pf.is_file() or pf.is_symlink()) and not pf.parent.is_symlink():
                    removed.append(str(pf))
                    if not dry_run:
                        pf.unlink()
            prune.extend([pdir / "rules", pdir / "hooks", pdir])
    prune.extend([adir, sdir, hdir])


def _reconcile_unbind_manifests(
    is_global: bool, root: Path, hroot: Path, p_root: Path, remaining_clis: List[str],
    state_dir_override: Optional[str], purge_state: bool, dry_run: bool,
    rebind_fn: Optional[Callable[..., Dict[str, Any]]], removed_paths: List[str],
) -> List[str]:
    manifests_removed: List[str] = []
    if is_global:
        gsd = Path(state_dir_override).resolve() if state_dir_override else canonical_global_manifest_path(hroot).parent
        if remaining_clis and not dry_run:
            if rebind_fn is not None:
                rebind_fn(hroot, cli=",".join(remaining_clis), plugin_root=p_root, state_dir_override=state_dir_override, scope="global", home=hroot)
            else:
                refresh_remaining_manifest(hroot, remaining_clis, p_root, scope="global", state_dir_override=state_dir_override, home=hroot)
        elif not remaining_clis and (gmp := gsd / "runtime_manifest.json").is_file():
            manifests_removed.append(str(gmp))
            if not dry_run:
                gmp.unlink()
                _prune_empty_dirs([gsd], hroot)
    elif remaining_clis and not dry_run:
        if rebind_fn is not None:
            hdir_p, _, _ = resolve_git_hooks_dir(root)
            has_gh = _is_managed_git_hook(hdir_p, root, "pre-commit", _MANAGED_PRE_COMMIT_MARKER) or _is_managed_git_hook(hdir_p, root, "pre-push", _MANAGED_PRE_PUSH_MARKER)
            rebind_fn(root, cli=",".join(remaining_clis), plugin_root=p_root, state_dir_override=state_dir_override, scope="project", with_git_hook=has_gh)
        else:
            refresh_remaining_manifest(root, remaining_clis, p_root, scope="project", state_dir_override=state_dir_override, home=hroot)
    elif not remaining_clis:
        main_root, _ = resolve_worktree_anchor(root)
        for sd in list(dict.fromkeys([resolve_state_dir(main_root, state_dir_override), _canonical_default_state_dir(main_root)])):
            safe_purge = purge_state and sd.is_dir() and _is_safe_purge_state_dir(sd, main_root, hroot)
            if purge_state and state_dir_override and sd == resolve_state_dir(main_root, state_dir_override) and sd.is_dir() and not safe_purge:
                raise ValueError(f"UNSAFE_PURGE_STATE_DIR: refusing to purge '{sd}' (not a verified 1GOV state_dir)")
            if (mp := sd / "runtime_manifest.json").is_file():
                manifests_removed.append(str(mp))
                if not dry_run:
                    mp.unlink()
            if safe_purge:
                removed_paths.append(str(sd))
                if not dry_run:
                    shutil.rmtree(sd)
    return manifests_removed


def unbind_all(
    target_root: Path, cli: str = "all", dry_run: bool = False,
    plugin_root: Path = PLUGIN_ROOT, state_dir_override: Optional[str] = None,
    install_bin: Optional[str] = None, purge_state: bool = False,
    *, scope: str = "project", remove_bin: Optional[bool] = None, home: Optional[Path] = None,
    rebind_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    if scope not in ("global", "project"):
        raise ValueError(f"UNSUPPORTED_SCOPE: '{scope}' (expected 'global' or 'project')")
    is_global = scope == "global"
    clis = resolve_cli_list(cli)
    root, p_root = Path(target_root).resolve(), Path(plugin_root).resolve()
    hroot = (home or safe_home_dir()).expanduser().resolve()
    adapters = global_cli_adapters(hroot) if is_global else {cn: {k: root / v for k, v in cfg.items()} for cn, cfg in CLI_ADAPTERS.items()}
    removed_paths, prune_candidates = [], []
    cleaned_ide = _unwire_ide_configs(scope, root, clis, dry_run, hroot)
    unselected_clis = [c for c in SUPPORTED_CLIS if c not in clis]
    for cn in clis:
        hdir = adapters[cn]["hooks_dir"]
        keep_h = any(adapters[o]["hooks_dir"] == hdir and (adapters[o]["agents_dir"] / "1gov-builder.md").is_file() for o in unselected_clis)
        _remove_cli_artifacts(adapters[cn], cn, dry_run, removed_paths, prune_candidates, keep_h)
    still_has_proj_hooks = False if is_global else _any_other_project_hooks_remain(root)
    remaining_clis = [c for c in unselected_clis if (adapters[c]["agents_dir"] / "1gov-builder.md").is_file()]
    no_hook = {"removed": False, "restored_backup": False}
    git_hook = dict(no_hook) if (is_global or still_has_proj_hooks) else _restore_git_hook(root, "pre-commit", _MANAGED_PRE_COMMIT_MARKER, "# 1GOV Fail-Closed Pre-Commit Hook", dry_run)
    git_push = dict(no_hook) if (is_global or still_has_proj_hooks) else _restore_git_hook(root, "pre-push", _MANAGED_PRE_PUSH_MARKER, "# 1GOV Fail-Closed Pre-Push Hook", dry_run)
    ex_cleaned = False if is_global else _clean_git_excludes(root, clis, dry_run)
    if not dry_run:
        _prune_empty_dirs(prune_candidates, hroot if is_global else root)
    manifests_removed = _reconcile_unbind_manifests(is_global, root, hroot, p_root, remaining_clis, state_dir_override, purge_state, dry_run, rebind_fn, removed_paths)
    eff_rm_bin = (is_global and not remaining_clis) if remove_bin is None else bool(remove_bin)
    eff_bin_dir = install_bin if install_bin is not None else (str(hroot / ".local" / "bin") if eff_rm_bin else None)
    bin_removed: Optional[str] = None
    if eff_rm_bin and eff_bin_dir and eff_bin_dir.strip().lower() != "none":
        bdir = Path(eff_bin_dir).expanduser().resolve()
        link = bdir / ("1gov.cmd" if is_windows() else "1gov")
        if is_windows() and link.is_file() and not link.is_symlink() and str((p_root / "bin" / "1gov").resolve()) in link.read_text(encoding="utf-8", errors="replace"):
            bin_removed = str(link)
            if not dry_run:
                link.unlink()
        elif link.is_symlink() and link.resolve() == (p_root / "bin" / "1gov").resolve():
            bin_removed = str(link)
            if not dry_run:
                link.unlink()
    return {
        "passed": True, "version": VERSION, "scope": scope, "target_root": str(hroot if is_global else root), "clis": clis,
        "dry_run": dry_run, "removed_count": len(removed_paths), "removed_paths": removed_paths,
        "cleaned_ide_configs": cleaned_ide, "git_pre_commit": git_hook, "git_pre_push": git_push,
        "git_info_exclude_cleaned": ex_cleaned, "manifests_removed": manifests_removed, "bin_symlink_removed": bin_removed,
    }
