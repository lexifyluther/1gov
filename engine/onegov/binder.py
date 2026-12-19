from __future__ import annotations

import os
import shlex
import shutil
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from onegov import PLUGIN_ROOT, VERSION
from onegov.binder_specs import (
    ANTIGRAVITY_HOOK_KEY, CLI_ADAPTERS, PRE_COMMIT_HOOK_TEMPLATE, PRE_PUSH_HOOK_TEMPLATE,
    PRE_TOOL_GUARD_TEMPLATE, _EXCLUDE_MARKER, global_cli_adapters, legacy_exclude_entries,
    render_antigravity_plugin_files, render_git_hook_wrapper, render_inline_git_hook,
    resolve_stable_python, scoped_exclude_entries, upsert_hook,
)
from onegov.common import atomic_copy_file, atomic_write_json, atomic_write_text, resolve_state_dir, run_git
from onegov.gates import load_project_policy
from onegov.integrity import canonical_global_manifest_path, resolve_worktree_anchor, write_runtime_manifest
from onegov.jsonc import has_jsonc_comments, loads_jsonc
from onegov.platform_compat import quote_hook_command, safe_home_dir
from onegov.roles_data import ROLE_ORDER, load_role_profile as _load_role_profile
from onegov.roles_render import SUPPORTED_CLIS, render_bound_agent
from onegov.shared_consts import (
    _MANAGED_PRE_COMMIT_MARKER, _MANAGED_PRE_PUSH_MARKER, project_cli_configs,
    resolve_cli_list as _resolve_cli_list, resolve_git_hooks_dir, write_user_json,
)

_SHARED_ENGINE_FILES: Tuple[str, ...] = (
    "platform_compat.py", "glob_algebra.py", "yamlish.py", "targets.py", "roles_session.py",
    "receipt_auth.py", "common.py", "lint_lex.py", "shared_consts.py",
    "roles_data.py", "guard_lex.py", "guard_flags.py", "guard_runners.py",
    "guard_role.py", "guard_cmd.py", "public_hygiene.py", "lint_rules.py",
    "display_isolation.py", "targets_patch.py", "roles_lease.py", "guard_shell_tools.py",
    "public_hygiene_git.py", "session_attest.py", "common_git.py", "guard_git_flags.py",
    "lint_lex_polyglot.py", "jsonc.py", "lint_rules_js.py",
    "spec_audit.py", "verify_dossier.py",
)

_GIT_HOOK_META: Dict[str, Tuple[str, str, str]] = {
    "pre-commit": (_MANAGED_PRE_COMMIT_MARKER, "# 1GOV Fail-Closed Pre-Commit Hook", "1gov gate run --rigor V1 --staged"),
    "pre-push": (_MANAGED_PRE_PUSH_MARKER, "# 1GOV Fail-Closed Pre-Push Hook", "1gov gate run --rigor V1 --public-release-check"),
}


def load_role_profile(role_id: str, plugin_root: Path = PLUGIN_ROOT) -> Dict[str, Any]:
    return _load_role_profile(role_id, plugin_root)


def _write_exec(path: Path, content: str, dry_run: bool) -> None:
    if not dry_run:
        atomic_write_text(path, content, mode=0o755, secret_policy="reject")


def _safe_copy2(src: Path, dst: Path) -> None:
    atomic_copy_file(src, dst)


def _copy_core_skills(p_root: Path, dest_dir: Path, dry_run: bool) -> Tuple[List[str], int, List[str]]:
    copied, assets = [], 0
    for sdir in sorted(p for p in (p_root / "skills").iterdir() if p.is_dir() and p.name.startswith("1gov")):
        copied.append(sdir.name)
        dst = dest_dir / sdir.name
        if not dry_run:
            dst.mkdir(parents=True, exist_ok=True)
        for item in sorted(sdir.rglob("*")):
            if "__pycache__" in item.parts or item.suffix == ".pyc":
                continue
            rel = item.relative_to(sdir)
            if item.is_file() and rel.parts[0] in ("scripts", "templates", "rules") and not item.name.startswith("_"):
                assets += 1
            if not dry_run:
                tgt = dst / rel
                if item.is_dir():
                    tgt.mkdir(parents=True, exist_ok=True)
                else:
                    tgt.parent.mkdir(parents=True, exist_ok=True)
                    _safe_copy2(item, tgt)
                    if rel.parts[0] == "scripts" and item.suffix == ".py":
                        tgt.chmod(tgt.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    sroles = dest_dir / "_shared" / "roles"
    for rid in ROLE_ORDER:
        src_r = p_root / "roles" / f"{rid}.yaml"
        if src_r.is_symlink() or not src_r.is_file():
            raise FileNotFoundError(f"MISSING_ROLES_SOURCE: '{src_r}' missing or symlinked")
    shared_roles = [str(sroles / f"{rid}.yaml") for rid in ROLE_ORDER]
    if not dry_run:
        spkg = dest_dir / "_shared" / "onegov"
        spkg.mkdir(parents=True, exist_ok=True)
        for stale in list(spkg.glob("*.py")):
            if stale.name not in set(_SHARED_ENGINE_FILES):
                stale.unlink()
        for fn in _SHARED_ENGINE_FILES:
            if (src := p_root / "engine" / "onegov" / fn).is_file():
                _safe_copy2(src, spkg / fn)
        sroles.mkdir(parents=True, exist_ok=True)
        for stale in list(sroles.iterdir()):
            if stale.name not in {f"{rid}.yaml" for rid in ROLE_ORDER}:
                shutil.rmtree(stale) if (stale.is_dir() and not stale.is_symlink()) else stale.unlink()
        for rid in ROLE_ORDER:
            _safe_copy2(p_root / "roles" / f"{rid}.yaml", sroles / f"{rid}.yaml")
        if (tpn := p_root / "THIRD_PARTY_NOTICES.md").is_file():
            _safe_copy2(tpn, dest_dir / "_shared" / "THIRD_PARTY_NOTICES.md")
    return copied, assets, shared_roles


def _backup_git_hook(hdir: Path, hook_name: str, marker: str, legacy: str, dry_run: bool) -> Tuple[Path, Path, bool]:
    hf, bf, backed = hdir / hook_name, hdir / f"{hook_name}.user-backup", False
    if hf.is_file() and not hf.is_symlink():
        ex = hf.read_text(encoding="utf-8", errors="replace")
        if marker not in ex and legacy not in ex:
            backed = True
            if not dry_run and not bf.exists():
                _safe_copy2(hf, bf)
    return hf, bf, backed


def _wire_git_hook(root: Path, hook_name: str, script_path: Optional[Path], dry_run: bool, force: bool = False) -> Optional[Dict[str, Any]]:
    if not script_path or not (root / ".git").exists():
        return None
    hdir, local_hp, is_custom = resolve_git_hooks_dir(root)
    if hdir is None:
        return None
    marker, legacy, snippet = _GIT_HOOK_META[hook_name]
    if (is_custom or local_hp) and not force:
        return {"skipped_custom_hooks_path": True, "hooks_path": local_hp, "manual_snippet": snippet}
    hf, bf, backed = _backup_git_hook(hdir, hook_name, marker, legacy, dry_run)
    _write_exec(hf, render_git_hook_wrapper(hook_name, marker, VERSION, shlex.quote(str(script_path))), dry_run)
    return {"hook": str(hf), "backup": str(bf) if (backed or bf.exists()) else None, "chained_backup": backed}


def _build_hook_specs(
    clis: List[str], hook_by_cli: Dict[str, Path], cfg_paths: Dict[str, Path],
    py_bin: str, *, root: Optional[Path], is_global: bool, plug_manifests: Dict[str, Path],
) -> Dict[str, Tuple[Path, Optional[int], Optional[str], Optional[Path], List[Tuple[str, Optional[str], bool, Any]]]]:
    claude_m = "Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|Glob|Agent|Task|[Mm][Cc][Pp]__.*"
    repo_args = ["--global"] if is_global else ["--repo", str(root)]
    out: Dict[str, Any] = {}
    for cn in clis:
        if cn not in cfg_paths:
            continue
        hp = hook_by_cli[cn]
        if cn == "claude-code":
            cmd = quote_hook_command([py_bin, "-I", str(hp), *repo_args])
            out[cn] = (cfg_paths[cn], None, None, None, [("PreToolUse", claude_m, True, {"matcher": claude_m, "hooks": [{"type": "command", "command": cmd}]}, cmd)])
        elif cn == "codex":
            cmd = quote_hook_command([py_bin, "-I", str(hp), *repo_args])
            out[cn] = (cfg_paths[cn], None, None, None, [("PreToolUse", ".*", True, {"matcher": ".*", "hooks": [{"type": "command", "command": cmd}]}, cmd)])
        elif cn == "cursor":
            cmd = quote_hook_command([py_bin, "-I", str(hp), *repo_args])
            out[cn] = (cfg_paths[cn], 1, None, None, [("beforeShellExecution", None, False, {"command": cmd, "failClosed": True}, cmd), ("beforeMCPExecution", None, False, {"command": cmd, "failClosed": True}, cmd)])
        elif cn == "gemini-cli":
            cmd = quote_hook_command([py_bin, "-I", str(hp), *repo_args])
            out[cn] = (cfg_paths[cn], None, None, None, [("BeforeTool", ".*", True, {"matcher": ".*", "hooks": [{"name": "1gov-pre-tool-guard", "type": "command", "command": cmd}]}, cmd)])
        elif cn == "antigravity":
            cmd = quote_hook_command([py_bin, "-I", str(hp), "--format", "antigravity", *repo_args])
            out[cn] = (cfg_paths[cn], None, ANTIGRAVITY_HOOK_KEY, plug_manifests.get(cn), [("PreToolUse", "*", True, {"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 15}]}, cmd)])
    return out


def _prevalidate_ide_cfgs(specs: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    parsed, jsonc_warn = {}, []
    for cn, (cfg_p, *_rest) in specs.items():
        if cfg_p.is_symlink():
            raise ValueError(f"HOOK_CONFIG_SYMLINK_FORBIDDEN: '{cfg_p}' cannot be a symlink")
        if cfg_p.is_file():
            raw = cfg_p.read_text(encoding="utf-8")
            if has_jsonc_comments(raw):
                jsonc_warn.append(str(cfg_p))
            data = loads_jsonc(raw)
        else:
            data = {}
        if not isinstance(data, dict):
            raise ValueError(f"HOOK_CONFIG_NOT_OBJECT: {cfg_p} must contain a JSON object")
        parsed[cn] = data
    return parsed, jsonc_warn


def _wire_hooks(
    specs: Dict[str, Any], parsed_cfgs: Dict[str, Dict[str, Any]], dry_run: bool,
) -> Tuple[List[str], List[Dict[str, Any]]]:
    wired, ide_records = [], []
    for cn, (cfg_p, ver, hname, pman, evs) in specs.items():
        data = parsed_cfgs[cn]
        if ver is not None:
            data.setdefault("version", ver)
        key = hname or "hooks"
        box = dict(data.get(key)) if isinstance(data.get(key), dict) else {}
        if hname:
            box["enabled"] = True
        for ev_name, matcher, req_type, entry, cmd in evs:
            box[ev_name] = upsert_hook(list(box.get(ev_name)) if isinstance(box.get(ev_name), list) else [], entry)
            rec: Dict[str, Any] = {"config_path": str(cfg_p), "event": ev_name, "matcher": matcher, "require_command_type": req_type, "command": cmd}
            if hname:
                rec.update({"hook_name": hname, "plugin_manifest": str(pman) if pman else None})
            ide_records.append(rec)
        data[key] = box
        if not dry_run:
            write_user_json(cfg_p, data)
        wired.append(str(cfg_p))
    return wired, ide_records


def _ensure_git_info_excludes(root: Path, clis: List[str], dry_run: bool) -> Optional[str]:
    p = run_git(root, ["rev-parse", "--git-path", "info/exclude"])
    raw_ex = (p.stdout or "").rstrip("\r\n")
    if p.returncode != 0 or not raw_ex.strip():
        return None
    ex_p = Path(raw_ex)
    ex_p = ex_p if ex_p.is_absolute() else (root / ex_p).resolve()
    scoped, legacy = scoped_exclude_entries(clis), set(legacy_exclude_entries(SUPPORTED_CLIS))
    if not dry_run:
        raw_lines = ex_p.read_text(encoding="utf-8", errors="replace").splitlines() if ex_p.is_file() else []
        out_l, managed_existing, in_blk = [], [], False
        for ln in raw_lines:
            s = ln.strip()
            if s == _EXCLUDE_MARKER:
                in_blk = True
                continue
            if in_blk:
                if not s:
                    in_blk = False
                elif s in legacy:
                    continue
                elif s in set(scoped_exclude_entries(SUPPORTED_CLIS)):
                    managed_existing.append(s)
                    continue
                else:
                    in_blk = False
            out_l.append(ln)
        while out_l and not out_l[-1].strip():
            out_l.pop()
        merged_m = sorted(set(managed_existing) | set(scoped))
        if out_l:
            out_l.append("")
        out_l.append(_EXCLUDE_MARKER)
        out_l.extend(merged_m)
        atomic_write_text(ex_p, "\n".join(out_l) + "\n", secret_policy="reject")
    return str(ex_p)


def _write_antigravity_plugin(pdir: Path, dry_run: bool) -> Tuple[Path, Path]:
    manifest, rules_md = render_antigravity_plugin_files(VERSION)
    pm, rm = pdir / "plugin.json", pdir / "rules" / "AGENTS.md"
    if not dry_run:
        atomic_write_json(pm, manifest, secret_policy="reject")
        os.chmod(pm, 0o644)
        atomic_write_text(rm, rules_md, mode=0o644, secret_policy="reject")
    return pm, rm


def _emit_cli_hooks(
    cn: str, cfg: Dict[str, Path], is_global: bool, py_bin: str, pbin: str, dry_run: bool,
    seen_h: set, tier_a: List[Tuple[Path, bool]], hooks: List[str],
) -> Tuple[Path, Path]:
    if cn == "antigravity" and "plugin_dir" in cfg:
        pm, rm = _write_antigravity_plugin(cfg["plugin_dir"], dry_run)
        tier_a.extend([(pm, False), (rm, False)])
        phdir = cfg["plugin_dir"] / "hooks"
        pt = phdir / "1gov-pre-tool-guard.py"
        if phdir not in seen_h:
            seen_h.add(phdir)
            _write_exec(pt, PRE_TOOL_GUARD_TEMPLATE.format(version=VERSION, py_repr=repr(py_bin), pbin_repr=repr(pbin)), dry_run)
            tier_a.append((pt, False))
            hooks.append(str(pt))
    hdir = cfg["hooks_dir"]
    pc, pp, pt = hdir / "1gov-pre-commit.sh", hdir / "1gov-pre-push.sh", hdir / "1gov-pre-tool-guard.py"
    if hdir not in seen_h:
        seen_h.add(hdir)
        if not is_global:
            py_q, pbin_q = shlex.quote(py_bin), shlex.quote(pbin)
            _write_exec(pc, PRE_COMMIT_HOOK_TEMPLATE.format(version=VERSION, py_q=py_q, pbin_q=pbin_q), dry_run)
            _write_exec(pp, PRE_PUSH_HOOK_TEMPLATE.format(version=VERSION, py_q=py_q, pbin_q=pbin_q), dry_run)
            tier_a.extend([(pc, False), (pp, False)])
            hooks.extend([str(pc), str(pp)])
        _write_exec(pt, PRE_TOOL_GUARD_TEMPLATE.format(version=VERSION, py_repr=repr(py_bin), pbin_repr=repr(pbin)), dry_run)
        tier_a.append((pt, False))
        hooks.append(str(pt))
    return pc, pp


def _resolve_adapters(scope: str, root: Path, home: Optional[Path]) -> Tuple[Dict[str, Dict[str, Path]], Dict[str, Path]]:
    if scope == "global":
        gad = global_cli_adapters(home)
        return gad, {cn: cfg["config_path"] for cn, cfg in gad.items() if "config_path" in cfg}
    ad = {cn: {k: root / v for k, v in cfg.items()} for cn, cfg in CLI_ADAPTERS.items()}
    return ad, project_cli_configs(root)


def bind_all(
    target_root: Path, cli: str = "all", dry_run: bool = False,
    plugin_root: Path = PLUGIN_ROOT, state_dir_override: Optional[str] = None,
    *, scope: str = "project", with_git_hook: Optional[bool] = None, force: bool = False, home: Optional[Path] = None,
) -> Dict[str, Any]:
    if scope not in ("global", "project"):
        raise ValueError(f"UNSUPPORTED_SCOPE: '{scope}' (expected 'global' or 'project')")
    is_global = scope == "global"
    eff_git_hook = (False if is_global else True) if with_git_hook is None else bool(with_git_hook)
    clis, root, p_root = _resolve_cli_list(cli), Path(target_root).resolve(), Path(plugin_root).resolve()
    adapters, cfg_paths = _resolve_adapters(scope, root, home)
    hmap_preview = {cn: (adapters[cn]["plugin_dir"] / "hooks" / "1gov-pre-tool-guard.py" if cn == "antigravity" else adapters[cn]["hooks_dir"] / "1gov-pre-tool-guard.py") for cn in clis}
    pman_preview = {cn: (adapters[cn]["plugin_dir"] / "plugin.json") for cn in clis if "plugin_dir" in adapters[cn]}
    py_bin, pbin = resolve_stable_python(), str((p_root / "bin" / "1gov").resolve())
    hook_specs = _build_hook_specs(clis, hmap_preview, cfg_paths, py_bin, root=(None if is_global else root), is_global=is_global, plug_manifests=pman_preview)
    parsed_cfgs, jsonc_warn = _prevalidate_ide_cfgs(hook_specs)
    max_l = 120 if is_global else int(load_project_policy(root).get("size_caps", {}).get("bound_agent_prompt_max_lines", 120))
    agents, targets, hooks, seen_h, first_pc, first_pp, max_obs = [], [], [], set(), None, None, 0
    tier_a: List[Tuple[Path, bool]] = [(Path(pbin), True)] if Path(pbin).is_file() else []
    tier_a.extend((p_root / "roles" / f"{rid}.yaml", False) for rid in ROLE_ORDER)
    shared_dirs, shared_roles = [], []
    for cn in clis:
        cfg = adapters[cn]
        adir, sdir = cfg["agents_dir"], cfg["skills_dir"]
        for rid in ROLE_ORDER:
            cp = p_root / "prompts" / f"{rid}.core.md"
            if not cp.is_file():
                raise FileNotFoundError(f"MISSING_CORE_PROMPT: {cp}")
            txt, nl = render_bound_agent(rid, load_role_profile(rid, p_root), cp.read_text(encoding="utf-8"), cn, max_l)
            max_obs, of = max(max_obs, nl), adir / f"1gov-{rid}.md"
            if not dry_run:
                atomic_write_text(of, txt, secret_policy="reject")
            tier_a.append((of, False))
            agents.append({"cli": cn, "role_id": rid, "path": str(of), "lines": nl})
        copied, assets, sroles = _copy_core_skills(p_root, sdir, dry_run)
        shared_dirs.extend([sdir / "_shared" / "onegov", sdir / "_shared" / "roles"])
        shared_roles.extend(sroles)
        targets.append({"cli": cn, "skills_dir": str(sdir), "skills_count": len(copied), "bundled_assets_count": assets, "skills": copied, "shared_roles_dir": str(sdir / "_shared" / "roles")})
        pc, pp = _emit_cli_hooks(cn, cfg, is_global, py_bin, pbin, dry_run, seen_h, tier_a, hooks)
        first_pc, first_pp = first_pc or pc, first_pp or pp
    wired, ide_recs = _wire_hooks(hook_specs, parsed_cfgs, dry_run)
    ghook = _wire_git_hook(root, "pre-commit", first_pc, dry_run, force=force) if (eff_git_hook and not is_global) else None
    gpush = _wire_git_hook(root, "pre-push", first_pp, dry_run, force=force) if (eff_git_hook and not is_global) else None
    gex = None if is_global else _ensure_git_info_excludes(root, clis, dry_run)
    manifest_p: Optional[str] = None
    if not dry_run:
        sd = (Path(state_dir_override).resolve() if state_dir_override else canonical_global_manifest_path(home).parent) if is_global else resolve_state_dir(resolve_worktree_anchor(root)[0], state_dir_override)
        manifest_p = str(write_runtime_manifest(root, sd, version=VERSION, tier_a_files=tier_a, shared_dirs=list(dict.fromkeys(shared_dirs)), ide_hooks=ide_recs, scope=scope))
    eff_root_str = str((home or safe_home_dir()).expanduser().resolve()) if is_global else str(root)
    return {
        "passed": True, "version": VERSION, "scope": scope, "target_root": eff_root_str, "clis": clis, "dry_run": dry_run,
        "cap_lines": max_l, "max_agent_lines": max_obs, "bound_agents_count": len(agents), "bound_agents": agents,
        "skill_targets": targets, "shared_roles": shared_roles, "hooks": hooks, "wired_configs": wired,
        "jsonc_comments_normalized": jsonc_warn, "git_pre_commit": ghook, "git_pre_push": gpush,
        "git_info_exclude": gex, "runtime_manifest": manifest_p,
    }


def wire_repo_git_hook(repo: Path, dry_run: bool = False, force: bool = False, plugin_root: Path = PLUGIN_ROOT) -> Optional[Dict[str, Any]]:
    if not (repo / ".git").exists():
        return None
    hdir, local_hp, is_custom = resolve_git_hooks_dir(repo)
    if hdir is None:
        return None
    if (is_custom or local_hp) and not force:
        return {"skipped_custom_hooks_path": True, "hooks_path": local_hp, "manual_snippet": "1gov gate run --rigor V1 --staged"}
    py_q, pbin_q = shlex.quote(resolve_stable_python()), shlex.quote(str((Path(plugin_root).resolve() / "bin" / "1gov").resolve()))
    res: Dict[str, Dict[str, Any]] = {}
    for name, (marker, legacy, _) in _GIT_HOOK_META.items():
        hf, bf, backed = _backup_git_hook(hdir, name, marker, legacy, dry_run)
        _write_exec(hf, render_inline_git_hook(name, marker, VERSION, py_q, pbin_q), dry_run)
        res[name] = {"hook": str(hf), "backup": str(bf) if (backed or bf.exists()) else None, "chained_backup": backed}
    return {**res["pre-commit"], "pre_push": res["pre-push"]}
