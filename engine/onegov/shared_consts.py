from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.common import atomic_write_json, resolve_worktree_anchor, run_git
from onegov.platform_compat import safe_home_dir

SUPPORTED_CLIS: Tuple[str, ...] = ("claude-code", "codex", "cursor", "gemini-cli", "antigravity", "opencode")
_MANAGED_PRE_COMMIT_MARKER = "# 1GOV-MANAGED-PRE-COMMIT"
_MANAGED_PRE_PUSH_MARKER = "# 1GOV-MANAGED-PRE-PUSH"

CLI_ADAPTERS: Dict[str, Dict[str, str]] = {
    "claude-code": {"agents_dir": ".claude/agents", "skills_dir": ".claude/skills", "hooks_dir": ".claude/hooks"},
    "cursor": {"agents_dir": ".cursor/agents", "skills_dir": ".cursor/skills", "hooks_dir": ".cursor/hooks"},
    "codex": {"agents_dir": ".codex/agents", "skills_dir": ".codex/skills", "hooks_dir": ".codex/hooks"},
    "gemini-cli": {"agents_dir": ".gemini/agents", "skills_dir": ".gemini/skills", "hooks_dir": ".gemini/hooks"},
    "antigravity": {"agents_dir": ".1gov-runtime/agents/antigravity", "skills_dir": ".agents/skills", "hooks_dir": ".1gov-runtime/hooks", "plugin_dir": ".agents/plugins/1gov"},
    "opencode": {"agents_dir": ".opencode/agents", "skills_dir": ".opencode/skills", "hooks_dir": ".1gov-runtime/hooks"},
}

_PROJ_IDE_CFG_REL: Dict[str, str] = {
    "claude-code": ".claude/settings.json",
    "codex": ".codex/hooks.json",
    "cursor": ".cursor/hooks.json",
    "gemini-cli": ".gemini/settings.json",
}

SAFE_HUSKY_HOOKS_PATHS: FrozenSet[str] = frozenset({".husky", ".husky/_", ".githooks", ".lefthook"})
SAFE_LOCKFILE_NAMES: FrozenSet[str] = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
    "cargo.lock", "poetry.lock", "pipfile.lock", "pdm.lock", "uv.lock", "requirements.lock",
    "gemfile.lock", "composer.lock", "go.sum", "go.work.sum", "podfile.lock", "package.resolved",
    "flake.lock", "mix.lock", "pubspec.lock", "gradle.lockfile", "packages.lock.json",
})
BUILTIN_DIFF_DRIVERS: FrozenSet[str] = frozenset({
    "ada", "bash", "bibtex", "cpp", "csharp", "css", "dts", "elixir", "fortran", "fountain", "golang",
    "html", "java", "kotlin", "markdown", "matlab", "objc", "pascal", "perl", "php", "python", "ruby",
    "rust", "scheme", "tex",
})
HOOK_EXACT_PATH_KEYS: FrozenSet[str] = frozenset({"target", "targets", "src", "source", "sources", "from", "to", "output", "out", "glob"})
HOOK_PATH_KEY_SUFFIX_RE = re.compile(r"(?:^|_)(?:path|paths|file|files|filepath|filepaths|filename|filenames|dir|dirs|directory|directories|folder|folders|uri|uris|worktree|notebook|dest|destination|destinations|targetfile|move_to|copy_to|rename_to|write_to|save_to)\Z", re.I)
HOOK_CONTENT_KEY_EXEMPT: FrozenSet[str] = frozenset({
    "content", "contents", "new_string", "old_string", "new_str", "old_str", "old_text", "new_text", "oldtext", "newtext",
    "text", "body", "message", "summary", "description", "reason", "prompt", "pattern", "query", "regex", "replacement",
    "replacement_content", "target_content", "code_content", "new_content", "old_content", "stdout", "stderr", "code", "source_code", "diff_summary",
})


def is_hook_path_key(kl: str, tlow: str = "") -> bool:
    if kl == "pattern" and tlow in ("glob", "find_by_name"):
        return True
    return kl not in HOOK_CONTENT_KEY_EXEMPT and (kl in HOOK_EXACT_PATH_KEYS or bool(HOOK_PATH_KEY_SUFFIX_RE.search(kl)))


def global_cli_adapters(home: Optional[Path] = None) -> Dict[str, Dict[str, Path]]:
    h = (home or Path.home()).expanduser().resolve()
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or (h / ".config")).expanduser().resolve()
    shared_hooks = h / ".local" / "state" / "1gov" / "global" / "hooks"
    agy_plug = h / ".gemini" / "config" / "plugins" / "1gov"
    return {
        "claude-code": {"agents_dir": h / ".claude" / "agents", "skills_dir": h / ".claude" / "skills", "hooks_dir": h / ".claude" / "hooks", "config_path": h / ".claude" / "settings.json"},
        "gemini-cli": {"agents_dir": h / ".gemini" / "agents", "skills_dir": h / ".gemini" / "skills", "hooks_dir": h / ".gemini" / "hooks", "config_path": h / ".gemini" / "settings.json"},
        "cursor": {"agents_dir": h / ".cursor" / "agents", "skills_dir": h / ".cursor" / "skills", "hooks_dir": h / ".cursor" / "hooks", "config_path": h / ".cursor" / "hooks.json"},
        "antigravity": {"agents_dir": agy_plug / "agents", "skills_dir": agy_plug / "skills", "hooks_dir": agy_plug / "hooks", "plugin_dir": agy_plug, "config_path": agy_plug / "hooks.json"},
        "codex": {"agents_dir": h / ".codex" / "agents", "skills_dir": h / ".codex" / "skills", "hooks_dir": h / ".codex" / "hooks", "config_path": h / ".codex" / "hooks.json"},
        "opencode": {"agents_dir": xdg / "opencode" / "agents", "skills_dir": xdg / "opencode" / "skills", "hooks_dir": shared_hooks},
    }


def scoped_exclude_entries(clis: Sequence[str]) -> List[str]:
    entries = {".1gov-runtime/"}
    for cn in clis:
        cfg = CLI_ADAPTERS[cn]
        adir, sdir, hdir = cfg["agents_dir"], cfg["skills_dir"], cfg["hooks_dir"]
        entries.update({
            f"{adir}/1gov-*.md", f"{sdir}/1gov/", f"{sdir}/1gov-*/",
            f"{sdir}/_shared/onegov/", f"{sdir}/_shared/roles/", f"{sdir}/_shared/THIRD_PARTY_NOTICES.md",
            f"{hdir}/1gov-pre-commit.sh", f"{hdir}/1gov-pre-push.sh", f"{hdir}/1gov-pre-tool-guard.py",
        })
        if cn in _PROJ_IDE_CFG_REL:
            entries.add(_PROJ_IDE_CFG_REL[cn])
        if "plugin_dir" in cfg:
            entries.add(f"{cfg['plugin_dir']}/")
    return sorted(entries)


def legacy_exclude_entries(clis: Sequence[str]) -> List[str]:
    return sorted({f"{Path(CLI_ADAPTERS[cn][k]).parts[0]}/" for cn in clis for k in ("agents_dir", "skills_dir", "hooks_dir")})


ALL_SCOPED_CLI_EXCLUDES: FrozenSet[str] = frozenset(scoped_exclude_entries(SUPPORTED_CLIS))
ALL_LEGACY_CLI_EXCLUDES: FrozenSet[str] = frozenset(legacy_exclude_entries(SUPPORTED_CLIS))


_HOOKS_PATH_LOCK = threading.Lock()
_HOOKS_PATH_CACHE: Dict[Tuple[Any, ...], str] = {}
_GIT_CFG_ENV_KEYS = frozenset({"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "GIT_CONFIG", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS"})


def _cfg_lstat_sig(p: Optional[Path]) -> Optional[Tuple[int, int, int, int, int]]:
    if p is None:
        return None
    try:
        st = os.lstat(p)
        return (st.st_mode, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    except OSError:
        return None


def _worktree_git_dir(root: Path, common_git: Optional[Path]) -> Optional[Path]:
    dg = root / ".git"
    if dg.is_dir() and not dg.is_symlink():
        return common_git or dg
    if dg.is_file() and not dg.is_symlink():
        try:
            raw = dg.read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
            if raw.startswith("gitdir:") and (gds := raw[7:].lstrip(" \t")):
                return Path(os.path.realpath(str(Path(gds) if Path(gds).is_absolute() else (root / gds))))
        except OSError:
            return common_git
    return common_git


def _collect_git_cfg_paths(root: Path, common_git: Optional[Path]) -> Tuple[List[Optional[Path]], Tuple[Tuple[str, str], ...]]:
    gdir = _worktree_git_dir(root, common_git)
    env_homes = [Path(v) for k in ("HOME", "USERPROFILE") for v in (os.environ.get(k),) if v]
    homes = list(dict.fromkeys(Path(os.path.realpath(str(h))) for h in (Path.home(), safe_home_dir(), *env_homes)))
    gbin = shutil.which("git")
    gp = Path(gbin).resolve().parents if gbin else ()
    cfgs: List[Optional[Path]] = [
        (common_git / "config") if common_git is not None else None,
        (common_git / "config.worktree") if common_git is not None else None,
        (gdir / "config.worktree") if (gdir is not None and gdir != common_git) else None,
        *(p for h in homes for p in (h / ".gitconfig", h / ".config" / "git" / "config")),
        (Path(xdg) / "git" / "config") if (xdg := os.environ.get("XDG_CONFIG_HOME")) else None,
        Path(gc) if (gc := os.environ.get("GIT_CONFIG")) else None,
        Path(gcg) if (gcg := os.environ.get("GIT_CONFIG_GLOBAL")) else None,
        Path(gcs) if (gcs := os.environ.get("GIT_CONFIG_SYSTEM")) else None,
        (Path(pd) / "Git" / "config") if (pd := os.environ.get("PROGRAMDATA")) else None,
        (gp[1] / "etc" / "gitconfig") if len(gp) >= 2 else None,
        (gp[2] / "etc" / "gitconfig") if len(gp) >= 3 else None,
        Path("/etc/gitconfig"),
    ]
    env_tup = tuple(sorted((k, v) for k, v in os.environ.items() if k in _GIT_CFG_ENV_KEYS or k.startswith("GIT_CONFIG_")))
    return cfgs, env_tup


_BENIGN_CFG_ENV_KEYS = frozenset({"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "GIT_TERMINAL_PROMPT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"})


def _inspect_git_cfgs_for_hooks(cfgs: Sequence[Optional[Path]], env_tup: Tuple[Tuple[str, str], ...]) -> Tuple[bool, bool]:
    unset_ok = all(k in _BENIGN_CFG_ENV_KEYS for k, _ in env_tup)
    for p in cfgs:
        if p is None:
            continue
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        except OSError:
            return False, False
        if not stat.S_ISREG(st.st_mode):
            return False, False
        try:
            raw = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False, False
        folded = raw.replace("\\\r\n", "").replace("\\\n", "").lower()
        if "include" in folded:
            return False, False
        if "hookspath" in folded or "\\" in raw:
            unset_ok = False
    return True, unset_ok


def _hooks_path_definitely_unset(cfgs: Sequence[Optional[Path]], env_tup: Tuple[Tuple[str, str], ...]) -> bool:
    return _inspect_git_cfgs_for_hooks(cfgs, env_tup)[1]


def _resolve_hooks_cache_state(root: Path, common_git: Optional[Path]) -> Tuple[Optional[Tuple[Any, ...]], bool]:
    cfgs, env_tup = _collect_git_cfg_paths(root, common_git)
    can_cache, unset_ok = _inspect_git_cfgs_for_hooks(cfgs, env_tup)
    if not can_cache:
        return None, False
    ckey = (
        os.path.realpath(str(root)),
        os.path.realpath(str(common_git)) if common_git is not None else "",
        tuple(_cfg_lstat_sig(p) for p in cfgs),
        env_tup,
    )
    return ckey, unset_ok


def _hooks_path_cache_key(root: Path, common_git: Optional[Path], cfgs: Optional[Sequence[Optional[Path]]] = None, env_tup: Optional[Tuple[Tuple[str, str], ...]] = None) -> Optional[Tuple[Any, ...]]:
    if cfgs is None or env_tup is None:
        return _resolve_hooks_cache_state(root, common_git)[0]
    if not _inspect_git_cfgs_for_hooks(cfgs, env_tup)[0]:
        return None
    return (
        os.path.realpath(str(root)),
        os.path.realpath(str(common_git)) if common_git is not None else "",
        tuple(_cfg_lstat_sig(p) for p in cfgs),
        env_tup,
    )


def _read_effective_hooks_path(root: Path, common_git: Optional[Path] = None) -> str:
    ckey, unset_ok = _resolve_hooks_cache_state(root, common_git)
    if ckey is not None:
        with _HOOKS_PATH_LOCK:
            if (cached := _HOOKS_PATH_CACHE.get(ckey)) is not None:
                return cached
        if unset_ok:
            with _HOOKS_PATH_LOCK:
                if len(_HOOKS_PATH_CACHE) >= 256:
                    _HOOKS_PATH_CACHE.clear()
                _HOOKS_PATH_CACHE[ckey] = ""
            return ""
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    hp = subprocess.run(
        ["git", "-C", str(root), "--no-pager", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "config", "--get", "core.hooksPath"],
        capture_output=True, encoding="utf-8", errors="replace", timeout=15, check=False, env=env,
    )
    raw_hp = (hp.stdout or "").rstrip("\r\n") if hp.returncode == 0 else ""
    res = raw_hp if raw_hp.strip() else ""
    if ckey is not None:
        with _HOOKS_PATH_LOCK:
            if len(_HOOKS_PATH_CACHE) >= 256:
                _HOOKS_PATH_CACHE.clear()
            _HOOKS_PATH_CACHE[ckey] = res
    return res


def resolve_git_hooks_dir(root: Path) -> Tuple[Optional[Path], Optional[str], bool]:
    if not (root / ".git").exists():
        return None, None, False
    _, common_git = resolve_worktree_anchor(root)
    if common_git is None:
        cg = run_git(root, ["rev-parse", "--git-common-dir"])
        raw_cg_s = (cg.stdout or "").rstrip("\r\n")
        if cg.returncode != 0 or not raw_cg_s.strip():
            return ((root / ".git" / "hooks") if (root / ".git").is_dir() else None), None, False
        raw_cg = Path(raw_cg_s)
        common_git = raw_cg if raw_cg.is_absolute() else (root / raw_cg).resolve()
    eff_hp = _read_effective_hooks_path(root, common_git)
    if eff_hp:
        p = Path(eff_hp).expanduser() if eff_hp.startswith("~") else Path(eff_hp)
        norm = eff_hp.rstrip("/")
        parts = Path(norm).parts
        resolved = p if p.is_absolute() else (root / p).resolve()
        no_sym = bool(parts) and not p.is_absolute() and not eff_hp.startswith("~") and not any(pt in ("", ".", "..") for pt in parts) and all(not (root / Path(*parts[:i + 1])).is_symlink() for i in range(len(parts)))
        in_root = no_sym and (resolved == root.resolve() or root.resolve() in resolved.parents)
        is_tracked_custom = in_root and (norm in SAFE_HUSKY_HOOKS_PATHS or resolved.name in (".husky", ".githooks", ".lefthook"))
        return resolved, eff_hp, is_tracked_custom
    return common_git / "hooks", None, False


def write_user_json(path: Path, data: Dict[str, Any]) -> None:
    mode = stat.S_IMODE(path.stat().st_mode) if (path.is_file() and not path.is_symlink()) else 0o644
    atomic_write_json(path, data, secret_policy="raw_user_config")
    os.chmod(path, mode)


def project_cli_configs(root: Path) -> Dict[str, Path]:
    return {
        "claude-code": root / ".claude" / "settings.json",
        "codex": root / ".codex" / "hooks.json",
        "cursor": root / ".cursor" / "hooks.json",
        "gemini-cli": root / ".gemini" / "settings.json",
        "antigravity": root / CLI_ADAPTERS["antigravity"]["plugin_dir"] / "hooks.json",
    }


def resolve_cli_list(cli: str) -> List[str]:
    cleaned = (cli or "all").strip().lower()
    clis = list(SUPPORTED_CLIS) if cleaned == "all" else list(dict.fromkeys(c.strip() for c in cleaned.split(",") if c.strip()))
    if not clis or any(c not in SUPPORTED_CLIS for c in clis):
        raise ValueError(f"UNSUPPORTED_CLI: {[c for c in clis if c not in SUPPORTED_CLIS] or [cli]} (supported: {', '.join(SUPPORTED_CLIS)})")
    return clis
