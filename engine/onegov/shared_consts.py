from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.common import atomic_write_json, run_git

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


def _read_effective_hooks_path(root: Path) -> str:
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    hp = subprocess.run(
        ["git", "-C", str(root), "--no-pager", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "config", "--get", "core.hooksPath"],
        capture_output=True, encoding="utf-8", errors="replace", timeout=15, check=False, env=env,
    )
    raw_hp = (hp.stdout or "").rstrip("\r\n") if hp.returncode == 0 else ""
    return raw_hp if raw_hp.strip() else ""


def resolve_git_hooks_dir(root: Path) -> Tuple[Optional[Path], Optional[str], bool]:
    if not (root / ".git").exists():
        return None, None, False
    cg = run_git(root, ["rev-parse", "--git-common-dir"])
    raw_cg_s = (cg.stdout or "").rstrip("\r\n")
    if cg.returncode != 0 or not raw_cg_s.strip():
        return ((root / ".git" / "hooks") if (root / ".git").is_dir() else None), None, False
    raw_cg = Path(raw_cg_s)
    common_git = raw_cg if raw_cg.is_absolute() else (root / raw_cg).resolve()
    eff_hp = _read_effective_hooks_path(root)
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
