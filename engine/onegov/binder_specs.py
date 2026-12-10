"""1GOV Multi-CLI Adapter Specs, Global/Project Templates, Scoped Excludes & Hook Helpers."""
from __future__ import annotations

import json, os, subprocess, sys
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.common import run_git
from onegov.roles_render import SUPPORTED_CLIS

_MANAGED_PRE_COMMIT_MARKER = "# 1GOV-MANAGED-PRE-COMMIT"
_EXCLUDE_MARKER = "# 1GOV-MANAGED-EXCLUDES"
_HOOK_NEEDLE = "1gov-pre-tool-guard.py"
ANTIGRAVITY_HOOK_KEY = "1gov-pre-tool-guard"

CLI_ADAPTERS: Dict[str, Dict[str, str]] = {
    "claude-code": {"agents_dir": ".claude/agents", "skills_dir": ".claude/skills", "hooks_dir": ".claude/hooks"},
    "cursor": {"agents_dir": ".cursor/agents", "skills_dir": ".cursor/skills", "hooks_dir": ".cursor/hooks"},
    "codex": {"agents_dir": ".codex/agents", "skills_dir": ".codex/skills", "hooks_dir": ".1gov-runtime/hooks"},
    "gemini-cli": {"agents_dir": ".gemini/agents", "skills_dir": ".gemini/skills", "hooks_dir": ".gemini/hooks"},
    "antigravity": {"agents_dir": ".1gov-runtime/agents/antigravity", "skills_dir": ".agents/skills", "hooks_dir": ".1gov-runtime/hooks", "plugin_dir": ".agents/plugins/1gov"},
    "opencode": {"agents_dir": ".opencode/agents", "skills_dir": ".opencode/skills", "hooks_dir": ".1gov-runtime/hooks"},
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

PRE_COMMIT_HOOK_TEMPLATE = """#!/bin/sh
# 1GOV Fail-Closed Pre-Commit Hook (v{version}) — LAW-03.1 / LAW-11 / LAW-12
set -eu
PINNED_PY={py_q}
PLUGIN_BIN={pbin_q}
_run_1gov_v1() {{
  for cand in "$PINNED_PY" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    if [ -x "$cand" ] && [ -f "$PLUGIN_BIN" ]; then
      "$cand" -I "$PLUGIN_BIN" gate run --rigor V1 --staged
      return $?
    fi
  done
  PY_BIN="$(command -v python3 2>/dev/null || true)"
  if [ -n "$PY_BIN" ] && [ -f "$PLUGIN_BIN" ]; then
    "$PY_BIN" -I "$PLUGIN_BIN" gate run --rigor V1 --staged
    return $?
  fi
  ONEGOV_BIN="$(command -v 1gov 2>/dev/null || true)"
  if [ -n "$ONEGOV_BIN" ]; then
    "$ONEGOV_BIN" gate run --rigor V1 --staged
    return $?
  fi
  echo "[1gov-pre-commit] FAIL-CLOSED: 1gov runtime missing. Remove .git/hooks/pre-commit (or restore .git/hooks/pre-commit.user-backup) to detach." >&2
  return 1
}}
_run_1gov_v1
"""

PRE_TOOL_GUARD_TEMPLATE = '''#!/usr/bin/env python3
"""1GOV Fail-Closed Pre-Tool Guard Shim (v{version}) — delegates to `1gov guard-tool`."""
from __future__ import annotations

import hashlib, json, os, re, subprocess, sys
from pathlib import Path

PINNED_PYTHON = {py_repr}
PLUGIN_BIN = {pbin_repr}
TRUSTED_PYTHONS = (PINNED_PYTHON, "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3")
_EXPLICIT_FLAGS = ("--role", "--cmd", "--file", "--tool", "--slot", "--interactive-owner")
_ROLE_KEYS = ("onegov_role", "onegovRole", "agent_name", "agentName", "subagent_type", "subagentType", "agent_type", "agentType", "agent")


def _pick_python() -> str:
    return next((str(p) for cand in TRUSTED_PYTHONS if (p := Path(cand)).is_file() and os.access(str(p), os.X_OK)), "")


def _parse_stdin_meta(raw: str):
    if not raw or not raw.strip():
        return "", [], False
    try:
        obj = json.loads(raw)
    except Exception:
        return "", [], True
    if not isinstance(obj, dict):
        return "", [], True
    role = next((m.group(1)[5:] for k in _ROLE_KEYS if (v := str(obj.get(k) or "").strip()) and (m := re.search(r"\\b(1gov-[a-z0-9_-]+)\\b", v))), "")
    cwd_ks = ("cwd", "Cwd", "workdir", "working_dir", "workingDirectory", "working_directory", "workingDir", "work_dir", "project_dir", "projectDir")
    roots = [v.strip() for k in cwd_ks if isinstance((v := obj.get(k)), str) and v.strip()]
    for k in ("workspacePaths", "workspace_paths", "workspace_roots", "workspaceRoots"):
        if isinstance((v := obj.get(k)), list):
            roots.extend(str(x).strip() for x in v if isinstance(x, str) and x.strip())
    raw_boxes = [obj.get(k) for k in ("tool_input", "toolInput", "arguments", "Arguments")]
    tc = obj.get("toolCall") or obj.get("tool_call")
    if isinstance(tc, dict):
        raw_boxes.extend(tc.get(ak) for ak in ("args", "arguments", "input", "parameters", "params"))
    for box in raw_boxes:
        if isinstance(box, str) and box.strip().startswith("{{"):
            try:
                box = json.loads(box)
            except Exception:
                box = None
        if not isinstance(box, dict):
            continue
        for bk, bv in box.items():
            if isinstance(bv, str) and (sv := bv.strip()) and (bk in cwd_ks or bk.lower().endswith(("path", "file", "dir", "directory", "uri"))):
                if sv.lower().startswith("file://"):
                    sv = sv[7:].removeprefix("localhost")
                if sv.startswith(("/", "~")):
                    roots.append(sv)
    return role, roots, False


def _has_active_state(anchor: Path) -> bool:
    dig = hashlib.sha256(os.path.realpath(str(anchor)).encode("utf-8")).hexdigest()[:12]
    sd = Path.home() / ".local" / "state" / "1gov" / dig
    return sd.is_dir() and ((sd / "stage1_spec_approval.json").is_file() or any((sd / d).is_dir() and any((sd / d).iterdir()) for d in ("tasks", "breakers")))

def _find_governed_root(candidates):
    for raw in candidates:
        cur = Path(raw).expanduser()
        while not cur.exists() and cur.parent != cur:
            cur = cur.parent
        if not cur.exists():
            continue
        cur = cur.resolve()
        cur = cur.parent if cur.is_file() else cur
        while True:
            pol = cur / ".1gov" / "policy.yaml"
            if pol.exists() or pol.is_symlink():
                return str(cur)
            g = cur / ".git"
            if g.is_file() and not g.is_symlink():
                try:
                    gd = g.read_text(encoding="utf-8", errors="replace").strip()
                    if gd.startswith("gitdir:") and (gds := gd[7:].strip()):
                        gp = (Path(gds) if Path(gds).is_absolute() else (cur / gds)).resolve()
                        bk = gp / "gitdir"
                        if gp.parent.name == "worktrees" and bk.is_file() and not bk.is_symlink():
                            bt = bk.read_text(encoding="utf-8", errors="replace").strip()
                            bp = Path(bt) if Path(bt).is_absolute() else (gp / bt)
                            if bt and os.path.realpath(str(bp)) == os.path.realpath(str(g)):
                                anc = gp.parent.parent.parent
                                mp = anc / ".1gov" / "policy.yaml"
                                if mp.exists() or mp.is_symlink() or _has_active_state(anc):
                                    return str(cur)
                except OSError:
                    break
                break
            if g.is_dir():
                if _has_active_state(cur):
                    return str(cur)
                break
            if cur.parent == cur:
                break
            cur = cur.parent
    return ""

def _emit_allow(fmt: str) -> int:
    if fmt == "antigravity":
        sys.stdout.write(json.dumps({{"decision": "allow"}}) + "\\n")
    return 0

def _emit_deny(fmt: str, reason: str) -> int:
    msg = (reason or "[1gov-pre-tool-guard] blocked by 1GOV policy").strip()
    if fmt == "antigravity":
        sys.stdout.write(json.dumps({{"decision": "deny", "reason": msg}}) + "\\n")
        return 0
    sys.stderr.write(msg + "\\n")
    return 2


def main() -> int:
    argv, fmt, is_global = [], "default", False
    i, raw_argv = 0, list(sys.argv[1:])
    while i < len(raw_argv):
        a = raw_argv[i]
        if a == "--global":
            is_global = True
        elif a == "--format" and i + 1 < len(raw_argv):
            fmt = raw_argv[i + 1].strip().lower()
            i += 1
        elif a.startswith("--format="):
            fmt = a.split("=", 1)[1].strip().lower()
        else:
            argv.append(a)
        i += 1
    has_explicit = any(a == fl or a.startswith(fl + "=") for a in argv for fl in _EXPLICIT_FLAGS)
    stdin_data = None if (has_explicit or sys.stdin.isatty()) else sys.stdin.read()
    prole, ws_roots, bad_json = _parse_stdin_meta(stdin_data or "")
    if bad_json and not has_explicit:
        return _emit_deny(fmt, "[1gov-pre-tool-guard] UNREADABLE_HOOK_JSON_FAIL_CLOSED")
    env_role = (os.environ.get("ONEGOV_ROLE") or "").strip()
    is_agent_env = (os.environ.get("ONEGOV_AGENT_SESSION") or "").strip().lower() not in ("", "0", "false", "no")
    is_ag = is_agent_env or bool(env_role) or bool(prole)
    extra = []
    if is_global and not has_explicit:
        for ek in ("CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR", "CURSOR_PROJECT_DIR"):
            if ev := os.environ.get(ek):
                ws_roots.append(ev)
        try:
            ws_roots.append(os.getcwd())
        except OSError:
            pass
        gov_root = _find_governed_root(ws_roots)
        if not gov_root and not is_ag:
            return _emit_allow(fmt)
        target_repo = gov_root or (ws_roots[0] if ws_roots else ".")
        if not any(a == "--repo" or a.startswith("--repo=") for a in argv):
            extra.extend(["--repo", target_repo])
    py_bin = _pick_python()
    if not py_bin or not Path(PLUGIN_BIN).is_file():
        return _emit_deny(fmt, "[1gov-pre-tool-guard] FAIL-CLOSED: 1gov runtime missing; remove 1gov hook from IDE settings to detach.")
    if not has_explicit and not env_role and not is_agent_env:
        if prole:
            extra.extend(["--role", prole])
        elif os.environ.get("ONEGOV_STRICT_HOOK") != "1":
            extra.append("--interactive-owner")
    env = dict(os.environ)
    if is_global:
        env["ONEGOV_GLOBAL_HOOK"] = "1"
    proc = subprocess.run(
        [py_bin, "-I", PLUGIN_BIN, "guard-tool", *extra, *argv],
        input=stdin_data, text=True, capture_output=True, check=False, env=env,
    )
    if proc.returncode == 0:
        return _emit_allow(fmt)
    return _emit_deny(fmt, proc.stderr or proc.stdout)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def resolve_stable_python() -> str:
    """Prefer a stable non-Cellar/non-Xcode python3 (>=3.9) path to survive OS/Homebrew upgrades."""
    for cand in ("/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"):
        p = Path(cand)
        if p.is_file() and os.access(str(p), os.X_OK):
            try:
                pr = subprocess.run([str(p), "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"], capture_output=True, timeout=5, check=False)
                if pr.returncode == 0:
                    return str(p)
            except (OSError, subprocess.SubprocessError):
                continue
    return os.path.realpath(sys.executable)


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
        "codex": {"agents_dir": h / ".codex" / "agents", "skills_dir": h / ".codex" / "skills", "hooks_dir": shared_hooks},
        "opencode": {"agents_dir": xdg / "opencode" / "agents", "skills_dir": xdg / "opencode" / "skills", "hooks_dir": shared_hooks},
    }


_PROJ_IDE_CFG_REL: Dict[str, str] = {
    "claude-code": ".claude/settings.json", "cursor": ".cursor/hooks.json", "gemini-cli": ".gemini/settings.json",
}


def scoped_exclude_entries(clis: Sequence[str]) -> List[str]:
    entries = {".1gov-runtime/"}
    for cn in clis:
        cfg = CLI_ADAPTERS[cn]
        adir, sdir, hdir = cfg["agents_dir"], cfg["skills_dir"], cfg["hooks_dir"]
        entries.update({
            f"{adir}/1gov-*.md", f"{sdir}/1gov/", f"{sdir}/1gov-*/",
            f"{sdir}/_shared/onegov/", f"{sdir}/_shared/roles/", f"{sdir}/_shared/THIRD_PARTY_NOTICES.md",
            f"{hdir}/1gov-pre-commit.sh", f"{hdir}/1gov-pre-tool-guard.py",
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


def render_antigravity_plugin_files(version: str) -> Tuple[Dict[str, Any], str]:
    manifest = {"name": "1gov", "version": version, "description": "1GOV Layer 5 0-token governance plugin (8 roles, 9 core skills & PreToolUse guard).", "repository": "https://github.com/lexifyluther/1gov"}
    rules_md = (
        "# 1GOV Plugin Rules (Passive Unless Governed)\n\n"
        "- Activate 1GOV workflows only when `.1gov/policy.yaml` exists in the workspace or the user explicitly invokes `/1gov` (or `/1gov-*`).\n"
        "- On projects without `.1gov/policy.yaml`, stay completely silent and impose zero extra ceremony.\n"
        "- When `/1gov` is invoked, follow the `1gov` skill instructions and delegate to `1gov-*` roles with 0-token `1gov` CLI gates.\n"
    )
    return manifest, rules_md


def resolve_git_hooks_dir(root: Path) -> Tuple[Optional[Path], Optional[str], bool]:
    """Return (hooks_dir, local_hooks_path_or_none, is_custom_tracked_dir) without run_git -c hooksPath interference."""
    if not (root / ".git").exists():
        return None, None, False
    cg = run_git(root, ["rev-parse", "--git-common-dir"])
    if cg.returncode != 0 or not (cg.stdout or "").strip():
        return ((root / ".git" / "hooks") if (root / ".git").is_dir() else None), None, False
    raw_cg = Path(cg.stdout.strip())
    common_git = raw_cg if raw_cg.is_absolute() else (root / raw_cg).resolve()
    cfg_f = common_git / "config"
    local_hp = ""
    if cfg_f.is_file():
        hp = run_git(root, ["config", "--file", str(cfg_f), "--no-includes", "--get", "core.hooksPath"])
        local_hp = (hp.stdout or "").strip() if hp.returncode == 0 else ""
    if local_hp:
        p, norm = Path(local_hp), local_hp.strip().rstrip("/")
        parts = Path(norm).parts
        resolved = p if p.is_absolute() else (root / p).resolve()
        no_sym = bool(parts) and not p.is_absolute() and not any(pt in ("", ".", "..") for pt in parts) and all(not (root / Path(*parts[:i + 1])).is_symlink() for i in range(len(parts)))
        in_root = no_sym and (resolved == root.resolve() or root.resolve() in resolved.parents)
        is_tracked_custom = in_root and (norm in SAFE_HUSKY_HOOKS_PATHS or resolved.name in (".husky", ".githooks", ".lefthook"))
        return resolved, local_hp, is_tracked_custom
    return common_git / "hooks", None, False


def upsert_hook(entries: List[Any], new_entry: Dict[str, Any], needle: str = _HOOK_NEEDLE) -> List[Any]:
    new_ch = new_entry.get("hooks") if isinstance(new_entry.get("hooks"), list) else None
    out, rep = [], False
    for item in entries:
        if needle not in json.dumps(item, ensure_ascii=False):
            out.append(item)
            continue
        if isinstance(item, dict) and isinstance(item.get("hooks"), list) and new_ch:
            if not rep:
                ch_out, ch_rep = [], False
                for c in item["hooks"]:
                    if needle in json.dumps(c, ensure_ascii=False):
                        if not ch_rep:
                            ch_out.append(new_ch[0])
                            ch_rep = True
                    else:
                        ch_out.append(c)
                updated = {**item, "hooks": ch_out + ([] if ch_rep else [new_ch[0]])}
                if "matcher" in new_entry:
                    updated["matcher"] = new_entry["matcher"]
                out.append(updated)
                rep = True
            elif kept := [c for c in item["hooks"] if needle not in json.dumps(c, ensure_ascii=False)]:
                out.append({**item, "hooks": kept})
        elif not rep:
            out.append(new_entry)
            rep = True
    return out + ([] if rep else [new_entry])


def strip_hook_entries(entries: List[Any], needle: str = _HOOK_NEEDLE) -> List[Any]:
    out: List[Any] = []
    for item in entries:
        if needle not in json.dumps(item, ensure_ascii=False):
            out.append(item)
            continue
        if isinstance(item, dict) and isinstance(item.get("hooks"), list):
            if kept := [c for c in item["hooks"] if needle not in json.dumps(c, ensure_ascii=False)]:
                out.append({**item, "hooks": kept})
    return out
