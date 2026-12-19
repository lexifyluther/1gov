from __future__ import annotations

import json, os, subprocess, sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

_HOOK_NEEDLE, ANTIGRAVITY_HOOK_KEY = "1gov-pre-tool-guard.py", "1gov-pre-tool-guard"

PRE_COMMIT_HOOK_TEMPLATE = r"""#!/bin/sh
# 1GOV Fail-Closed Pre-Commit Hook (v{version}) — LAW-03.1 / LAW-11 / LAW-12
set -eu
PINNED_PY={py_q}
PLUGIN_BIN={pbin_q}
_exec_v1() {{
  rc=0
  out="$("$@" 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" >&2
  return "$rc"
}}
_has_1gov_policy() {{
  _rr="$(git rev-parse --show-toplevel 2>/dev/null || true)"
  [ -z "$_rr" ] && return 0
  [ -e "$_rr/.1gov/policy.yaml" ] || [ -L "$_rr/.1gov/policy.yaml" ] && return 0
  _cg="$(git rev-parse --git-common-dir 2>/dev/null || true)"
  [ -n "$_cg" ] || return 1
  _mr="$(CDPATH= cd -- "$_cg/.." 2>/dev/null && pwd || true)"
  [ -n "$_mr" ] && {{ [ -e "$_mr/.1gov/policy.yaml" ] || [ -L "$_mr/.1gov/policy.yaml" ]; }}
}}
_run_1gov_v1() {{
  _has_1gov_policy || return 0
  for cand in "$PINNED_PY" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    if [ -x "$cand" ] && [ -f "$PLUGIN_BIN" ]; then _exec_v1 "$cand" -I "$PLUGIN_BIN" gate run --rigor V1 --staged --json; return $?; fi
  done
  PY_BIN="$(command -v python3 2>/dev/null || true)"
  if [ -n "$PY_BIN" ] && [ -f "$PLUGIN_BIN" ]; then _exec_v1 "$PY_BIN" -I "$PLUGIN_BIN" gate run --rigor V1 --staged --json; return $?; fi
  ONEGOV_BIN="$(command -v 1gov 2>/dev/null || true)"
  if [ -n "$ONEGOV_BIN" ]; then _exec_v1 "$ONEGOV_BIN" gate run --rigor V1 --staged --json; return $?; fi
  echo "[1gov-pre-commit] FAIL-CLOSED: 1gov runtime missing. Remove .git/hooks/pre-commit (or restore .git/hooks/pre-commit.user-backup) to detach." >&2
  return 1
}}
_run_1gov_v1
"""

PRE_PUSH_HOOK_TEMPLATE = r"""#!/bin/sh
# 1GOV Fail-Closed Pre-Push Hook (v{version}) — LAW-03.1 / LAW-11 / LAW-12
set -eu
PINNED_PY={py_q}
PLUGIN_BIN={pbin_q}
HOOK_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
REMOTE="${{1:-}}"
_has_1gov_policy() {{
  _top="$(git rev-parse --show-toplevel 2>/dev/null || true)"
  [ -z "$_top" ] && return 0
  [ -e "$_top/.1gov/policy.yaml" ] || [ -L "$_top/.1gov/policy.yaml" ] && return 0
  _cg="$(git rev-parse --git-common-dir 2>/dev/null || true)"
  [ -n "$_cg" ] || return 1
  _mr="$(CDPATH= cd -- "$_cg/.." 2>/dev/null && pwd || true)"
  [ -n "$_mr" ] && {{ [ -e "$_mr/.1gov/policy.yaml" ] || [ -L "$_mr/.1gov/policy.yaml" ]; }}
}}
if ! _has_1gov_policy; then
  [ "${{ONEGOV_SKIP_BACKUP_CHAIN:-0}}" != "1" ] && [ -x "$HOOK_DIR/pre-push.user-backup" ] && exec "$HOOK_DIR/pre-push.user-backup" "$@"
  exit 0
fi
ZERO_40="0000000000000000000000000000000000000000"
ZERO_64="0000000000000000000000000000000000000000000000000000000000000000"
STDIN_BUF="$(mktemp "${{TMPDIR:-${{TEMP:-/tmp}}}}/1gov-pre-push.XXXXXX")"
trap 'rm -f "$STDIN_BUF"' EXIT HUP INT TERM
cat > "$STDIN_BUF"
_is_zero() {{ [ "$1" = "$ZERO_40" ] || [ "$1" = "$ZERO_64" ]; }}
_resolve_new_range() {{
  _lsha="$1"
  case "$_lsha" in -*) return 1;; esac
  if [ -n "$REMOTE" ]; then _revs="$(git rev-list --topo-order "$_lsha" --not --remotes="$REMOTE")" || return 1; else _revs="$(git rev-list --topo-order "$_lsha")" || return 1; fi
  [ -z "$_revs" ] && return 0
  _oldest="$(printf '%s\n' "$_revs" | tail -n 1)"
  _parent="$(git rev-parse --verify --quiet "${{_oldest}}^" 2>/dev/null || true)"
  if [ -n "$_parent" ]; then printf '%s..%s\n' "$_parent" "$_lsha"; else printf '%s\n' "$_lsha"; fi
}}
_exec_v1() {{
  rc=0
  out="$("$@" 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" >&2
  return "$rc"
}}
_run_1gov_v1_push() {{
  _rr="$1"
  for cand in "$PINNED_PY" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
    if [ -x "$cand" ] && [ -f "$PLUGIN_BIN" ]; then _exec_v1 "$cand" -I "$PLUGIN_BIN" gate run --repo "$REPO_ROOT" --rigor V1 --public-release-check --rev-range "$_rr" --json; return $?; fi
  done
  PY_BIN="$(command -v python3 2>/dev/null || true)"
  if [ -n "$PY_BIN" ] && [ -f "$PLUGIN_BIN" ]; then _exec_v1 "$PY_BIN" -I "$PLUGIN_BIN" gate run --repo "$REPO_ROOT" --rigor V1 --public-release-check --rev-range "$_rr" --json; return $?; fi
  ONEGOV_BIN="$(command -v 1gov 2>/dev/null || true)"
  if [ -n "$ONEGOV_BIN" ]; then _exec_v1 "$ONEGOV_BIN" gate run --repo "$REPO_ROOT" --rigor V1 --public-release-check --rev-range "$_rr" --json; return $?; fi
  echo "[1gov-pre-push] FAIL-CLOSED: 1gov runtime missing. Remove .git/hooks/pre-push (or restore .git/hooks/pre-push.user-backup) to detach." >&2
  return 1
}}
RANGES=""
while IFS=' ' read -r _lref _lsha _rref _rsha _rest || [ -n "${{_lref:-}}" ]; do
  [ -z "${{_lsha:-}}" ] && continue
  _is_zero "$_lsha" && continue
  [ "$_lsha" = "${{_rsha:-}}" ] && continue
  if [ -z "${{_rsha:-}}" ] || _is_zero "$_rsha"; then _rng="$(_resolve_new_range "$_lsha")"
  elif git cat-file -e "${{_rsha}}^{{commit}}" 2>/dev/null; then _rng="${{_rsha}}..${{_lsha}}"
  else _rng="$(_resolve_new_range "$_lsha")"; fi
  [ -n "$_rng" ] && RANGES="${{RANGES:+${{RANGES}},}}${{_rng}}"
done < "$STDIN_BUF"
[ -n "$RANGES" ] && _run_1gov_v1_push "$RANGES"
[ "${{ONEGOV_SKIP_BACKUP_CHAIN:-0}}" != "1" ] && [ -x "$HOOK_DIR/pre-push.user-backup" ] && "$HOOK_DIR/pre-push.user-backup" "$@" < "$STDIN_BUF"
exit 0
"""


def render_git_hook_wrapper(hook_name: str, marker: str, version: str, script_q: str) -> str:
    if hook_name == "pre-push":
        return (
            f"#!/bin/sh\n{marker} (v{version})\nset -eu\n"
            'HOOK_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
            'STDIN_BUF="$(mktemp "${TMPDIR:-${TEMP:-/tmp}}/1gov-pre-push.XXXXXX")"\n'
            "trap 'rm -f \"$STDIN_BUF\"' EXIT HUP INT TERM\n"
            f'cat > "$STDIN_BUF"\nONEGOV_SKIP_BACKUP_CHAIN=1 {script_q} "$@" < "$STDIN_BUF"\n'
            'if [ -x "$HOOK_DIR/pre-push.user-backup" ]; then\n  "$HOOK_DIR/pre-push.user-backup" "$@" < "$STDIN_BUF"\nfi\n'
        )
    return (
        f"#!/bin/sh\n{marker} (v{version})\nset -eu\n"
        f'HOOK_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n{script_q}\n'
        'if [ -x "$HOOK_DIR/pre-commit.user-backup" ]; then\n  "$HOOK_DIR/pre-commit.user-backup" "$@"\nfi\n'
    )


def render_inline_git_hook(hook_name: str, marker: str, version: str, py_q: str, pbin_q: str) -> str:
    if hook_name == "pre-push":
        body = PRE_PUSH_HOOK_TEMPLATE.format(version=version, py_q=py_q, pbin_q=pbin_q)
        return f"#!/bin/sh\n{marker} (v{version})\nset -eu\n" + "\n".join(body.splitlines()[3:]) + "\n"
    body = PRE_COMMIT_HOOK_TEMPLATE.format(version=version, py_q=py_q, pbin_q=pbin_q)
    return (
        f"#!/bin/sh\n{marker} (v{version})\nset -eu\n"
        'HOOK_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
        + "\n".join(body.splitlines()[3:])
        + '\nif [ -x "$HOOK_DIR/pre-commit.user-backup" ]; then\n  "$HOOK_DIR/pre-commit.user-backup" "$@"\nfi\n'
    )


def resolve_stable_python() -> str:
    for cand in ("/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"):
        p = Path(cand)
        if p.is_file() and os.access(str(p), os.X_OK):
            try:
                if subprocess.run([str(p), "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"], capture_output=True, timeout=5, check=False).returncode == 0:
                    return str(p)
            except (OSError, subprocess.SubprocessError):
                continue
    return os.path.realpath(sys.executable)


def render_antigravity_plugin_files(version: str) -> Tuple[Dict[str, Any], str]:
    manifest = {"name": "1gov", "version": version, "description": "1GOV Layer 5 0-token governance plugin (8 roles, 9 core skills & PreToolUse guard).", "repository": "https://github.com/lexifyluther/1gov"}
    rules_md = (
        "# 1GOV Plugin Rules (Passive Unless Governed)\n\n"
        "- Activate 1GOV workflows only when `.1gov/policy.yaml` exists in the workspace or the user explicitly invokes `/1gov` (or `/1gov-*`).\n"
        "- On projects without `.1gov/policy.yaml`, stay completely silent and impose zero extra ceremony.\n"
        "- When `/1gov` is invoked, follow the `1gov` skill instructions and delegate to `1gov-*` roles with 0-token `1gov` CLI gates.\n"
    )
    return manifest, rules_md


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
                updated = {**item, "hooks": ch_out + ([] if ch_rep else [new_ch[0]]), **({"matcher": new_entry["matcher"]} if "matcher" in new_entry else {})}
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
        elif isinstance(item, dict) and isinstance(item.get("hooks"), list) and (kept := [c for c in item["hooks"] if needle not in json.dumps(c, ensure_ascii=False)]):
            out.append({**item, "hooks": kept})
    return out


__all__ = [
    "ANTIGRAVITY_HOOK_KEY", "PRE_COMMIT_HOOK_TEMPLATE", "PRE_PUSH_HOOK_TEMPLATE", "_HOOK_NEEDLE",
    "render_antigravity_plugin_files", "render_git_hook_wrapper", "render_inline_git_hook",
    "resolve_stable_python", "strip_hook_entries", "upsert_hook",
]
