#!/bin/sh
set -eu

SCRIPT_SOURCE="$0"
while [ -L "$SCRIPT_SOURCE" ]; do
  SCRIPT_DIR="$(CDPATH= cd -P -- "$(dirname -- "$SCRIPT_SOURCE")" >/dev/null 2>&1 && pwd)"
  SCRIPT_SOURCE="$(readlink "$SCRIPT_SOURCE")"
  case "$SCRIPT_SOURCE" in
    /*) ;;
    *) SCRIPT_SOURCE="$SCRIPT_DIR/$SCRIPT_SOURCE" ;;
  esac
done
PLUGIN_ROOT="$(CDPATH= cd -P -- "$(dirname -- "$SCRIPT_SOURCE")" >/dev/null 2>&1 && pwd)"

CLI="all"
SCOPE=""
TARGET=""
INSTALL_BIN="${HOME}/.local/bin"
STATE_DIR=""
DRY_RUN=0
UNINSTALL=0
PURGE_STATE=0
WITH_GIT_HOOK=0
REMOVE_BIN=0
ALLOW_SELF=0

usage() {
  cat <<'EOF'
1GOV One-Shot Multi-CLI Installer & Uninstaller
Usage: ./install.sh [options]
  --scope <mode>        global (default: install once for your user CLIs) | project (bind inside --target repo)
  --cli <name>          all | claude-code | antigravity | gemini-cli | cursor | codex | opencode (default: all)
  --target <dir>        Project root (implies --scope project unless --scope is explicitly set)
  --with-git-hook       Opt-in: wire both .git/hooks/pre-commit (V1 staged) and .git/hooks/pre-push (V1 public-release-check) in --scope project
  --install-bin <dir>   Directory for '1gov' CLI symlink (default: ~/.local/bin; pass 'none' to skip)
  --state-dir <dir>     Optional external state directory for runtime integrity manifest (LAW-13.1)
  --dry-run             Preview planned changes without writing files
  --uninstall           Cleanly remove 1GOV bindings (project uninstall preserves ~/.local/bin/1gov unless --remove-bin)
  --remove-bin          With --uninstall --scope project, also remove the global '1gov' symlink
  --purge-state         With --uninstall --scope project, also remove external state directory for this repo
  --allow-self          Allow --scope project --target to equal the 1gov source repo itself
  -h, --help            Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --cli) CLI="${2:?missing value for --cli}"; shift 2 ;;
    --scope) SCOPE="${2:?missing value for --scope}"; shift 2 ;;
    --target) TARGET="${2:?missing value for --target}"; shift 2 ;;
    --install-bin) INSTALL_BIN="${2:?missing value for --install-bin}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:?missing value for --state-dir}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge-state) PURGE_STATE=1; shift ;;
    --with-git-hook) WITH_GIT_HOOK=1; shift ;;
    --remove-bin) REMOVE_BIN=1; shift ;;
    --allow-self) ALLOW_SELF=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[1gov-install] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$SCOPE" ]; then
  if [ -n "$TARGET" ]; then
    SCOPE="project"
  else
    SCOPE="global"
  fi
fi

if [ "$SCOPE" != "global" ] && [ "$SCOPE" != "project" ]; then
  echo "[1gov-install] ERROR: --scope must be 'global' or 'project' (got '$SCOPE')." >&2
  exit 2
fi

if [ "$SCOPE" = "project" ]; then
  [ -z "$TARGET" ] && TARGET="$PWD"
  if [ ! -d "$TARGET" ]; then
    echo "[1gov-install] ERROR: --target directory does not exist: '$TARGET'" >&2
    exit 2
  fi
  TARGET_ABS="$(CDPATH= cd -P -- "$TARGET" >/dev/null 2>&1 && pwd)"
  if [ "$UNINSTALL" -eq 0 ] && [ "$ALLOW_SELF" -eq 0 ] && [ "$TARGET_ABS" = "$PLUGIN_ROOT" ]; then
    echo "[1gov-install] ERROR: refusing to project-install into the 1gov source repo itself ('$PLUGIN_ROOT')." >&2
    echo "[1gov-install] Run './install.sh' (global) or pass --target /path/to/your-project." >&2
    exit 2
  fi
else
  TARGET_ABS="${HOME}"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[1gov-install] FAIL-CLOSED: python3 (>= 3.9) is required." >&2
  exit 1
fi

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || {
  echo "[1gov-install] FAIL-CLOSED: Python >= 3.9 is required." >&2
  exit 1
}

ONEGOV_BIN="${PLUGIN_ROOT}/bin/1gov"

if [ "$UNINSTALL" -eq 1 ]; then
  set -- uninstall --scope "$SCOPE" --cli "$CLI"
  [ "$SCOPE" = "project" ] && set -- "$@" --target "$TARGET_ABS"
  [ -n "$INSTALL_BIN" ] && set -- "$@" --install-bin "$INSTALL_BIN"
  [ -n "$STATE_DIR" ] && set -- "$@" --state-dir "$STATE_DIR"
  [ "$DRY_RUN" -eq 1 ] && set -- "$@" --dry-run --json
  [ "$PURGE_STATE" -eq 1 ] && set -- "$@" --purge-state
  [ "$REMOVE_BIN" -eq 1 ] && set -- "$@" --remove-bin
  echo "[1gov-install] Uninstalling 1GOV (${SCOPE} scope)..."
  python3 "$ONEGOV_BIN" "$@"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[1gov-install] DRY-RUN COMPLETE (no files were modified)."
  else
    echo "[1gov-install] DONE: 1GOV uninstalled cleanly."
  fi
  exit 0
fi

if [ "$DRY_RUN" -eq 0 ]; then
  chmod +x "$ONEGOV_BIN"
  case "$(printf '%s' "$INSTALL_BIN" | tr '[:upper:]' '[:lower:]')" in
    none|"") ;;
    *)
      mkdir -p "$INSTALL_BIN"
      LINK_PATH="${INSTALL_BIN}/1gov"
      if [ -d "$LINK_PATH" ] && [ ! -L "$LINK_PATH" ]; then
        echo "[1gov-install] ERROR: '${LINK_PATH}' is a directory." >&2
        exit 1
      fi
      if [ -e "$LINK_PATH" ] && [ ! -L "$LINK_PATH" ]; then
        echo "[1gov-install] ERROR: '${LINK_PATH}' exists and is not a symlink; refusing to overwrite." >&2
        exit 1
      fi
      [ -L "$LINK_PATH" ] && rm -f "$LINK_PATH"
      ln -s "$ONEGOV_BIN" "$LINK_PATH"
      echo "[1gov-install] Linked ${LINK_PATH} -> ${ONEGOV_BIN}"
      ;;
  esac
fi

set -- bind --scope "$SCOPE" --cli "$CLI"
[ "$SCOPE" = "project" ] && set -- "$@" --target "$TARGET_ABS"
[ -n "$STATE_DIR" ] && set -- "$@" --state-dir "$STATE_DIR"
[ "$WITH_GIT_HOOK" -eq 1 ] && set -- "$@" --with-git-hook
[ "$DRY_RUN" -eq 1 ] && set -- "$@" --dry-run --json

echo "[1gov-install] Binding 1GOV (${SCOPE} scope: agents <=120L, 9 skills + 21 assets & hooks)..."
if [ "$DRY_RUN" -eq 0 ]; then
  "$ONEGOV_BIN" "$@"
else
  python3 "$ONEGOV_BIN" "$@"
  echo "[1gov-install] DRY-RUN COMPLETE (no files were modified)."
  exit 0
fi

echo "[1gov-install] Verifying bound agent YAML frontmatter via yamlish.py..."
PYTHONPATH="${PLUGIN_ROOT}/engine" python3 - "$SCOPE" "$TARGET_ABS" "$CLI" <<'PY'
import pathlib, sys
from onegov.binder import CLI_ADAPTERS, ROLE_ORDER, _SHARED_ENGINE_FILES, _resolve_cli_list
from onegov.binder_specs import global_cli_adapters
from onegov.yamlish import loads_yaml

scope, target, clis = sys.argv[1], pathlib.Path(sys.argv[2]).resolve(), _resolve_cli_list(sys.argv[3])
adapters = global_cli_adapters() if scope == "global" else {cn: {k: target / v for k, v in cfg.items()} for cn, cfg in CLI_ADAPTERS.items()}
checked = 0
for cli_name in clis:
    agents_dir = adapters[cli_name]["agents_dir"]
    shared_eng = adapters[cli_name]["skills_dir"] / "_shared" / "onegov"
    for fn in _SHARED_ENGINE_FILES:
        if not (shared_eng / fn).is_file():
            raise SystemExit(f"[1gov-install] FAIL-CLOSED: missing shared engine file {shared_eng / fn}")
    for role_id in ROLE_ORDER:
        fp = agents_dir / f"1gov-{role_id}.md"
        if not fp.is_file():
            raise SystemExit(f"[1gov-install] FAIL-CLOSED: missing bound agent file {fp}")
        lines = fp.read_text(encoding="utf-8").splitlines()
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), -1)
        if len(lines) < 3 or lines[0].strip() != "---" or end == -1:
            raise SystemExit(f"[1gov-install] FAIL-CLOSED: invalid YAML frontmatter in {fp}")
        fm = loads_yaml("\n".join(lines[1:end]))
        if not isinstance(fm, dict) or fm.get("name") != f"1gov-{role_id}" or not isinstance(fm.get("tools"), list):
            raise SystemExit(f"[1gov-install] FAIL-CLOSED: invalid YAML frontmatter in {fp}")
        checked += 1
print(f"[1gov-install] Verified YAML frontmatter of {checked} bound agent file(s) and {len(_SHARED_ENGINE_FILES)} shared engine files across {len(clis)} CLI(s).")
PY

echo "[1gov-install] Running immediate post-install smoke check (1gov skill-smoke all)..."
"$ONEGOV_BIN" skill-smoke all
case ":${PATH}:" in
  *":${INSTALL_BIN}:"*) ;;
  *)
    case "$(printf '%s' "$INSTALL_BIN" | tr '[:upper:]' '[:lower:]')" in
      none|"") ;;
      *)
        echo "[1gov-install] NOTE: '${INSTALL_BIN}' is not in your PATH. Add it to ~/.zshrc or ~/.bashrc:"
        echo "  export PATH=\"${INSTALL_BIN}:\$PATH\""
        ;;
    esac
    ;;
esac

echo "[1gov-install] DONE: 1GOV installed (${SCOPE} scope) and verified."
