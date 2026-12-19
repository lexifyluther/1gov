from __future__ import annotations

from onegov.binder_templates import ANTIGRAVITY_HOOK_KEY, PRE_COMMIT_HOOK_TEMPLATE, PRE_PUSH_HOOK_TEMPLATE, _HOOK_NEEDLE, render_antigravity_plugin_files, render_git_hook_wrapper, render_inline_git_hook, resolve_stable_python, strip_hook_entries, upsert_hook
from onegov.roles_render import SUPPORTED_CLIS
from onegov.shared_consts import ALL_LEGACY_CLI_EXCLUDES, ALL_SCOPED_CLI_EXCLUDES, BUILTIN_DIFF_DRIVERS, CLI_ADAPTERS, SAFE_HUSKY_HOOKS_PATHS, SAFE_LOCKFILE_NAMES, _MANAGED_PRE_COMMIT_MARKER, _MANAGED_PRE_PUSH_MARKER, global_cli_adapters, legacy_exclude_entries, resolve_git_hooks_dir, scoped_exclude_entries
_EXCLUDE_MARKER = "# 1GOV-MANAGED-EXCLUDES"
PRE_TOOL_GUARD_TEMPLATE = '''#!/usr/bin/env python3
"""1GOV Fail-Closed Pre-Tool Guard Shim (v{version}) — delegates to `1gov guard-tool`."""
from __future__ import annotations
import contextlib, hashlib, io, json, os, re, shlex, subprocess, sys
from pathlib import Path
PINNED_PYTHON, PLUGIN_BIN = {py_repr}, {pbin_repr}
TRUSTED_PYTHONS = (PINNED_PYTHON, sys.executable, "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3")
_EXPLICIT_FLAGS = ("--role", "--cmd", "--file", "--tool", "--slot", "--interactive-owner")
_ROLE_KEYS = ("onegov_role", "onegovRole", "agent_name", "agentName", "subagent_type", "subagentType", "agent_type", "agentType", "agent", "role")
_NATIVE_CLI_MARKERS = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "ANTIGRAVITY_AGENT", "ANTIGRAVITY_CONVERSATION_ID", "ANTIGRAVITY_TRAJECTORY_ID", "ANTIGRAVITY_SOURCE_METADATA", "GEMINI_CLI", "CURSOR_AGENT", "CURSOR_TRACE_ID", "CODEX_CI", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "OPENCODE_SESSION_ID", "ONEGOV_CLI_AGENT")
_FALSY = frozenset(("", "0", "false", "no", "off"))
_CMD_KEYS = frozenset(("command", "cmd", "commandline", "command_line", "script", "shell_command"))
_DELEGATE_TOOLS = frozenset(("spawn_agent", "invoke_subagent", "agent", "task", "subagent"))
_CONV_KEYS = ("conversationId", "conversation_id", "sessionId", "session_id")
_ROOT_KEYS = ("rootConversationId", "root_conversation_id", "parentConversationId", "parent_conversation_id", "rootSessionId", "root_session_id", "parentSessionId", "parent_session_id")
_CWD_KEYS = ("cwd", "Cwd", "workdir", "working_dir", "workingDirectory", "working_directory", "workingDir", "work_dir", "project_dir", "projectDir")
_CWD_KEYS_NORM = frozenset(("cwd", "workdir", "working_dir", "working_directory", "workingdir", "work_dir", "project_dir"))
_PATH_SFX = ("path", "paths", "file", "files", "dir", "dirs", "directory", "directories", "folder", "folders", "uri", "uris", "filename", "filenames", "filepath", "filepaths", "worktree", "dest", "destination")
_FAST_ALLOW_UI_TOOLS = frozenset(("update_focus", "update_steps", "ask_question"))
_FAST_CONTAINERS = frozenset(("tool_input", "arguments", "args", "input", "parameters", "params"))
_PATCH_KEYS = frozenset(("patch", "diff", "unified_diff", "patch_text", "patchtext", "content", "contents", "new_string", "old_string", "new_str", "old_str", "new_text", "old_text", "replacement", "target", "targets", "edits", "code"))
_FAST_ENV_KEYS = frozenset(("tool_name", "tool", "name", "session_id", "conversation_id", "root_conversation_id", "parent_conversation_id", "root_session_id", "parent_session_id", "transcript_path", "artifact_directory_path", "workspace_paths", "workspace_roots", "cwd", "project_dir", "hook_event_name", "permission_mode", "tool_use_id", "call_id", "invocation_id", "agent_name", "agent_type", "subagent_type", "onegov_role", "role", "is_subagent", "task_id", "stage_id", "timestamp"))
_FAST_TC_KEYS = frozenset(("name", "tool_name", "tool", "id", "call_id", "type"))
_CAMEL_RE, _HEX12_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"), re.compile(r"^[0-9a-f]{{12}}$")

def _nk(k) -> str:
    return _CAMEL_RE.sub("_", str(k)).replace("-", "_").lower()
def _pick_python() -> str:
    return next((str(p) for cand in TRUSTED_PYTHONS if (p := Path(cand)).is_file() and os.access(str(p), os.X_OK)), "")
def _expand_vars(text: str) -> str:
    h = str(Path.home())
    s = re.sub(r"\\$\\{{HOME\\}}|\\$HOME(?![A-Za-z0-9_])|%USERPROFILE%|\\$env:USERPROFILE(?![A-Za-z0-9_])", lambda _: h, text, flags=re.IGNORECASE)
    return re.sub(r"\\$\\{{ONEGOV_STATE_DIR\\}}|\\$ONEGOV_STATE_DIR(?![A-Za-z0-9_])|%ONEGOV_STATE_DIR%", lambda _: sd, s, flags=re.IGNORECASE) if (sd := (os.environ.get("ONEGOV_STATE_DIR") or "").strip()) else s
def _is_abs_cand(sv: str) -> bool:
    return sv.startswith(("/", "~/")) or bool(re.match(r"^[A-Za-z]:[/\\\\]", sv))
def _clean_path_cand(raw: str) -> str:
    sv = raw.strip().rstrip("\\r\\n").strip("`")
    if sv.lower().startswith("file://"):
        sv = sv[7:].removeprefix("localhost")
        if re.match(r"^/[A-Za-z]:/", sv):
            sv = sv[1:]
    elif sv.startswith(("-C/", "-C~/")):
        sv = sv[2:]
    if not _is_abs_cand(sv) or sv in ("/", "~", "/dev") or sv.startswith("/dev/"):
        return ""
    sv = sv.rstrip(".,;:!?)") if (sv[-1] in ".,;:!?)" and not Path(sv).expanduser().exists()) else sv
    return "" if not sv or sv in ("/", "~", "/dev") or sv.startswith("/dev/") else sv
def _extract_cmd_abs_paths(cmd_str: str) -> list:
    if not cmd_str or not cmd_str.strip():
        return []
    s = _expand_vars(cmd_str)
    q_re = r"[\\x27\\x22]((?:file://(?:localhost)?)?(?:/|~/|[A-Za-z]:[/\\\\])(?:[^\\x27\\x22`;&|\\r\\n]+?))(?=[\\x27\\x22]|\\s*(?:&&|\\|\\||[;&|\\r\\n]|$))"
    u_re = r"(?:^|[\\s=\\x27\\x22`<>(\\[])((?:file://(?:localhost)?)?(?:/|~/|[A-Za-z]:[/\\\\])[A-Za-z0-9_.@+:,~/%\\\\-]+)"
    rx = lambda txt: [c for pat in (q_re, u_re) for m in re.finditer(pat, txt) if (c := _clean_path_cand(m.group(1)))]
    try:
        lx = shlex.shlex(s, posix=True, punctuation_chars=";&|<>()")
        lx.commenters = ""
        toks = list(lx)
    except ValueError:
        return list(dict.fromkeys(rx(s)))
    out = []
    for tok in toks:
        hits = [c for p in ([tok, tok.split("=", 1)[1]] if "=" in tok else [tok]) if (c := _clean_path_cand(p))]
        out.extend(hits if hits else (rx(tok) if ("/" in tok or "~/" in tok or "\\\\" in tok) else []))
    return list(dict.fromkeys(out))
def _parse_json_dict(raw):
    if isinstance(raw, dict):
        return raw
    try:
        return d if (isinstance(raw, str) and raw.strip().startswith("{{") and isinstance((d := json.loads(raw)), dict)) else None
    except Exception:
        return None
def _sid_meta(md: dict):
    cln = lambda r: "" if (isinstance(r, bool) or r is None) else (str(r).strip() if isinstance(r, (str, int)) else "")
    return next((v for k in _CONV_KEYS if (v := cln(md.get(k)))), ""), next((v for k in _ROOT_KEYS if (v := cln(md.get(k)))), ""), (md.get("is_subagent") is True) or (md.get("isSubagent") is True)
def _extract_trusted_meta(obj: dict):
    metas = [obj] + [d for mk in ("sourceMetadata", "source_metadata", "metadata") if (d := _parse_json_dict(obj.get(mk)))]
    sids = [_sid_meta(md) for md in metas]
    cid, rid, sub_f = next((x[0] for x in sids if x[0]), ""), next((x[1] for x in sids if x[1]), ""), any(x[2] for x in sids)
    is_sub = bool(sub_f or (cid and rid and cid != rid))
    rvals = [v.strip() for md in metas for k in _ROLE_KEYS if isinstance((v := md.get(k)), str) and v.strip()]
    rvals.extend(nm.strip() for ak in ("agent", "subagent") if isinstance((ad := obj.get(ak)), dict) and isinstance((nm := ad.get("name")), str) and nm.strip())
    role = next((m.group(1)[5:] for v in rvals if (m := re.search(r"\\b(1gov-[a-z0-9_-]+)\\b", v))), "")
    return ("" if (is_sub and role in ("orchestrator", "owner")) else role), is_sub
def _fast_tool_ok(obj: dict, is_sub: bool = False) -> bool:
    tcs = [v for k, v in obj.items() if _nk(k) == "tool_call"]
    if any(v is not None and not isinstance(v, dict) for v in tcs):
        return False
    raws = [v for src in (obj, *(x for x in tcs if isinstance(x, dict))) for k, v in src.items() if _nk(k) in ("name", "tool_name", "tool")]
    if any(v is not None and not isinstance(v, str) for v in raws):
        return False
    tnames = [v.strip() for v in raws if isinstance(v, str) and v.strip()]
    return bool(tnames) and len(set(tnames)) == 1 and tnames[0].lower() in _FAST_ALLOW_UI_TOOLS and not is_sub
def _fast_tree_clean(node, depth: int = 0, in_tc: bool = False) -> bool:
    if depth > 6:
        return False
    if isinstance(node, list):
        return all(_fast_tree_clean(x, depth + 1) for x in node)
    if not isinstance(node, dict):
        return True
    for k, v in node.items():
        kl = _nk(k)
        if depth == 0 and kl in _FAST_ENV_KEYS:
            if not ((isinstance(v, list) and all(isinstance(x, str) for x in v)) if kl in ("workspace_paths", "workspace_roots") else ((v is None or isinstance(v, str)) if kl in ("cwd", "project_dir") else (v is None or isinstance(v, (str, int, float, bool))))):
                return False
            continue
        if in_tc and kl in _FAST_TC_KEYS:
            if v is not None and not isinstance(v, (str, int, float, bool)):
                return False
            continue
        if depth == 0 and kl == "tool_call":
            if not _fast_tree_clean(v, depth + 1, True):
                return False
            continue
        if kl in _CMD_KEYS or kl in _PATCH_KEYS or kl in _CWD_KEYS_NORM or kl.endswith(_PATH_SFX):
            return False
        if kl in _FAST_CONTAINERS and isinstance(v, str):
            try:
                v = json.loads(v)
            except ValueError:
                return False
            if not isinstance(v, (dict, list)):
                return False
        if isinstance(v, (dict, list)) and not _fast_tree_clean(v, depth + 1):
            return False
    return True
def _parse_stdin_meta(raw: str):
    if not raw or not raw.strip():
        return "", [], False, False, False
    if (obj := _parse_json_dict(raw)) is None:
        return "", [], True, False, False
    role, is_sub = _extract_trusted_meta(obj)
    roots = [v.rstrip("\\r\\n") for k in _CWD_KEYS if isinstance((v := obj.get(k)), str) and v.strip()]
    roots.extend(str(x).rstrip("\\r\\n") for k in ("workspacePaths", "workspace_paths", "workspace_roots", "workspaceRoots") if isinstance((v := obj.get(k)), list) for x in v if isinstance(x, str) and x.strip())
    tc = obj.get("toolCall") or obj.get("tool_call")
    tname = str(((tc.get("name") or tc.get("tool_name") or tc.get("tool")) if isinstance(tc, dict) else "") or obj.get("tool_name") or obj.get("tool") or obj.get("name") or "").strip()
    is_del = tname.lower() in _DELEGATE_TOOLS
    boxes = [obj.get(k) for k in ("tool_input", "toolInput", "arguments", "Arguments")] + ([tc.get(ak) for ak in ("args", "arguments", "input", "tool_input", "parameters", "params")] if isinstance(tc, dict) else [])
    idx = 0
    while idx < len(boxes) and idx < 16:
        box, idx = _parse_json_dict(boxes[idx]), idx + 1
        for bk, bv in (box.items() if isinstance(box, dict) else ()):
            bkl = str(bk).lower()
            if isinstance(bv, dict) and bkl in ("arguments", "args", "input", "params", "parameters"):
                boxes.append(bv)
            elif bkl in _CMD_KEYS and isinstance(bv, str) and bv.strip():
                roots.extend(_extract_cmd_abs_paths(bv))
            elif bk in _CWD_KEYS or bkl.endswith(_PATH_SFX):
                for s in (bv if isinstance(bv, list) else [bv]):
                    if isinstance(s, str) and s.strip() and (sv := _expand_vars(s.rstrip("\\r\\n"))):
                        if sv.lower().startswith("file://"):
                            sv = sv[7:].removeprefix("localhost")
                            if re.match(r"^/[A-Za-z]:/", sv):
                                sv = sv[1:]
                        if _is_abs_cand(sv) or sv.startswith("~"):
                            roots.append(sv)
            elif is_del:
                roots.extend(p for s in (bv if isinstance(bv, list) else [bv]) if isinstance(s, str) and s.strip() for p in _extract_cmd_abs_paths(s))
    return role, roots, False, is_sub, (_fast_tool_ok(obj, is_sub or _env_is_subagent()) and _fast_tree_clean(obj))
def _has_active_state(anchor: Path) -> bool:
    sd = Path.home() / ".local" / "state" / "1gov" / hashlib.sha256(os.path.realpath(str(anchor)).encode("utf-8")).hexdigest()[:12]
    return sd.is_dir() and ((sd / "stage1_spec_approval.json").is_file() or any((sd / d).is_dir() and any((sd / d).iterdir()) for d in ("tasks", "breakers")))
def _is_gov_dir(p: Path) -> bool:
    pol = p / ".1gov" / "policy.yaml"
    return p.is_dir() and ((p / ".1gov").is_symlink() or pol.exists() or pol.is_symlink() or _has_active_state(p))
def _read_json_dict(path: Path):
    try:
        return None if (not path.is_file() or path.is_symlink()) else _parse_json_dict(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
def _resolve_state_owner(sd: Path, expect_hex: str = "") -> str:
    if not sd.is_dir():
        return ""
    def _ok(raw_repo) -> str:
        if not isinstance(raw_repo, str) or not raw_repo.strip():
            return ""
        rp = Path(os.path.realpath(str(Path(raw_repo.strip()).expanduser())))
        return str(rp) if (_is_gov_dir(rp) and (not expect_hex or hashlib.sha256(str(rp).encode("utf-8")).hexdigest()[:12] == expect_hex)) else ""
    cands = [doc.get("main_root")] if ((doc := _read_json_dict(sd / "runtime_manifest.json")) and doc.get("scope") != "global") else []
    if doc := _read_json_dict(sd / "checkpoints" / "latest.json"):
        pay = doc.get("payload") if isinstance(doc.get("payload"), dict) else {{}}
        cands.append(pay.get("repo") or pay.get("repo_root") or doc.get("repo_root") or doc.get("repo"))
    cands.extend(doc.get("repo_root") for fp in (*sorted(sd.glob("scratch/*/spike-meta.json")), *sorted(sd.glob("tasks/*.json"))) if (doc := _read_json_dict(fp)))
    cands.extend((doc.get("repo_root") or doc.get("repo") or doc.get("main_root")) for fn in ("codemap.json", "baseline.json", "dep-graph.json") if (doc := _read_json_dict(sd / "codemap" / fn)))
    return next((own for raw in cands if (own := _ok(raw))), "")
def _reverse_anchor_state_dir(cand: Path):
    c_real, dbase = Path(os.path.realpath(str(cand.expanduser()))), Path(os.path.realpath(str(Path.home() / ".local" / "state" / "1gov")))
    if c_real == dbase or dbase in c_real.parents:
        first = "" if c_real == dbase else c_real.relative_to(dbase).parts[0]
        own = _resolve_state_owner(dbase / first, expect_hex=first) if _HEX12_RE.match(first) else ""
        return (own, False) if own else ("", True)
    if env_sd_raw := (os.environ.get("ONEGOV_STATE_DIR") or "").strip():
        env_sd = Path(os.path.realpath(str(Path(env_sd_raw).expanduser())))
        if env_sd != env_sd.parent and (c_real == env_sd or env_sd in c_real.parents):
            own = _resolve_state_owner(env_sd, expect_hex=(env_sd.name if (env_sd.parent == dbase and _HEX12_RE.match(env_sd.name)) else ""))
            return (own, False) if own else ("", True)
    return "", False
def _walk_repo_root(orig: Path, state_base: Path) -> str:
    cur = orig
    while not cur.exists() and cur.parent != cur:
        cur = cur.parent
    if not cur.exists():
        return ""
    cur = cur.resolve()
    cur = cur.parent if cur.is_file() else cur
    while cur != state_base:
        if (cur / ".1gov" / "policy.yaml").exists() or (cur / ".1gov" / "policy.yaml").is_symlink():
            return str(cur)
        g = cur / ".git"
        if g.is_file() and not g.is_symlink():
            try:
                gd = g.read_text(encoding="utf-8", errors="replace").rstrip("\\r\\n")
                gds = gd[7:].lstrip(" \\t").rstrip("\\r\\n") if gd.startswith("gitdir:") else ""
                gp = (Path(gds) if Path(gds).is_absolute() else (cur / gds)).resolve() if gds else None
                bk = (gp / "gitdir") if (gp and gp.parent.name == "worktrees") else None
                bt = bk.read_text(encoding="utf-8", errors="replace").rstrip("\\r\\n") if (bk and bk.is_file() and not bk.is_symlink()) else ""
                if bt and os.path.realpath(str(Path(bt) if Path(bt).is_absolute() else (gp / bt))) == os.path.realpath(str(g)) and _is_gov_dir(gp.parent.parent.parent):
                    return str(cur)
            except OSError:
                return ""
            return ""
        if g.is_dir():
            return str(cur) if _has_active_state(cur) else ""
        if cur.parent == cur:
            break
        cur = cur.parent
    return ""
def _find_governed_root(candidates):
    state_base = Path(os.path.realpath(str(Path.home() / ".local" / "state" / "1gov")))
    for raw in candidates:
        orig = Path(raw).expanduser()
        if found := _walk_repo_root(orig, state_base):
            return found, False
        rev, unres = _reverse_anchor_state_dir(orig)
        if unres or rev:
            return rev, unres
    return "", False
def _emit(fmt: str, allow: bool, reason: str = "", out=None) -> int:
    viols = out.get("violations") if (not allow and not reason and isinstance(out, dict) and isinstance(out.get("violations"), list)) else []
    fb = str(out.get("error") or ("; ".join(str(v) for v in viols[:3]) if viols else out.get("summary") or "")) if (not allow and not reason and isinstance(out, dict)) else ""
    msg = (reason or fb or "[1gov-pre-tool-guard] blocked by 1GOV policy").strip()
    if fmt == "antigravity":
        sys.stdout.write(json.dumps({{"decision": "allow"}} if allow else {{"decision": "deny", "reason": msg}}) + "\\n")
        return 0
    if not allow:
        sys.stderr.write(msg + "\\n")
    return 0 if allow else 2
def _try_inproc_guard(fmt: str, is_global: bool, extra: list, argv: list, stdin_data):
    pbin = Path(PLUGIN_BIN)
    if getattr(sys.flags, "isolated", 0) != 1 or any(a in ("-h", "--help", "--version") for a in (*extra, *argv)) or pbin.is_symlink() or not pbin.is_file() or len((pres := pbin.resolve()).parents) < 2:
        return None
    eng_dir, og_dir = pres.parents[1] / "engine", pres.parents[1] / "engine" / "onegov"
    if eng_dir.is_symlink() or not eng_dir.is_dir() or og_dir.is_symlink() or not og_dir.is_dir() or (og_dir / "guard_tool.py").is_symlink() or not (og_dir / "guard_tool.py").is_file():
        return None
    if str(eng_dir) not in sys.path:
        sys.path.insert(0, str(eng_dir))
    try:
        from onegov.common import redact_obj
        from onegov.guard_tool import guard_tool_invocation
        if not argv and all(x in ("--interactive-owner", "--repo", "--role") or (k > 0 and extra[k - 1] in ("--repo", "--role")) for k, x in enumerate(extra)):
            rp = next((extra[k + 1] for k, x in enumerate(extra[:-1]) if x == "--repo"), ".")
            rl = next((extra[k + 1] for k, x in enumerate(extra[:-1]) if x == "--role"), "")
            ns = type("_N", (), {{"cmd_text": "", "slot": "", "file": "", "tool": "", "role": rl, "task_scope": "", "task_id": "", "stage_id": "", "repo": rp, "state_dir": None, "interactive_owner": ("--interactive-owner" in extra), "as_json": False}})()
        else:
            from onegov.cli_parser import build_parser
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                ns = build_parser(only_cmd="guard-tool").parse_args(["guard-tool", *extra, *argv])
    except (ImportError, SystemExit):
        return None
    raw_in = None if (ns.cmd_text or ns.slot or ns.file) else (stdin_data if stdin_data is not None else (sys.stdin.read() if not sys.stdin.isatty() else None))
    prev_gh, had_u8 = os.environ.get("ONEGOV_GLOBAL_HOOK"), ("PYTHONUTF8" in os.environ)
    os.environ.setdefault("PYTHONUTF8", "1")
    if is_global:
        os.environ["ONEGOV_GLOBAL_HOOK"] = "1"
    try:
        rc, out = guard_tool_invocation(cmd_text=ns.cmd_text, slot_ref=ns.slot, file_path=ns.file, tool_name=ns.tool, role=ns.role, task_scope_csv=ns.task_scope, task_id=ns.task_id, stage_id=ns.stage_id, repo_arg=ns.repo, state_dir_override=ns.state_dir, stdin_raw=raw_in, interactive_owner=bool(getattr(ns, "interactive_owner", False)))
    except Exception as exc:
        rc, out = 1, {{"command": "guard-tool", "passed": False, "error": f"{{type(exc).__name__}}: {{exc}}"}}
    finally:
        os.environ.pop("ONEGOV_GLOBAL_HOOK", None) if prev_gh is None else os.environ.update({{"ONEGOV_GLOBAL_HOOK": prev_gh}})
        os.environ.pop("PYTHONUTF8", None) if not had_u8 else None
    safe_out = redact_obj(out)
    viols = safe_out.get("violations") if isinstance(safe_out.get("violations"), list) else []
    detail = safe_out.get("error") or ("; ".join(str(v) for v in viols[:3]) if viols else safe_out.get("summary") or safe_out.get("command") or "done")
    reason = "" if rc == 0 else (json.dumps(safe_out, indent=2, ensure_ascii=False) if getattr(ns, "as_json", False) else f"[1gov:{{'QUARANTINE' if rc == 2 else 'FAIL'}}] {{detail}}")
    return _emit(fmt, rc == 0, reason, safe_out)
def _env_is_subagent() -> bool:
    cid, rid, sub_f = (os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip(), (os.environ.get("ANTIGRAVITY_ROOT_CONVERSATION_ID") or "").strip(), False
    if sm := _parse_json_dict(os.environ.get("ANTIGRAVITY_SOURCE_METADATA")):
        c2, r2, s2 = _sid_meta(sm)
        cid, rid, sub_f = c2 or cid, r2 or rid, sub_f or s2
    return bool(sub_f or (cid and rid and cid != rid))
def _pick_non_root_repo(cands) -> str:
    sbs = [Path(os.path.realpath(str(Path.home() / ".local" / "state" / "1gov")))]
    if env_sd := (os.environ.get("ONEGOV_STATE_DIR") or "").strip():
        sbs.append(Path(os.path.realpath(str(Path(env_sd).expanduser()))))
    for raw in cands:
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            p = Path(raw).expanduser()
            while not p.exists() and p.parent != p:
                p = p.parent
            p = p.resolve()
            p = p.parent if p.is_file() else p
            if p.is_dir() and p != p.parent and not any(p == sb or p in sb.parents for sb in sbs):
                return str(p)
        except OSError:
            continue
    return ""
def main() -> int:
    argv, fmt, is_global, i, raw_argv = [], "default", False, 0, list(sys.argv[1:])
    while i < len(raw_argv):
        a = raw_argv[i]
        if a == "--global":
            is_global = True
        elif a == "--format" and i + 1 < len(raw_argv):
            fmt, i = raw_argv[i + 1].strip().lower(), i + 1
        elif a.startswith("--format="):
            fmt = a.split("=", 1)[1].strip().lower()
        else:
            argv.append(a)
        i += 1
    has_explicit = any(a == fl or a.startswith(fl + "=") for a in argv for fl in _EXPLICIT_FLAGS)
    stdin_data = None if (has_explicit or sys.stdin.isatty()) else sys.stdin.read()
    prole, ws_roots, bad_json, payload_sub, fast_ui_ok = _parse_stdin_meta(stdin_data or "")
    if bad_json and not has_explicit:
        return _emit(fmt, False, "[1gov-pre-tool-guard] UNREADABLE_HOOK_JSON_FAIL_CLOSED")
    is_subagent = payload_sub or _env_is_subagent()
    prole, env_role = ("" if (is_subagent and prole in ("orchestrator", "owner")) else prole), (os.environ.get("ONEGOV_ROLE") or "").strip()
    is_agent_env = (os.environ.get("ONEGOV_AGENT_SESSION") or "").strip().lower() not in _FALSY
    strict_hook = (os.environ.get("ONEGOV_STRICT_HOOK") or "").strip().lower() in ("1", "true", "yes")
    is_native_cli, explicit_ag, extra = any((os.environ.get(k) or "").strip().lower() not in _FALSY for k in _NATIVE_CLI_MARKERS), (is_agent_env or bool(env_role) or bool(prole)), []
    if is_global and not has_explicit:
        ws_roots.extend(a.split("=", 1)[1] if a.startswith("--repo=") else argv[idx_a + 1] for idx_a, a in enumerate(argv) if a.startswith("--repo=") or (a == "--repo" and idx_a + 1 < len(argv)))
        ws_roots.extend(ev.rstrip("\\r\\n") for ek in ("CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR", "CURSOR_PROJECT_DIR", "CODEX_PROJECT_DIR") if (ev := os.environ.get(ek)))
        try:
            ws_roots.append(os.getcwd())
        except OSError:
            pass
        gov_root, unres_state = _find_governed_root(ws_roots)
        if unres_state:
            return _emit(fmt, False, "[1gov-pre-tool-guard] STATE_DIR_TARGET_UNRESOLVED_FAIL_CLOSED: target inside 1GOV state_dir has no resolvable governed repo.")
        if not gov_root and not (strict_hook and explicit_ag):
            return _emit(fmt, True)
        if not any(a == "--repo" or a.startswith("--repo=") for a in argv):
            fb = gov_root or _pick_non_root_repo(ws_roots)
            if not fb:
                return _emit(fmt, False, "[1gov-pre-tool-guard] UNRESOLVED_REPO_ROOT_FAIL_CLOSED: no non-root repository path available.")
            extra.extend(["--repo", fb])
    py_bin = _pick_python()
    if not py_bin or not Path(PLUGIN_BIN).is_file():
        return _emit(fmt, False, "[1gov-pre-tool-guard] FAIL-CLOSED: 1gov runtime missing; remove 1gov hook from IDE settings to detach.")
    if fast_ui_ok and not has_explicit and not strict_hook and not is_subagent and not explicit_ag and not (os.environ.get("ONEGOV_STATE_DIR") or "").strip():
        return _emit(fmt, True)
    if not has_explicit and not env_role and not is_agent_env:
        if prole:
            extra.extend(["--role", prole])
        elif not is_native_cli and not is_subagent and not strict_hook:
            extra.append("--interactive-owner")
    if (inproc_rc := _try_inproc_guard(fmt, is_global, extra, argv, stdin_data)) is not None:
        return inproc_rc
    env = {{**os.environ, "PYTHONUTF8": "1", **({{"ONEGOV_GLOBAL_HOOK": "1"}} if is_global else {{}})}}
    proc = subprocess.run([py_bin, "-I", PLUGIN_BIN, "guard-tool", *extra, *argv], input=stdin_data, encoding="utf-8", errors="replace", capture_output=True, check=False, env=env)
    return _emit(fmt, True) if proc.returncode == 0 else _emit(fmt, False, proc.stderr or proc.stdout)

if __name__ == "__main__":
    raise SystemExit(main())
'''

__all__ = ["ALL_LEGACY_CLI_EXCLUDES", "ALL_SCOPED_CLI_EXCLUDES", "ANTIGRAVITY_HOOK_KEY", "BUILTIN_DIFF_DRIVERS", "CLI_ADAPTERS", "PRE_COMMIT_HOOK_TEMPLATE", "PRE_PUSH_HOOK_TEMPLATE", "PRE_TOOL_GUARD_TEMPLATE", "SAFE_HUSKY_HOOKS_PATHS", "SAFE_LOCKFILE_NAMES", "SUPPORTED_CLIS", "_EXCLUDE_MARKER", "_HOOK_NEEDLE", "_MANAGED_PRE_COMMIT_MARKER", "_MANAGED_PRE_PUSH_MARKER", "global_cli_adapters", "legacy_exclude_entries", "render_antigravity_plugin_files", "render_git_hook_wrapper", "render_inline_git_hook", "resolve_git_hooks_dir", "resolve_stable_python", "scoped_exclude_entries", "strip_hook_entries", "upsert_hook"]
