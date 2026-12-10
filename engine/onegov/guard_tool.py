"""1GOV Layer 5 Pre-Tool Guard (`1gov guard-tool`), Read/Write/Delegate/MCP Gate & Barrier B+."""
from __future__ import annotations

import json, os, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.common import is_agent_session, resolve_effective_task_scope, resolve_repo_root, resolve_state_dir
from onegov.ecosystem import check_slot_permission, validate_slot_descriptor
from onegov.gates import check_destructive_command, load_project_policy
from onegov.guard_cmd import check_read_target_policy
from onegov.guard_role import _validate_extra_cwd, check_write_target_path, load_cap_safe
from onegov.integrity import verify_runtime_integrity
from onegov.interactive_guard import check_interactive_owner
from onegov.roles_data import RoleCapability, is_verifier_pre_seal_active, resolve_active_spike_workdir
from onegov.roles_project import is_project_slot_trusted
from onegov.schema_check import validate_against_schema
from onegov.targets import extract_patch_targets, path_is_within, validate_repo_cwd
from onegov.yamlish import load_yaml_file

_WRITE_TOOLS_LOWER = {
    "write", "edit", "multiedit", "notebookedit", "write_file", "edit_file", "write_to_file", "replace_file_content",
    "multi_replace_file_content", "apply_patch", "create_file", "delete_file", "remove_file", "str_replace_editor",
    "str_replace_based_edit_tool", "patch_file", "insert_file", "save_file", "mv_file", "rename_file",
}
_SHELL_TOOLS_LOWER = {"bash", "shell", "sh", "run_command", "run_shell_command", "send_command_input", "execute_bash", "terminal", "exec", "command"}
_DELEGATE_TOOLS_LOWER = {"agent", "task", "invoke_subagent", "subagent", "spawn_agent"}
_READ_ONLY_SAFE_TOOLS = {
    "read", "read_file", "view_file", "view_file_outline", "view_code_item", "grep", "grep_search", "search_file_content",
    "glob", "find_by_name", "ls", "list_dir", "list_directory", "search", "web_search", "search_web", "webfetch", "web_fetch", "read_resource", "list_resources",
}
_GLOB_SEARCH_TOOLS = {"glob", "find_by_name", "grep", "grep_search", "search_file_content", "ls", "list_dir", "list_directory", "search"}
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_ENVELOPE_META_KEYS = frozenset({
    "transcript_path", "artifact_directory_path", "workspace_paths", "workspace_roots", "session_id", "hook_event_name",
    "permission_mode", "tool_use_id", "call_id", "conversation_id", "invocation_id", "project_dir", "agent_name", "agent_type", "subagent_type", "onegov_role", "agent",
})
_MUTATING_TOOL_RE = re.compile(r"(?:write|edit|patch|create|delete|remove|rename|replace|save|insert|append|mkdir|touch|chmod|unlink|truncate|copy|put|(?:^|[_-])(?:mv|rm|cp)(?:$|[_-]))", re.I)
_EXACT_PATH_KEYS = frozenset({"target", "targets", "src", "source", "sources", "from", "to", "output", "out", "glob"})
_PATH_KEY_SUFFIX_RE = re.compile(r"(?:^|_)(?:path|paths|file|files|filepath|filepaths|filename|filenames|dir|dirs|directory|directories|folder|folders|uri|uris|worktree|notebook|dest|destination|destinations|targetfile|move_to|copy_to|rename_to|write_to|save_to)\Z", re.I)
_CONTENT_KEY_EXEMPT = frozenset({
    "content", "contents", "new_string", "old_string", "new_str", "old_str", "text", "body", "message", "summary", "description", "reason",
    "prompt", "pattern", "query", "regex", "replacement", "replacement_content", "target_content", "code_content", "new_content", "old_content", "stdout", "stderr", "code", "source_code", "diff_summary",
})
_PATCH_KEYS = frozenset({"patch", "diff", "input", "patchtext", "patch_text", "unified_diff"})
_CMD_KEYS = frozenset({"command", "cmd", "commandline", "command_line", "script", "shell_command"})
_CWD_KEYS = frozenset({"cwd", "workdir", "working_dir", "working_directory", "workingdir", "work_dir"})


def _norm_key(k: Any) -> str:
    return _CAMEL_RE.sub("_", str(k)).replace("-", "_").lower()


def _is_path_key(kl: str, tlow: str = "") -> bool:
    if kl == "pattern" and tlow in ("glob", "find_by_name"):
        return True
    return kl not in _CONTENT_KEY_EXEMPT and (kl in _EXACT_PATH_KEYS or bool(_PATH_KEY_SUFFIX_RE.search(kl)))


def _collect_input_paths(
    obj: Any, out: List[Tuple[str, bool]], cmds: List[str], patch_errs: List[str], cwds: List[str],
    depth: int = 0, tlow: str = "",
) -> bool:
    if depth > 6:
        return True
    overflow = False
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = _norm_key(k)
            if kl in _CWD_KEYS:
                if isinstance(v, str) and v.strip():
                    cwds.append(v.strip("\r\n"))
                elif isinstance(v, (dict, list)):
                    overflow |= _collect_input_paths(v, out, cmds, patch_errs, cwds, depth + 1, tlow)
                elif v is not None and v != "":
                    patch_errs.append(f"INVALID_HOOK_CWD_TYPE: non-string cwd '{k}' blocked")
            elif kl in _CMD_KEYS and isinstance(v, str) and v.strip():
                cmds.append(v.strip())
            elif kl in _PATCH_KEYS and isinstance(v, str) and v.strip():
                ptgts, perr = extract_patch_targets(v)
                patch_errs.append(perr) if perr else out.extend((pt, False) for pt in ptgts)
            elif _is_path_key(kl, tlow):
                is_uri = "uri" in kl
                if isinstance(v, str) and v.strip():
                    out.append((v.strip("\r\n"), is_uri))
                elif isinstance(v, list):
                    for item in v:
                        out.append((item.strip("\r\n"), is_uri)) if (isinstance(item, str) and item.strip()) else (overflow := overflow or _collect_input_paths(item, out, cmds, patch_errs, cwds, depth + 1, tlow))
                else:
                    overflow |= _collect_input_paths(v, out, cmds, patch_errs, cwds, depth + 1, tlow)
            elif isinstance(v, str) and kl not in _CONTENT_KEY_EXEMPT and v.strip().startswith(("{", "[")):
                try:
                    parsed = json.loads(v)
                except (ValueError, json.JSONDecodeError):
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    overflow |= _collect_input_paths(parsed, out, cmds, patch_errs, cwds, depth + 1, tlow)
            else:
                overflow |= _collect_input_paths(v, out, cmds, patch_errs, cwds, depth + 1, tlow)
    elif isinstance(obj, list):
        for item in obj:
            overflow |= _collect_input_paths(item, out, cmds, patch_errs, cwds, depth + 1, tlow)
    return overflow


def _unwrap_tool_envelope(ev: Dict[str, Any], tool_name: str) -> Tuple[Optional[str], str, List[Any]]:
    tc = next((v for k, v in ev.items() if _norm_key(k) == "tool_call" and isinstance(v, dict)), None)
    tn_ev = str(next((v for k, v in ev.items() if _norm_key(k) in ("tool_name", "tool", "name") and str(v or "").strip()), "")).strip()
    tn_tc = str(next((v for k, v in tc.items() if _norm_key(k) in ("name", "tool_name", "tool") and str(v or "").strip()), "")).strip() if tc else ""
    if tn_ev and tn_tc and tn_ev != tn_tc:
        return "CONFLICTING_HOOK_TOOL_NAME_FAIL_CLOSED", tn_ev, []
    tn = tool_name or tn_tc or tn_ev
    roots: List[Any] = []
    containers: List[Tuple[str, Any]] = [(str(k), v) for k, v in ev.items() if _norm_key(k) in ("tool_input", "arguments")]
    if tc:
        containers.extend((f"toolCall.{k}", v) for k, v in tc.items() if _norm_key(k) in ("args", "arguments", "input", "tool_input", "parameters", "params"))
    for pk, raw_p in containers:
        if isinstance(raw_p, str):
            try:
                raw_p = json.loads(raw_p)
            except (ValueError, json.JSONDecodeError):
                return f"UNREADABLE_HOOK_JSON_FAIL_CLOSED: non-JSON string {pk}", tn, []
        if isinstance(raw_p, (dict, list)):
            roots.append(raw_p)
    if tn.lower() == "call_mcp_tool":
        resolved = ""
        for r in roots:
            if isinstance(r, dict):
                nmap = {_norm_key(k): v for k, v in r.items()}
                sn, mn = str(nmap.get("server_name") or "").strip(), str(nmap.get("tool_name") or "").strip()
                if sn and mn:
                    resolved = f"mcp__{sn}__{mn}"
                    break
        if not resolved:
            return "MISSING_MCP_TARGET_FAIL_CLOSED: call_mcp_tool missing ServerName/ToolName", tn, []
        tn = resolved
    skip_top = {"tool_input", "arguments", "tool_call"}
    top_rest = {k: v for k, v in ev.items() if _norm_key(k) not in (skip_top | _CWD_KEYS | _ENVELOPE_META_KEYS)}
    if top_rest:
        roots.append(top_rest)
    return None, tn, roots


def _parse_hook_payload(stdin_raw: str, tool_name: str) -> Tuple[Optional[str], List[str], List[str], str, List[str], List[Tuple[str, bool]]]:
    try:
        ev = json.loads(stdin_raw)
        if not isinstance(ev, dict):
            raise ValueError("not an object")
    except (ValueError, json.JSONDecodeError):
        return "UNREADABLE_HOOK_JSON_FAIL_CLOSED", [], [], tool_name, [], []
    top_cwds: List[str] = []
    for k, v in ev.items():
        if _norm_key(k) in _CWD_KEYS:
            if isinstance(v, str) and v.strip():
                top_cwds.append(v.strip("\r\n"))
            elif v is not None and v != "":
                return f"INVALID_HOOK_CWD_TYPE: non-string top-level '{k}' blocked", [], [], tool_name, [], []
    uerr, tn, roots = _unwrap_tool_envelope(ev, tool_name)
    if uerr:
        return uerr, top_cwds, [], tn, [], []
    tlow, fps, cmds, patch_errs, nested_cwds = tn.lower(), [], [], [], []
    for root in (roots or [ev]):
        if _collect_input_paths(root, fps, cmds, patch_errs, nested_cwds, tlow=tlow):
            return "NESTING_DEPTH_EXCEEDED_FAIL_CLOSED: hook payload exceeded max depth", top_cwds, nested_cwds, tn, [], []
    if patch_errs:
        return patch_errs[0], top_cwds, nested_cwds, tn, [], []
    return None, list(dict.fromkeys(top_cwds)), list(dict.fromkeys(nested_cwds)), tn, list(dict.fromkeys(cmds)), list(dict.fromkeys(fps))


def _resolve_hook_cwds(top_cwds: Sequence[str], nested_cwds: Sequence[str], repo: Path, *, extra_roots: Sequence[Path] = ()) -> Tuple[List[Path], Optional[str]]:
    def _val_one(raw_c: str) -> Tuple[Optional[Path], Optional[str]]:
        p, cerr = validate_repo_cwd(raw_c, repo, require_exists=False)
        if (cerr or p is None) and extra_roots:
            ep = _validate_extra_cwd(raw_c, extra_roots)
            return (ep, None) if ep is not None else (None, cerr)
        return p, cerr
    top_reals: List[Path] = []
    for raw_c in top_cwds:
        p, cerr = _val_one(raw_c)
        if cerr or p is None:
            return [], cerr or f"OUT_OF_REPO_CWD_FORBIDDEN: '{raw_c}'"
        if p not in top_reals:
            top_reals.append(p)
    if len(top_reals) > 1:
        return [], "CONFLICTING_HOOK_CWDS_FAIL_CLOSED: multiple distinct top-level cwd values"
    nest_reals, per_raw = [], []
    for raw_c in nested_cwds:
        cands = [raw_c] if (raw_c.lstrip().startswith("~") or Path(raw_c).is_absolute()) else [str(b / raw_c) for b in dict.fromkeys([*top_reals, repo])]
        resolved_c: List[Path] = []
        for cs in cands:
            p, cerr = _val_one(cs)
            if cerr or p is None:
                return [], cerr or f"OUT_OF_REPO_CWD_FORBIDDEN: '{raw_c}'"
            if p not in resolved_c:
                resolved_c.append(p)
            if p not in nest_reals:
                nest_reals.append(p)
        per_raw.append(resolved_c)
    if len(per_raw) > 1 and len({tuple(r) for r in per_raw}) > 1:
        return [], "CONFLICTING_HOOK_CWDS_FAIL_CLOSED: multiple distinct nested cwd values"
    return list(dict.fromkeys([*top_reals, *nest_reals])), None


def _resolve_mcp_slot(repo: Path, tool_name: str, tlow: str) -> Tuple[Optional[Path], Optional[str]]:
    if any(c in tool_name for c in ("/", "\\", "..")):
        return None, f"INVALID_MCP_TOOL_NAME: {tool_name}"
    slots_dir = (repo / ".1gov" / "slots").resolve()
    if not slots_dir.is_dir():
        return None, f"UNMAPPED_EXTERNAL_MCP_TOOL: {tool_name}"
    for nm in (tool_name, tlow):
        for ext in (".yaml", ".yml", ".json"):
            cand = slots_dir / f"{nm}{ext}"
            if cand.is_file() and slots_dir in cand.resolve().parents:
                return cand.resolve(), None
    return None, f"UNMAPPED_EXTERNAL_MCP_TOOL: {tool_name}"


def _resolve_effective_cap(repo: Path, state_dir: Path, eff_role: str, policy: Dict[str, Any], eff_tid: str) -> Tuple[Optional[RoleCapability], Optional[Path], Optional[str]]:
    cap, rerr = load_cap_safe(eff_role, repo_root=repo, state_dir=state_dir, policy=policy)
    if rerr or cap is None:
        return None, None, rerr or "UNKNOWN_ROLE_FORBIDDEN"
    spike_wd = resolve_active_spike_workdir(state_dir, eff_tid) if (cap.base_role_id == "architect" and eff_tid) else None
    return cap, spike_wd, None


def _evaluate_write_targets(
    file_paths: Sequence[Tuple[str, bool]], eff_role: str, repo: Path, state_dir: Path,
    t_scope: List[str], t_forb: List[str], ev_cwds: Sequence[Optional[Path]], *,
    cap: RoleCapability, policy: Dict[str, Any], spike_work_dir: Optional[Path] = None,
) -> Optional[Tuple[int, Dict[str, Any]]]:
    for bcwd in (ev_cwds or [None]):
        for fp, f_uri in (file_paths or [("", False)]):
            wres = check_write_target_path(
                fp, eff_role, repo, state_dir, t_scope, task_forbidden=t_forb, base_cwd=bcwd,
                force_uri=f_uri, cap_override=cap, policy=policy, spike_work_dir=spike_work_dir,
            )
            if not wres["passed"]:
                return 1, {"command": "guard-tool", "passed": False, "role": eff_role, **wres}
    return None


def _evaluate_read_targets(
    file_paths: Sequence[Tuple[str, bool]], tool_name: str, tlow: str, cap: RoleCapability, repo: Path,
    state_dir: Path, policy: Dict[str, Any], pre_seal: bool, ev_cwds: Sequence[Optional[Path]],
) -> Optional[Tuple[int, Dict[str, Any]]]:
    repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
    is_blind = cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal)
    is_search = tlow in _GLOB_SEARCH_TOOLS
    if is_blind and is_search and not file_paths:
        return 1, {"command": "guard-tool", "passed": False, "role": cap.role_id, "error": f"FORBIDDEN_BLIND_BROAD_SEARCH: blind role '{cap.role_id}' requires scoped target for '{tool_name}'"}
    for bcwd in (ev_cwds or [repo_real]):
        base = bcwd if bcwd is not None else repo_real
        for fp, f_uri in file_paths:
            if rerr := check_read_target_policy(fp, base, repo_real, state_real, cap, policy, pre_seal, force_uri=f_uri, is_search=is_search, scan_dir=is_search):
                return 1, {"command": "guard-tool", "passed": False, "role": cap.role_id, "error": rerr}
    return None


def _evaluate_mcp_slot(
    slot_path: Path, is_mcp: bool, tool_name: str, tlow: str, eff_role: str, cap: RoleCapability, repo: Path,
    state_dir: Path, policy: Dict[str, Any], pre_seal: bool, file_paths: Sequence[Tuple[str, bool]],
    cmds: Sequence[str], t_scope: List[str], t_forb: List[str], ev_cwds: Sequence[Optional[Path]],
    spike_work_dir: Optional[Path] = None,
) -> Optional[Tuple[int, Dict[str, Any]]]:
    slots_root = repo / ".1gov" / "slots"
    if path_is_within(slot_path, slots_root)[0] or path_is_within(slot_path, slots_root, follow_symlinks=False)[0]:
        ok_tr, terr = is_project_slot_trusted(repo, state_dir, slot_path)
        if not ok_tr:
            return 1, {"command": "guard-tool", "passed": False, "role": eff_role, "error": terr or "UNTRUSTED_PROJECT_SLOT"}
    slot = json.loads(slot_path.read_text(encoding="utf-8")) if slot_path.suffix.lower() == ".json" else load_yaml_file(slot_path)
    if is_mcp:
        sid = str(slot.get("slot_id") or "").strip().lower() if isinstance(slot, dict) else ""
        inv_t = str((slot.get("invocation") or {}).get("target") or "").strip().lower() if isinstance(slot, dict) else ""
        if sid != tlow and inv_t != tlow:
            return 1, {"command": "guard-tool", "passed": False, "error": f"MCP_SLOT_IDENTITY_MISMATCH: slot does not match '{tool_name}'"}
    blind_active = cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal)
    perm = check_slot_permission(slot, cap.side_effect_class, policy, role_id=eff_role, base_role_id=cap.base_role_id, blind_active=blind_active)
    errs = list(dict.fromkeys(validate_slot_descriptor(slot) + validate_against_schema(slot, "ecosystem-slot.schema.json")))
    if not perm["allowed"] or errs:
        return 1, {"command": "guard-tool", "passed": False, "validation_errors": errs, "permission": perm}
    slot_cls = str(slot.get("side_effect_class") or "read_only") if isinstance(slot, dict) else "read_only"
    if slot_cls == "read_only":
        return _evaluate_read_targets(file_paths, tool_name, tlow, cap, repo, state_dir, policy, pre_seal, ev_cwds) if file_paths else None
    if slot_cls == "workspace_write":
        if not file_paths and not cmds:
            return 1, {"command": "guard-tool", "passed": False, "role": eff_role, "error": f"MISSING_WRITE_TARGET_FAIL_CLOSED: mutating MCP tool '{tool_name}' requires validated path or command"}
        return _evaluate_write_targets(file_paths, eff_role, repo, state_dir, t_scope, t_forb, ev_cwds, cap=cap, policy=policy, spike_work_dir=spike_work_dir) if file_paths else None
    if cap.read_only and (file_paths or cmds):
        return 1, {"command": "guard-tool", "passed": False, "role": eff_role, "error": f"READ_ONLY_ROLE_FORBIDDEN: read-only role '{eff_role}' cannot mutate repo files via external slot '{tool_name}'"}
    return _evaluate_write_targets(file_paths, eff_role, repo, state_dir, t_scope, t_forb, ev_cwds, cap=cap, policy=policy, spike_work_dir=spike_work_dir) if file_paths else None


def guard_tool_invocation(
    *, cmd_text: str = "", slot_ref: str = "", file_path: str = "", tool_name: str = "",
    role: str = "", task_scope_csv: str = "", task_id: str = "", stage_id: str = "",
    repo_arg: str = ".", state_dir_override: Optional[str] = None, stdin_raw: Optional[str] = None,
    interactive_owner: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Unified fail-closed pre-tool guard executed by `1gov guard-tool`."""
    deny = lambda err, **kw: (1, {"command": "guard-tool", "passed": False, "error": err, **kw})
    top_cwds, nested_cwds = [], []
    explicit_file = bool(file_path.strip())
    file_paths: List[Tuple[str, bool]] = [(file_path.strip("\r\n"), False)] if explicit_file else []
    cmds: List[str] = [cmd_text.strip()] if cmd_text.strip() else []
    if not cmds and not slot_ref and not file_paths and stdin_raw is not None:
        if not stdin_raw.strip():
            return deny("EMPTY_HOOK_PAYLOAD_FAIL_CLOSED: empty stdin hook payload")
        perr, top_cwds, nested_cwds, tool_name, cmds, file_paths = _parse_hook_payload(stdin_raw, tool_name)
        if perr:
            return deny(perr)
    if interactive_owner and not is_agent_session() and not (role or os.environ.get("ONEGOV_ROLE") or "").strip():
        repo_i = resolve_repo_root(repo_arg)
        return check_interactive_owner(cmds, tool_name, repo_i, resolve_state_dir(repo_i, state_dir_override), cwd_hints=[*top_cwds, *nested_cwds])
    if not tool_name and not cmds and not slot_ref and not file_paths:
        return deny("MISSING_TOOL_CONTEXT_FAIL_CLOSED: hook payload missing tool_name/command/path")
    repo, state_dir = resolve_repo_root(repo_arg), resolve_state_dir(resolve_repo_root(repo_arg), state_dir_override)
    policy = load_project_policy(repo)
    eff_role = (role or os.environ.get("ONEGOV_ROLE") or "").strip() or "scout"
    eff_tid, eff_sid = (task_id or os.environ.get("ONEGOV_TASK_ID") or "").strip(), (stage_id or os.environ.get("ONEGOV_STAGE_ID") or "").strip()
    cap, spike_wd, cerr_cap = _resolve_effective_cap(repo, state_dir, eff_role, policy, eff_tid)
    if cerr_cap or cap is None:
        return deny(cerr_cap or "UNKNOWN_ROLE_FORBIDDEN", role=eff_role)
    ev_reals, cwd_err = _resolve_hook_cwds(top_cwds, nested_cwds, repo, extra_roots=((spike_wd,) if spike_wd else ()))
    if cwd_err:
        return deny(cwd_err)
    eff_cwds: List[Optional[Path]] = list(ev_reals) if ev_reals else [None]
    terr, t_scope, t_forb = resolve_effective_task_scope(state_dir, eff_tid, task_scope_csv, use_env=True)
    if terr:
        return deny(terr, role=eff_role)
    tlow = tool_name.lower()
    is_shell = (tlow in _SHELL_TOOLS_LOWER) or tlow.startswith("bash(")
    is_mcp = bool(tool_name) and not is_shell and (tlow.startswith("mcp__") or ":" in tool_name)
    is_delegate, is_ro_tool = (tlow in _DELEGATE_TOOLS_LOWER), (tlow in _READ_ONLY_SAFE_TOOLS)
    if is_delegate and "delegate" not in cap.allowed_tools:
        return deny(f"FORBIDDEN_DELEGATE_ROLE: role '{eff_role}' cannot delegate subagents via '{tool_name}' (LAW-02.4)", role=eff_role)
    is_write = (tlow in _WRITE_TOOLS_LOWER) or (explicit_file and not is_ro_tool) or (not is_mcp and not is_shell and not is_ro_tool and not is_delegate and (bool(_MUTATING_TOOL_RE.search(tlow)) or bool(file_paths)))
    if is_write and (wfail := _evaluate_write_targets(file_paths, eff_role, repo, state_dir, t_scope, t_forb, eff_cwds, cap=cap, policy=policy, spike_work_dir=spike_wd)):
        return wfail
    pre_seal = is_verifier_pre_seal_active(state_dir, eff_sid) if cap.base_role_id == "verifier" else False
    if is_ro_tool and (rfail := _evaluate_read_targets(file_paths, tool_name, tlow, cap, repo, state_dir, policy, pre_seal, eff_cwds)):
        return rfail
    if is_shell and not cmds:
        return deny("MISSING_SHELL_COMMAND_FAIL_CLOSED: shell tool invoked without command", role=eff_role)
    if tool_name and not is_mcp and not is_shell and not is_write and not slot_ref and not is_ro_tool and not is_delegate:
        if cap.read_only:
            return deny(f"UNKNOWN_TOOL_READ_ONLY_DENIED: '{tool_name}' not in read-only allowlist (LAW-02.4)", role=eff_role)
        return deny(f"UNKNOWN_TOOL_DENIED_FAIL_CLOSED: '{tool_name}' not in tool allowlist", role=eff_role)
    slot_path: Optional[Path] = None
    if is_mcp:
        slot_path, merr = _resolve_mcp_slot(repo, tool_name, tlow)
        if merr or slot_path is None:
            return deny(merr or f"UNMAPPED_EXTERNAL_MCP_TOOL: {tool_name}")
    elif slot_ref:
        slot_path = Path(slot_ref).resolve()
    for bcwd in eff_cwds:
        for c_txt in cmds:
            cres = check_destructive_command(c_txt, repo, state_dir, role=eff_role, task_scope=t_scope or None, task_forbidden=t_forb or None, init_cwd=bcwd, cap_override=cap, policy=policy, stage_id=eff_sid, pre_seal_active=pre_seal, spike_work_dir=spike_wd)
            if not cres["passed"]:
                return 1, {"command": "guard-tool", **cres}
    if slot_path is not None and (mfail := _evaluate_mcp_slot(slot_path, is_mcp, tool_name, tlow, eff_role, cap, repo, state_dir, policy, pre_seal, file_paths, cmds, t_scope, t_forb, eff_cwds, spike_work_dir=spike_wd)):
        return mfail
    ri = verify_runtime_integrity(repo, state_dir)
    if not ri["passed"]:
        return 1, {"command": "guard-tool", "passed": False, "role": eff_role, "error": ri.get("error", "RUNTIME_INTEGRITY_TAMPER_DETECTED"), "runtime_integrity": ri}
    return 0, {"command": "guard-tool", "passed": True, "role": eff_role, "tool": tool_name}
