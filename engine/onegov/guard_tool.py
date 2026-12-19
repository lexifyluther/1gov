from __future__ import annotations

import json, os, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.budget_telemetry import record_auto_step_telemetry
from onegov.common import resolve_effective_task_scope, resolve_repo_root, resolve_state_dir
from onegov.guard_cli_native import WEB_TOOLS_ALL, check_native_subagent_call, check_send_message_guard, check_web_tool_guard, extract_native_delegate_target
from onegov.guard_cmd import check_destructive_command, check_read_target_policy
from onegov.guard_lex import lex_and_split_segments
from onegov.guard_lint_hook import evaluate_top_level_agent_tool, run_write_lint_hook
from onegov.guard_role import check_write_target_path, load_cap_safe
from onegov.guard_runners import load_anchored_policy_pep420
from onegov.guard_tool_policy import (
    COORD_TOOLS_LOWER, DELEGATE_TOOLS_LOWER, GLOB_SEARCH_TOOLS, READ_ONLY_SAFE_TOOLS, SHELL_TOOLS_LOWER, WRITE_TOOLS_LOWER,
    capture_delegation_role_lease, check_manage_task_guard, extract_hook_envelope_meta, resolve_hook_cwds_safe, resolve_hook_session_role, resolve_mcp_tool_policy,
)
from onegov.integrity import verify_runtime_integrity
from onegov.interactive_guard import check_interactive_git_bypass, check_interactive_owner
from onegov.platform_compat import safe_home_dir, strip_exe_suffix
from onegov.roles_data import RoleCapability, is_verifier_pre_seal_active
from onegov.roles_lease import resolve_active_spike_workdirs
from onegov.roles_session import CORE_ROLE_IDS, FORBIDDEN_SUBAGENT_ROLES, SessionKind, detect_native_cli, normalize_role_id
from onegov.session_attest import record_session_attestation, resolve_runtime_session_id
from onegov.shared_consts import HOOK_CONTENT_KEY_EXEMPT, is_hook_path_key
from onegov.targets import extract_patch_targets

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_ENVELOPE_META_KEYS = frozenset({"transcript_path", "artifact_directory_path", "workspace_paths", "workspace_roots", "session_id", "hook_event_name", "permission_mode", "tool_use_id", "call_id", "conversation_id", "invocation_id", "project_dir", "agent_name", "agent_type", "subagent_type", "onegov_role", "agent", "subagent", "role", "agent_role", "root_conversation_id", "parent_conversation_id", "root_session_id", "parent_session_id", "source_metadata", "metadata", "is_subagent", "task_id", "stage_id"})
_MUTATING_TOOL_RE = re.compile(r"(?:write|edit|patch|create|delete|remove|rename|replace|save|insert|append|mkdir|touch|chmod|unlink|truncate|copy|put|(?:^|[_-])(?:mv|rm|cp)(?:$|[_-]))", re.I)
_PATCH_KEYS = frozenset({"patch", "diff", "input", "patchtext", "patch_text", "unified_diff"})
_CMD_KEYS = frozenset({"command", "cmd", "commandline", "command_line", "script", "shell_command"})
_CWD_KEYS = frozenset({"cwd", "workdir", "working_dir", "working_directory", "workingdir", "work_dir"})
_PROSE_SKIP_TOOLS = COORD_TOOLS_LOWER | DELEGATE_TOOLS_LOWER
_SHELL_WRITE_RE = re.compile(r"(?:(?<![0-9&])>{1,2}\s*(?!/dev/null\b)(?!&)|\b(?:touch|mkdir|rm|mv|cp|tee|patch|chmod|chown|install|dd|truncate|unlink|rmdir|ln)\b|\bsed\s+-[^\s]*i|\bgit\s+(?:add|commit|apply|checkout|switch|reset|merge|rebase|cherry-pick|restore|rm|mv|revert|clean|am|stash\s+(?:pop|apply|drop|clear))\b|\b(?:ruff\s+(?:check\b[^\n;|&]*--fix|format\b)|prettier\b[^\n;|&]*(?:--write|\s-w\b)|eslint\b[^\n;|&]*--fix|biome\b[^\n;|&]*(?:--write|--apply))\b)")
_SCRIPT_WRITE_EXES, _PY_WRITE_RE = frozenset({"node", "perl", "ruby", "php"}), re.compile(r"\Apython\d*(?:\.\d+)*\Z")
_SAFE_CONV_ID_RE, _SENDER_RE, _TRANSCRIPT_TAIL_BYTES, _AG_TP_NAMES = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z"), re.compile(r"\bsender=([A-Za-z0-9][A-Za-z0-9._:@-]{0,127})\b"), 524288, ("transcript.jsonl", "transcript_full.jsonl")
def _norm_key(k: Any) -> str:
    return _CAMEL_RE.sub("_", str(k)).replace("-", "_").lower()
def _safe_json(raw: Any) -> Any:
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        return None
def _extract_delegate_role(tc: Dict[str, Any]) -> str:
    if str(tc.get("name") or tc.get("tool_name") or "").strip().lower() not in DELEGATE_TOOLS_LOWER:
        return ""
    raw = _safe_json(tc.get("args") or tc.get("arguments") or tc.get("tool_input") or tc.get("input"))
    if isinstance(raw, dict) and (nt := extract_native_delegate_target([raw]))[0] == "native" and nt[1]:
        return f"native:{nt[1]}"
    nmap = {_norm_key(k): v for k, v in raw.items()} if isinstance(raw, dict) else {}
    for rk in ("type_name", "subagent_type", "agent_name", "agent_type"):
        if not isinstance((v := nmap.get(rk)), str) or not (s := v.strip()):
            continue
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            dec = _safe_json(s)
            s = dec.strip() if isinstance(dec, str) else s.strip('"').strip()
        if (norm := normalize_role_id(s)) in CORE_ROLE_IDS and norm not in FORBIDDEN_SUBAGENT_ROLES:
            return norm
    return ""

def _find_role_in_transcript_lines(lines: Sequence[str], cid: str) -> str:
    cid_re = re.compile(r'"conversationId"\s*:\s*"' + re.escape(cid) + r'"')
    pending: List[Dict[str, Any]] = []
    by_id: Dict[str, Dict[str, Any]] = {}
    call_pos = 0
    for ln in lines:
        if not ln.strip() or not isinstance((rec := _safe_json(ln)), dict):
            continue
        if (rec.get("name") or rec.get("tool_name")) and (res := rec.get("result") or rec.get("output")):
            if cid_re.search(json.dumps(res) if isinstance(res, (dict, list)) else str(res)) and (role := _extract_delegate_role(rec)):
                return role
        if isinstance(rec.get("tool_calls"), list):
            pending, call_pos = [tc for tc in rec["tool_calls"] if isinstance(tc, dict)], 0
            by_id.update({tid: tc for tc in pending if (tid := str(tc.get("id") or tc.get("call_id") or "").strip())})
            continue
        ref_id = str(rec.get("tool_use_id") or rec.get("call_id") or "").strip()
        mtc = by_id.get(ref_id) if (ref_id and ref_id in by_id) else None
        if mtc is None and rec.get("source") == "MODEL" and rec.get("type") in ("GENERIC", "TOOL_RESULT") and call_pos < len(pending):
            mtc, call_pos = pending[call_pos], call_pos + 1
        if mtc is not None:
            rc = rec.get("content") if rec.get("content") is not None else rec.get("result")
            if (ctxt := json.dumps(rc) if isinstance(rc, (dict, list)) else (rc if isinstance(rc, str) else "")) and cid_re.search(ctxt):
                if role := _extract_delegate_role(mtc):
                    return role
    return ""

def _resolve_ag_child_tp(ev: Dict[str, Any], cid: str) -> Optional[Path]:
    raw_tp = next((v.strip() for k, v in ev.items() if _norm_key(k) == "transcript_path" and isinstance(v, str) and v.strip()), "")
    raw_art = next((v.strip() for k, v in ev.items() if _norm_key(k) == "artifact_directory_path" and isinstance(v, str) and v.strip()), "")
    if any("\x00" in s or not Path(s).is_absolute() or ".." in Path(s).parts for s in (raw_tp, raw_art) if s):
        return None
    cands = ([Path(raw_tp)] if raw_tp else []) + ([Path(raw_art) / ".system_generated" / "logs" / fn for fn in _AG_TP_NAMES] if raw_art else [])
    if detect_native_cli() == "antigravity":
        cands.extend(safe_home_dir() / ".gemini" / "antigravity" / "brain" / cid / ".system_generated" / "logs" / fn for fn in _AG_TP_NAMES)
    for tp in cands:
        if len(tp.parts) < 5 or tp.name not in _AG_TP_NAMES or tp.parents[0].name != "logs" or tp.parents[1].name != ".system_generated" or tp.parents[2].name != cid:
            continue
        if any(p.is_symlink() for p in (tp, tp.parents[0], tp.parents[1], tp.parents[2], tp.parents[3])):
            return None
        if tp.is_file():
            return tp
    return None
def _infer_antigravity_subagent_role_with_parent(payload: Any, state_dir: Path, conv_id: Optional[str], root_id: Optional[str]) -> Tuple[str, str]:
    ev, cid, rid = ({} if payload is None else _safe_json(payload)), str(conv_id or "").strip(), str(root_id or "").strip()
    if not isinstance(ev, dict) or not cid or not _SAFE_CONV_ID_RE.match(cid) or ".." in cid or (tp := _resolve_ag_child_tp(ev, cid)) is None:
        return "", ""
    brain_dir = tp.parents[3].resolve()
    if brain_dir.is_symlink() or not brain_dir.is_dir():
        return "", ""
    parents: List[str] = [rid] if (rid and _SAFE_CONV_ID_RE.match(rid) and ".." not in rid and rid != cid) else []
    if not rid:
        try:
            with tp.open("r", encoding="utf-8", errors="replace") as fh:
                rec0 = _safe_json(fh.readline(65536))
        except OSError:
            rec0 = None
        if isinstance(rec0, dict) and isinstance(rec0.get("content"), str) and (m := _SENDER_RE.search(rec0["content"])) and m.group(1) != cid and ".." not in m.group(1) and m.group(1).lower() != "system":
            parents.append(m.group(1))
    for pid in parents:
        p_conv = brain_dir / pid
        p_logs = p_conv / ".system_generated" / "logs"
        if any(p.is_symlink() for p in (p_conv, p_conv / ".system_generated", p_logs)):
            continue
        p_tp = next((c for fn in _AG_TP_NAMES if (c := p_logs / fn).exists() or c.is_symlink()), None)
        if p_tp is None or p_tp.is_symlink() or not p_tp.is_file():
            continue
        try:
            with p_tp.open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                sz = fh.tell()
                fh.seek(max(0, sz - _TRANSCRIPT_TAIL_BYTES))
                fh.readline() if sz > _TRANSCRIPT_TAIL_BYTES else None
                lines = fh.read(_TRANSCRIPT_TAIL_BYTES + 1).decode("utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if role := _find_role_in_transcript_lines(lines, cid):
            return role, pid
    return "", ""
def _infer_antigravity_subagent_role(payload: Any, state_dir: Path, conv_id: Optional[str], root_id: Optional[str]) -> str:
    return _infer_antigravity_subagent_role_with_parent(payload, state_dir, conv_id, root_id)[0]
def _collect_input_paths(obj: Any, out: List[Tuple[str, bool]], cmds: List[str], patch_errs: List[str], cwds: List[str], depth: int = 0, tlow: str = "") -> bool:
    if depth > 6:
        return True
    overflow, skip_extract = False, (tlow in _PROSE_SKIP_TOOLS)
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
            elif skip_extract:
                overflow |= _collect_input_paths(v, out, cmds, patch_errs, cwds, depth + 1, tlow) if isinstance(v, (dict, list)) else False
            elif tlow == "edit_file" and kl in ("target", "targets") and isinstance(v, str):
                continue
            elif (kl in _CMD_KEYS or (tlow == "send_command_input" and kl == "input")) and isinstance(v, str) and v.strip():
                cmds.append(v.strip())
            elif kl in _PATCH_KEYS and isinstance(v, str) and v.strip():
                ptgts, perr = extract_patch_targets(v)
                patch_errs.append(perr) if perr else out.extend((pt, False) for pt in ptgts)
            elif is_hook_path_key(kl, tlow):
                is_uri = "uri" in kl
                if isinstance(v, str) and v.strip():
                    out.append((v.strip("\r\n"), is_uri))
                elif isinstance(v, list):
                    for item in v:
                        out.append((item.strip("\r\n"), is_uri)) if (isinstance(item, str) and item.strip()) else (overflow := overflow or _collect_input_paths(item, out, cmds, patch_errs, cwds, depth + 1, tlow))
                else:
                    overflow |= _collect_input_paths(v, out, cmds, patch_errs, cwds, depth + 1, tlow)
            elif isinstance(v, str) and kl not in HOOK_CONTENT_KEY_EXEMPT and v.strip().startswith(("{", "[")):
                overflow |= _collect_input_paths(parsed, out, cmds, patch_errs, cwds, depth + 1, tlow) if isinstance((parsed := _safe_json(v)), (dict, list)) else False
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
    tn, roots = (tool_name or tn_tc or tn_ev), []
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
        resolved = next((f"mcp__{sn}__{mn}" for r in roots if isinstance(r, dict) for nm in [{_norm_key(k): v for k, v in r.items()}] if (sn := str(nm.get("server_name") or "").strip()) and (mn := str(nm.get("tool_name") or "").strip())), "")
        if not resolved:
            return "MISSING_MCP_TARGET_FAIL_CLOSED: call_mcp_tool missing ServerName/ToolName", tn, []
        tn = resolved
    if top_rest := {k: v for k, v in ev.items() if _norm_key(k) not in ({"tool_input", "arguments", "tool_call"} | _CWD_KEYS | _ENVELOPE_META_KEYS)}:
        roots.append(top_rest)
    return None, tn, roots
def _parse_hook_payload(stdin_raw: str, tool_name: str) -> Tuple[Optional[str], List[str], List[str], str, List[str], List[Tuple[str, bool]], List[Any]]:
    if not isinstance((ev := _safe_json(stdin_raw)), dict):
        return "UNREADABLE_HOOK_JSON_FAIL_CLOSED", [], [], tool_name, [], [], []
    top_cwds: List[str] = []
    for k, v in ev.items():
        if _norm_key(k) in _CWD_KEYS:
            if isinstance(v, str) and v.strip():
                top_cwds.append(v.strip("\r\n"))
            elif v is not None and v != "":
                return f"INVALID_HOOK_CWD_TYPE: non-string top-level '{k}' blocked", [], [], tool_name, [], [], []
    uerr, tn, roots = _unwrap_tool_envelope(ev, tool_name)
    if uerr:
        return uerr, top_cwds, [], tn, [], [], []
    tlow, fps, cmds, patch_errs, nested_cwds = tn.lower(), [], [], [], []
    for root in (roots or [ev]):
        if _collect_input_paths(root, fps, cmds, patch_errs, nested_cwds, tlow=tlow):
            return "NESTING_DEPTH_EXCEEDED_FAIL_CLOSED: hook payload exceeded max depth", top_cwds, nested_cwds, tn, [], [], []
    if patch_errs:
        return patch_errs[0], top_cwds, nested_cwds, tn, [], [], []
    return None, list(dict.fromkeys(top_cwds)), list(dict.fromkeys(nested_cwds)), tn, list(dict.fromkeys(cmds)), list(dict.fromkeys(fps)), (roots or [ev])
def _resolve_effective_cap(repo: Path, state_dir: Path, eff_role: str, policy: Dict[str, Any], eff_tid: str) -> Tuple[Optional[RoleCapability], Tuple[Path, ...], Optional[str]]:
    cap, rerr = load_cap_safe(eff_role, repo_root=repo, state_dir=state_dir, policy=policy)
    if rerr or cap is None:
        return None, (), rerr or "UNKNOWN_ROLE_FORBIDDEN"
    return cap, (resolve_active_spike_workdirs(state_dir, eff_tid, repo_root=repo) if cap.base_role_id in ("architect", "orchestrator") else ()), None
def _evaluate_write_targets(file_paths: Sequence[Tuple[str, bool]], eff_role: str, repo: Path, state_dir: Path, t_scope: List[str], t_forb: List[str], ev_cwds: Sequence[Optional[Path]], *, cap: RoleCapability, policy: Dict[str, Any], spike_work_dir: Optional[Path] = None, spike_work_dirs: Sequence[Path] = ()) -> Optional[Tuple[int, Dict[str, Any]]]:
    for bcwd in (ev_cwds or [None]):
        for fp, f_uri in (file_paths or [("", False)]):
            if not (wres := check_write_target_path(fp, eff_role, repo, state_dir, t_scope, task_forbidden=t_forb, base_cwd=bcwd, force_uri=f_uri, cap_override=cap, policy=policy, spike_work_dir=spike_work_dir, spike_work_dirs=spike_work_dirs))["passed"]:
                return 1, {"command": "guard-tool", "passed": False, "role": eff_role, **wres}
    return None
def _evaluate_read_targets(file_paths: Sequence[Tuple[str, bool]], tool_name: str, tlow: str, cap: RoleCapability, repo: Path, state_dir: Path, policy: Dict[str, Any], pre_seal: bool, ev_cwds: Sequence[Optional[Path]]) -> Optional[Tuple[int, Dict[str, Any]]]:
    repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
    is_blind = cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal)
    is_search, is_dir_list = (tlow in GLOB_SEARCH_TOOLS), (tlow in ("ls", "list_dir", "list_directory"))
    if is_blind and is_search and not file_paths:
        return 1, {"command": "guard-tool", "passed": False, "role": cap.role_id, "error": f"FORBIDDEN_BLIND_BROAD_SEARCH: blind role '{cap.role_id}' requires scoped target for '{tool_name}'"}
    for bcwd in (ev_cwds or [repo_real]):
        for fp, f_uri in file_paths:
            if rerr := check_read_target_policy(fp, bcwd if bcwd is not None else repo_real, repo_real, state_real, cap, policy, pre_seal, force_uri=f_uri, is_search=is_search, scan_dir=is_search, is_dir_list=is_dir_list):
                return 1, {"command": "guard-tool", "passed": False, "role": cap.role_id, "error": rerr}
    return None
def _evaluate_delegated_tool(*, eff_role: str, tool_name: str, tlow: str, is_shell: bool, is_mcp: bool, slot_ref: str, explicit_file: bool, top_cwds: Sequence[str], nested_cwds: Sequence[str], file_paths: Sequence[Tuple[str, bool]], cmds: Sequence[str], raw_roots: Sequence[Any], repo: Path, state_dir: Path, policy: Dict[str, Any], eff_tid: str, eff_sid: str, task_scope_csv: str, parent_session_id: str, is_subagent: bool = False) -> Tuple[int, Dict[str, Any]]:
    deny = lambda err, **kw: (1, {"command": "guard-tool", "passed": False, "role": eff_role, "error": err, **kw})
    cap, spike_wds, cerr_cap = _resolve_effective_cap(repo, state_dir, eff_role, policy, eff_tid)
    if cerr_cap or cap is None:
        return deny(cerr_cap or "UNKNOWN_ROLE_FORBIDDEN")
    ev_reals, cwd_err = resolve_hook_cwds_safe(top_cwds, nested_cwds, repo, extra_roots=spike_wds, state_dir=state_dir, file_paths=file_paths, cmds=cmds, tool_name=tool_name, is_mcp=is_mcp)
    if cwd_err:
        return 1, {"command": "guard-tool", "passed": False, "error": cwd_err}
    eff_cwds: List[Optional[Path]] = list(ev_reals) if ev_reals else [None]
    terr, t_scope, t_forb = resolve_effective_task_scope(state_dir, eff_tid, task_scope_csv, use_env=True)
    if terr:
        return deny(terr)
    is_coord, is_delegate, is_ro_tool = (tlow in COORD_TOOLS_LOWER), (tlow in DELEGATE_TOOLS_LOWER), (tlow in READ_ONLY_SAFE_TOOLS)
    pre_seal, cwd_hints = (is_verifier_pre_seal_active(state_dir, eff_sid) if cap.base_role_id == "verifier" else False), [*top_cwds, *nested_cwds]
    if is_coord:
        if tlow == "manage_task" and (merr := check_manage_task_guard(raw_roots, cap, repo=repo, state_dir=state_dir, policy=policy, eff_cwds=eff_cwds, task_scope=t_scope, task_forbidden=t_forb, spike_work_dirs=spike_wds, stage_id=eff_sid, pre_seal=pre_seal, top_level=False, git_bypass_fn=lambda c: next((g for bc in eff_cwds if (g := check_interactive_git_bypass(c, bc or repo, state_dir, cwd_hints=cwd_hints))), None))):
            return deny(merr)
        if tlow == "send_message" and (serr := check_send_message_guard(raw_roots, is_subagent=is_subagent, parent_session_id=parent_session_id, state_dir=state_dir, policy=policy, stage_id=eff_sid)):
            return deny(serr)
    elif is_delegate:
        nerr, ntgt = check_native_subagent_call(raw_roots, cap=cap, repo=repo, state_dir=state_dir, policy=policy, top_level=False, stage_id=eff_sid, parent_session_id=parent_session_id)
        if nerr or (ntgt is None and "delegate" not in cap.allowed_tools):
            return deny(nerr or f"FORBIDDEN_DELEGATE_ROLE: role '{eff_role}' cannot delegate subagents via '{tool_name}' (LAW-02.4)")
    else:
        is_write = (tlow in WRITE_TOOLS_LOWER) or (explicit_file and not is_ro_tool) or (not is_mcp and not is_shell and not is_ro_tool and (bool(_MUTATING_TOOL_RE.search(tlow)) or bool(file_paths)))
        if is_write and (wfail := _evaluate_write_targets(file_paths, eff_role, repo, state_dir, t_scope, t_forb, eff_cwds, cap=cap, policy=policy, spike_work_dirs=spike_wds)):
            return wfail
        if is_write and (lfail := run_write_lint_hook(tool_name, raw_roots, file_paths, repo, policy, eff_cwds, state_dir=state_dir)):
            return lfail[0], {**lfail[1], "role": eff_role}
        if is_ro_tool and (rfail := _evaluate_read_targets(file_paths, tool_name, tlow, cap, repo, state_dir, policy, pre_seal, eff_cwds)):
            return rfail
        if is_ro_tool and tlow in WEB_TOOLS_ALL and (werr := check_web_tool_guard(tool_name, raw_roots, cap=cap, policy=policy, pre_seal=pre_seal, top_level=False)):
            return deny(werr)
        if is_shell and not cmds:
            return deny("MISSING_SHELL_COMMAND_FAIL_CLOSED: shell tool invoked without command")
        if tool_name and not is_mcp and not is_shell and not is_write and not slot_ref and not is_ro_tool:
            return deny(f"UNKNOWN_TOOL_{'READ_ONLY_' if cap.read_only else ''}DENIED{'_FAIL_CLOSED' if not cap.read_only else ''}: '{tool_name}' not in allowlist")
        if (is_mcp or slot_ref) and (mfail := resolve_mcp_tool_policy(repo=repo, state_dir=state_dir, policy=policy, tool_name=tool_name, is_mcp=is_mcp, slot_ref=slot_ref, eff_role=eff_role, cap=cap, pre_seal=pre_seal, raw_roots=raw_roots, file_paths=file_paths, cmds=cmds, task_scope=t_scope, task_forbidden=t_forb, ev_cwds=eff_cwds, spike_work_dirs=spike_wds, top_level=False)):
            return mfail
    for bcwd in eff_cwds:
        for c_txt in cmds:
            if not (cres := check_destructive_command(c_txt, repo, state_dir, role=eff_role, task_scope=t_scope or None, task_forbidden=t_forb or None, init_cwd=bcwd, cap_override=cap, policy=policy, stage_id=eff_sid, pre_seal_active=pre_seal, spike_work_dirs=spike_wds))["passed"]:
                return 1, {"command": "guard-tool", **cres}
            if gerr := check_interactive_git_bypass(c_txt, bcwd or repo, state_dir, cwd_hints=cwd_hints):
                return deny(gerr)
    if not (ri := verify_runtime_integrity(repo, state_dir))["passed"]:
        return deny(ri.get("error", "RUNTIME_INTEGRITY_TAMPER_DETECTED"), runtime_integrity=ri)
    if is_delegate and (cap_res := capture_delegation_role_lease(state_dir, tool_name, raw_roots, parent_session_id=parent_session_id, task_id=eff_tid, stage_id=eff_sid)) is not None and not cap_res.get("passed", True):
        return deny(cap_res.get("error") or "ROLE_LEASE_HMAC_INVALID")
    return 0, {"command": "guard-tool", "passed": True, "role": eff_role, "tool": tool_name}
def _is_write_tool_call(tlow: str, is_shell: bool, is_mcp: bool, explicit_file: bool, file_paths: Sequence[Tuple[str, bool]], cmds: Sequence[str], att_role: str) -> bool:
    if tlow in READ_ONLY_SAFE_TOOLS or tlow in _PROSE_SKIP_TOOLS:
        return False
    if tlow in WRITE_TOOLS_LOWER or (explicit_file and not is_shell and not is_mcp) or (not is_mcp and not is_shell and (bool(_MUTATING_TOOL_RE.search(tlow)) or bool(file_paths))):
        return True
    return bool(is_shell and att_role not in ("reviewer", "verifier") and any(_is_shell_write_cmd(c) for c in cmds))
def _is_shell_write_cmd(cmd: str) -> bool:
    viols: List[str] = []
    segs = lex_and_split_segments(cmd, ro_mode=False, violations=viols)
    if viols or any(bool(s.redirs) for s in segs):
        return True
    if len(segs) == 1 and segs[0].words and (h := strip_exe_suffix(segs[0].words[0].text.replace("\\", "/").lower())) and (h == "1gov" or h.endswith("/bin/1gov")):
        return False
    if _SHELL_WRITE_RE.search(cmd):
        return True
    for toks in ([w.text for w in s.words if w.raw_assign_key is None] for s in segs):
        if toks and (exe := strip_exe_suffix(Path(toks[0]).name.lower())) and (rest := toks[1:]):
            if _PY_WRITE_RE.match(exe) and rest[0] not in ("--version", "-V") and not any(rest[i] == "-m" and i + 1 < len(rest) and rest[i + 1].lower() in ("onegov.cli", "json.tool", "unittest", "pytest") for i in range(len(rest))):
                return True
            if exe in _SCRIPT_WRITE_EXES and rest[0] not in ("--version", "-v", "-V", "--test"):
                return True
    return False
def _record_tool_attestation(repo: Path, state_dir: Path, role_res: Dict[str, Any], env_meta: Dict[str, Any], out: Dict[str, Any], tool_name: str, tlow: str, is_shell: bool, is_mcp: bool, explicit_file: bool, file_paths: Sequence[Tuple[str, bool]], cmds: Sequence[str]) -> Optional[str]:
    pol_p = repo / ".1gov" / "policy.yaml"
    host_cli, conv_id = detect_native_cli(), str(role_res.get("conv_id") or env_meta.get("conv_id") or resolve_runtime_session_id() or "").strip()
    if not pol_p.is_file() or pol_p.is_symlink() or not state_dir.is_dir() or not host_cli or not conv_id:
        return None
    att_role = normalize_role_id(str(out.get("role") or role_res.get("role_id") or ""))
    try:
        record_session_attestation(state_dir, host_cli=host_cli, session_id=conv_id, conversation_id=conv_id, role_id=att_role, pid=os.getppid(), is_write=_is_write_tool_call(tlow, is_shell, is_mcp, explicit_file, file_paths, cmds, att_role), tool_name=tool_name)
    except ValueError as exc:
        return str(exc)
    return None

def guard_tool_invocation(*, cmd_text: str = "", slot_ref: str = "", file_path: str = "", tool_name: str = "", role: str = "", task_scope_csv: str = "", task_id: str = "", stage_id: str = "", repo_arg: str = ".", state_dir_override: Optional[str] = None, stdin_raw: Optional[str] = None, interactive_owner: bool = False) -> Tuple[int, Dict[str, Any]]:
    deny = lambda err, **kw: (1, {"command": "guard-tool", "passed": False, "error": err, **kw})
    top_cwds, nested_cwds, raw_roots, explicit_file = [], [], [], bool(file_path.strip())
    file_paths: List[Tuple[str, bool]] = [(file_path.strip("\r\n"), False)] if explicit_file else []
    cmds: List[str] = [cmd_text.strip()] if cmd_text.strip() else []
    if not cmds and not slot_ref and not file_paths and stdin_raw is not None:
        if not stdin_raw.strip():
            return deny("EMPTY_HOOK_PAYLOAD_FAIL_CLOSED: empty stdin hook payload")
        perr, top_cwds, nested_cwds, tool_name, cmds, file_paths, raw_roots = _parse_hook_payload(stdin_raw, tool_name)
        if perr:
            return deny(perr)
    env_meta, repo = extract_hook_envelope_meta(stdin_raw), resolve_repo_root(repo_arg)
    state_dir = resolve_state_dir(repo, state_dir_override)
    e_cid, e_rid = env_meta.get("conv_id"), env_meta.get("root_conv_id")
    if not interactive_owner and (env_meta.get("is_subagent") or (e_cid and e_rid and e_cid != e_rid)) and not env_meta.get("l1_role") and not role and not os.environ.get("ONEGOV_ROLE"):
        inf_role, inf_pid = _infer_antigravity_subagent_role_with_parent(stdin_raw, state_dir, e_cid, e_rid)
        if inf_role and not inf_role.startswith("native:"):
            env_meta = {**env_meta, "l1_role": inf_role, **({"root_conv_id": inf_pid} if (not e_rid and inf_pid) else {})}
    role_res = resolve_hook_session_role(explicit_role=role, env_meta=env_meta, state_dir=state_dir, interactive_owner=interactive_owner)
    if not role_res["passed"]:
        return deny(role_res.get("error") or "ROLE_LEASE_HMAC_INVALID")
    if interactive_owner and role_res["session_kind"] == SessionKind.HUMAN_OWNER:
        return check_interactive_owner(cmds, tool_name, repo, state_dir, cwd_hints=[*top_cwds, *nested_cwds])
    if not tool_name and not cmds and not slot_ref and not file_paths:
        return deny("MISSING_TOOL_CONTEXT_FAIL_CLOSED: hook payload missing tool_name/command/path")
    policy = load_anchored_policy_pep420(repo)
    eff_tid, eff_sid = (task_id or os.environ.get("ONEGOV_TASK_ID") or role_res.get("task_id") or env_meta.get("task_id") or "").strip(), (stage_id or os.environ.get("ONEGOV_STAGE_ID") or role_res.get("stage_id") or env_meta.get("stage_id") or "").strip()
    tlow = tool_name.lower()
    is_shell = (tlow in SHELL_TOOLS_LOWER) or tlow.startswith("bash(")
    is_mcp, parent_sid = (bool(tool_name) and not is_shell and (tlow.startswith("mcp__") or ":" in tool_name)), str(role_res.get("root_conv_id") or role_res.get("conv_id") or "")
    if role_res["session_kind"] == SessionKind.NATIVE_CLI_TOP_LEVEL_AGENT and not slot_ref:
        spike_wds = resolve_active_spike_workdirs(state_dir, eff_tid, repo_root=repo)
        ev_reals, cwd_err = resolve_hook_cwds_safe(top_cwds, nested_cwds, repo, extra_roots=spike_wds, state_dir=state_dir, file_paths=file_paths, cmds=cmds, tool_name=tool_name, is_mcp=is_mcp)
        if cwd_err:
            return deny(cwd_err)
        rc, out = evaluate_top_level_agent_tool(tool_name=tool_name, raw_roots=raw_roots, file_paths=file_paths, cmds=cmds, repo=repo, state_dir=state_dir, policy=policy, ev_cwds=list(ev_reals) if ev_reals else [None], explicit_file=explicit_file, cwd_hints=[*top_cwds, *nested_cwds], spike_work_dirs=spike_wds, parent_session_id=parent_sid, task_id=eff_tid, stage_id=eff_sid)
    else:
        eff_role = str(role_res.get("role_id") or normalize_role_id(role) or "scout")
        rc, out = _evaluate_delegated_tool(eff_role=eff_role, tool_name=tool_name, tlow=tlow, is_shell=is_shell, is_mcp=is_mcp, slot_ref=slot_ref, explicit_file=explicit_file, top_cwds=top_cwds, nested_cwds=nested_cwds, file_paths=file_paths, cmds=cmds, raw_roots=raw_roots, repo=repo, state_dir=state_dir, policy=policy, eff_tid=eff_tid, eff_sid=eff_sid, task_scope_csv=task_scope_csv, parent_session_id=parent_sid, is_subagent=bool(role_res.get("is_subagent")))
    if rc == 0:
        if aerr := _record_tool_attestation(repo, state_dir, role_res, env_meta, out, tool_name, tlow, is_shell, is_mcp, explicit_file, file_paths, cmds):
            return deny(aerr)
        record_auto_step_telemetry(repo, state_dir, policy, source="guard_tool", command=tool_name, explicit_task_id=(eff_tid or None), stage_id=(eff_sid or None), raw_text=(stdin_raw or ""), payload_bytes=len((stdin_raw or "").encode("utf-8")))
    return rc, out
