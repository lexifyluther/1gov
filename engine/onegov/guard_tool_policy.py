from __future__ import annotations

import json, os, re
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from onegov.ecosystem import check_slot_permission, classify_auto_discovered_mcp_tool, validate_slot_descriptor
from onegov.guard_cli_native import extract_native_delegate_target
from onegov.guard_cmd import _is_safe_gov_cli_stdin_pipe, check_destructive_command, check_read_target_policy
from onegov.guard_lex import ParsedSegment, _SAFE_INLINE_ENV_VARS, lex_and_split_segments
from onegov.guard_role import _validate_extra_cwd, check_write_target_path
from onegov.guard_shell_tools import extract_python_json_tool_args
from onegov.integrity_rules import check_interactive_redline_cmd
from onegov.platform_compat import strip_exe_suffix
from onegov.roles_data import NARRATIVE_KEYWORDS, RoleCapability, is_authentic_1gov_invocation
from onegov.roles_lease import bind_session_role, is_pure_1gov_help_or_version, record_pending_delegation, resolve_active_spike_workdirs, resolve_session_role_lease
from onegov.roles_project import is_project_slot_trusted
from onegov.roles_session import CORE_ROLE_IDS, FORBIDDEN_SUBAGENT_ROLES, SessionKind, classify_session, detect_native_cli, extract_session_identity, normalize_role_id
from onegov.schema_check import validate_against_schema
from onegov.targets import decode_target_uri, is_glob_pattern, path_is_within, validate_repo_cwd
from onegov.yamlish import load_yaml_file

WRITE_TOOLS_LOWER: FrozenSet[str] = frozenset({"write", "edit", "multiedit", "notebookedit", "write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "replace", "apply_patch", "create_file", "delete_file", "remove_file", "str_replace_editor", "str_replace_based_edit_tool", "patch_file", "insert_file", "save_file", "mv_file", "rename_file"})
SHELL_TOOLS_LOWER: FrozenSet[str] = frozenset({"bash", "shell", "sh", "run_command", "run_shell_command", "send_command_input", "execute_bash", "terminal", "exec", "command"})
DELEGATE_TOOLS_LOWER: FrozenSet[str] = frozenset({"agent", "task", "invoke_subagent", "subagent", "spawn_agent"})
COORD_TOOLS_LOWER: FrozenSet[str] = frozenset({"send_message", "manage_task", "ask_question", "ask_user_question", "update_focus", "update_steps", "todowrite", "todo_write", "todoread", "task_create", "task_update", "task_list", "task_get"})
READ_ONLY_SAFE_TOOLS: FrozenSet[str] = frozenset({"read", "read_file", "view_file", "view_file_outline", "view_code_item", "grep", "grep_search", "search_file_content", "glob", "find", "find_by_name", "ls", "list_dir", "list_directory", "search", "web_search", "search_web", "webfetch", "web_fetch", "google_web_search", "read_resource", "list_resources"})
GLOB_SEARCH_TOOLS: FrozenSet[str] = frozenset({"glob", "find", "find_by_name", "grep", "grep_search", "search_file_content", "ls", "list_dir", "list_directory", "search"})
PATHLESS_WEB_TOOLS: FrozenSet[str] = frozenset({"web_search", "search_web", "webfetch", "web_fetch", "google_web_search"})
_CAMEL_RE, _ROLE_TOKEN_RE, _BLIND_LOG_RE, _PY_EXE_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"), re.compile(r"\b1gov-([a-z0-9_-]+)\b", re.I), re.compile(r"(?:build|test)[^/\s]*log", re.I), re.compile(r"\Apython\d*(?:\.\d+)*\Z")
_TRUSTED_ENV_ROLE_KEYS = ("role", "onegov_role", "agent_name", "agent_type", "subagent_type", "agent_role")
_DELEGATE_ROLE_KEYS = ("type_name", "subagent_type", "agent_name", "agent_type", "role", "role_id", "onegov_role", "target_role", "subagent", "agent", "name")
_ONEGOV_REPO_REL_FLAGS: FrozenSet[str] = frozenset({"--acc-file", "--req", "--des", "--tasks", "--overview", "--spec", "--doc", "--contract", "--files", "--constitution", "--data-model", "--feature-dir"})
_ONEGOV_PATH_FLAGS: FrozenSet[str] = _ONEGOV_REPO_REL_FLAGS | frozenset({"--input", "--handoff", "--review-handoff", "--verify-handoff", "--file", "--out", "--target", "--evidence-dir", "--worktree", "--worktree-root", "--role-file", "--state-dir", "--baseline", "--status-json", "--formal-spec", "--repo-root", "--cwd", "--source", "--batch-manifest", "--findings-json"})
_GIT_VAL_FLAGS: FrozenSet[str] = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
_BLIND_MCP_MARKERS: Tuple[str, ...] = (*NARRATIVE_KEYWORDS, "staging_handoffs", "diff-capsule", "review-capsule", "build_packet", "debug_packet", "builder-note", "capsules/review", "handoffs/")
_ANCHOR_PIPE_FILTERS: FrozenSet[str] = frozenset({"head", "tail", "wc", "cat", "sort", "uniq", "cut", "tr", "grep", "rg", "jq"})
_PIPE_PATH_FLAGS: FrozenSet[str] = frozenset({"-o", "--output", "--files0-from", "--file", "--from-file", "--to-file", "--exclude-from", "--argfile", "--slurpfile", "--rawfile"})
_HT_PFL, _GREP_PFL = frozenset({"-n", "-c", "--lines", "--bytes"}), frozenset({"-e", "-A", "-B", "-C", "-m", "--regexp", "--max-count", "--context", "--before-context", "--after-context"})
_PIPE_FILTER_VFL: Dict[str, FrozenSet[str]] = {"head": _HT_PFL, "tail": _HT_PFL, "cut": frozenset({"-d", "-f", "-b", "-c", "--delimiter", "--fields", "--bytes", "--characters"}), "sort": frozenset({"-k", "-t", "--key", "--field-separator"}), "uniq": frozenset({"-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"}), "grep": _GREP_PFL, "rg": _GREP_PFL | frozenset({"-g", "-t", "-T", "-M", "--glob", "--iglob", "--type", "--type-not", "--max-depth", "--sort", "--max-columns"})}

def _nk(k: Any) -> str:
    return _CAMEL_RE.sub("_", str(k)).replace("-", "_").lower()
def _extract_role_str(raw: Any) -> str:
    return "" if (not isinstance(raw, str) or not (s := raw.strip())) else (normalize_role_id(m.group(1)) if (m := _ROLE_TOKEN_RE.search(s)) else ("" if any(ch.isspace() for ch in s) else normalize_role_id(s)))
def _dict_from_json(raw: Any) -> Optional[Dict[str, Any]]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            return p if isinstance((p := json.loads(raw)), dict) else None
        except (ValueError, json.JSONDecodeError):
            return None
    return None
def _pick_role(nmap: Dict[str, Any]) -> str:
    if r := next((x for rk in _TRUSTED_ENV_ROLE_KEYS if (x := _extract_role_str(nmap.get(rk)))), ""):
        return r
    for val in (nmap.get("agent"), nmap.get("subagent")):
        if isinstance(val, str) and (r := _extract_role_str(val)):
            return r
        if isinstance(val, dict) and (r := next((x for sk in ("name", "role", "role_id", "agent_name", "type") if (x := _extract_role_str({_nk(k): v for k, v in val.items()}.get(sk)))), "")):
            return r
    return ""
def extract_hook_envelope_meta(stdin_raw: Optional[str], *, env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    ev = _dict_from_json(stdin_raw) or {}
    conv_id, root_conv_id, is_subagent = extract_session_identity(env=env, payload=ev)
    nmap = {_nk(k): v for k, v in ev.items()}
    l1_role, env_tid, env_sid = _pick_role(nmap), (nmap["task_id"].strip() if isinstance(nmap.get("task_id"), str) else ""), (nmap["stage_id"].strip() if isinstance(nmap.get("stage_id"), str) else "")
    for mk in ("metadata", "source_metadata"):
        if md := _dict_from_json(nmap.get(mk)):
            mnm = {_nk(k): v for k, v in md.items()}
            l1_role = l1_role or _pick_role(mnm)
            env_tid, env_sid = (env_tid or (mnm["task_id"].strip() if isinstance(mnm.get("task_id"), str) else "")), (env_sid or (mnm["stage_id"].strip() if isinstance(mnm.get("stage_id"), str) else ""))
    return {"conv_id": conv_id, "root_conv_id": root_conv_id, "is_subagent": is_subagent, "l1_role": l1_role, "task_id": env_tid, "stage_id": env_sid}
def resolve_hook_session_role(*, explicit_role: str = "", env_meta: Optional[Mapping[str, Any]] = None, state_dir: Optional[Path] = None, interactive_owner: bool = False, env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    src, meta = (os.environ if env is None else env), (env_meta if isinstance(env_meta, Mapping) else {})
    e_cid, e_rid, e_sub = extract_session_identity(env=src)
    conv_id, root_conv_id = (str(meta.get("conv_id") or e_cid or "").strip() or None), (str(meta.get("root_conv_id") or e_rid or "").strip() or None)
    is_sub = bool(meta.get("is_subagent") or e_sub or (conv_id and root_conv_id and conv_id != root_conv_id))
    env_role, exp_role, meta_role, env_tid, env_sid = normalize_role_id(src.get("ONEGOV_ROLE")), normalize_role_id(explicit_role), normalize_role_id(str(meta.get("l1_role") or "")), str(meta.get("task_id") or "").strip(), str(meta.get("stage_id") or "").strip()
    sess_kind, sess_role, _ = classify_session(src, explicit_role=(exp_role or meta_role or None), is_subagent=is_sub)
    ok = lambda sk, rid, src_lbl, tid=env_tid, sid=env_sid: {"passed": True, "session_kind": sk, "role_id": rid, "is_subagent": is_sub, "conv_id": conv_id, "root_conv_id": root_conv_id, "task_id": tid, "stage_id": sid, "lease_source": src_lbl}
    if interactive_owner:
        return {"passed": False, "error": "INTERACTIVE_OWNER_SPOOF_FORBIDDEN: agent or subagent session cannot invoke --interactive-owner"} if (is_sub or detect_native_cli(src) is not None or sess_kind != SessionKind.HUMAN_OWNER or bool(meta_role)) else ok(SessionKind.HUMAN_OWNER, None, "human_owner")
    if is_sub:
        if bad := next((c for c in (env_role, exp_role, meta_role) if c in FORBIDDEN_SUBAGENT_ROLES), ""):
            return {"passed": False, "error": f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent cannot assume role '{bad}'"}
        l1_cand = env_role or exp_role or meta_role
        if state_dir is not None:
            lres = resolve_session_role_lease(state_dir, conv_id=conv_id, root_conv_id=root_conv_id, is_subagent=True, l1_role=(l1_cand or None))
            return {"passed": False, "error": lres.get("error") or "ROLE_LEASE_HMAC_INVALID"} if not lres["passed"] else ok((SessionKind.DELEGATED_ROLE if lres.get("leased") else SessionKind.EXPLICIT_UNLABELED_AGENT), lres["role_id"], str(lres.get("source") or ""), str(lres.get("task_id") or env_tid), str(lres.get("stage_id") or env_sid))
        return ok((SessionKind.DELEGATED_ROLE if l1_cand else SessionKind.EXPLICIT_UNLABELED_AGENT), l1_cand or "scout", "no_state")
    return ok(sess_kind, sess_role, "session")
def capture_delegation_role_lease(state_dir: Path, tool_name: str, raw_roots: Sequence[Any], *, parent_session_id: str = "", task_id: str = "", stage_id: str = "") -> Optional[Dict[str, Any]]:
    if (tool_name or "").strip().lower() not in DELEGATE_TOOLS_LOWER:
        return None
    if extract_native_delegate_target(raw_roots)[0] == "native":
        return None
    target_role, child_sid, d_tid, d_sid, prose = "", "", "", "", []
    for box in (b for b in raw_roots if isinstance(b, dict)):
        nm = {_nk(k): v for k, v in box.items()}
        child_sid = child_sid or next((nm[sk].strip() for sk in ("session_id", "conversation_id", "child_session_id") if isinstance(nm.get(sk), str) and nm[sk].strip()), "")
        d_tid, d_sid = (d_tid or (nm["task_id"].strip() if isinstance(nm.get("task_id"), str) else "")), (d_sid or (nm["stage_id"].strip() if isinstance(nm.get("stage_id"), str) else ""))
        target_role = target_role or next((r for rk in _DELEGATE_ROLE_KEYS if (r := _extract_role_str(nm.get(rk))) and (r in FORBIDDEN_SUBAGENT_ROLES or r in CORE_ROLE_IDS or rk != "name")), "")
        for pv in (nm.get(pk) for pk in ("prompt", "description", "instructions", "message") if isinstance(nm.get(pk), str)):
            prose.extend(pr for m in _ROLE_TOKEN_RE.finditer(pv) if (pr := normalize_role_id(m.group(1))) in CORE_ROLE_IDS and pr not in FORBIDDEN_SUBAGENT_ROLES and pr not in prose)
    target_role = target_role or (prose[0] if len(prose) == 1 else "")
    if not target_role or not (sd := Path(state_dir)).is_dir():
        return {"passed": False, "error": f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent lease cannot target role '{target_role}'"} if (target_role in FORBIDDEN_SUBAGENT_ROLES) else None
    if target_role in FORBIDDEN_SUBAGENT_ROLES:
        return {"passed": False, "error": f"FORBIDDEN_SUBAGENT_ORCHESTRATOR_LEASE: subagent lease cannot target role '{target_role}'"}
    eff_tid, eff_sid = (task_id or d_tid).strip(), (stage_id or d_sid).strip()
    return bind_session_role(sd, target_role, session_id=child_sid, parent_session_id=parent_session_id, task_id=eff_tid, stage_id=eff_sid, source="delegation_hook") if child_sid else record_pending_delegation(sd, target_role, parent_session_id=parent_session_id, task_id=eff_tid, stage_id=eff_sid)

def _is_canonical_abs_path(fp: str, is_uri: bool = False) -> Tuple[bool, str]:
    dec, err = decode_target_uri(fp, force_uri=is_uri)
    s = (dec or "").strip("\r\n")
    return (True, s) if (not err and s and "\x00" not in s and not s.lstrip().startswith("~") and Path(s).is_absolute() and ".." not in Path(s).parts) else (False, "")
def _is_safe_repo_rel(fp: str) -> bool:
    dec, err = decode_target_uri(fp, force_uri=False)
    s = (dec or "").strip("\r\n")
    return bool(not err and s and "\x00" not in s and not s.lstrip().startswith("~") and not Path(s).is_absolute() and ".." not in Path(s.replace("\\", "/")).parts)
def _abs_path_in_roots(dec: str, root_pairs: Sequence[Tuple[Path, Path]]) -> bool:
    check_s = dec
    if is_glob_pattern(dec):
        parts = [p for p in dec.replace("\\", "/").split("/") if p and p != "."]
        if ".." in parts:
            return False
        pref = "/".join(parts[: next((i for i, p in enumerate(parts) if is_glob_pattern(p)), len(parts))])
        check_s = (pref + "/" if (len(pref) == 2 and pref[1] == ":") else pref) if re.match(r"\A[A-Za-z]:(?:$|/)", pref) else ("/" + pref)
    lp, pp = Path(os.path.normpath(check_s)), Path(os.path.realpath(check_s))
    return any(path_is_within(pp, rr, strict_allow=True)[0] for _, rr in root_pairs) and any(path_is_within(lp, rr, strict_allow=True, follow_symlinks=False)[0] or path_is_within(lp, rw, strict_allow=True, follow_symlinks=False)[0] for rw, rr in root_pairs)
def _val_repo_or_extra_abs(raw_p: str, repo_real: Path, extra_roots: Sequence[Path]) -> Optional[Path]:
    ok, dec = _is_canonical_abs_path(raw_p, False)
    if not ok:
        return None
    p, cerr = validate_repo_cwd(dec, repo_real, require_exists=False)
    return p if (not cerr and p is not None) else (_validate_extra_cwd(dec, extra_roots) if extra_roots else None)
def _is_1gov_args_anchored(gargs: Sequence[str], repo_real: Path) -> bool:
    if is_pure_1gov_help_or_version(gargs) is not None:
        return True
    ok_rel, saw_repo, i, n = (lambda v: _is_canonical_abs_path(v, False)[0] or _is_safe_repo_rel(v)), False, 0, len(gargs)
    while i < n:
        a = gargs[i]
        flag, eq = (a.split("=", 1)[0], a.split("=", 1)[1]) if (a.startswith("--") and "=" in a) else (a, None)
        val = eq if eq is not None else (gargs[i + 1] if i + 1 < n else "")
        if flag == "--repo":
            if not val or _val_repo_or_extra_abs(val, repo_real, ()) is None:
                return False
            saw_repo, i = True, i + (1 if eq is not None else 2)
        elif flag == "--files":
            vals, nxt = ([eq], i + 1) if eq is not None else ([], i + 1)
            while eq is None and nxt < n and not gargs[nxt].startswith("-"):
                vals.append(gargs[nxt])
                nxt += 1
            if not vals or not all(p and ok_rel(p) for v in vals for p in v.split(",")):
                return False
            i = nxt
        elif flag in _ONEGOV_PATH_FLAGS:
            if not val or (val != "-" and not (ok_rel(val) if flag in _ONEGOV_REPO_REL_FLAGS else _is_canonical_abs_path(val, False)[0])):
                return False
            i += 1 if eq is not None else 2
        else:
            i += 1
    return saw_repo
def _is_git_c_anchored(toks: Sequence[str], repo_real: Path, extra_roots: Sequence[Path]) -> bool:
    if not toks or strip_exe_suffix(Path(toks[0]).name.lower()) != "git":
        return False
    saw_c, i, n = False, 1, len(toks)
    while i < n and toks[i].startswith("-"):
        a = toks[i]
        if (a == "-C" and i + 1 < n and _val_repo_or_extra_abs(toks[i + 1], repo_real, extra_roots) is not None) or (a.startswith("-C") and len(a) > 2 and _val_repo_or_extra_abs(a[2:], repo_real, extra_roots) is not None):
            saw_c, i = True, i + (2 if a == "-C" else 1)
        elif a.startswith("-C") or a in ("--git-dir", "--work-tree") or a.startswith(("--git-dir=", "--work-tree=")) or (a in _GIT_VAL_FLAGS and i + 1 >= n):
            return False
        else:
            i += 2 if a in _GIT_VAL_FLAGS else 1
    return saw_c
def _cd_seg_target(seg: ParsedSegment) -> Optional[str]:
    if not seg.words or seg.words[0].text != "cd" or seg.piped_in or seg.redirs or seg.has_in_redir or any(w.raw_assign_key is not None or w.has_exp or w.has_brace or w.has_glob for w in seg.words):
        return None
    i, toks = 1, [w.text for w in seg.words]
    while i < len(toks) and toks[i] in ("-L", "-P"):
        i += 1
    i += 1 if (i < len(toks) and toks[i] == "--") else 0
    return toks[i] if (len(toks) - i == 1 and toks[i] and toks[i] != "-") else None
def _is_safe_piped_filter(toks: Sequence[str], rpairs: Sequence[Tuple[Path, Path]]) -> bool:
    exe = strip_exe_suffix(Path(toks[0]).name.lower()) if toks else ""
    if _PY_EXE_RE.match(exe):
        m_i = next((k for k in range(1, len(toks)) if toks[k].startswith("-") and not toks[k].startswith("--") and "m" in toks[k][1:]), len(toks))
        jpos = None if "-" in toks[1:m_i] else extract_python_json_tool_args(toks)
        return jpos is not None and len(jpos) <= 1 and all((c := _is_canonical_abs_path(p, False))[0] and _abs_path_in_roots(c[1], rpairs) for p in jpos)
    if not exe or "/" in toks[0] or "\\" in toks[0] or toks[0].startswith("~") or exe not in _ANCHOR_PIPE_FILTERS:
        return False
    if exe == "tr":
        return True
    vfl, pos, has_e, i, n = _PIPE_FILTER_VFL.get(exe, frozenset()), [], False, 1, len(toks)
    while i < n:
        a = toks[i]
        if a == "--":
            pos.extend(toks[i + 1 :])
            break
        if a.startswith("--"):
            fl = a.split("=", 1)[0]
            if fl in _PIPE_PATH_FLAGS or (exe == "rg" and fl == "--files"):
                return False
            has_e |= exe in ("grep", "rg") and fl == "--regexp"
            i += 3 if (exe == "jq" and "=" not in a and fl in ("--arg", "--argjson")) else (2 if ("=" not in a and fl in vfl) else 1)
        elif a.startswith("-") and len(a) > 1:
            if (exe == "sort" and "o" in a[1:]) or (exe in ("grep", "rg", "jq") and "f" in a[1:]) or (exe == "grep" and "X" in a[1:]):
                return False
            has_e |= exe in ("grep", "rg") and "e" in a[1:]
            i += 2 if (a in vfl or (len(a) > 2 and f"-{a[-1]}" in vfl and not any(f"-{c}" in vfl for c in a[1:-1]))) else 1
        else:
            pos.append(a)
            i += 1
    return all(p == "-" or ((c := _is_canonical_abs_path(p, False))[0] and _abs_path_in_roots(c[1], rpairs)) for p in (pos[1:] if (exe in ("grep", "rg", "jq") and not has_e) else pos))
def _is_shell_cmd_explicitly_anchored(cmd: str, repo_real: Path, extra_roots: Sequence[Path]) -> Tuple[bool, Optional[str]]:
    if not (text := (cmd or "").strip(" \t")):
        return False, None
    viols: List[str] = []
    segs = lex_and_split_segments(text, ro_mode=False, violations=viols)
    if viols or not segs or any(s.op_after == ";" for s in segs):
        return False, (viols[0] if (viols and "SHELL_PARSE_ERROR_FAIL_CLOSED" in viols[0]) else None)
    s0 = segs[0]
    if (cd0 := _cd_seg_target(s0)) is not None and s0.op_after in ("&&", "") and not any(s.op_after == "||" for s in segs):
        if (cur_d := _val_repo_or_extra_abs(cd0, repo_real, extra_roots)) is None:
            return False, None
        for seg in (x for x in segs[1:] if x.words and Path(x.words[0].text).name.lower() == "cd"):
            if (nxt := _cd_seg_target(seg)) is None or nxt.lstrip().startswith("~"):
                return False, None
            cand = nxt if Path(nxt).is_absolute() else str(cur_d / nxt)
            p, cerr = validate_repo_cwd(cand, repo_real, require_exists=False)
            if (cur_d := (_validate_extra_cwd(cand, extra_roots) if ((cerr or p is None) and extra_roots) else p)) is None:
                return False, None
        return True, None
    if len(segs) == 2 and _is_safe_gov_cli_stdin_pipe(segs, [repo_real], repo_real):
        is_auth, gargs, aerr = is_authentic_1gov_invocation([w.text for w in segs[1].words], [repo_real], repo_real)
        return (bool(is_auth and not aerr and gargs is not None and _is_1gov_args_anchored(gargs, repo_real)), None)
    rpairs = [(repo_real, repo_real), *((er, Path(os.path.realpath(str(er)))) for er in extra_roots)]
    for seg in segs:
        idx = next((k for k, w in enumerate(seg.words) if w.raw_assign_key is None), len(seg.words))
        cwords = seg.words[idx:]
        if any(w.raw_assign_key not in _SAFE_INLINE_ENV_VARS or w.raw_assign_val_unsafe or w.has_exp or w.has_brace or w.has_glob or any(ch in w.text for ch in ("/", "\\")) or ".." in w.text for w in seg.words[:idx]) or not cwords or any(w.has_exp or w.has_brace for w in cwords) or not all((not rw.has_exp and not rw.has_brace and not rw.has_glob and (rw.text == "/dev/null" or ((c := _is_canonical_abs_path(rw.text, False))[0] and _abs_path_in_roots(c[1], rpairs)))) for rw in (*seg.redirs, *seg.in_redirs)):
            return False, None
        toks = [w.text for w in cwords]
        if _is_git_c_anchored(toks, repo_real, extra_roots) or (seg.piped_in and _is_safe_piped_filter(toks, rpairs)):
            continue
        is_auth, gargs, aerr = is_authentic_1gov_invocation(toks, [repo_real], repo_real)
        if not (is_auth and not aerr and gargs is not None and _is_1gov_args_anchored(gargs, repo_real)):
            return False, None
    return True, None

def resolve_ancestor_cwd_anchor(raw_c: str, repo: Path, *, extra_roots: Sequence[Path] = (), state_dir: Optional[Path] = None, file_paths: Sequence[Tuple[str, bool]] = (), cmds: Sequence[str] = (), tool_name: str = "", is_mcp: bool = False) -> Tuple[Optional[Path], Optional[str]]:
    s, repo_real, tlow = (raw_c or "").strip("\r\n"), Path(os.path.realpath(str(repo))), (tool_name or "").strip().lower()
    if not s or "\x00" in s or s.lstrip().startswith("~") or any(c in s for c in ("$", "`", "*", "?", "[", "{", "}")) or not Path(s).is_absolute() or ".." in Path(s).parts or Path(os.path.realpath(s)) not in repo_real.parents:
        return None, f"OUT_OF_REPO_CWD_FORBIDDEN: cwd '{raw_c}' escapes repo root"
    if not cmds and file_paths and not is_mcp:
        roots = [(Path(repo), repo_real), *((Path(er), Path(os.path.realpath(str(er)))) for er in extra_roots), *([(Path(state_dir), Path(os.path.realpath(str(state_dir))))] if state_dir is not None else [])]
        bad = next((fp for fp, u in file_paths if not (_is_canonical_abs_path(fp, u)[0] if tlow in READ_ONLY_SAFE_TOOLS else ((c := _is_canonical_abs_path(fp, u))[0] and _abs_path_in_roots(c[1], roots)))), None)
        return (None, f"OUT_OF_REPO_CWD_FORBIDDEN: target '{bad}' under ancestor cwd '{raw_c}' blocked") if bad is not None else (repo_real, None)
    if cmds and not file_paths and not is_mcp:
        bad_c = next((perr or f"OUT_OF_REPO_CWD_FORBIDDEN: unanchored shell command under ancestor cwd '{raw_c}'" for c_txt in cmds for ok, perr in (_is_shell_cmd_explicitly_anchored(c_txt, repo_real, extra_roots),) if not ok), None)
        return (None, bad_c) if bad_c is not None else (repo_real, None)
    if not cmds and not file_paths and tlow in (DELEGATE_TOOLS_LOWER | COORD_TOOLS_LOWER | PATHLESS_WEB_TOOLS):
        return repo_real, None
    if not cmds and is_mcp:
        return (repo_real, None) if all(_is_canonical_abs_path(fp, u)[0] for fp, u in file_paths) else (None, f"OUT_OF_REPO_CWD_FORBIDDEN: MCP relative path under ancestor cwd '{raw_c}' blocked")
    return None, f"OUT_OF_REPO_CWD_FORBIDDEN: cwd '{raw_c}' escapes repo root"
def resolve_hook_cwds_safe(top_cwds: Sequence[str], nested_cwds: Sequence[str], repo: Path, *, extra_roots: Sequence[Path] = (), state_dir: Optional[Path] = None, file_paths: Sequence[Tuple[str, bool]] = (), cmds: Sequence[str] = (), tool_name: str = "", is_mcp: bool = False) -> Tuple[List[Path], Optional[str]]:
    def _val(raw_c: str) -> Tuple[Optional[Path], Optional[str]]:
        p, cerr = validate_repo_cwd(raw_c, repo, require_exists=False)
        return (ep, None) if ((cerr or p is None) and extra_roots and (ep := _validate_extra_cwd(raw_c, extra_roots)) is not None) else (p, cerr)
    if len(top_cwds) > 1 and len({os.path.realpath(c) for c in top_cwds if c.strip()}) > 1:
        return [], "CONFLICTING_HOOK_CWDS_FAIL_CLOSED: multiple distinct top-level cwd values"
    top_reals, nest_reals, per_raw = [], [], []
    for raw_c in top_cwds:
        p, cerr = _val(raw_c)
        if (cerr or p is None) and not nested_cwds:
            p, cerr = resolve_ancestor_cwd_anchor(raw_c, repo, extra_roots=extra_roots, state_dir=state_dir, file_paths=file_paths, cmds=cmds, tool_name=tool_name, is_mcp=is_mcp)
        if cerr or p is None:
            return [], cerr or f"OUT_OF_REPO_CWD_FORBIDDEN: '{raw_c}'"
        top_reals.append(p) if p not in top_reals else None
    for raw_c in nested_cwds:
        res_c: List[Path] = []
        for cs in ([raw_c] if (raw_c.lstrip().startswith("~") or Path(raw_c).is_absolute()) else [str(b / raw_c) for b in dict.fromkeys([*top_reals, repo])]):
            p, cerr = _val(cs)
            if cerr or p is None:
                return [], cerr or f"OUT_OF_REPO_CWD_FORBIDDEN: '{raw_c}'"
            res_c.append(p) if p not in res_c else None
            nest_reals.append(p) if p not in nest_reals else None
        per_raw.append(res_c)
    return ([], "CONFLICTING_HOOK_CWDS_FAIL_CLOSED: multiple distinct nested cwd values") if (len(per_raw) > 1 and len({tuple(r) for r in per_raw}) > 1) else (list(dict.fromkeys([*top_reals, *nest_reals])), None)

def check_manage_task_guard(raw_roots: Sequence[Any], cap: RoleCapability, *, repo: Path, state_dir: Path, policy: Dict[str, Any], eff_cwds: Sequence[Optional[Path]], task_scope: List[str], task_forbidden: Sequence[str] = (), spike_work_dirs: Sequence[Path] = (), stage_id: str = "", pre_seal: bool = False, top_level: bool = False, git_bypass_fn: Optional[Callable[[str], Optional[str]]] = None) -> Optional[str]:
    actions, inputs = [], []
    for box in (b for b in raw_roots if isinstance(b, dict)):
        for k, v in box.items():
            kl = _nk(k)
            if kl == "action":
                if not isinstance(v, str) or not v.strip():
                    return "FORBIDDEN_MANAGE_TASK_SEND_INPUT: invalid non-string or empty manage_task Action"
                actions.append(v.strip().lower())
            elif kl == "input":
                if v is not None and not isinstance(v, str):
                    return "FORBIDDEN_MANAGE_TASK_SEND_INPUT: invalid non-string manage_task Input"
                inputs.append(v.strip()) if (isinstance(v, str) and v.strip()) else None
    uniq_a = list(dict.fromkeys(actions))
    act = uniq_a[0] if len(uniq_a) == 1 else ("__conflict__" if len(uniq_a) > 1 else "")
    if act in ("list", "status"):
        return "FORBIDDEN_MANAGE_TASK_SEND_INPUT: read-only manage_task forbids Input payload" if inputs else None
    if act == "kill":
        return f"FORBIDDEN_SHELL_POLICY_NONE: role '{cap.role_id}' cannot run manage_task(Action='kill') (LAW-02.4)" if (not top_level and cap.shell_policy == "none") else None
    if not top_level and cap.shell_policy != "workspace_exec":
        return f"FORBIDDEN_MANAGE_TASK_SEND_INPUT: role '{cap.role_id}' with shell_policy='{cap.shell_policy}' cannot run manage_task(Action='{act or '<missing>'}') (LAW-02.4)"
    if act != "send_input" or not inputs:
        return f"FORBIDDEN_MANAGE_TASK_SEND_INPUT: invalid manage_task Action '{act}' or missing Input"
    for inp in inputs:
        if rerr := ((check_interactive_redline_cmd(inp) if top_level else None) or (git_bypass_fn(inp) if git_bypass_fn is not None else None)):
            return rerr
        for bcwd in (eff_cwds or [None]):
            cres = check_destructive_command(inp, repo, state_dir, role=("orchestrator" if top_level else cap.role_id), task_scope=(["**"] if top_level else (task_scope or None)), task_forbidden=([] if top_level else (list(task_forbidden) or None)), init_cwd=bcwd, cap_override=cap, policy=policy, stage_id=stage_id, pre_seal_active=pre_seal, spike_work_dirs=spike_work_dirs, top_level_native=top_level)
            if not cres["passed"]:
                return "; ".join(cres["violations"])
    return None
check_manage_task_policy = check_manage_task_guard
def _has_blind_mcp_contamination(raw_roots: Sequence[Any], file_paths: Sequence[Tuple[str, bool]]) -> bool:
    hit = lambda s: any(mk in (sl := s.lower()) for mk in _BLIND_MCP_MARKERS) or bool(_BLIND_LOG_RE.search(sl))
    _walk = lambda obj, d=0: True if d > 6 else (hit(obj) if isinstance(obj, str) else (any(_walk(v, d + 1) for v in obj.values()) if isinstance(obj, dict) else (isinstance(obj, list) and any(_walk(x, d + 1) for x in obj))))
    return any(hit(fp) for fp, _ in file_paths) or any(_walk(r) for r in raw_roots)
def _eval_explicit_slot(slot_path: Path, is_mcp: bool, tool_name: str, tlow: str, eff_role: str, cap: RoleCapability, repo: Path, state_dir: Path, policy: Dict[str, Any], pre_seal: bool, raw_roots: Sequence[Any], file_paths: Sequence[Tuple[str, bool]], cmds: Sequence[str], task_scope: List[str], task_forbidden: Sequence[str], ev_cwds: Sequence[Optional[Path]], spike_work_dirs: Sequence[Path], top_level: bool) -> Optional[Tuple[int, Dict[str, Any]]]:
    extra, slots_root = ({"mode": "native_cli_top_level_agent"} if top_level else {}), (repo / ".1gov" / "slots")
    fail = lambda msg: (1, {"command": "guard-tool", "passed": False, "role": eff_role, **extra, "error": msg})
    if slot_path.is_symlink() or not slot_path.is_file():
        return fail(f"INVALID_SLOT_DESCRIPTOR: slot '{slot_path}' missing or symlink")
    if (path_is_within(slot_path, slots_root)[0] or path_is_within(slot_path, slots_root, follow_symlinks=False)[0]) and not (tr := is_project_slot_trusted(repo, state_dir, slot_path))[0]:
        return fail(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: untrusted MCP slot '{tool_name}'" if top_level else (tr[1] or "UNTRUSTED_PROJECT_SLOT"))
    try:
        slot = json.loads(slot_path.read_text(encoding="utf-8")) if slot_path.suffix.lower() == ".json" else load_yaml_file(slot_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return fail(f"INVALID_SLOT_DESCRIPTOR: unreadable slot '{slot_path.name}' ({exc})")
    sid, inv_t = (str(slot.get("slot_id") or "").strip().lower() if isinstance(slot, dict) else ""), (str((slot.get("invocation") or {}).get("target") or "").strip().lower() if isinstance(slot, dict) else "")
    if is_mcp and (not isinstance(slot, dict) or (sid != tlow and inv_t != tlow)):
        return fail(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: mismatched MCP tool '{tool_name}'" if top_level else f"MCP_SLOT_IDENTITY_MISMATCH: slot does not match '{tool_name}'")
    slot_cls = str(slot.get("side_effect_class") or "read_only") if isinstance(slot, dict) else "read_only"
    if top_level and slot_cls != "read_only":
        return fail(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: non-read-only MCP tool '{tool_name}'")
    blind = (not top_level) and (cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal))
    perm, errs = check_slot_permission(slot, ("read_only" if top_level else cap.side_effect_class), policy, role_id=eff_role, base_role_id=cap.base_role_id, blind_active=blind), list(dict.fromkeys(validate_slot_descriptor(slot) + validate_against_schema(slot, "ecosystem-slot.schema.json")))
    if not perm["allowed"] or errs:
        return fail(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: MCP slot '{tool_name}' denied by policy") if top_level else (1, {"command": "guard-tool", "passed": False, "validation_errors": errs, "permission": perm})
    repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
    if slot_cls == "read_only":
        if blind and _has_blind_mcp_contamination(raw_roots, file_paths):
            return fail(f"FORBIDDEN_BLIND_MCP_CONTAMINATION: blind role '{eff_role}' blocked from contaminated MCP arguments on '{tool_name}' (LAW-14.1/14.2)")
        return next((fail(rerr) for bcwd in (ev_cwds or [repo_real]) for fp, f_uri in file_paths if (rerr := check_read_target_policy(fp, bcwd or repo_real, repo_real, state_real, cap, policy, pre_seal, force_uri=f_uri))), None)
    if (slot_cls == "workspace_write" and not file_paths and not cmds) or (slot_cls != "workspace_write" and cap.read_only and (file_paths or cmds)):
        return fail(f"MISSING_WRITE_TARGET_FAIL_CLOSED: mutating MCP tool '{tool_name}' requires validated path or command" if slot_cls == "workspace_write" else f"READ_ONLY_ROLE_FORBIDDEN: read-only role '{eff_role}' cannot mutate repo files via external slot '{tool_name}'")
    return next(((1, {"command": "guard-tool", "passed": False, "role": eff_role, **wres}) for bcwd in (ev_cwds or [None]) for fp, f_uri in file_paths if not (wres := check_write_target_path(fp, eff_role, repo, state_dir, task_scope, task_forbidden=task_forbidden, base_cwd=bcwd, force_uri=f_uri, cap_override=cap, policy=policy, spike_work_dirs=spike_work_dirs))["passed"]), None)
def resolve_mcp_tool_policy(*, repo: Path, state_dir: Path, policy: Dict[str, Any], tool_name: str, is_mcp: bool, slot_ref: str, eff_role: str, cap: RoleCapability, pre_seal: bool, raw_roots: Sequence[Any], file_paths: Sequence[Tuple[str, bool]], cmds: Sequence[str], task_scope: List[str], task_forbidden: Sequence[str] = (), ev_cwds: Sequence[Optional[Path]] = (), spike_work_dirs: Sequence[Path] = (), top_level: bool = False) -> Optional[Tuple[int, Dict[str, Any]]]:
    extra, tlow = ({"mode": "native_cli_top_level_agent"} if top_level else {}), (tool_name or "").strip().lower()
    fail = lambda msg: (1, {"command": "guard-tool", "passed": False, "role": eff_role, **extra, "error": msg})
    if is_mcp and any(c in tool_name for c in ("/", "\\", "..")):
        return fail(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: invalid MCP tool '{tool_name}' (INVALID_MCP_TOOL_NAME)" if top_level else f"INVALID_MCP_TOOL_NAME: {tool_name}")
    sdir = (repo / ".1gov" / "slots").resolve()
    slot_path = next((c for nm in (tool_name, tlow) for ext in (".yaml", ".yml", ".json") if sdir.is_dir() and not sdir.is_symlink() and ((c := sdir / f"{nm}{ext}").is_symlink() or (c.is_file() and sdir in c.resolve().parents))), None) if is_mcp else (Path(slot_ref) if slot_ref else None)
    if slot_path is not None:
        return _eval_explicit_slot(slot_path, is_mcp, tool_name, tlow, eff_role, cap, repo, state_dir, policy, pre_seal, raw_roots, file_paths, cmds, task_scope, task_forbidden, ev_cwds, spike_work_dirs, top_level)
    if not is_mcp:
        return None
    blind = (not top_level) and (cap.base_role_id in ("reviewer", "arbitrator") or (cap.base_role_id == "verifier" and pre_seal))
    ok_ro, reason = classify_auto_discovered_mcp_tool(tool_name, policy, role_id=eff_role, base_role_id=cap.base_role_id, blind_active=blind)
    if not ok_ro:
        return fail(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: unmapped MCP tool '{tool_name}' denied fail-closed ({reason}) (LAW-02.4)" if (top_level and reason == "UNMAPPED_EXTERNAL_MCP_TOOL") else f"{reason}: external MCP tool '{tool_name}' denied fail-closed (LAW-17.2)")
    if cmds or (blind and _has_blind_mcp_contamination(raw_roots, file_paths)):
        return fail(f"MCP_AUTO_DISCOVERED_CMD_ARG_FORBIDDEN: read-only MCP tool '{tool_name}' forbids command arguments (LAW-17.2)" if cmds else f"FORBIDDEN_BLIND_MCP_CONTAMINATION: blind role '{eff_role}' blocked from contaminated MCP arguments on '{tool_name}' (LAW-14.1/14.2)")
    repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
    return next((fail(f"FORBIDDEN_BLIND_MCP_CONTAMINATION: {rerr}" if (blind and any(k in rerr for k in ("FORBIDDEN_REVIEWER_NARRATIVE_READ", "FORBIDDEN_VERIFIER_PRE_SEAL_READ"))) else rerr) for bcwd in (ev_cwds or [repo_real]) for fp, f_uri in file_paths if (rerr := check_read_target_policy(fp, bcwd or repo_real, repo_real, state_real, cap, policy, pre_seal, force_uri=f_uri))), None)
__all__ = ["COORD_TOOLS_LOWER", "DELEGATE_TOOLS_LOWER", "GLOB_SEARCH_TOOLS", "PATHLESS_WEB_TOOLS", "READ_ONLY_SAFE_TOOLS", "SHELL_TOOLS_LOWER", "WRITE_TOOLS_LOWER", "capture_delegation_role_lease", "check_manage_task_guard", "check_manage_task_policy", "extract_hook_envelope_meta", "resolve_active_spike_workdirs", "resolve_ancestor_cwd_anchor", "resolve_hook_cwds_safe", "resolve_hook_session_role", "resolve_mcp_tool_policy"]
