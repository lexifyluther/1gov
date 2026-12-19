from __future__ import annotations

import itertools, json, os, re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.common import norm_rel, read_text_with_bom
from onegov.guard_cli_native import WEB_TOOLS_ALL, check_native_subagent_call, check_web_tool_guard
from onegov.guard_cmd import check_destructive_command, check_read_target_policy
from onegov.guard_role import check_write_target_path
from onegov.guard_tool_policy import (
    COORD_TOOLS_LOWER, DELEGATE_TOOLS_LOWER, READ_ONLY_SAFE_TOOLS, SHELL_TOOLS_LOWER, WRITE_TOOLS_LOWER,
    capture_delegation_role_lease, check_manage_task_guard, resolve_mcp_tool_policy,
)
from onegov.integrity import verify_runtime_integrity
from onegov.integrity_rules import check_interactive_redline_cmd
from onegov.interactive_guard import check_interactive_git_bypass
from onegov.lint_rules import compute_changed_lines, lint_file_content
from onegov.patch_reconstruct import _extract_patch_files, _parse_patch_sections, check_patch_grammar, select_patch_buffers
from onegov.roles_data import RoleCapability, load_role_capability
from onegov.shared_consts import HOOK_CONTENT_KEY_EXEMPT, is_hook_path_key
from onegov.targets import path_is_within, resolve_canonical_target

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_FULL_CONTENT_KEYS = ("content", "contents", "code_content", "new_source", "code", "text", "file_text", "body")
_OLD_KEYS = ("old_string", "old_str", "old_text", "oldtext", "target_content", "old_content", "search", "target")
_NEW_KEYS = ("new_string", "new_str", "new_text", "newtext", "replacement_content", "replacement", "new_content")
_MULTI_LIST_KEYS = ("edits", "replacement_chunks", "chunks", "replacements")
_PATCH_KEYS = ("patch", "diff", "input", "patchtext", "patch_text", "unified_diff")
_CWD_KEYS = ("cwd", "workdir", "working_dir", "working_directory", "workingdir", "work_dir")
_CANON_RA_KEYS: Dict[str, Tuple[str, ...]] = {"edit": ("replace_all",), "multiedit": ("replace_all",), "replace_file_content": ("AllowMultiple",), "multi_replace_file_content": ("AllowMultiple",)}
_CANON_RANGE_TOOLS = frozenset({"replace_file_content", "multi_replace_file_content"})

def _nk(k: Any) -> str:
    return _CAMEL_RE.sub("_", str(k)).replace("-", "_").lower()

def _collect_write_boxes(obj: Any, out: List[Dict[str, Any]], depth: int = 0) -> bool:
    if depth > 6:
        return True
    if isinstance(obj, dict):
        out.append(obj)
        return any(_collect_write_boxes(v, out, depth + 1) for k, v in obj.items() if _nk(k) not in _MULTI_LIST_KEYS and isinstance(v, (dict, list)))
    return isinstance(obj, list) and any(_collect_write_boxes(x, out, depth + 1) for x in obj if isinstance(x, (dict, list)))

def _norm_multi(obj: Any) -> Dict[str, List[Any]]:
    out: Dict[str, List[Any]] = {}
    boxes: List[Dict[str, Any]] = []
    _collect_write_boxes(obj, boxes)
    for box in boxes:
        for k, v in box.items():
            out.setdefault(_nk(k), []).append(v)
    return out

def _strs(nm: Dict[str, List[Any]], keys: Sequence[str]) -> List[str]:
    return [v for k in keys for v in nm.get(k, ()) if isinstance(v, str)]

def _pos_int(v: Any) -> Optional[int]:
    return v if (isinstance(v, int) and not isinstance(v, bool) and v >= 1) else None

def _edit_counts(raw_obj: Any, tlow: str) -> Tuple[int, ...]:
    if not isinstance(raw_obj, dict):
        return (1,)
    ra_items = [(k, v) for k, v in raw_obj.items() if _nk(k) in ("replace_all", "allow_multiple")]
    er_items = [(k, v) for k, v in raw_obj.items() if _nk(k) == "expected_replacements"]
    canon_ra = _CANON_RA_KEYS.get(tlow, ())
    if tlow == "replace" and not ra_items and len(er_items) == 1 and er_items[0][0] == "expected_replacements":
        if (n := _pos_int(er_items[0][1])) is not None and n >= 2:
            return (n,)
    if not er_items and any(k in canon_ra and v is True for k, v in ra_items) and all(v is True for _, v in ra_items):
        return (0,)
    counts: List[int] = [1]
    if any(v is True for _, v in ra_items):
        counts.append(0)
    for _, v in er_items:
        if (n := _pos_int(v)) is not None and n >= 2:
            counts.append(n)
    return tuple(dict.fromkeys(counts))

def _line_ranges(raw_obj: Any, tlow: str) -> List[Optional[Tuple[Optional[int], Optional[int]]]]:
    if not isinstance(raw_obj, dict):
        return [None]
    sl_items = [(k, v) for k, v in raw_obj.items() if _nk(k) == "start_line"]
    el_items = [(k, v) for k, v in raw_obj.items() if _nk(k) == "end_line"]
    all_sls = [n for _, v in sl_items if (n := _pos_int(v)) is not None]
    all_els = [n for _, v in el_items if (n := _pos_int(v)) is not None]
    if not all_sls and not all_els:
        return [None]
    canon_sl = [n for k, v in sl_items if k == "StartLine" and (n := _pos_int(v)) is not None]
    canon_el = [n for k, v in el_items if k == "EndLine" and (n := _pos_int(v)) is not None]
    if tlow in _CANON_RANGE_TOOLS and len(sl_items) == len(canon_sl) <= 1 and len(el_items) == len(canon_el) <= 1:
        return [(canon_sl[0] if canon_sl else None, canon_el[0] if canon_el else None)]
    ranges: List[Optional[Tuple[Optional[int], Optional[int]]]] = [None]
    for sl, el in itertools.product(all_sls or [None], all_els or [None]):
        if sl is not None or el is not None:
            ranges.append((sl, el))
    return list(dict.fromkeys(ranges))

def _apply_scoped_edit(base: str, old_s: Optional[str], new_s: str, count: int, line_range: Optional[Tuple[Optional[int], Optional[int]]]) -> Optional[str]:
    if line_range is not None:
        sl, el = line_range
        lines = base.splitlines(keepends=True)
        lo = max(0, (sl - 1) if sl is not None else 0)
        hi = min(len(lines), el if el is not None else len(lines))
        prefix, win, suffix = "".join(lines[:lo]), "".join(lines[lo:hi]), "".join(lines[hi:])
        if old_s:
            if old_s not in win:
                return None
            new_win = win.replace(old_s, new_s) if count == 0 else win.replace(old_s, new_s, count)
        else:
            new_win = win + ("\n" if win and not win.endswith("\n") else "") + new_s
        return prefix + new_win + suffix
    if old_s:
        if old_s not in base:
            return None
        return base.replace(old_s, new_s) if count == 0 else base.replace(old_s, new_s, count)
    return base + ("\n" if base and not base.endswith("\n") else "") + new_s

def _apply_single_edit(base: Optional[str], old_s: Optional[str], new_s: str, count: int = 1, line_range: Optional[Tuple[Optional[int], Optional[int]]] = None) -> str:
    if base is None:
        return new_s
    res = _apply_scoped_edit(base, old_s, new_s, count, line_range)
    return new_s if res is None else res

def _same_target_key(pk: str, rel_path: str, repo_real: Path, s_real: Path, base_cwd: Optional[Path], *, is_uri: bool = False) -> bool:
    pk_rel, pk_phys = _resolve_target_for_lint(pk, is_uri, repo_real, s_real, base_cwd)
    if pk_rel == rel_path:
        return True
    rel_phys = repo_real / rel_path
    try:
        return pk_phys is not None and pk_phys.exists() and rel_phys.exists() and os.path.samefile(pk_phys, rel_phys)
    except OSError:
        return False

def _collect_explicit_paths(obj: Any, tlow: str, depth: int = 0) -> List[str]:
    if depth > 8 or not isinstance(obj, (dict, list)):
        return []
    if isinstance(obj, list):
        return list(dict.fromkeys(p for x in obj if isinstance(x, (dict, list)) for p in _collect_explicit_paths(x, tlow, depth + 1)))
    out: List[str] = []
    for k, v in obj.items():
        kl = _nk(k)
        if kl in _PATCH_KEYS or kl in _CWD_KEYS:
            if isinstance(v, (dict, list)):
                out.extend(_collect_explicit_paths(v, tlow, depth + 1))
        elif is_hook_path_key(kl, tlow):
            if isinstance(v, str) and v.strip():
                out.append(v.strip("\r\n"))
            elif isinstance(v, list):
                for x in v:
                    out.append(x.strip("\r\n")) if (isinstance(x, str) and x.strip()) else out.extend(_collect_explicit_paths(x, tlow, depth + 1))
            elif isinstance(v, dict):
                out.extend(_collect_explicit_paths(v, tlow, depth + 1))
        elif isinstance(v, (dict, list)):
            out.extend(_collect_explicit_paths(v, tlow, depth + 1))
        elif isinstance(v, str) and kl not in HOOK_CONTENT_KEY_EXEMPT and v.strip().startswith(("{", "[")):
            try:
                out.extend(_collect_explicit_paths(json.loads(v), tlow, depth + 1))
            except (ValueError, json.JSONDecodeError):
                continue
    return list(dict.fromkeys(out))

def _is_explicit_single_patch_target(tlow: str, raw_obj: Any, rel_path: Optional[str], raw_path: Optional[str], repo_root: Optional[Path], state_dir: Optional[Path], base_cwd: Optional[Path], explicit_paths: Optional[Sequence[str]] = None) -> bool:
    exp = list(explicit_paths) if explicit_paths is not None else _collect_explicit_paths(raw_obj, tlow)
    if not exp or (rel_path is None and raw_path is None):
        return bool(exp)
    direct = {norm_rel(p) for p in (rel_path, raw_path) if p}
    repo_real = Path(os.path.realpath(str(repo_root))) if repo_root is not None else None
    s_real = (Path(os.path.realpath(str(state_dir))) if state_dir is not None else (repo_real.parent / ".1gov-state-none")) if repo_real is not None else None
    return any(norm_rel(ep) in direct or (raw_path and ep == raw_path) or (repo_real is not None and s_real is not None and rel_path and (_same_target_key(ep, rel_path, repo_real, s_real, base_cwd) or ("%" in ep and _same_target_key(ep, rel_path, repo_real, s_real, base_cwd, is_uri=True)))) for ep in exp)

def _strat_count(e: Dict[str, Any], strat: Tuple[str, Optional[str]]) -> int:
    kind, key = strat
    if kind == "ra" and key is not None:
        return 0 if e.get(key) is True else 1
    if kind == "er" and key is not None:
        return n if ((n := _pos_int(e.get(key))) is not None and n >= 2) else 1
    return 1

def _entry_lr(e: Dict[str, Any], sk: Optional[str], ek: Optional[str]) -> Optional[Tuple[Optional[int], Optional[int]]]:
    sl = _pos_int(e.get(sk)) if sk is not None else None
    el = _pos_int(e.get(ek)) if ek is not None else None
    return (sl, el) if (sl is not None or el is not None) else None

def _chunk_orders(matched: Sequence[Dict[str, Any]], tlow: str, sk: Optional[str], ek: Optional[str]) -> List[List[Tuple[Dict[str, Any], Optional[Tuple[Optional[int], Optional[int]]]]]]:
    pairs = [(e, _entry_lr(e, sk, ek)) for e in matched]
    if tlow == "multi_replace_file_content" and sk is not None and sum(1 for _, lr in pairs if lr is not None and lr[0] is not None) > 1:
        desc = sorted(pairs, key=lambda p: -(p[1][0] if (p[1] is not None and p[1][0] is not None) else 0))
        if len(pairs) > 1 and sk == "StartLine" and ek == "EndLine" and all(lr is not None and lr[0] is not None and lr[1] is not None and lr[0] <= lr[1] for _, lr in pairs):
            asc = sorted((lr[0], lr[1]) for _, lr in pairs if lr is not None and lr[0] is not None and lr[1] is not None)
            if all(asc[i][1] < asc[i + 1][0] for i in range(len(asc) - 1)):
                return [desc]
        return [pairs, desc] if [id(e) for e, _ in desc] != [id(e) for e, _ in pairs] else [pairs]
    return [pairs]

def _sim_multi_edits(raw_list: Sequence[Any], existing: Optional[str], tlow: str) -> List[str]:
    ents = [e for e in raw_list if isinstance(e, dict)]
    raw_nks = list(dict.fromkeys(k for e in ents for k, v in e.items() if isinstance(v, str) and _nk(k) in _NEW_KEYS))
    if not raw_nks:
        return []
    raw_oks: List[Optional[str]] = list(dict.fromkeys(k for e in ents for k, v in e.items() if isinstance(v, str) and _nk(k) in _OLD_KEYS)) or [None]
    res: List[str] = []
    for rnk, rok in itertools.product(raw_nks, raw_oks):
        matched = [e for e in ents if isinstance(e.get(rnk), str)]
        raw_rks = list(dict.fromkeys(k for e in matched for k in e if _nk(k) in ("replace_all", "allow_multiple")))
        raw_eks = list(dict.fromkeys(k for e in matched for k in e if _nk(k) == "expected_replacements"))
        strats: List[Tuple[str, Optional[str]]] = [("ra", k) for k in raw_rks] + [("er", k) for k in raw_eks]
        if not strats or any(len(_edit_counts(e, tlow)) > 1 for e in matched):
            strats.append(("one", None))
        raw_sks: List[Optional[str]] = list(dict.fromkeys(k for e in matched for k in e if _nk(k) == "start_line")) or [None]
        raw_eks_lr: List[Optional[str]] = list(dict.fromkeys(k for e in matched for k in e if _nk(k) == "end_line")) or [None]
        lr_pairs = [(sk, ek) for sk, ek in itertools.product(raw_sks, raw_eks_lr) if sk is not None or ek is not None]
        if not lr_pairs or any(len(_line_ranges(e, tlow)) > 1 for e in matched):
            lr_pairs.insert(0, (None, None))
        for strat, (sk, ek) in itertools.product(strats, lr_pairs):
            for order in _chunk_orders(matched, tlow, sk, ek):
                cur = existing if existing is not None else ""
                for e, lr in order:
                    ns = e[rnk]
                    os_ = e.get(rok) if (rok is not None and isinstance(e.get(rok), str)) else None
                    if os_ is None and rok is not None:
                        e_olds = [v for k, v in e.items() if isinstance(v, str) and _nk(k) in _OLD_KEYS]
                        os_ = e_olds[0] if len(e_olds) == 1 else None
                    nxt = _apply_scoped_edit(cur, os_, ns, _strat_count(e, strat), lr)
                    if nxt is not None:
                        cur = nxt
                    else:
                        res.append(ns)
                if cur:
                    res.append(cur)
    return list(dict.fromkeys(res))

def reconstruct_write_buffers(tool_name: str, tool_input: Any, target_path: Optional[Path], *, rel_path: Optional[str] = None, raw_path: Optional[str] = None, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None, base_cwd: Optional[Path] = None, explicit_paths: Optional[Sequence[str]] = None) -> List[str]:
    tlow, nm = (tool_name or "").strip().lower(), _norm_multi(tool_input)
    if not nm:
        return []
    existing = read_text_with_bom(target_path) if (target_path is not None and target_path.is_file() and not target_path.is_symlink()) else None
    out: List[str] = _strs(nm, _FULL_CONTENT_KEYS)
    for val in (v for mk in _MULTI_LIST_KEYS for v in nm.get(mk, ()) if isinstance(v, list) and v):
        out.extend(_sim_multi_edits(val, existing, tlow))
    out.extend(_apply_single_edit(existing, ov, nv, cnt, lr) for ov, nv, cnt, lr in itertools.product(_strs(nm, _OLD_KEYS) or [None], _strs(nm, _NEW_KEYS), _edit_counts(tool_input, tlow), _line_ranges(tool_input, tlow)))
    if ptxts := [p for p in _strs(nm, _PATCH_KEYS) if p.strip()]:
        agg_all = _is_explicit_single_patch_target(tlow, tool_input, rel_path, raw_path, repo_root, state_dir, base_cwd, explicit_paths)
        is_py = (rel_path or raw_path or (str(target_path) if target_path is not None else "")).lower().endswith(".py")
        repo_real = Path(os.path.realpath(str(repo_root))) if repo_root is not None else None
        s_real = (Path(os.path.realpath(str(state_dir))) if state_dir is not None else (repo_real.parent / ".1gov-state-none")) if repo_real is not None else None
        matcher = (lambda pk: _same_target_key(pk, rel_path, repo_real, s_real, base_cwd)) if (not agg_all and repo_real is not None and s_real is not None and rel_path) else None
        out.extend(b for p in ptxts for b in select_patch_buffers(p, None if agg_all else rel_path, None if agg_all else raw_path, key_matcher=matcher, existing=existing, is_py=is_py, repo_real=repo_real, state_real=s_real, base_cwd=base_cwd))
    return list(dict.fromkeys(out))

def reconstruct_write_buffer(tool_name: str, tool_input: Any, target_path: Optional[Path], *, rel_path: Optional[str] = None, raw_path: Optional[str] = None, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None, base_cwd: Optional[Path] = None, explicit_paths: Optional[Sequence[str]] = None) -> Optional[str]:
    bufs = reconstruct_write_buffers(tool_name, tool_input, target_path, rel_path=rel_path, raw_path=raw_path, repo_root=repo_root, state_dir=state_dir, base_cwd=base_cwd, explicit_paths=explicit_paths)
    return None if not bufs else (bufs[0] if len(bufs) == 1 else "\n".join(bufs))

def _resolve_target_for_lint(raw_fp: str, is_uri: bool, repo_real: Path, state_real: Path, base_cwd: Optional[Path]) -> Tuple[Optional[str], Optional[Path]]:
    ct, err = resolve_canonical_target(raw_fp, base_cwd or repo_real, repo_real, state_real, force_uri=is_uri)
    if err or ct is None or not ct.in_repo or not ct.rel_path:
        return None, None
    return norm_rel(ct.rel_path), ct.physical_path

def run_write_lint_hook(tool_name: str, raw_inputs: Sequence[Any], file_paths: Sequence[Tuple[str, bool]], repo_root: Path, policy: Dict[str, Any], ev_cwds: Sequence[Optional[Path]] = (), state_dir: Optional[Path] = None) -> Optional[Tuple[int, Dict[str, Any]]]:
    lcfg = policy.get("lint") if isinstance(policy, dict) else None
    if (isinstance(lcfg, dict) and lcfg.get("write_hook_enabled") is False) or not file_paths or not raw_inputs:
        return None
    if any(_collect_write_boxes(box, []) for box in raw_inputs):
        return 1, {"command": "guard-tool", "passed": False, "gate_id": "v1-arch-and-comment-lint", "error": "LINT_NESTING_DEPTH_EXCEEDED: write payload nesting exceeded depth 6 (fail-closed)", "violation_count": 1, "violations": [{"rule_id": "LINT_NESTING_DEPTH_EXCEEDED", "file": file_paths[0][0], "line": 1, "reason": "payload nesting depth > 6", "fix_guidance": "Use a flat write tool payload."}]}
    repo_real = Path(os.path.realpath(str(repo_root)))
    state_real = Path(os.path.realpath(str(state_dir))) if state_dir is not None else (repo_real.parent / ".1gov-state-none")
    exp_paths = _collect_explicit_paths(list(raw_inputs), (tool_name or "").strip().lower())
    all_viols: List[Dict[str, Any]] = []
    seen_targets: Set[Tuple[Path, str]] = set()
    seen_linted: Set[Tuple[str, str]] = set()
    first_rel = ""
    for bcwd in (ev_cwds or [repo_real]):
        base_cwd = bcwd if bcwd is not None else repo_real
        for raw_fp, is_uri in file_paths:
            rel, phys = _resolve_target_for_lint(raw_fp, is_uri, repo_real, state_real, base_cwd)
            if not rel or (base_cwd, rel) in seen_targets:
                continue
            first_rel = first_rel or rel
            seen_targets.add((base_cwd, rel))
            old_content = read_text_with_bom(phys) if (phys is not None and phys.is_file() and not phys.is_symlink()) else None
            for box in raw_inputs:
                for buf in reconstruct_write_buffers(tool_name, box, phys, rel_path=rel, raw_path=raw_fp, repo_root=repo_real, state_dir=state_real, base_cwd=base_cwd, explicit_paths=exp_paths):
                    if (rel, buf) not in seen_linted:
                        seen_linted.add((rel, buf))
                        all_viols.extend(lint_file_content(rel, buf, policy, repo_root=repo_real, changed_lines=compute_changed_lines(old_content, buf), old_content=old_content))
    if not all_viols:
        for ptxt in (p for box in raw_inputs for p in _strs(_norm_multi(box), _PATCH_KEYS) if p.strip()):
            if merr := check_patch_grammar(ptxt):
                all_viols.append({"rule_id": "LINT_MALFORMED_PATCH_BLOCKED", "file": first_rel or file_paths[0][0], "line": 1, "reason": merr, "fix_guidance": "Emit a well-formed single-format apply_patch or unified diff without contradictory headers, corrupt hunk counts, or trailing junk."})
                break
    if not all_viols:
        return None
    v0 = all_viols[0]
    return 1, {"command": "guard-tool", "passed": False, "gate_id": "v1-arch-and-comment-lint", "error": f"{v0['rule_id']} at {v0['file']}:{v0['line']}: {v0['reason']} | Fix: {v0['fix_guidance']}", "violation_count": len(all_viols), "violations": all_viols}

def _top_level_capability(policy: Dict[str, Any], repo: Path) -> RoleCapability:
    bcap = load_role_capability("builder", policy=policy, repo_root=repo)
    return RoleCapability(role_id="orchestrator", base_role_id="orchestrator", role_class="orchestrator", side_effect_class="workspace_write", read_only=False, write_scope=("**",), extra_forbidden=(), read_scope=bcap.read_scope, allowed_tools=(*bcap.allowed_tools, "delegate"), shell_policy="workspace_exec", allowed_skills=bcap.allowed_skills, blind_to_inputs=(), mounts_write=bcap.mounts_write)


def _cmd_targets_spike(c_txt: str, bcwd: Optional[Path], spike_work_dirs: Sequence[Path]) -> bool:
    if not spike_work_dirs:
        return False
    bc_real = Path(os.path.realpath(str(bcwd))) if bcwd is not None else None
    abs_reals = [Path(os.path.realpath(tok)) for tok in re.findall(r"(?:[A-Za-z]:[/\\]|/)[^\s'\"`;&|]+", c_txt)]
    for sw in spike_work_dirs:
        sw_real = Path(os.path.realpath(str(sw)))
        if (bc_real is not None and path_is_within(bc_real, sw_real, strict_allow=True)[0]) or str(sw) in c_txt or str(sw_real) in c_txt:
            return True
        if any(path_is_within(ar, sw_real, strict_allow=True)[0] for ar in abs_reals):
            return True
    return False

def evaluate_top_level_agent_tool(
    *, tool_name: str, raw_roots: Sequence[Any], file_paths: Sequence[Tuple[str, bool]], cmds: Sequence[str],
    repo: Path, state_dir: Path, policy: Dict[str, Any], ev_cwds: Sequence[Optional[Path]], explicit_file: bool = False,
    cwd_hints: Sequence[str] = (), spike_work_dirs: Sequence[Path] = (), parent_session_id: str = "",
    task_id: str = "", stage_id: str = "",
) -> Tuple[int, Dict[str, Any]]:
    tlow, cap = (tool_name or "").strip().lower(), _top_level_capability(policy, repo)
    deny = lambda err, **kw: (1, {"command": "guard-tool", "passed": False, "role": "orchestrator", "mode": "native_cli_top_level_agent", "error": err, **kw})
    repo_real, state_real = Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
    clean_cmds = [c.strip() for c in cmds if isinstance(c, str) and c.strip()]
    is_coord, is_delegate = (tlow in COORD_TOOLS_LOWER), (tlow in DELEGATE_TOOLS_LOWER)
    is_shell = (tlow in SHELL_TOOLS_LOWER) or tlow.startswith("bash(") or (not tlow and bool(clean_cmds))
    is_mcp = bool(tlow) and not is_shell and (tlow.startswith("mcp__") or ":" in tool_name)
    is_ro = tlow in READ_ONLY_SAFE_TOOLS
    is_write = (tlow in WRITE_TOOLS_LOWER) or (explicit_file and not is_ro and not is_shell and not is_mcp and not is_coord and not is_delegate)
    if is_shell and not clean_cmds:
        return deny(f"EMPTY_SHELL_CMD_BLOCKED: shell tool '{tool_name}' invoked with empty command")
    if is_coord and tlow == "manage_task":
        if merr := check_manage_task_guard(raw_roots, cap, repo=repo, state_dir=state_dir, policy=policy, eff_cwds=ev_cwds, task_scope=["**"], spike_work_dirs=spike_work_dirs, top_level=True, git_bypass_fn=lambda c: check_interactive_git_bypass(c, repo, state_dir, cwd_hints=cwd_hints)):
            return deny(merr)
    elif is_mcp:
        if mfail := resolve_mcp_tool_policy(repo=repo, state_dir=state_dir, policy=policy, tool_name=tool_name, is_mcp=True, slot_ref="", eff_role="orchestrator", cap=cap, pre_seal=False, raw_roots=raw_roots, file_paths=file_paths, cmds=clean_cmds, task_scope=["**"], ev_cwds=ev_cwds, spike_work_dirs=spike_work_dirs, top_level=True):
            return mfail
    elif is_delegate:
        if (nerr := check_native_subagent_call(raw_roots, cap=cap, repo=repo, state_dir=state_dir, policy=policy, top_level=True, stage_id=stage_id, parent_session_id=parent_session_id)[0]):
            return deny(nerr)
    elif not (is_shell or is_write or is_ro or is_coord):
        return deny(f"TOP_LEVEL_UNKNOWN_TOOL_BLOCKED: unrecognized tool '{tool_name}' denied fail-closed (LAW-02.4)")
    if is_write:
        for bcwd in (ev_cwds or [None]):
            for fp, f_uri in (file_paths or [("", False)]):
                wres = check_write_target_path(fp, "orchestrator", repo, state_dir, ["**"], task_forbidden=[], base_cwd=bcwd, force_uri=f_uri, cap_override=cap, policy=policy, spike_work_dirs=spike_work_dirs)
                if not wres["passed"]:
                    return 1, {"command": "guard-tool", "passed": False, "role": "orchestrator", "mode": "native_cli_top_level_agent", **wres}
        if lfail := run_write_lint_hook(tool_name, raw_roots, file_paths, repo, policy, ev_cwds, state_dir=state_dir):
            return lfail[0], {**lfail[1], "role": "orchestrator", "mode": "native_cli_top_level_agent"}
    if is_ro:
        if tlow in WEB_TOOLS_ALL and (werr := check_web_tool_guard(tool_name, raw_roots, cap=cap, policy=policy, pre_seal=False, top_level=True)):
            return deny(werr)
        is_dir_list = tlow in ("ls", "list_dir", "list_directory")
        for bcwd in (ev_cwds or [repo_real]):
            for fp, f_uri in file_paths:
                if rerr := check_read_target_policy(fp, bcwd or repo_real, repo_real, state_real, cap, policy, False, force_uri=f_uri, is_dir_list=is_dir_list):
                    return deny(rerr)
    for bcwd in (ev_cwds or [None]):
        for c_txt in clean_cmds:
            if rerr := (check_interactive_redline_cmd(c_txt) or check_interactive_git_bypass(c_txt, repo, state_dir, cwd_hints=cwd_hints)):
                return deny(rerr)
            cmd_spikes = spike_work_dirs if _cmd_targets_spike(c_txt, bcwd, spike_work_dirs) else ()
            cres = check_destructive_command(c_txt, repo, state_dir, role="orchestrator", task_scope=["**"], task_forbidden=[], init_cwd=bcwd, cap_override=cap, policy=policy, spike_work_dirs=cmd_spikes, top_level_native=True)
            if not cres["passed"]:
                return 1, {"command": "guard-tool", "mode": "native_cli_top_level_agent", **cres}
    ri = verify_runtime_integrity(repo, state_dir)
    if not ri["passed"]:
        return deny(ri.get("error", "RUNTIME_INTEGRITY_TAMPER_DETECTED"), runtime_integrity=ri)
    if is_delegate:
        cap_res = capture_delegation_role_lease(state_dir, tool_name, raw_roots, parent_session_id=parent_session_id, task_id=task_id, stage_id=stage_id)
        if cap_res is not None and not cap_res.get("passed", True):
            return deny(cap_res.get("error") or "ROLE_LEASE_HMAC_INVALID")
    return 0, {"command": "guard-tool", "passed": True, "role": "orchestrator", "mode": "native_cli_top_level_agent", "tool": tool_name}

__all__ = ["evaluate_top_level_agent_tool", "reconstruct_write_buffer", "reconstruct_write_buffers", "run_write_lint_hook"]
