from __future__ import annotations
import os
import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple
from onegov.common import norm_rel, read_text_with_bom
from onegov.patch_parse import ParsedFormat, PatchHunk, PatchOp, _ORPHAN_KEY, _extract_patch_files, _is_dev_null, _parse_patch_sections, parse_apply_patch, parse_unified_diff, raw_plus_orphans
from onegov.patch_replay import (
    _agg_mv_upd, _group_vkeys, _merge_states, _replay_add, _replay_agg_seq,
    _replay_delete, _replay_move, _replay_op, _simulate_format_agg, _simulate_format_vfs, _step_dual_lanes,
)
from onegov.targets import resolve_canonical_target
_CODEX_U_TRANS = str.maketrans({**dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-"), **dict.fromkeys("\u2018\u2019\u201a\u201b", "'"), **dict.fromkeys("\u201c\u201d\u201e\u201f", '"'), **dict.fromkeys("\u00a0\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000", " ")})
_u_fold = lambda s: s.strip().translate(_CODEX_U_TRANS)
def _find_anchor(cl: Sequence[str], anc: str, start: int, lenient: bool) -> Tuple[Optional[int], bool]:
    rng, ua = range(start, len(cl)), _u_fold(anc)
    ps = ((lambda s: s.strip() == anc.strip(), None), (lambda s: _u_fold(s) == ua, False), (lambda s: anc in s, False)) if lenient else ((lambda s: s == anc, True), (lambda s: s.rstrip() == anc.rstrip(), False), (lambda s: s.strip() == anc.strip(), False), (lambda s: _u_fold(s) == ua, False), (lambda s: anc in s, False))
    for fn, ex in ps:
        if (i := next((i for i in rng if fn(cl[i])), None)) is not None: return i, (cl[i] == anc if ex is None else ex)
    return None, False
def _find_hunk_matches(cl: Sequence[str], ol: Sequence[str], start: int, lenient: bool) -> Tuple[List[int], bool]:
    m, n = len(ol), len(cl)
    if m == 0 or m > n or start > n - m: return [], True
    olv, rng, rl, sl, ul = list(ol), range(start, n - m + 1), [s.rstrip() for s in ol], [s.strip() for s in ol], [_u_fold(s) for s in ol]
    if lenient:
        if st := [i for i in rng if [s.strip() for s in cl[i : i + m]] == sl]: return st, all(list(cl[i : i + m]) == olv for i in st)
        return (uf, False) if (uf := [i for i in rng if [_u_fold(s) for s in cl[i : i + m]] == ul]) else ([], True)
    for fn, ex in ((lambda a: a == olv, True), (lambda a: [s.rstrip() for s in a] == rl, False), (lambda a: [s.strip() for s in a] == sl, False), (lambda a: [_u_fold(s) for s in a] == ul, False)):
        if ms := [i for i in rng if fn(list(cl[i : i + m]))]: return ms, ex
    return [], True
def _find_patch_match(cl: Sequence[str], ol: Sequence[str], nl: Sequence[str], start: int, target: int) -> Optional[Tuple[int, int, int, bool]]:
    m, ln, lead, trail = len(ol), len(nl), 0, 0
    while lead < min(m, ln) and ol[lead] == nl[lead]: lead += 1
    while trail < min(m - lead, ln - lead) and ol[-1 - trail] == nl[-1 - trail]: trail += 1
    for fuzz in (0, 1, 2):
        tl, tr = min(fuzz, lead), min(fuzz, trail)
        if fuzz > 0 and tl + tr == 0: continue
        if fuzz == 0: pairs: Sequence[Tuple[int, int]] = ((0, 0),)
        elif tl + tr < m: pairs = ((tl, tr),)
        else:
            a1, b2 = min(tl, m - 1), min(tr, m - 1)
            pairs = tuple(p for p in dict.fromkeys(((a1, max(0, min(tr, m - 1 - a1))), (max(0, min(tl, m - 1 - b2)), b2))) if p[0] + p[1] > 0 and m - p[0] - p[1] >= 1)
        for a, b in pairs:
            sub = list(ol[a : m - b])
            slen = len(sub)
            if ms := [i for i in range(start, len(cl) - slen + 1) if list(cl[i : i + slen]) == sub]:
                ts = max(start, target + a)
                idx = min(ms, key=lambda p: (abs(p - ts), -p))
                return idx, a, b, (fuzz == 0 and sum(1 for p in ms if abs(p - ts) == abs(idx - ts)) == 1)
    sl = [s.strip() for s in ol]
    return (min(ms, key=lambda p: (abs(p - max(start, target)), -p)), 0, 0, False) if (ms := [i for i in range(start, len(cl) - m + 1) if [s.strip() for s in cl[i : i + m]] == sl]) else None
def _run_lane(existing: str, hunks: Sequence[PatchHunk], lenient: bool) -> Tuple[Optional[str], bool, bool]:
    cl, edits, drift, cursor, applied, amb = existing.splitlines(), [], 0, 0, 0, False
    for h in hunks:
        if h.section_reset: cursor, edits, drift = 0, [], 0
        if h.replace_file and not h.old_lines:
            cl = list(h.new_lines)
            cursor, applied, drift = len(cl), applied + 1, 0
            edits = [(float(h.old_start) + 0.5, len(cl))] if h.old_start >= 0 else []
            continue
        if h.old_start >= 0:
            q_pos = float(h.old_start) + (0.0 if h.old_lines else 0.5)
            eff_off = sum(d for orig, d in edits if orig <= q_pos)
            if h.old_lines:
                ol, nl, bt = list(h.old_lines), list(h.new_lines), h.old_start - 1 + eff_off
                if not lenient:
                    if ms := [i for i in range(len(cl) - len(ol) + 1) if list(cl[i : i + len(ol)]) == ol]:
                        t = max(0, (h.new_start - 1) if h.new_start >= 0 else bt)
                        idx = min(ms, key=lambda p: (abs(p - t), p))
                        amb = amb or sum(1 for p in ms if abs(p - t) == abs(idx - t)) > 1
                        cl[idx : idx + len(ol)] = nl
                        edits.append((q_pos, len(nl) - len(ol)))
                        cursor, applied = idx + len(nl), applied + 1
                    else: amb = True
                elif (pm := _find_patch_match(cl, ol, nl, cursor, max(cursor, bt + drift))) is not None:
                    idx, a, b, ex = pm
                    sub_nl = nl[a : len(nl) - b]
                    cl[idx : idx + len(ol) - a - b] = sub_nl
                    edits.append((q_pos, len(nl) - len(ol)))
                    drift, cursor, amb, applied = (idx - a) - bt, idx + len(sub_nl), amb or (not ex), applied + 1
                else: amb = True
            elif h.new_lines:
                if lenient and (p_raw := h.old_start + eff_off + drift) < cursor:
                    amb = True
                    continue
                p = min(len(cl), max(cursor, p_raw)) if lenient else min(len(cl), max(0, (h.new_start - 1) if h.new_start >= 0 else (h.old_start + eff_off)))
                cl[p:p] = list(h.new_lines)
                edits.append((q_pos, len(h.new_lines)))
                cursor, applied = p + len(h.new_lines), applied + 1
            continue
        sf = cursor
        for anc in h.anchors:
            a_idx, a_ex = _find_anchor(cl, anc, sf, lenient)
            if a_idx is None:
                amb = True
                break
            sf, amb = a_idx + 1, amb or (not a_ex)
        if h.old_lines:
            ol, m, eof_idx = list(h.old_lines), len(h.old_lines), len(cl) - len(h.old_lines)
            matches, is_ex = _find_hunk_matches(cl, ol, eof_idx, lenient) if (h.is_eof and eof_idx >= 0) else ([], True)
            if not matches:
                matches, is_ex = _find_hunk_matches(cl, ol, sf, lenient)
                if lenient and not matches and sf > 0 and not h.anchors:
                    amb = True
                    matches, is_ex = _find_hunk_matches(cl, ol, 0, lenient)
            if matches:
                idx = matches[0]
                cl[idx : idx + m] = list(h.new_lines)
                cursor, applied, amb = idx + len(h.new_lines), applied + 1, amb or (not is_ex) or (len(matches) > 1)
            else: amb = True
        elif h.new_lines:
            cl.extend(h.new_lines)
            cursor, applied = sf, applied + 1
    return (None, False, False) if applied == 0 else ("\n".join(cl) + ("\n" if existing.endswith("\n") else ""), applied == len(hunks) and not amb, applied == len(hunks))
def _run_pair(b0: Optional[str], b1: Optional[str], hunks: Sequence[PatchHunk]) -> Tuple[Optional[str], bool, Optional[str], bool]:
    if not hunks: return b0, (b0 is not None), b1, (b1 is not None)
    r0, ok0, _ = _run_lane(b0, hunks, False) if b0 is not None else (None, False, False)
    r1, ok1, app1 = _run_lane(b1, hunks, True) if b1 is not None else (None, False, False)
    if b0 == b1 and b0 is not None:
        eq_ok = (r0 is not None) and (r0 == r1) and ok0 and (ok1 or (all(h.old_start < 0 for h in hunks) and app1))
        return r0, eq_ok, r1, eq_ok
    return r0, ok0, r1, ok1
def _apply_hunks_branches(existing: str, hunks: Sequence[PatchHunk]) -> Tuple[List[str], bool]:
    if not hunks: return [], False
    r0, ok0, r1, _ = _run_pair(existing, existing, hunks)
    return list(dict.fromkeys(r for r in (r0, r1) if r is not None)), ok0
def apply_patch_hunks_to_text(existing: str, hunks: Sequence[PatchHunk]) -> Tuple[Optional[str], bool]:
    rs, ok = _apply_hunks_branches(existing, hunks)
    return (rs[0] if rs else None), ok
def _apply_to_states(states: Sequence[Optional[str]], hunks: Sequence[PatchHunk]) -> Tuple[List[str], List[Optional[str]], bool]:
    out, branch, any_str, all_ok = [], [], False, True
    for b in states:
        if isinstance(b, str):
            rs, ok = _apply_hunks_branches(b, hunks) if hunks else ([b], True)
            any_str, all_ok = True, all_ok and ok
            out.extend(rs)
            branch.extend(rs if ok else (*rs, b))
        else:
            all_ok = False
            branch.append(None)
    return list(dict.fromkeys(out)), list(dict.fromkeys(branch)), (any_str and all_ok)
def _run_hunk_seq(base: Optional[str], ops_seq: Sequence[PatchOp], *, strip_replace: bool = False, extra_hunks: Sequence[PatchHunk] = ()) -> Tuple[List[str], bool]:
    if base is None: return [], False
    hmap: Dict[int, PatchHunk] = {}
    for h, sr in (*((h, strip_replace and h.replace_file) for op in ops_seq for h in op.hunks), *((h, False) for h in extra_hunks)): hmap.setdefault(h.hunk_id, PatchHunk(h.hunk_id, h.old_start, h.old_lines, h.new_lines, h.anchors, h.is_eof, False, h.section_reset, h.new_start) if sr else h)
    return ([], True) if not hmap else _apply_hunks_branches(base, [hmap[hid] for hid in sorted(hmap)])
def _apply_hunks_list(txts: Sequence[str], hks: Sequence[PatchHunk]) -> Tuple[List[str], bool]:
    if not hks: return list(txts), True
    res, ok_all = [], True
    for stxt in txts:
        rs, ok = _apply_hunks_branches(stxt, hks)
        res.extend(rs if ok else (*rs, stxt))
        ok_all = ok_all and ok
    return list(dict.fromkeys(res)), ok_all
def _expand_py_dedent(bufs: Sequence[str], is_py: bool) -> List[str]:
    return list(dict.fromkeys(x for b in bufs for x in ((b, textwrap.dedent(b)) if is_py else (b,))))
def _is_case_insensitive_dir(repo_real: Optional[Path]) -> bool:
    default_ci, p = (os.name == "nt") or (hasattr(os, "uname") and os.uname().sysname == "Darwin"), repo_real
    while p is not None and p != p.parent:
        if (swapped := p.name.swapcase()) != p.name:
            try: return (cand := p.parent / swapped).exists() and os.path.samefile(p, cand)
            except OSError: break
        p = p.parent
    return default_ci
def _read_disk_file(raw_k: str, repo_real: Optional[Path], s_real: Optional[Path], base_cwd: Optional[Path]) -> Optional[str]:
    if repo_real is None: return None
    ct, err = resolve_canonical_target(raw_k, base_cwd or repo_real, repo_real, s_real)
    return read_text_with_bom(ct.physical_path) if (not err and ct is not None and ct.in_repo and ct.physical_path.is_file() and not ct.physical_path.is_symlink() and not ct.logical_path.is_symlink()) else None
def _make_vfs_key_fn(tgt_vk: str, direct: Set[str], key_matcher: Optional[Callable[[str], bool]], repo_real: Optional[Path], s_real: Optional[Path], base_cwd: Optional[Path], ci: bool) -> Callable[[str], str]:
    cache: Dict[str, str] = {}
    def vfs_key(raw_k: str) -> str:
        if raw_k in cache: return cache[raw_k]
        nk = norm_rel(raw_k)
        nk_cmp = nk.lower() if ci else nk
        if nk_cmp in direct or (key_matcher is not None and key_matcher(raw_k)): res = tgt_vk
        elif repo_real is not None:
            ct, err = resolve_canonical_target(raw_k, base_cwd or repo_real, repo_real, s_real)
            bk = norm_rel(ct.rel_path) if (not err and ct is not None and ct.in_repo and ct.rel_path) else nk
            res = bk.lower() if ci else bk
        else: res = nk_cmp
        cache[raw_k] = res
        return res
    return vfs_key
def _collect_fallback_bufs(groups: Sequence[Sequence[str]]) -> List[str]:
    parts, tails = [b for g in groups for b in g if b], list(dict.fromkeys(g[-1] for g in groups if g and g[-1]))
    return list(dict.fromkeys([*parts, "\n".join(tails)] if len(tails) > 1 else parts))
_REPLAY_OPS = SimpleNamespace(
    run_lane=_run_lane, run_pair=_run_pair, branches=_apply_hunks_branches, apply_text=apply_patch_hunks_to_text,
    apply_to_states=_apply_to_states, apply_hunks_list=_apply_hunks_list, run_hunk_seq=_run_hunk_seq,
    read_disk=_read_disk_file, expand_py_dedent=_expand_py_dedent, collect_fallback_bufs=_collect_fallback_bufs,
)
def select_patch_buffers(patch_txt: str, rel_path: Optional[str], raw_path: Optional[str], *, key_matcher: Optional[Callable[[str], bool]] = None, existing: Optional[str] = None, is_py: bool = False, repo_real: Optional[Path] = None, state_real: Optional[Path] = None, base_cwd: Optional[Path] = None) -> List[str]:
    ap, ud = parse_apply_patch(patch_txt), parse_unified_diff(patch_txt)
    if not ap.ops and not ap.blocks and not ud.ops and not ud.blocks and not ud.orphan_blocks and not ud.orphan_hunks: return _expand_py_dedent(raw_plus_orphans(patch_txt), is_py)
    ci, s_real = _is_case_insensitive_dir(repo_real), ((state_real if state_real is not None else (repo_real.parent / ".1gov-state-none")) if repo_real is not None else None)
    if rel_path is None and raw_path is None:
        vkey = _make_vfs_key_fn("", set(), None, repo_real, s_real, base_cwd, ci)
        return list(dict.fromkeys([*_simulate_format_agg(ap, existing, is_py, vkey, repo_real, s_real, base_cwd, ops=_REPLAY_OPS), *_simulate_format_agg(ud, existing, is_py, vkey, repo_real, s_real, base_cwd, ops=_REPLAY_OPS)]))
    tgt_base = norm_rel(rel_path) if rel_path else norm_rel(raw_path or "")
    if not rel_path and raw_path and repo_real is not None:
        ct, err = resolve_canonical_target(raw_path, base_cwd or repo_real, repo_real, s_real)
        tgt_base = norm_rel(ct.rel_path) if (not err and ct is not None and ct.in_repo and ct.rel_path) else tgt_base
    tgt_vk, direct = (tgt_base.lower() if ci else tgt_base), {(norm_rel(p).lower() if ci else norm_rel(p)) for p in (rel_path, raw_path) if p} | {(tgt_base.lower() if ci else tgt_base)}
    vfs_key = _make_vfs_key_fn(tgt_vk, direct, key_matcher, repo_real, s_real, base_cwd, ci)
    return list(dict.fromkeys([*_simulate_format_vfs(ap, tgt_vk, vfs_key, existing, is_py, repo_real, s_real, base_cwd, ops=_REPLAY_OPS), *_simulate_format_vfs(ud, tgt_vk, vfs_key, existing, is_py, repo_real, s_real, base_cwd, ops=_REPLAY_OPS)]))
def check_patch_grammar(patch_text: str) -> Optional[str]:
    ap = parse_apply_patch(patch_text)
    if ap.ops and ap.malformed_reason: return ap.malformed_reason
    if not ap.ops: return (ud.malformed_reason or None) if ((ud := parse_unified_diff(patch_text)).ops or ud.has_diff_git) else None
    for chunk, is_eof in ap.outside_chunks:
        ud_c = parse_unified_diff(chunk)
        if (ud_c.malformed_reason and (ud_c.ops or ud_c.has_diff_git or ud_c.bad_keys)) or ud_c.orphan_hunks or (any(o.bad for o in ud_c.ops) and not is_eof): return ud_c.malformed_reason if (ud_c.malformed_reason and (ud_c.ops or ud_c.has_diff_git or ud_c.bad_keys)) else ("unified orphan hunk mixed with apply_patch" if ud_c.orphan_hunks else "unified interrupted hunk mixed with apply_patch")
    return None
__all__ = ["PatchHunk", "apply_patch_hunks_to_text", "check_patch_grammar", "select_patch_buffers", "_parse_patch_sections", "_extract_patch_files", "_is_dev_null"]
