from __future__ import annotations
import re
from dataclasses import make_dataclass
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple
from onegov.common import norm_rel
from onegov.targets import _DIFF_GIT_PAIR_RE, _DIFF_GIT_QUOTED_RES, _GIT_STD_PFXS, _parse_diff_git_line, _strip_p1_cands, parse_patch_header_candidates
_ORPHAN_KEY = "\x00orphan"
_AP_HDR_PREFIXES = ("*** Begin Patch", "*** Add File:", "*** Update File:", "*** Move to:", "*** Delete File:")
_EXT_HDR_PREFIXES = ("old mode ", "new mode ", "deleted file mode ", "new file mode ", "similarity index ", "dissimilarity index ", "index ")
_UNIFIED_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_UNI_OLD_RE, _UNI_NEW_RE = re.compile(r"^---\s+(.+)$"), re.compile(r"^\+\+\+\s+(.+)$")
_DIFF_GIT_RE = re.compile(r"^diff\s+--git\s+")
_RENAME_FROM_RE, _RENAME_TO_RE = re.compile(r"^(rename|copy)\s+from\s+(.+)$"), re.compile(r"^(rename|copy)\s+to\s+(.+)$")
PatchHunk = make_dataclass("PatchHunk", [("hunk_id", int), ("old_start", int), ("old_lines", Tuple[str, ...]), ("new_lines", Tuple[str, ...]), ("anchors", Tuple[str, ...], ()), ("is_eof", bool, False), ("replace_file", bool, False), ("section_reset", bool, False), ("new_start", int, -1)], frozen=True)
PatchOp = make_dataclass("PatchOp", [("op_id", int), ("kind", str), ("src_keys", Tuple[str, ...]), ("dst_keys", Tuple[str, ...]), ("hunks", Tuple[PatchHunk, ...]), ("bad", bool, False), ("speculative", bool, False), ("explicit_move", bool, False), ("source_format", str, "unified")], frozen=True)
ParsedFormat = make_dataclass("ParsedFormat", [("ops", Tuple[PatchOp, ...]), ("blocks", Dict[str, List[str]]), ("orphan_blocks", Tuple[str, ...]), ("orphan_hunks", Tuple[PatchHunk, ...]), ("bad_keys", FrozenSet[str]), ("malformed_reason", str, ""), ("has_diff_git", bool, False), ("outside_chunks", Tuple[Tuple[str, bool], ...], ())], frozen=True)
def _hdr_cands(raw: str, *, strip_p1: bool) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(nc for c in parse_patch_header_candidates(raw, strip_p1=strip_p1) if (nc := norm_rel(c))))
def _dg_sides(rest: str, dg_paths: Tuple[str, ...]) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    s, dd = rest.strip(), lambda xs: tuple(dict.fromkeys(xs))
    nt = lambda tok: [nc for c in _strip_p1_cands(tok) if (nc := norm_rel(c))]
    if '"' in s:
        m = next((m for rx in _DIFF_GIT_QUOTED_RES if (m := rx.match(s))), None)
        return (dd(nt(m.group(1))), dd(nt(m.group(2)))) if m else (dg_paths, dg_paths)
    if m := _DIFF_GIT_PAIR_RE.match(s):
        return dd(nt(m.group(1))), dd(nt(m.group(2)))
    for m in re.finditer(r"\s+", s):
        l, r = s[: m.start()], s[m.end() :]
        if l.startswith(_GIT_STD_PFXS) and r.startswith(_GIT_STD_PFXS) and l[2:] == r[2:] and not re.search(r"\s[abciwo]/", l) and not re.search(r"\s[abciwo]/", r):
            return dd(nt(l)), dd(nt(r))
    for pat in ((r"\s+(?=[abciwo]/)",) if s.startswith(_GIT_STD_PFXS) else ()) + (r"\s+(?=[^/\s]+/)",):
        if sp := [(s[: m.start()], s[m.end() :]) for m in re.finditer(pat, s)]:
            return dd(c for l, _ in sp for c in nt(l)), dd(c for _, r in sp for c in nt(r))
    p1, p2 = s.split(None, 1), s.rsplit(None, 1)
    return (dd(nt(p1[0]) + nt(p2[0])), dd(nt(p1[1]) + nt(p2[1]))) if len(p1) == 2 else (dg_paths, dg_paths)
def _is_dev_null(raw: str) -> bool:
    return re.split(r"\t|\s+", raw.strip(), maxsplit=1)[0].strip('"') == "/dev/null"
def _arm(buckets: Dict[str, List[List[str]]], keys: Sequence[str]) -> None:
    for k in keys:
        buckets.setdefault(k, [])
def _add_plus(buckets: Dict[str, List[List[str]]], keys: Sequence[str], text: str, cont: bool) -> bool:
    for k in keys:
        blks = buckets.setdefault(k, [])
        blks[-1].append(text) if (cont and blks) else blks.append([text])
    return bool(keys)
def _blocks_to_bufs(blocks: Sequence[Sequence[str]]) -> List[str]:
    bufs = ["\n".join(b) for b in blocks if b]
    return list(dict.fromkeys([*bufs, "\n".join(bufs)] if len(bufs) > 1 else bufs))
class _UniState:
    def __init__(self) -> None:
        self.buckets, self.ops, self.bad_keys, self.orphan_hunks, self.h_old, self.h_new = {}, [], set(), [], [], []
        self.next_op, self.next_hid, self.rem_old, self.rem_new, self.h_start, self.h_new_start = 1, 1, 0, 0, -1, -1
        self.ext_kind, self.malformed_reason = "", ""
        self.corrupt_seen = self.can_arm = self.seen_hdr = self.bare_plus_hdr = self.in_plus = self.has_diff_git = False
        self.clear_ext()
        self._reset_op()
    def clear_ext(self) -> None:
        self.in_ext_hdr, self.ext_src, self.ext_verb, self.dg_paths, self.dg_left, self.dg_right, self.seen_rfrom, self.seen_rto, self.ext_bad = False, (), "", (), (), (), False, False, False
    def _reset_op(self) -> None:
        self.kind, self.src, self.dst, self.dual_dst, self.hunks, self.sec_first = None, (), (), (), [], True
        self.op_bad = self.op_from_ext = self.op_spec = self.op_exp_mv = self.op_is_dual = self.orphan_active = self.is_new_file = self.has_new_mode = self.has_del_mode = False
    def set_malformed(self, msg: str) -> None:
        self.malformed_reason = self.malformed_reason or msg
    def bad_ext(self, msg: str) -> None:
        self.op_bad, self.op_spec, self.op_exp_mv, self.corrupt_seen = True, True, False, True
        self.set_malformed(msg)
    def active_keys(self) -> Tuple[str, ...]:
        return tuple(dict.fromkeys((*self.dst, *self.dual_dst, *([_ORPHAN_KEY] if self.orphan_active else []))))
    def flush_hunk(self) -> None:
        if self.rem_old > 0 or self.rem_new > 0:
            self.corrupt_seen = True
            if not (self.rem_old == 1 and self.rem_new == 1 and (self.h_old or self.h_new)):
                self.set_malformed("unified truncated hunk")
        if self.active_keys() and (self.h_old or self.h_new):
            if (self.kind == "add" and not self.op_is_dual and (self.h_start > 0 or self.h_old)) or (self.kind == "delete" and not self.op_is_dual and self.h_new):
                self.set_malformed("unified invalid add hunk from /dev/null" if self.kind == "add" else "unified plus lines in /dev/null delete")
            rep, self.is_new_file = (self.is_new_file and self.h_start == 0 and not self.h_old), False
            hk = PatchHunk(self.next_hid, self.h_start, tuple(self.h_old), tuple(self.h_new), replace_file=rep, section_reset=self.sec_first, new_start=self.h_new_start)
            self.next_hid, self.sec_first = self.next_hid + 1, False
            if self.dst or self.dual_dst:
                self.hunks.append(hk)
            if self.orphan_active:
                self.orphan_hunks.append(hk)
        self.h_old, self.h_new, self.h_start, self.h_new_start = [], [], -1, -1
    def finish_op(self) -> None:
        self.flush_hunk()
        if self.kind and (self.dst or self.src):
            emit = bool(self.hunks) or self.op_bad or (self.kind == "add" and self.has_new_mode) or (self.kind == "delete" and self.has_del_mode) or (self.kind not in ("add", "delete") and self.op_from_ext)
            if emit:
                self.ops.append(PatchOp(self.next_op, self.kind, self.src, self.dst, tuple(self.hunks), bad=self.op_bad, speculative=(self.op_spec or self.corrupt_seen), explicit_move=self.op_exp_mv, source_format="unified"))
                self.next_op += 1
            if self.dual_dst and (self.hunks or self.op_bad):
                self.ops.append(PatchOp(self.next_op, "update", self.dual_dst, self.dual_dst, tuple(self.hunks), bad=True, speculative=True, source_format="unified"))
                self.next_op += 1
        self._reset_op()
def _abandon_ext(st: _UniState, reason: str, *, bad_msg: str = "", finish: bool = False, flush: bool = False) -> None:
    if bad_msg and st.op_from_ext:
        st.bad_ext(bad_msg)
    if st.seen_rfrom != st.seen_rto:
        st.corrupt_seen = True
        st.set_malformed(f"unified incomplete rename/copy ({reason})")
    if st.ext_bad or (reason == "lone_old" and st.in_ext_hdr and (st.has_del_mode or st.has_new_mode)):
        st.corrupt_seen = True
        st.set_malformed(f"unified corrupt diff --git header ({reason})" if st.ext_bad else "unified lone --- breaks diff --git header")
    st.finish_op() if finish else (st.flush_hunk() if flush else None)
def _start_uni_pair(st: _UniState, old_raw: str, new_raw: str, *, dual_prev: Tuple[str, ...] = (), from_dual: bool = False) -> None:
    old_cands, new_cands = _hdr_cands(old_raw, strip_p1=True), _hdr_cands(new_raw, strip_p1=True)
    old_null, new_null, is_dual = _is_dev_null(old_raw), _is_dev_null(new_raw), (bool(dual_prev) or from_dual)
    from_dg = (not is_dual) and (st.in_ext_hdr or bool(st.dg_paths) or st.seen_rfrom or st.seen_rto or (st.kind is None and (st.has_new_mode or st.has_del_mode)))
    new_m, del_m = (st.has_new_mode, st.has_del_mode) if from_dg else (False, False)
    ext_conflict, ext_bad = bool(not is_dual and st.op_from_ext), bool(from_dg and st.ext_bad)
    if from_dg and (cerr := ("unified deleted file mode contradicts +++" if (del_m and not new_null) else "unified new file mode contradicts ---" if (new_m and not old_null) else "unified incomplete rename/copy header" if (st.seen_rfrom != st.seen_rto) else "unified ---/+++ mismatches diff --git" if ((st.dg_left and not old_null and not (set(old_cands) & set(st.dg_left))) or (st.dg_right and not new_null and not (set(new_cands) & set(st.dg_right)))) else "")):
        ext_bad = True
        st.bad_ext(cerr)
    if new_null:
        if ext_conflict:
            st.bad_ext("unified conflicting rename and /dev/null")
        st.finish_op()
        if is_dual:
            st.kind, st.src, st.dst, st.op_bad, st.op_spec, st.op_is_dual = ("delete", old_cands, old_cands, True, True, True) if old_cands else (("update", dual_prev, dual_prev, True, True, True) if dual_prev else (None, (), (), False, False, False))
            st.dual_dst = tuple(k for k in dual_prev if k not in set(old_cands)) if old_cands else ()
            _arm(st.buckets, (*st.dst, *st.dual_dst))
        elif old_cands:
            st.kind, st.src, st.dst, st.has_del_mode, st.op_bad, st.op_spec = "delete", old_cands, old_cands, del_m, (ext_conflict or ext_bad), (ext_conflict or ext_bad)
    elif not old_null and ext_conflict and (set(old_cands) & set(st.src)) and (set(new_cands) & set(st.dst)):
        st.src, st.dst = tuple(dict.fromkeys((*st.src, *old_cands))), tuple(dict.fromkeys((*st.dst, *new_cands)))
        _arm(st.buckets, st.dst)
        st.op_from_ext, st.is_new_file, st.sec_first, st.has_new_mode, st.has_del_mode = False, False, True, False, False
    else:
        if ext_conflict:
            st.bad_ext("unified conflicting rename and file headers")
        st.finish_op()
        is_mv = bool(not old_null and old_cands and new_cands and set(old_cands) != set(new_cands))
        st.kind = (("add" if old_null else ("move" if is_mv else "update")) if new_cands else None)
        st.src, st.dst, st.is_new_file, st.has_new_mode = (() if old_null else (old_cands if is_mv else new_cands)), new_cands, old_null, (new_m if old_null else False)
        st.dual_dst, st.op_bad, st.op_spec, st.op_is_dual = tuple(k for k in dual_prev if k not in set(new_cands)), (is_dual or ext_conflict or ext_bad), (is_dual or ext_conflict or ext_bad), is_dual
        if dual_prev and not st.dst:
            st.kind, st.src, st.dst, st.dual_dst = "update", st.dual_dst, st.dual_dst, ()
        _arm(st.buckets, (*st.dst, *st.dual_dst))
        st.sec_first = True
    st.can_arm, st.seen_hdr, st.in_plus = bool(st.dst or st.dual_dst), True, False
    st.clear_ext()
def _step_uni_hunk(lines: Sequence[str], i: int, st: _UniState) -> Tuple[bool, int]:
    ln, n, akeys = lines[i], len(lines), st.active_keys()
    if i + 2 < n and (m_old := _UNI_OLD_RE.match(ln)) and (m_new := _UNI_NEW_RE.match(lines[i + 1])) and _UNIFIED_HUNK_RE.match(lines[i + 2]):
        st.bad_keys.update(akeys)
        st.op_bad = True
        if st.rem_old == 1 and st.rem_new == 1:
            _add_plus(st.buckets, akeys, lines[i + 1][1:], False)
            st.h_old.append(ln[1:])
            st.h_new.append(lines[i + 1][1:])
            prev_dst, was_orph, st.rem_old, st.rem_new = tuple(k for k in akeys if k != _ORPHAN_KEY), st.orphan_active, 0, 0
            _start_uni_pair(st, m_old.group(1), m_new.group(1), dual_prev=prev_dst, from_dual=True)
            st.orphan_active, st.can_arm = (True, True) if was_orph else (st.orphan_active, st.can_arm)
            return True, i + 2
        st.corrupt_seen, st.malformed_reason = True, (st.malformed_reason or "unified mid-hunk header interruption")
    else:
        if ln.startswith("+") and st.rem_new > 0:
            st.h_new.append(ln[1:])
            st.rem_new, st.can_arm, st.in_plus = st.rem_new - 1, True, _add_plus(st.buckets, akeys, ln[1:], st.in_plus)
            return True, i + 1
        if ln.startswith("-") and st.rem_old > 0:
            st.h_old.append(ln[1:])
            st.rem_old, st.can_arm, st.in_plus = st.rem_old - 1, True, False
            return True, i + 1
        if (ln.startswith(" ") or ln == "") and st.rem_old > 0 and st.rem_new > 0:
            ctx = ln[1:] if ln else ""
            st.h_old.append(ctx)
            st.h_new.append(ctx)
            st.rem_old, st.rem_new, st.can_arm, st.in_plus = st.rem_old - 1, st.rem_new - 1, True, False
            return True, i + 1
        if ln.startswith("\\"):
            st.can_arm, st.in_plus = True, False
            return True, i + 1
        st.bad_keys.update(akeys)
        st.op_bad, st.corrupt_seen, st.malformed_reason = True, True, (st.malformed_reason or "unified corrupt hunk line")
    st.flush_hunk()
    st.rem_old, st.rem_new, st.can_arm, st.in_plus = 0, 0, False, False
    return False, i
def _step_uni_ext(st: _UniState, ln: str) -> bool:
    if not st.in_ext_hdr:
        return False
    def poison(msg: str) -> None:
        st.ext_bad, st.corrupt_seen = True, True
        st.bad_ext(msg) if st.op_from_ext else st.set_malformed(msg)
    if m_rf := _RENAME_FROM_RE.match(ln):
        st.flush_hunk()
        cands = _hdr_cands(m_rf.group(2), strip_p1=False)
        if st.seen_rfrom or st.has_new_mode or st.has_del_mode or (st.dg_left and not (set(cands) & set(st.dg_left))):
            poison("unified contradictory rename/copy from header")
        st.seen_rfrom, st.ext_verb, st.ext_kind = True, m_rf.group(1), ("move" if m_rf.group(1) == "rename" else "copy")
        st.ext_src, st.can_arm = cands, False
    elif m_rt := _RENAME_TO_RE.match(ln):
        dst = _hdr_cands(m_rt.group(2), strip_p1=False)
        if st.seen_rto or not st.ext_src or not dst or st.has_new_mode or st.has_del_mode or (st.dg_right and not (set(dst) & set(st.dg_right))):
            poison("unified contradictory rename/copy to header")
        st.seen_rto = True
        if st.ext_src and dst:
            if not (verb_ok := m_rt.group(1) == st.ext_verb):
                poison("unified rename/copy verb mismatch")
            bad, kind = st.ext_bad or (not verb_ok), (st.ext_kind if set(st.ext_src) != set(dst) else "update")
            st.finish_op()
            st.kind, st.src, st.dst, st.op_from_ext = kind, (st.ext_src if kind != "update" else dst), dst, True
            st.op_bad, st.op_spec, st.op_exp_mv = bad, bad, (kind != "update" and not bad)
            _arm(st.buckets, dst)
        st.ext_src, st.ext_verb, st.can_arm, st.sec_first = (), "", False, True
    elif ln.startswith(_EXT_HDR_PREFIXES):
        if ln.startswith(("new file mode ", "deleted file mode ")):
            is_new = ln.startswith("new file mode ")
            st.has_new_mode, st.has_del_mode = (st.has_new_mode or is_new), (st.has_del_mode or not is_new)
            if (st.has_del_mode if is_new else st.has_new_mode) or st.seen_rfrom or st.seen_rto or st.op_from_ext:
                poison("unified file mode conflicts with rename/mode")
    elif (ln.startswith("Binary files ") and ln.endswith(" differ")) or ln == "GIT binary patch":
        if st.seen_rfrom != st.seen_rto or st.ext_bad:
            st.op_spec, st.op_exp_mv, st.corrupt_seen = True, False, True
            st.set_malformed("unified corrupt/incomplete header before binary")
        elif st.op_from_ext:
            st.op_spec, st.op_exp_mv = True, False
        st.finish_op()
        st.clear_ext()
        st.can_arm = False
    else:
        return False
    st.in_plus = False
    return True
def parse_unified_diff(patch_text: str) -> ParsedFormat:
    lines = patch_text.splitlines()
    st, i, n = _UniState(), 0, len(lines)
    while i < n:
        if st.rem_old > 0 or st.rem_new > 0:
            done, i = _step_uni_hunk(lines, i, st)
            if done:
                continue
        ln = lines[i]
        if (m_dg := _DIFF_GIT_RE.match(ln)) or ln.startswith(_AP_HDR_PREFIXES):
            _abandon_ext(st, "next_header", finish=True)
            st.clear_ext()
            dg_t, dg_err = _parse_diff_git_line(ln[m_dg.end() :]) if m_dg else ([], None)
            if dg_err:
                st.set_malformed(dg_err)
                st.ext_bad, st.corrupt_seen = True, True
            st.dg_paths = tuple(dict.fromkeys(nc for c in dg_t if (nc := norm_rel(c))))
            st.dg_left, st.dg_right = _dg_sides(ln[m_dg.end() :], st.dg_paths) if (m_dg and not dg_err) else (st.dg_paths, st.dg_paths)
            st.can_arm, st.seen_hdr, st.in_plus, st.in_ext_hdr, st.ext_kind, st.has_diff_git = False, True, False, bool(m_dg), "", (st.has_diff_git or bool(m_dg))
        elif _step_uni_ext(st, ln):
            pass
        elif (m_old := _UNI_OLD_RE.match(ln)) and i + 1 < n and (m_new := _UNI_NEW_RE.match(lines[i + 1])):
            _start_uni_pair(st, m_old.group(1), m_new.group(1))
            i += 2
            continue
        else:
            if _UNI_OLD_RE.match(ln):
                _abandon_ext(st, "lone_old", bad_msg="unified lone --- breaks pending rename", finish=True)
                st.can_arm, st.seen_hdr, st.in_plus = False, True, False
            elif (m_new := _UNI_NEW_RE.match(ln)) and i + 1 < n and _UNIFIED_HUNK_RE.match(lines[i + 1]):
                was_orph, st.bare_plus_hdr = st.orphan_active, True
                _abandon_ext(st, "bare_plus", bad_msg="unified bare +++ breaks pending rename", finish=True)
                if cands := _hdr_cands(m_new.group(1), strip_p1=True):
                    st.kind, st.src, st.dst, st.op_spec = "update", cands, cands, True
                    _arm(st.buckets, cands)
                st.orphan_active, st.can_arm, st.seen_hdr, st.in_plus, st.is_new_file, st.sec_first = was_orph, bool(cands or was_orph), True, False, False, True
            elif (st.can_arm or not st.seen_hdr) and (hm := _UNIFIED_HUNK_RE.match(ln)):
                st.flush_hunk()
                if not st.dst and not st.dual_dst:
                    st.orphan_active = True
                    _arm(st.buckets, (_ORPHAN_KEY,))
                st.rem_old, st.rem_new, st.h_start, st.h_new_start = (int(hm.group(2)) if hm.group(2) is not None else 1), (int(hm.group(4)) if hm.group(4) is not None else 1), int(hm.group(1)), int(hm.group(3))
                st.can_arm, st.in_plus = True, False
            elif (akeys := st.active_keys()) and ln.startswith("+"):
                st.in_plus, st.can_arm, st.op_bad, st.corrupt_seen = _add_plus(st.buckets, akeys, ln[1:], st.in_plus), False, True, True
                st.set_malformed("unified plus line outside hunk")
                st.h_new.append(ln[1:])
                st.bad_keys.update(akeys)
            elif ln.startswith("\\"):
                _abandon_ext(st, "backslash", bad_msg="unified backslash breaks pending rename")
                st.in_plus = False
            else:
                if st.op_from_ext:
                    st.op_bad, st.op_spec, st.op_exp_mv = True, True, False
                    if ln != "" or i + 1 < n:
                        st.set_malformed("unified unexpected line breaks pending rename")
                _abandon_ext(st, "unexpected_line", flush=True)
                st.can_arm, st.in_plus = False, False
            st.clear_ext()
        i += 1
    if st.rem_old > 0 or st.rem_new > 0:
        st.bad_keys.update(st.active_keys())
        st.op_bad, st.corrupt_seen = True, True
        if not (st.rem_old == 1 and st.rem_new == 1 and (st.h_old or st.h_new)):
            st.set_malformed("unified truncated hunk at EOF")
    _abandon_ext(st, "eof", finish=True)
    if st.ops and (st.bare_plus_hdr or st.orphan_hunks):
        st.set_malformed("unified bare +++ without ---" if st.bare_plus_hdr else "unified preamble orphan hunk before file ops")
    orphan_b = tuple(_blocks_to_bufs(st.buckets.pop(_ORPHAN_KEY, [])))
    return ParsedFormat(tuple(st.ops), {k: _blocks_to_bufs(v) for k, v in st.buckets.items()}, orphan_b, tuple(st.orphan_hunks), frozenset(st.bad_keys), st.malformed_reason, has_diff_git=st.has_diff_git)
