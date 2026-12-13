from __future__ import annotations
from typing import Dict, List, Optional, Tuple
from onegov.patch_parse_unified import (
    ParsedFormat, PatchHunk, PatchOp, _AP_HDR_PREFIXES, _DIFF_GIT_RE, _EXT_HDR_PREFIXES,
    _ORPHAN_KEY, _RENAME_FROM_RE, _RENAME_TO_RE, _UNIFIED_HUNK_RE, _UNI_NEW_RE, _UNI_OLD_RE,
    _UniState, _abandon_ext, _add_plus, _arm, _blocks_to_bufs, _dg_sides, _hdr_cands,
    _is_dev_null, _start_uni_pair, _step_uni_ext, _step_uni_hunk, parse_unified_diff,
)
def raw_plus_orphans(patch_text: str) -> Tuple[str, ...]:
    raw_b: Dict[str, List[List[str]]] = {}
    in_p = False
    for ln in patch_text.splitlines():
        in_p = _add_plus(raw_b, (_ORPHAN_KEY,), ln[1:], in_p) if ln.startswith("+") else False
    return tuple(_blocks_to_bufs(raw_b.get(_ORPHAN_KEY, [])))
class _ApState:
    def __init__(self) -> None:
        self.buckets: Dict[str, List[List[str]]] = {}
        self.ops: List[PatchOp] = []
        self.hunks: List[PatchHunk] = []
        self.out_chunks: List[Tuple[str, bool]] = []
        self.cur_out: List[str] = []
        self.anchors, self.h_old, self.h_new, self.next_op, self.next_hid = [], [], [], 1, 1
        self.kind: Optional[str] = None
        self.src: Tuple[str, ...] = ()
        self.dst: Tuple[str, ...] = ()
        self.in_plus, self.replace_first, self.sec_first, self.in_hunk, self.pending_blanks = False, False, True, False, 0
        self.ended, self.op_bad, self.op_spec, self.op_exp_mv, self.can_move, self.malformed_reason, self.seen_begin, self.add_blank = False, False, False, True, False, "", False, False
    def flush_out(self, *, is_eof: bool = False) -> None:
        if self.cur_out:
            self.out_chunks.append(("\n".join(self.cur_out), is_eof))
            self.cur_out.clear()
    def flush_hunk(self, *, is_eof: bool = False) -> None:
        if self.dst and (self.h_old or self.h_new):
            self.hunks.append(PatchHunk(self.next_hid, -1, tuple(self.h_old), tuple(self.h_new), anchors=tuple(self.anchors), is_eof=is_eof, replace_file=self.replace_first, section_reset=self.sec_first))
            self.next_hid, self.replace_first, self.sec_first = self.next_hid + 1, False, False
        self.h_old, self.h_new = [], []
    def finish_op(self) -> None:
        self.flush_hunk()
        if self.kind and (self.dst or self.src) and (self.kind != "update" or self.hunks or self.op_bad):
            self.ops.append(PatchOp(self.next_op, self.kind, self.src, self.dst, tuple(self.hunks), bad=self.op_bad, speculative=self.op_spec, explicit_move=(self.kind == "move" and self.op_exp_mv), source_format="apply_patch"))
            self.next_op += 1
        self.kind, self.src, self.dst, self.hunks, self.anchors = None, (), (), [], []
        self.in_plus, self.replace_first, self.sec_first, self.in_hunk, self.pending_blanks = False, False, True, False, 0
        self.op_bad, self.op_spec, self.op_exp_mv, self.can_move, self.add_blank = False, False, True, False, False
    def start_op(self, kind: str, src: Tuple[str, ...], dst: Tuple[str, ...], *, spec: bool = False, exp_mv: Optional[bool] = None, bad: bool = False) -> None:
        self.kind, self.src, self.dst, self.hunks, self.anchors = kind, src, dst, [], []
        self.in_plus, self.replace_first, self.sec_first, self.in_hunk, self.pending_blanks = False, (kind == "add"), True, False, 0
        self.op_bad, self.op_spec, self.op_exp_mv = bad, (spec or self.ended), ((kind == "move") if exp_mv is None else exp_mv)
        self.can_move, self.add_blank = ((kind == "update") and not spec and not bad and not self.ended), False
        _arm(self.buckets, dst)
def _ap_move(st: _ApState, raw: str) -> None:
    cands = _hdr_cands(raw, strip_p1=False)
    if st.can_move and st.kind == "update" and not st.op_bad and not st.ended and cands:
        st.kind = "move" if (st.src and set(st.src) != set(cands)) else "update"
        st.src, st.dst, st.op_exp_mv, st.can_move = (st.src if st.kind == "move" else cands), cands, (st.kind == "move"), False
        st.anchors, st.in_plus, st.replace_first, st.sec_first, st.in_hunk, st.pending_blanks = [], False, False, True, False, 0
        _arm(st.buckets, cands)
        return
    st.malformed_reason = st.malformed_reason or "apply_patch misplaced or duplicate Move to"
    prev_dst = st.dst
    if st.kind:
        st.op_bad, st.op_spec, st.op_exp_mv = True, True, False
    st.finish_op()
    if cands:
        kind = "move" if (prev_dst and set(prev_dst) != set(cands)) else "update"
        st.start_op(kind, prev_dst if kind == "move" else cands, cands, spec=True, exp_mv=False, bad=True)
def _step_ap_body(st: _ApState, ln: str) -> None:
    if st.kind == "add":
        if ln.startswith("+"):
            if st.add_blank:
                st.op_bad, st.op_spec, st.malformed_reason = True, True, (st.malformed_reason or "apply_patch blank line in Add File")
            st.in_hunk = True
            st.h_new.append(ln[1:])
            st.in_plus = _add_plus(st.buckets, st.dst, ln[1:], st.in_plus)
        elif ln == "":
            st.add_blank, st.in_plus, st.pending_blanks = True, False, 0
        else:
            st.op_bad, st.op_spec, st.malformed_reason = True, True, (st.malformed_reason or "apply_patch non-plus line in Add File")
            st.in_plus, st.pending_blanks = False, 0
    elif ln.startswith("*** End of File"):
        st.flush_hunk(is_eof=True)
        st.anchors, st.in_plus, st.in_hunk, st.pending_blanks, st.can_move = [], False, False, 0, False
    elif ln.startswith("@@"):
        if st.h_old or st.h_new:
            st.flush_hunk()
            st.anchors = []
        if (anc := (ln[3:] if ln.startswith("@@ ") else ln[2:])).strip():
            st.anchors.append(anc)
        st.in_plus, st.in_hunk, st.pending_blanks, st.can_move = False, True, 0, False
    elif st.dst and st.in_hunk and ln == "":
        st.pending_blanks, st.in_plus, st.can_move = st.pending_blanks + 1, False, False
    elif st.dst and ln.startswith(("+", "-", " ")):
        if st.pending_blanks > 0:
            st.h_old.extend([""] * st.pending_blanks)
            st.h_new.extend([""] * st.pending_blanks)
            st.pending_blanks, st.in_plus = 0, False
        st.in_hunk, st.can_move = True, False
        if ln.startswith("+"):
            st.h_new.append(ln[1:])
            st.in_plus = _add_plus(st.buckets, st.dst, ln[1:], st.in_plus)
        else:
            st.h_old.append(ln[1:])
            st.in_plus = False
            if ln.startswith(" "):
                st.h_new.append(ln[1:])
    else:
        if st.kind in ("update", "move") and ln != "":
            st.op_bad, st.op_spec, st.op_exp_mv, st.malformed_reason = True, True, False, (st.malformed_reason or "apply_patch unrecognized line in Update File")
        st.in_plus, st.pending_blanks, st.can_move = False, 0, False
def parse_apply_patch(patch_text: str) -> ParsedFormat:
    st = _ApState()
    for ln in patch_text.splitlines():
        if st.kind is None and not ln.startswith((*_AP_HDR_PREFIXES, "*** End Patch")):
            st.cur_out.append(ln)
            if st.seen_begin and not st.ended and ln.strip():
                st.malformed_reason = st.malformed_reason or "apply_patch unexpected line between file headers"
            continue
        if ln.startswith(("*** Begin Patch", "*** End Patch")):
            st.flush_out()
            is_bg = ln.startswith("*** Begin Patch")
            dup = is_bg and (st.seen_begin or st.ended or bool(st.ops) or bool(st.kind))
            st.finish_op()
            st.seen_begin, st.ended = (st.seen_begin or is_bg), (st.ended or (not is_bg) or dup)
            if dup:
                st.malformed_reason = st.malformed_reason or "apply_patch duplicate Begin Patch"
        elif ln.startswith(("*** Delete File:", "*** Add File:", "*** Update File:")):
            st.flush_out()
            st.finish_op()
            st.malformed_reason = st.malformed_reason or ("apply_patch op after End Patch" if st.ended else "")
            if cands := _hdr_cands(ln.split(":", 1)[1], strip_p1=False):
                if ln.startswith("*** Delete File:"):
                    st.ops.append(PatchOp(st.next_op, "delete", cands, cands, (), bad=st.ended, speculative=st.ended, source_format="apply_patch"))
                    st.next_op += 1
                else:
                    is_add = ln.startswith("*** Add File:")
                    st.start_op("add" if is_add else "update", () if is_add else cands, cands, bad=st.ended)
        elif ln.startswith("*** Move to:"):
            st.flush_out()
            _ap_move(st, ln.split(":", 1)[1])
        else:
            _step_ap_body(st, ln)
    st.flush_out(is_eof=True)
    st.finish_op()
    return ParsedFormat(tuple(st.ops), {k: _blocks_to_bufs(v) for k, v in st.buckets.items()}, (), (), frozenset(), st.malformed_reason, outside_chunks=tuple(st.out_chunks))
def _parse_patch_sections(patch_text: str) -> Tuple[Dict[str, List[str]], List[str]]:
    ap, ud = parse_apply_patch(patch_text), parse_unified_diff(patch_text)
    pfiles = {k: (list(dict.fromkeys([*a, *b, f"{a[-1]}\n{b[-1]}"])) if (a and b) else list(a or b)) for k in dict.fromkeys((*ap.blocks, *ud.blocks)) for a, b in ((ap.blocks.get(k, ()), ud.blocks.get(k, ())),)}
    orphan = list(ud.orphan_blocks) or ([] if (pfiles or ap.ops or ud.ops or ud.orphan_hunks) else list(raw_plus_orphans(patch_text)))
    return pfiles, orphan
def _extract_patch_files(patch_text: str) -> Dict[str, str]:
    return {k: (v[-1] if v else "") for k, v in _parse_patch_sections(patch_text)[0].items()}
__all__ = ["ParsedFormat", "PatchHunk", "PatchOp", "_ORPHAN_KEY", "_extract_patch_files", "_is_dev_null", "_parse_patch_sections", "parse_apply_patch", "parse_unified_diff", "raw_plus_orphans"]
