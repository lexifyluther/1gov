from __future__ import annotations
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from onegov.patch_parse import ParsedFormat, PatchHunk, PatchOp, _ORPHAN_KEY
def _group_vkeys(raw_keys: Sequence[str], vfs_key: Callable[[str], str]) -> List[Tuple[str, List[str]]]:
    groups: Dict[str, List[str]] = {}
    for rk in (k for k in raw_keys if k): groups.setdefault(vfs_key(rk), []).append(rk)
    return list(groups.items())
def _merge_states(vk: str, primary: Sequence[Optional[str]], preserve: Sequence[Optional[str]], snapshots: Dict[str, List[str]]) -> List[Optional[str]]:
    all_s = list(dict.fromkeys((*preserve, *primary)))
    if len(all_s) <= 6: return all_s
    keep = list(dict.fromkeys((*all_s[:3], *all_s[-3:])))
    snapshots.setdefault(vk, []).extend(s for s in all_s if isinstance(s, str) and s not in keep)
    return keep
def _eval_del_hunks(ops: Any, states: Sequence[Optional[str]], hunks: Sequence[PatchHunk], *, skip_none: bool = False) -> Tuple[List[str], bool]:
    out, all_del = [], True
    for b in states:
        if not isinstance(b, str): all_del = all_del and skip_none
        elif hunks:
            rs, ok = ops.branches(b, hunks)
            out.extend(r for r in rs if r.strip() != "")
            all_del = all_del and bool(ok and len(rs) == 1 and rs[0] in ("", "\n"))
        elif b != "": all_del = False
    return out, all_del
def _keep_curs(out: List[str], curs: Sequence[Optional[str]], extra: Sequence[str] = ()) -> bool:
    out.extend(c for c in curs if isinstance(c, str))
    out.extend(extra)
    return False
def _replay_delete(op: PatchOp, src_grps: Sequence[Tuple[str, List[str]]], vfs: Dict[str, List[Optional[str]]], exact: Dict[str, bool], touched: Set[str], snapshots: Dict[str, List[str]], get_states: Callable[[str, Sequence[str]], List[Optional[str]]], *, ops: Any) -> None:
    can_wipe, del_only = (not op.bad) and (not op.speculative) and len(src_grps) == 1, all(not h.new_lines for h in op.hunks)
    for sk, s_rks in src_grps:
        cur = get_states(sk, s_rks)
        if can_wipe and op.source_format == "apply_patch": vfs[sk], exact[sk] = [None], True
        else:
            part_out, all_del = _eval_del_hunks(ops, cur, op.hunks, skip_none=True)
            vfs[sk], exact[sk] = ([None], exact.get(sk, True)) if (can_wipe and del_only and all_del and (op.source_format != "unified" or sk not in touched)) else (_merge_states(sk, part_out, cur, snapshots), False)
        touched.add(sk)
def _replay_add(op: PatchOp, dst_grps: Sequence[Tuple[str, List[str]]], vfs: Dict[str, List[Optional[str]]], exact: Dict[str, bool], touched: Set[str], snapshots: Dict[str, List[str]], get_states: Callable[[str, Sequence[str]], List[Optional[str]]], *, ops: Any) -> None:
    add_val, add_ok = ops.apply_text("", op.hunks) if op.hunks else ("", True)
    can_wipe = (not op.bad) and (not op.speculative) and len(dst_grps) == 1 and add_val is not None and add_ok
    for dk, d_rks in dst_grps:
        cur = get_states(dk, d_rks)
        fmt_auth = (bool(op.hunks) or all(b is None for b in cur)) if op.source_format == "apply_patch" else (dk not in touched and all(b is None for b in cur) and (not op.hunks or op.hunks[0].replace_file))
        vfs[dk], exact[dk] = ([add_val], True) if (can_wipe and fmt_auth) else (_merge_states(dk, [*(ops.apply_to_states(cur, op.hunks)[0] if op.hunks else ()), *([add_val] if add_val is not None else ())], cur, snapshots), False)
        touched.add(dk)
def _replay_move(op: PatchOp, src_grps: Sequence[Tuple[str, List[str]]], dst_grps: Sequence[Tuple[str, List[str]]], vfs: Dict[str, List[Optional[str]]], exact: Dict[str, bool], touched: Set[str], snapshots: Dict[str, List[str]], get_states: Callable[[str, Sequence[str]], List[Optional[str]]], *, ops: Any) -> None:
    can_wipe, single, is_uni = (not op.bad) and (not op.speculative), (len(src_grps) == 1 and len(dst_grps) == 1), (op.source_format == "unified")
    if len(src_grps) == 1:
        cur_s = get_states(*src_grps[0])
        (s_out_all, _, s_ok), s_prev_ex, s_missing = ops.apply_to_states(cur_s, op.hunks), exact.get(src_grps[0][0], True), all(b is None for b in cur_s)
    else: s_out_all, s_ok, s_prev_ex, s_missing = list(dict.fromkeys(x for sk, rks in src_grps for x in ops.apply_to_states(get_states(sk, rks), op.hunks)[0])), False, False, False
    if op.explicit_move:
        dst_cur = [(dk, d_rks, get_states(dk, d_rks)) for dk, d_rks in dst_grps]
        dst_empty = single and all(b is None for b in dst_cur[0][2])
        src_ok_wipe, dst_ok_wipe = (can_wipe and single and s_ok and ((not is_uni) or (dst_empty and src_grps[0][0] not in touched))), (can_wipe and single and s_ok and bool(s_out_all) and ((not is_uni) or (dst_empty and dst_cur[0][0] not in touched)))
        if op.kind == "move":
            dst_set = {dk for dk, _ in dst_grps}
            for sk, s_rks in ((sk, rks) for sk, rks in src_grps if sk not in dst_set):
                vfs[sk], exact[sk] = ([None], s_prev_ex) if src_ok_wipe else (get_states(sk, s_rks), False)
                touched.add(sk)
        for dk, d_rks, cur_d in dst_cur:
            vfs[dk], exact[dk] = (list(dict.fromkeys(s_out_all))[:6], s_prev_ex) if dst_ok_wipe else (_merge_states(dk, s_out_all, cur_d, snapshots), False)
            touched.add(dk)
        return
    for dk, d_rks in dst_grps:
        cur_d = get_states(dk, d_rks)
        (_, d_branch, d_ok), mv_ok = ops.apply_to_states(cur_d, op.hunks), (can_wipe and single and ((not is_uni) or (dk not in touched)))
        if mv_ok and all(b is None for b in cur_d) and s_ok and s_out_all: vfs[dk], exact[dk] = list(dict.fromkeys(s_out_all))[:6], s_prev_ex
        elif mv_ok and d_ok and s_missing: vfs[dk], exact[dk] = _merge_states(dk, s_out_all, d_branch, snapshots), (exact.get(dk, True) and (s_ok or not s_out_all))
        else: vfs[dk], exact[dk] = _merge_states(dk, [*d_branch, *s_out_all], cur_d, snapshots), False
        touched.add(dk)
def _replay_op(op: PatchOp, src_grps: Sequence[Tuple[str, List[str]]], dst_grps: Sequence[Tuple[str, List[str]]], vfs: Dict[str, List[Optional[str]]], exact: Dict[str, bool], touched: Set[str], snapshots: Dict[str, List[str]], get_states: Callable[[str, Sequence[str]], List[Optional[str]]], *, ops: Any) -> None:
    if op.kind == "delete": _replay_delete(op, src_grps, vfs, exact, touched, snapshots, get_states, ops=ops)
    elif op.kind == "add": _replay_add(op, dst_grps, vfs, exact, touched, snapshots, get_states, ops=ops)
    elif op.kind in ("move", "copy"): _replay_move(op, src_grps, dst_grps, vfs, exact, touched, snapshots, get_states, ops=ops)
    elif op.kind == "update" and (op.hunks or op.bad):
        can_wipe = (not op.bad) and (not op.speculative) and len(dst_grps) == 1
        for dk, d_rks in dst_grps:
            cur = get_states(dk, d_rks)
            if op.hunks:
                out_s, branch, all_ok = ops.apply_to_states(cur, op.hunks)
                vfs[dk], exact[dk] = (list(dict.fromkeys(out_s))[:6], exact.get(dk, True)) if (can_wipe and all_ok and out_s) else (_merge_states(dk, branch, cur, snapshots), False)
            else: vfs[dk], exact[dk] = cur, False
            touched.add(dk)
def _step_dual_lanes(op: PatchOp, s_grps: Sequence[Tuple[str, List[str]]], d_grps: Sequence[Tuple[str, List[str]]], lane0: Dict[str, Optional[str]], lane1: Optional[Dict[str, Optional[str]]], read_disk: Callable[[str, Sequence[str]], Optional[str]], pre_touched: Set[str], snapshots: Dict[str, List[str]], orig_s: int = -1, orig_d: int = -1, *, ops: Any) -> None:
    if op.bad or op.speculative: return
    is_uni, s_n, d_n, get_b, snap, pairs = (op.source_format == "unified"), (len(s_grps) if orig_s < 0 else orig_s), (len(d_grps) if orig_d < 0 else orig_d), (lambda ln, vk, rks: None if ln is None else (ln[vk] if vk in ln else read_disk(vk, rks))), (lambda k, v: snapshots.setdefault(k, []).append(v)), (lambda a, b: (a,) if lane1 is None else (a, b))
    if op.kind == "delete":
        single_s, del_o = (s_n == 1), all(not h.new_lines for h in op.hunks)
        if op.source_format == "apply_patch":
            for ln in (pairs(lane0, lane1) if (single_s and s_grps) else ()): ln[s_grps[0][0]] = None
            return
        for sk, s_rks in s_grps:
            b0, b1, can_w = get_b(lane0, sk, s_rks), get_b(lane1, sk, s_rks), (single_s and sk not in pre_touched and del_o)
            if not op.hunks:
                for ln, b in pairs((lane0, b0), (lane1, b1)):
                    if can_w and b in (None, ""): ln[sk] = None
            else:
                r0, ok0, r1, ok1 = ops.run_pair(b0, b1, op.hunks)
                for ln, b, r, ok in pairs((lane0, b0, r0, ok0), (lane1, b1, r1, ok1)):
                    if b is None: continue
                    if can_w and ok and r in ("", "\n"): ln[sk] = None
                    else:
                        if not ok: snap(sk, b)
                        if r is not None and r.strip() != "": ln[sk] = r
        return
    if op.kind == "add":
        (av0, aok0, av1, aok1), single_d = ops.run_pair("", None if lane1 is None else "", op.hunks), (d_n == 1)
        for dk, d_rks in d_grps:
            for ln, b, av, aok in pairs((lane0, get_b(lane0, dk, d_rks), av0, aok0), (lane1, get_b(lane1, dk, d_rks), av1, aok1)):
                if is_uni:
                    if av is not None and b is None and dk not in pre_touched and (not op.hunks or op.hunks[0].replace_file): ln[dk] = av
                    elif av is not None: snap(dk, av)
                elif av is not None and aok and (bool(op.hunks) or b is None):
                    if isinstance(b, str) and not single_d: snap(dk, b)
                    ln[dk] = av
                elif b is not None and op.hunks:
                    r, ok, _ = ops.run_lane(b, op.hunks, ln is lane1)
                    if not ok: snap(dk, b)
                    if r is not None: ln[dk] = r
        return
    is_mc = op.kind in ("move", "copy")
    sb0, sb1 = (next((v for sk, rks in s_grps if (v := get_b(lane0, sk, rks)) is not None), None) if is_mc else None), (next((v for sk, rks in s_grps if (v := get_b(lane1, sk, rks)) is not None), None) if (is_mc and lane1 is not None) else None)
    sr0, sok0, sr1, sok1 = ops.run_pair(sb0, sb1, op.hunks) if (is_mc and (sb0 is not None or sb1 is not None)) else (None, False, None, False)
    if is_mc and op.explicit_move:
        single, d_emp = (s_n == 1 and d_n == 1), (s_n == 1 and d_n == 1 and bool(d_grps) and (get_b(lane0, *d_grps[0]) is None) and (lane1 is None or get_b(lane1, *d_grps[0]) is None))
        for dk, d_rks in d_grps:
            for ln, sr, sok in pairs((lane0, sr0, sok0), (lane1, sr1, sok1)):
                if sr is None: continue
                bd = get_b(ln, dk, d_rks)
                if (not is_uni) or (bd is None and dk not in pre_touched):
                    if isinstance(bd, str) and (not single or not sok): snap(dk, bd)
                    ln[dk] = sr
                else: snap(dk, sr)
        if op.kind == "move" and single and s_grps and d_grps and s_grps[0][0] != d_grps[0][0] and sok0 and sr0 is not None and (lane1 is None or (sok1 and sr1 is not None)) and ((not is_uni) or (d_emp and d_grps[0][0] not in pre_touched and s_grps[0][0] not in pre_touched)):
            for ln in pairs(lane0, lane1): ln[s_grps[0][0]] = None
        return
    if op.kind != "update" and not is_mc: return
    for dk, d_rks in d_grps:
        b0, b1 = get_b(lane0, dk, d_rks), get_b(lane1, dk, d_rks)
        if is_mc:
            for b, sb in pairs((b0, sb0), (b1, sb1)):
                if isinstance(b, str) and ((is_uni and dk in pre_touched) or s_n != 1 or sb is not None): snap(dk, b)
        r0, ok0, r1, ok1 = ops.run_pair(b0, b1, op.hunks) if (op.hunks and (b0 is not None or b1 is not None)) else (None, False, None, False)
        for ln, b, r, ok, sr in pairs((lane0, b0, r0, ok0, sr0), (lane1, b1, r1, ok1, sr1)):
            if b is not None and op.hunks:
                if not ok: snap(dk, b)
                if r is not None: ln[dk] = r
                if sr is not None: snap(dk, sr)
            elif b is None and sr is not None:
                if not (is_uni and dk in pre_touched): ln[dk] = sr
                else: snap(dk, sr)
def _step_lanes(ops: Any, op: PatchOp, sg: Sequence[Tuple[str, List[str]]], dg: Sequence[Tuple[str, List[str]]], lane0: Dict[str, Optional[str]], lane1: Dict[str, Optional[str]], lane_p0: Dict[str, Optional[str]], t_set: Set[str], p0_t: Set[str], read_disk: Callable[[str, Sequence[str]], Optional[str]], snaps: Dict[str, List[str]], upd_t: bool) -> None:
    _step_dual_lanes(op, sg, dg, lane0, lane1, read_disk, t_set, snaps, ops=ops)
    _step_dual_lanes(op, sg[:1], dg[:1], lane_p0, None, read_disk, p0_t, snaps, len(sg), len(dg), ops=ops)
    if upd_t: t_set.update(k for k, _ in (*sg, *dg))
    p0_t.update(k for k, _ in (*sg[:1], *dg[:1]))
def _agg_mv_upd(op: PatchOp, hks: Sequence[PatchHunk], cln: bool, is_uni: bool, uni_seen: bool, src_ext: bool, d_grps: Sequence[Tuple[str, List[str]]], curs: List[Optional[str]], any_r: bool, all_ok: bool, out: List[str], get_mem: Callable[[Sequence[str]], List[str]], put_mem: Callable[[Sequence[str], Sequence[str], bool], None], cap_c: Callable[[Sequence[Optional[str]], Sequence[Optional[str]]], List[Optional[str]]], *, ops: Any) -> Tuple[List[Optional[str]], bool, bool]:
    d_ks, has_s, uni_rep = [k for k, _ in d_grps], any(isinstance(c, str) for c in curs), (is_uni and op.kind in ("move", "copy") and uni_seen)
    if op.kind in ("move", "copy") and op.explicit_move:
        blk, src_txts = (uni_rep or (is_uni and has_s)), get_mem(op.src_keys)
        if blk: all_ok = _keep_curs(out, curs)
        if src_txts:
            m_outs, m_ok = ops.apply_hunks_list(src_txts, hks)
            any_r = any_r or bool(m_outs)
            put_mem(d_ks, m_outs, cln and m_ok and not blk)
            if cln and not blk and m_ok and len(m_outs) == 1: return list(m_outs), any_r, all_ok
            out.extend(m_outs)
            all_ok = _keep_curs(out, curs)
            return (cap_c(m_outs, curs) if m_outs else list(curs)), any_r, all_ok
        all_ok = _keep_curs(out, curs)
        if hks and (rs := (ap_r := ops.apply_to_states(curs, hks))[0]):
            out.extend(rs)
            curs, any_r = cap_c(ap_r[1] if (not cln or not ap_r[2] or blk) else rs, curs if (not cln or not ap_r[2] or blk) else ()), True
        return curs, any_r, all_ok
    blk, src_txts = (op.kind in ("move", "copy") and (uni_rep or (src_ext and has_s))), (get_mem(op.src_keys) if op.kind in ("move", "copy") else [])
    if blk or (not hks and not cln): all_ok = _keep_curs(out, curs)
    (m_outs, m_ok), rs = (ops.apply_hunks_list(src_txts, hks) if (src_txts and (not has_s or src_ext)) else ([], False)), []
    if not has_s and m_outs:
        any_r = True
        if cln and not blk and m_ok and len(m_outs) == 1: curs = list(m_outs)
        else:
            out.extend(m_outs)
            curs, all_ok = cap_c(m_outs, curs), False
    else:
        if hks:
            rs, br, ok = ops.apply_to_states(curs, hks)
            if rs and cln and ok and not blk: curs, any_r = cap_c(rs, ()), True
            elif rs: all_ok, curs, any_r = _keep_curs(out, curs, rs), cap_c(br, curs), True
            else: all_ok = _keep_curs(out, curs)
        if m_outs:
            out.extend(m_outs)
            curs, any_r = cap_c(m_outs, curs), True
    if d_ks and op.kind in ("move", "copy"): put_mem(d_ks, list(dict.fromkeys([*m_outs, *rs])), cln and not blk)
    elif d_grps and op.kind == "update" and hks:
        for k, rks in d_grps:
            if ub := get_mem(rks):
                (u_outs, u_ok), s_d = ops.apply_hunks_list(ub, hks), (len(d_grps) == 1)
                put_mem([k], u_outs if (cln and u_ok and s_d) else [*u_outs, *ub], cln and u_ok and s_d)
    return curs, any_r, all_ok
def _replay_agg_seq(base: Optional[str], ops_seq: Sequence[PatchOp], vkey: Callable[[str], str], read_disk: Callable[[str], Optional[str]], *, extra_hunks: Sequence[PatchHunk] = (), ops: Any) -> Tuple[List[str], bool]:
    curs, all_ok, any_r, seen, seen_vks, out, v_mem = [base], True, False, set(), set(), [], {}
    snaps, cap_c = {"": out}, (lambda pri, pre: _merge_states("", pri, pre, snaps))
    get_mem = lambda rks: list(dict.fromkeys(t for rk in rks if rk for t in (v_mem[vkey(rk)] if vkey(rk) in v_mem else (read_disk(rk),)) if t is not None))
    def put_mem(ks: Sequence[str], vs: Sequence[str], rep: bool) -> None:
        if not ks or not vs: return
        u = list(dict.fromkeys(vs))
        for k in ks:
            av = u if (rep and len(ks) == 1) else list(dict.fromkeys([*v_mem.get(k, ()), *u]))
            v_mem[k] = av if len(av) <= 6 else list(dict.fromkeys((*av[:3], *av[-3:])))
    for op in ops_seq:
        hks = tuple(h for h in op.hunks if h.hunk_id not in seen)
        seen.update(h.hunk_id for h in hks)
        cln, is_uni, d_grps, s_vks = (not op.bad) and (not op.speculative), (op.source_format == "unified"), _group_vkeys(op.dst_keys, vkey), {vkey(k) for k in op.src_keys if k}
        d_ks, sk1, has_s, uni_rep = [k for k, _ in d_grps], (next(iter(s_vks)) if len(s_vks) == 1 else ""), any(isinstance(c, str) for c in curs), (is_uni and op.kind in ("add", "delete", "move", "copy") and bool(seen_vks))
        src_ext = op.kind in ("move", "copy") and (not op.explicit_move) and any((sv := vkey(sk)) not in set(d_ks) and (sv in seen_vks or read_disk(sk) is not None) for sk in op.src_keys if sk)
        if op.kind == "delete":
            wipe = cln and (op.source_format == "apply_patch" or (not uni_rep and not op.hunks and all(c == "" for c in curs)))
            ne, all_del = _eval_del_hunks(ops, curs, hks, skip_none=False) if (not wipe and is_uni and hks and has_s) else ([], False)
            if wipe or (cln and not uni_rep and is_uni and hks and has_s and all(not h.new_lines for h in hks) and all_del):
                curs, any_r = [""], True
                if sk1: v_mem[sk1] = []
            elif is_uni and hks and has_s: all_ok, curs, any_r = _keep_curs(out, curs, ne), cap_c(ne, curs), (any_r or bool(ne))
            else: all_ok = _keep_curs(out, curs)
        elif op.kind == "add":
            add_rs, add_ok = ops.branches("", hks) if hks else ([""], True)
            if is_uni and (has_s or uni_rep):
                rs, all_ok = (add_rs or (ops.apply_to_states(curs, hks)[0] if (hks and has_s) else [])), _keep_curs(out, curs)
                if rs:
                    out.extend(rs)
                    curs, any_r = cap_c(rs, curs), True
                    put_mem(d_ks, rs, False)
            else:
                fa = (op.source_format == "apply_patch" and bool(hks)) or (bool(hks) and hks[0].replace_file) or (not op.hunks and not has_s)
                if cln and fa and add_rs and add_ok and len(add_rs) == 1:
                    curs, any_r = list(add_rs), True
                    put_mem(d_ks, add_rs, True)
                elif cln and fa and add_rs:
                    all_ok, curs, any_r = _keep_curs(out, curs, add_rs), cap_c(add_rs, curs), True
                    put_mem(d_ks, add_rs, False)
                elif hks and has_s:
                    rs, br, _ = ops.apply_to_states(curs, hks)
                    all_ok, curs, any_r = (_keep_curs(out, curs, rs), cap_c(br, curs), True) if rs else (_keep_curs(out, curs), curs, any_r)
                else: all_ok = _keep_curs(out, curs)
                if miss := [k for k in d_ks if k not in v_mem]: put_mem(miss, add_rs, len(d_ks) == 1)
        else: curs, any_r, all_ok = _agg_mv_upd(op, hks, cln, is_uni, bool(seen_vks), src_ext, d_grps, curs, any_r, all_ok, out, get_mem, put_mem, cap_c, ops=ops)
        seen_vks.update(d_ks, s_vks)
    if eh := tuple(h for h in extra_hunks if h.hunk_id not in seen):
        rs, br, ok = ops.apply_to_states(curs, eh)
        if rs and ok: curs, any_r = cap_c(rs, ()), True
        elif rs: all_ok, curs, any_r = _keep_curs(out, curs, rs), cap_c(br, curs), True
        else: all_ok = _keep_curs(out, curs)
    if any_r: _keep_curs(out, curs)
    return list(dict.fromkeys(out)), all_ok
def _simulate_format_agg(parsed: ParsedFormat, existing: Optional[str], is_py: bool, vkey: Callable[[str], str], repo_real: Optional[Path], s_real: Optional[Path], base_cwd: Optional[Path], *, ops: Any) -> List[str]:
    fb = ops.expand_py_dedent(ops.collect_fallback_bufs([v for v in parsed.blocks.values() if v] + ([list(parsed.orphan_blocks)] if parsed.orphan_blocks else [])), is_py)
    hunked_keys, orphan_out = {k for op in parsed.ops if op.hunks for k in op.dst_keys}, ((_ORPHAN_KEY in parsed.bad_keys) or (bool(parsed.orphan_blocks) and not parsed.orphan_hunks))
    has_bad = bool(parsed.bad_keys) or any(op.bad or op.speculative for op in parsed.ops) or orphan_out or (bool(parsed.orphan_hunks) and bool(parsed.ops)) or any(v and k not in hunked_keys for k, v in parsed.blocks.items())
    recons, d_cache = [], {}
    read_disk = lambda rk: d_cache[rk] if rk in d_cache else d_cache.setdefault(rk, ops.read_disk(rk, repo_real, s_real, base_cwd))
    def record(rec: object, ok: bool) -> None:
        nonlocal has_bad
        recons.extend([rec] if isinstance(rec, str) else (rec if isinstance(rec, list) else ()))
        has_bad = has_bad or (not ok)
    vk_grps: Dict[str, List[PatchOp]] = {}
    for op in parsed.ops:
        for vk in sorted({vkey(k) for k in ((*op.dst_keys, *(sk for sk in op.src_keys if op.explicit_move or read_disk(sk) is not None)) if op.dst_keys else op.src_keys) if k}): vk_grps.setdefault(vk, []).append(op)
    uniq_grps = list({tuple(op.op_id for op in g): g for g in vk_grps.values()}.values())
    multi_tgt = any(len(g) < len(parsed.ops) for g in uniq_grps)
    if parsed.ops:
        lane0, lane1, lane_p0, l_t, p0_t, l_sn = {}, {}, {}, set(), set(), {}
        rd_agg = lambda vk, rks: next((t for rk in rks if (t := read_disk(rk)) is not None), existing if (len(vk_grps) == 1 and vk in vk_grps) else None)
        for op in parsed.ops: _step_lanes(ops, op, _group_vkeys(op.src_keys, vkey), _group_vkeys(op.dst_keys, vkey), lane0, lane1, lane_p0, l_t, p0_t, rd_agg, l_sn, True)
        d_all = tuple(dict.fromkeys(vkey(k) for op in parsed.ops for k in op.dst_keys if k))
        recons.extend([*(v for k in d_all for d in (lane0, lane1, lane_p0) if isinstance((v := d.get(k)), str)), *(s for k in d_all for s in l_sn.get(k, ()))])
        c_recs, c_ok = _replay_agg_seq(existing, parsed.ops, vkey, read_disk, ops=ops)
        record(c_recs, c_ok)
        if multi_tgt:
            if non_ad := [op for op in parsed.ops if op.kind not in ("add", "delete") and op.hunks]: record(*ops.run_hunk_seq(existing, non_ad, strip_replace=True))
            for g_ops in uniq_grps: record(*_replay_agg_seq(existing, g_ops, vkey, read_disk, ops=ops))
        if multi_tgt or not c_ok or has_bad:
            comb_b = existing if existing is not None else ("" if any(op.kind == "add" for op in parsed.ops) else None)
            if len(parsed.ops) > 1 or parsed.orphan_hunks: record(*ops.run_hunk_seq(comb_b, parsed.ops, strip_replace=True, extra_hunks=parsed.orphan_hunks))
            for op in (o for o in parsed.ops if o.hunks):
                record(*ops.run_hunk_seq(existing, (op,)))
                if op.kind == "add": record(*ops.run_hunk_seq("", (op,)))
    if parsed.orphan_hunks:
        record(*ops.run_hunk_seq(existing, (), extra_hunks=parsed.orphan_hunks))
        if parsed.ops: record(*_replay_agg_seq(existing, parsed.ops, vkey, read_disk, extra_hunks=parsed.orphan_hunks, ops=ops))
    return (list(dict.fromkeys(recons)) if not has_bad else list(dict.fromkeys([*recons, *fb]))) if recons else fb
def _simulate_format_vfs(parsed: ParsedFormat, tgt_vk: str, vfs_key: Callable[[str], str], existing: Optional[str], is_py: bool, repo_real: Optional[Path], s_real: Optional[Path], base_cwd: Optional[Path], *, ops: Any) -> List[str]:
    vfs, lane0, lane1, lane_p0, exact, touched, p0_t, snapshots = {}, {}, {}, {}, {}, set(), set(), {}
    read_disk = lambda vk, rks: existing if (vk == tgt_vk and existing is not None) else next((t for rk in rks if (t := ops.read_disk(rk, repo_real, s_real, base_cwd)) is not None), None)
    get_states = lambda vk, rks: list(vfs[vk]) if vk in vfs else ([t] if (t := read_disk(vk, rks)) is not None else [None])
    for op in parsed.ops:
        s_grps, d_grps = _group_vkeys(op.src_keys, vfs_key), _group_vkeys(op.dst_keys, vfs_key)
        _step_lanes(ops, op, s_grps, d_grps, lane0, lane1, lane_p0, touched, p0_t, read_disk, snapshots, False)
        _replay_op(op, s_grps, d_grps, vfs, exact, touched, snapshots, get_states, ops=ops)
    if parsed.orphan_hunks:
        cur = get_states(tgt_vk, ())
        out_s, branch, all_ok = ops.apply_to_states(cur, parsed.orphan_hunks)
        vfs[tgt_vk], exact[tgt_vk] = (list(dict.fromkeys(out_s))[:6], exact.get(tgt_vk, True)) if (not parsed.ops and tgt_vk not in touched and all_ok and out_s) else (_merge_states(tgt_vk, [*branch, *(ops.branches(existing, parsed.orphan_hunks)[0] if (existing is not None and tgt_vk in touched) else ())], cur, snapshots), False)
        touched.add(tgt_vk)
    fb = ops.expand_py_dedent(ops.collect_fallback_bufs([v for k, v in parsed.blocks.items() if v and vfs_key(k) == tgt_vk] + ([list(parsed.orphan_blocks)] if parsed.orphan_blocks else [])), is_py)
    bad_tgt, snaps, orphan_out = any(vfs_key(k) == tgt_vk for k in parsed.bad_keys if k != _ORPHAN_KEY), snapshots.get(tgt_vk, ()), ((_ORPHAN_KEY in parsed.bad_keys) or (bool(parsed.orphan_blocks) and not parsed.orphan_hunks))
    if tgt_vk in touched:
        cur_strs, lane_s = [s for s in vfs.get(tgt_vk, ()) if isinstance(s, str)], [v for d in (lane0, lane1, lane_p0) if isinstance((v := d.get(tgt_vk)), str)]
        return list(dict.fromkeys([*cur_strs, *lane_s, *snaps])) if (exact.get(tgt_vk, False) and not bad_tgt and not orphan_out) else list(dict.fromkeys([*cur_strs, *lane_s, *snaps, *fb]))
    return list(dict.fromkeys([*snaps, *fb]))
