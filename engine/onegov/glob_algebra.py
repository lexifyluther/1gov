"""Exact POSIX glob regex, segment overlap & symbolic-automata inclusion algebra (I1/I15)."""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, List, Set, Tuple

_UNI_MAX = 0x110000
_EXCL_CPS = (10, 47)  # '\n' and '/' never match within a path segment
_RE_CHAR_CLASS_ESC = set(r"\-[]^")


def _norm_glob_str(path: str) -> str:
    s = re.sub(r"/{2,}", "/", path.strip("\r\n").strip("\"'`").replace("\\", "/"))
    lead = "/" if s.startswith("/") else ""
    trail = "/" if s.endswith("/") and s != "/" else ""
    segs = [seg for seg in s.split("/") if seg and seg != "."]
    return (lead + "/".join(segs) + trail) if segs else lead


def _find_bracket_end(pat: str, i: int) -> int:
    """Locate POSIX FNM_PATHNAME closing ']' (returns -1 if unclosed or '/' precedes ']')."""
    n, start = len(pat), i + 1
    if start < n and pat[start] in ("!", "^"):
        start += 1
    if start < n and pat[start] == "]":
        start += 1
    if start >= n:
        return -1
    end = pat.find("]", start)
    slash = pat.find("/", i + 1)
    return -1 if (end == -1 or (slash != -1 and slash < end)) else end


def _parse_bracket_spec(inner: str) -> Tuple[bool, List[Tuple[str, str]]]:
    """Parse POSIX bracket inner text into (negated, [(lo, hi), ...]) without raising re.error."""
    neg = inner[:1] in ("!", "^")
    body = inner[1:] if neg else inner
    ranges: List[Tuple[str, str]] = []
    k, m = 0, len(body)
    while k < m:
        if k + 2 < m and body[k + 1] == "-":
            lo, hi = body[k], body[k + 2]
            if ord(lo) <= ord(hi):
                ranges.append((lo, hi))
            k += 3
        else:
            ranges.append((body[k], body[k]))
            k += 1
    return neg, ranges


def _escape_cc(ch: str) -> str:
    return ("\\" + ch) if ch in _RE_CHAR_CLASS_ESC else ch


def _subtract_excluded(lo: int, hi: int) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    cur = lo
    for ex in _EXCL_CPS:
        if cur <= ex <= hi:
            if cur < ex:
                out.append((cur, ex - 1))
            cur = ex + 1
    if cur <= hi:
        out.append((cur, hi))
    return out


def _seg_to_regex(seg: str) -> str:
    """Compile one path segment from the exact same _parse_seg_ast used by overlap/subset."""
    parts: List[str] = []
    for kind, val in _parse_seg_ast(seg):
        if kind == "*":
            parts.append(r"[^/\n]*")
        elif kind == "?":
            parts.append(r"[^/\n]")
        elif kind == "c":
            parts.append(r"(?!x)x" if val in _EXCL_CPS else re.escape(chr(val)))
        else:
            neg, ranges = val
            pieces: List[str] = []
            for lo_i, hi_i in ranges:
                for slo, shi in _subtract_excluded(lo_i, hi_i):
                    lo, hi = chr(slo), chr(shi)
                    pieces.append(_escape_cc(lo) if slo == shi else f"{_escape_cc(lo)}-{_escape_cc(hi)}")
            parts.append((r"[^/\n]" if neg else r"(?!x)x") if not pieces else f"(?![/\\n])[{'^' if neg else ''}{''.join(pieces)}]")
    return "".join(parts)


@lru_cache(maxsize=512)
def glob_to_regex(pattern: str) -> re.Pattern:
    """Single-AST POSIX FNM_PATHNAME glob regex compiled directly from _path_segs (I15)."""
    is_abs, segs = _is_abs_glob(pattern), _path_segs(pattern)
    if not segs:
        return re.compile(r"\A/\Z" if is_abs else r"\A(?!x)x\Z")
    parts = [r"\A/" if segs == ("**",) else r"\A/(?!\Z)"] if is_abs else [r"\A(?!/)(?:"]
    if segs == ("**",):
        parts.append(".*")
    else:
        for k, seg in enumerate(segs):
            if seg == "**":
                if k == len(segs) - 1:
                    parts.append("/.*" if k > 0 else ".*")
                else:
                    parts.append("/(?:.*/)?" if k > 0 else "(?:.*/)?")
            else:
                if k > 0 and segs[k - 1] != "**":
                    parts.append("/")
                parts.append(_seg_to_regex(seg))
    return re.compile("".join(parts) + (r"\Z" if is_abs else r")\Z"))


def glob_match(rel_path: str, pattern: str, *, dir_prefix: bool = False) -> bool:
    p, pat = _norm_glob_str(rel_path), _norm_glob_str(pattern)
    if not p or not pat or "\n" in p:
        return False
    if dir_prefix and pat != "/" and not any(c in pat for c in "*?["):
        base = pat.rstrip("/")
        return p == base or p.startswith(base + "/")
    return bool(glob_to_regex(pat).match(p))


def _parse_seg_ast(seg: str) -> List[Tuple[str, Any]]:
    ast: List[Tuple[str, Any]] = []
    i, n = 0, len(seg)
    while i < n:
        if seg[i] == "*":
            if not ast or ast[-1][0] != "*":
                ast.append(("*", None))
            i += 1
        elif seg[i] == "?":
            ast.append(("?", None)); i += 1
        elif seg[i] == "[":
            j = _find_bracket_end(seg, i)
            if j == -1:
                ast.append(("c", ord("["))); i += 1
            else:
                neg, ranges = _parse_bracket_spec(seg[i + 1 : j])
                ast.append(("b", (neg, [(ord(lo), ord(hi)) for lo, hi in ranges]))); i = j + 1
        else:
            ast.append(("c", ord(seg[i]))); i += 1
    return ast


def _seg_compile_pair(s1: str, s2: str) -> Tuple[Tuple[Tuple[str, Any], ...], Tuple[Tuple[str, Any], ...], frozenset]:
    """Exact Symbolic-Automata interval partition across all 1,114,112 Unicode codepoints (I15)."""
    a1, a2 = _parse_seg_ast(s1), _parse_seg_ast(s2)
    pts = {0, 10, 11, 47, 48, _UNI_MAX}
    for ast in (a1, a2):
        for kind, val in ast:
            if kind == "c":
                pts.add(val); pts.add(val + 1)
            elif kind == "b":
                for lo, hi in val[1]:
                    pts.add(lo); pts.add(hi + 1)
    spts = sorted(pts)
    reps = tuple(a for a, b in zip(spts, spts[1:]) if a < b and a not in _EXCL_CPS)
    univ = frozenset(reps)
    def _tok(ast: List[Tuple[str, Any]]) -> Tuple[Tuple[str, Any], ...]:
        out: List[Tuple[str, Any]] = []
        for kind, val in ast:
            if kind == "*":
                out.append(("*", None))
            elif kind == "?":
                out.append(("s", univ))
            elif kind == "c":
                out.append(("s", frozenset((val,)) if val in univ else frozenset()))
            else:
                neg, ranges = val
                m = {r for r in reps if any(lo <= r <= hi for lo, hi in ranges)}
                out.append(("s", frozenset(univ - m) if neg else frozenset(m)))
        return tuple(out)
    return _tok(a1), _tok(a2), univ


def _seg_overlap(s1: str, s2: str) -> bool:
    if s1 == s2 and "[" not in s1:
        return True
    t1, t2, _ = _seg_compile_pair(s1, s2)
    @lru_cache(maxsize=None)
    def dp(i: int, j: int) -> bool:
        if i == len(t1) and j == len(t2):
            return True
        if i < len(t1) and t1[i][0] == "*" and (dp(i + 1, j) or (j < len(t2) and (t2[j][0] == "*" or bool(t2[j][1])) and dp(i, j + 1))):
            return True
        if j < len(t2) and t2[j][0] == "*" and (dp(i, j + 1) or (i < len(t1) and (t1[i][0] == "*" or bool(t1[i][1])) and dp(i + 1, j))):
            return True
        return i < len(t1) and j < len(t2) and t1[i][0] == t2[j][0] == "s" and bool(t1[i][1] & t2[j][1]) and dp(i + 1, j + 1)
    return dp(0, 0)


@lru_cache(maxsize=512)
def _seg_subset(sub: str, sup: str) -> bool:
    """Exact automata-theoretic segment inclusion L(sub) <= L(sup) via NFA powerset BFS."""
    if sub == sup or sup == "*":
        return True
    t1, t2, univ = _seg_compile_pair(sub, sup)
    n1, n2 = len(t1), len(t2)
    def _eps2(st: Set[int]) -> frozenset:
        res, q = set(st), list(st)
        while q:
            j = q.pop()
            if j < n2 and t2[j][0] == "*" and (j + 1) not in res:
                res.add(j + 1); q.append(j + 1)
        return frozenset(res)
    def _step2(st: frozenset, ch: int) -> frozenset:
        return _eps2({j if t2[j][0] == "*" else j + 1 for j in st if j < n2 and (t2[j][0] == "*" or ch in t2[j][1])})
    sets2 = [tok[1] for tok in t2 if tok[0] == "s"]
    reps = tuple({tuple(ch in s for s in sets2): ch for ch in univ}.values())
    start = (0, _eps2({0}))
    vis, stack = {start}, [start]
    while stack:
        i, s2 = stack.pop()
        if i == n1 and n2 not in s2:
            return False
        if i < n1:
            if t1[i][0] == "*":
                cands = [(i + 1, s2), *((i, _step2(s2, ch)) for ch in reps)]
            else:
                lreps = {tuple(ch in s for s in sets2): ch for ch in t1[i][1]}.values()
                cands = [(i + 1, _step2(s2, ch)) for ch in lreps]
            for ns in cands:
                if ns not in vis:
                    vis.add(ns); stack.append(ns)
    return True


def _is_abs_glob(p: str) -> bool:
    return _norm_glob_str(p).startswith("/")


def _path_nonempty(segs: Tuple[str, ...]) -> bool:
    return all(s == "**" or _seg_overlap("*", s) for s in segs)


def _path_segs(p: str) -> Tuple[str, ...]:
    n = _norm_glob_str(p)
    if not n or n == "/":
        return ()
    if n.endswith("/"):
        n += "**"
    out: List[str] = []
    for s in n.split("/"):
        if not s or s == ".":
            continue
        if s != "**" and set(s) == {"*"}:
            s = "*"
        if s == "**" and out and out[-1] == "**":
            continue
        out.append(s)
    return tuple(out)


def _subset_segs(p: str) -> Tuple[str, ...]:
    segs = _path_segs(p)
    return (*segs[:-1], "*", "**") if (len(segs) > 1 and segs[-1] == "**") else segs


def glob_is_subset(sub: str, sup: str) -> bool:
    """Sound path-level glob inclusion: returns True ONLY if L(sub) <= L(sup) (I1/I15)."""
    a1, a2, s1, s2 = _is_abs_glob(sub), _is_abs_glob(sup), _subset_segs(sub), _subset_segs(sup)
    if a1 != a2:
        return False
    if not s1:
        return (not a1) or (not s2) or all(x == "**" for x in s2)
    if not s2:
        return not _path_nonempty(s1)
    if not _path_nonempty(s1):
        return True
    if s1 == s2 or s2 == ("**",) or (not a1 and s2 == ("**", "*")):
        return True
    n1, n2 = len(s1), len(s2)
    def _eps2(st: Set[int]) -> frozenset:
        res, q = set(st), list(st)
        while q:
            j = q.pop()
            if j < n2 and s2[j] == "**" and (j + 1) not in res:
                res.add(j + 1); q.append(j + 1)
        return frozenset(res)
    start = (0, _eps2({0}))
    vis, stack = {start}, [start]
    while stack:
        i, st2 = stack.pop()
        if i == n1 and n2 not in st2:
            return False
        if i < n1:
            if s1[i] == "**":
                step_any = _eps2({(j if s2[j] == "**" else j + 1) for j in st2 if j < n2 and s2[j] in ("**", "*")})
                cands = [(i + 1, st2), (i, step_any)]
            else:
                nxt2 = {j if s2[j] == "**" else j + 1 for j in st2 if j < n2 and (s2[j] == "**" or _seg_subset(s1[i], s2[j]))}
                cands = [(i + 1, _eps2(nxt2))]
            for ns in cands:
                if ns not in vis:
                    vis.add(ns); stack.append(ns)
    return True


def glob_escape(path: str) -> str:
    """Escape literal glob metacharacters (*, ?, [) using POSIX bracket classes (I15)."""
    return "".join(f"[{ch}]" if ch in ("*", "?", "[") else ch for ch in path)


def paths_overlap(
    p1: str, p2: str, *, literal_left: bool = False, literal_right: bool = False, dir_prefix: bool = False
) -> bool:
    if literal_left:
        p1 = glob_escape(p1)
    if literal_right:
        p2 = glob_escape(p2)
    a1, a2, s1, s2 = _is_abs_glob(p1), _is_abs_glob(p2), _subset_segs(p1), _subset_segs(p2)
    if a1 != a2:
        return False
    if not s1 or not s2:
        return a1 and (not s1 or all(x == "**" for x in s1)) and (not s2 or all(x == "**" for x in s2))
    if not _path_nonempty(s1) or not _path_nonempty(s2):
        return False
    if dir_prefix:
        if not any(c in p1 for c in "*?[") and not _norm_glob_str(p1).endswith("/"):
            s1 = (*s1, "**")
        if not any(c in p2 for c in "*?[") and not _norm_glob_str(p2).endswith("/"):
            s2 = (*s2, "**")
    if s1 == s2 and not any("[" in s for s in s1):
        return True
    @lru_cache(maxsize=None)
    def dp(i: int, j: int) -> bool:
        if i == len(s1) and j == len(s2):
            return True
        if i < len(s1) and s1[i] == "**":
            return dp(i + 1, j) or (j < len(s2) and dp(i, j + 1))
        if j < len(s2) and s2[j] == "**":
            return dp(i, j + 1) or (i < len(s1) and dp(i + 1, j))
        return i < len(s1) and j < len(s2) and _seg_overlap(s1[i], s2[j]) and dp(i + 1, j + 1)
    return dp(0, 0)
