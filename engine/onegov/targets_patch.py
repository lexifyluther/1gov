from __future__ import annotations

import re
from typing import List, Optional, Tuple

_PATCH_SYMLINK_MODE_RE = re.compile(
    r"(?m)^(?:(?:(?:new|old|deleted)\s+(?:file\s+)?mode|mode)\s+[^\n]*|index\s+[0-9a-fA-F]+(?:,[0-9a-fA-F]+)*\.\.[0-9a-fA-F]+\s+)\b(?:120|160)\d{3}\b"
)
_PATCH_EXACT_RE = re.compile(r"^(?:\*\*\*\s+(?:Update|Delete|Add)\s+File:\s*|\*\*\*\s+Move\s+to:\s*|(?:rename|copy)\s+(?:from|to)\s+)(.+?)(?:\t.*)?$", re.M)
_GIT_STD_PFXS: Tuple[str, ...] = ("a/", "b/", "c/", "i/", "w/", "o/")
_PATCH_DIFF_GIT_LINE_RE = re.compile(r"^diff\s+--git\s+(.+)$", re.M)
_DIFF_GIT_PAIR_RE = re.compile(r"^(\S+)\s+(\S+)$")
_DIFF_GIT_QUOTED_RES = (
    re.compile(r'^("(?:\\.|[^"\\])*")\s+("(?:\\.|[^"\\])*")$'),
    re.compile(r'^("(?:\\.|[^"\\])*")\s+([^"]+)$'),
    re.compile(r'^([^"]+)\s+("(?:\\.|[^"\\])*")$'),
)
_PATCH_HDR_RE = re.compile(r"^(?:\+\+\+|---)\s+(.+)$", re.M)
_QUOTED_HEAD_RE = re.compile(r'^"((?:\\.|[^"\\])*)"')
_QUOTED_FULL_RE = re.compile(r'^"((?:\\.|[^"\\])*)"$')
_C_ESC_MAP = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, "\\": 92, '"': 34, "'": 39}


def unescape_c_quoted(raw: str) -> str:
    buf, i, n = bytearray(), 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in "01234567":
                j = i + 1
                while j < min(n, i + 4) and raw[j] in "01234567":
                    j += 1
                buf.append(int(raw[i + 1 : j], 8) & 0xFF)
                i = j
            elif nxt == "x" and i + 3 < n and all(c in "0123456789abcdefABCDEF" for c in raw[i + 2 : i + 4]):
                buf.append(int(raw[i + 2 : i + 4], 16))
                i += 4
            else:
                buf.extend(bytes([_C_ESC_MAP[nxt]]) if nxt in _C_ESC_MAP else nxt.encode("utf-8"))
                i += 2
            continue
        buf.extend(ch.encode("utf-8"))
        i += 1
    return buf.decode("utf-8", errors="replace")


def _parse_patch_path(line_val: str) -> List[str]:
    s = line_val.strip()
    if m := _QUOTED_HEAD_RE.match(s):
        return [unescape_c_quoted(m.group(1))]
    raw = re.split(r"\t|\s{2,}|\s+\d{4}-\d{2}-\d{2}", s, maxsplit=1)[0].strip().strip('"')
    if raw == "/dev/null" or (raw and raw.split()[0] == "/dev/null"):
        return ["/dev/null"]
    cands = ([raw] + ([raw.split()[0]] if " " in raw else [])) if raw else []
    return list(dict.fromkeys(c for c in cands if c))


def parse_patch_header_candidates(line_val: str, *, strip_p1: bool = False) -> List[str]:
    out: List[str] = []
    for cand in _parse_patch_path(line_val):
        if not cand or cand == "/dev/null":
            continue
        cleaned = cand[2:] if (strip_p1 and cand.startswith(("a/", "b/"))) else cand
        out.append(cleaned)
        if strip_p1 and not cand.startswith(("a/", "b/")) and "/" in cleaned:
            out.append(cleaned.split("/", 1)[1])
    return list(dict.fromkeys(c for c in out if c and c != "/dev/null"))


def _strip_p1_cands(tok: str) -> List[str]:
    s = unescape_c_quoted(m.group(1)) if (m := _QUOTED_FULL_RE.match(t := tok.strip())) else t
    if not s or s == "/dev/null":
        return []
    if s.startswith(("a/", "b/")):
        return [s[2:]] if s[2:] else []
    return ([s, sub] if (sub := s.split("/", 1)[1]) else [s]) if "/" in s else [s]


def _parse_diff_git_line(rest: str) -> Tuple[List[str], Optional[str]]:
    s = rest.strip()
    if '"' in s:
        for rx in _DIFF_GIT_QUOTED_RES:
            if m := rx.match(s):
                g1, g2 = m.group(1), m.group(2)
                out = _strip_p1_cands(g1) + _strip_p1_cands(g2)
                out.extend(c for u in (g1, g2) if not u.startswith('"') for sm in re.finditer(r"\s+(?=[abciwo]/)", u) for c in _strip_p1_cands(u[sm.end() :]))
                return out, None
        return [], "FORBIDDEN_MALFORMED_DIFF_GIT_HEADER: malformed quoted diff --git header"
    if m := _DIFF_GIT_PAIR_RE.match(s):
        return _strip_p1_cands(m.group(1)) + _strip_p1_cands(m.group(2)), None
    for m in re.finditer(r"\s+", s):
        l, r = s[: m.start()], s[m.end() :]
        if l.startswith(_GIT_STD_PFXS) and r.startswith(_GIT_STD_PFXS) and l[2:] == r[2:] and not re.search(r"\s[abciwo]/", l) and not re.search(r"\s[abciwo]/", r):
            return _strip_p1_cands(l) + _strip_p1_cands(r), None
    if s.startswith(_GIT_STD_PFXS) and (out := [c for m in re.finditer(r"\s+(?=[abciwo]/)", s) for c in (_strip_p1_cands(s[: m.start()]) + _strip_p1_cands(s[m.end() :]))]):
        return out, None
    out = [c for m in re.finditer(r"\s+(?=[^/\s]+/)", s) for c in (_strip_p1_cands(s[: m.start()]) + _strip_p1_cands(s[m.end() :]))]
    return out + [c for tok in (*s.split(None, 1), *s.rsplit(None, 1)) for c in _strip_p1_cands(tok)], None


def extract_patch_targets(patch_text: str) -> Tuple[List[str], Optional[str]]:
    if _PATCH_SYMLINK_MODE_RE.search(patch_text):
        return [], "FORBIDDEN_SYMLINK_PATCH_MODE: symlink/gitlink mode 120000/160000 in patch is blocked"
    out: List[str] = []
    for m in _PATCH_EXACT_RE.finditer(patch_text):
        out.extend(parse_patch_header_candidates(m.group(1), strip_p1=False))
    for m in _PATCH_DIFF_GIT_LINE_RE.finditer(patch_text):
        dtgts, derr = _parse_diff_git_line(m.group(1))
        if derr:
            return [], derr
        out.extend(dtgts)
    for m in _PATCH_HDR_RE.finditer(patch_text):
        out.extend(parse_patch_header_candidates(m.group(1), strip_p1=True))
    dedup = list(dict.fromkeys(c for c in out if c and c != "/dev/null"))
    for cand in dedup:
        norm_c = cand.replace("\\", "/")
        if "\x00" in norm_c or norm_c.startswith(("/", "~")) or (len(norm_c) >= 2 and norm_c[0].isalpha() and norm_c[1] == ":") or ".." in [s for s in norm_c.split("/") if s]:
            return [], f"FORBIDDEN_PATCH_PATH_TRAVERSAL: unsafe path '{cand}' in patch"
    return dedup, None
