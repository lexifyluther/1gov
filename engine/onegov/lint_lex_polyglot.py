from __future__ import annotations

import re
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

SpanFn = Callable[[int, int, str, str], Any]

_CPP_EXTS, _HEX_CHARS = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}), frozenset("0123456789abcdefABCDEF")
_C_EXTS = _CPP_EXTS | frozenset({".go", ".rs", ".java", ".kt", ".kts", ".swift", ".cs", ".php"})
_NESTED_BLK = frozenset({".swift", ".rs", ".kt", ".kts"})
_TRIPLE_EXTS = frozenset({".java", ".kt", ".kts", ".swift", ".cs"})
_CSS_EXTS, _HTML_EXTS, _SFC_EXTS = frozenset({".css", ".scss", ".less"}), frozenset({".html", ".htm"}), frozenset({".vue", ".svelte"})
POLYGLOT_COMMENT_EXTS: FrozenSet[str] = _C_EXTS | frozenset({".rb", ".toml", ".sql"}) | _CSS_EXTS | _HTML_EXTS | _SFC_EXTS

MD_FENCE_LANG_TO_EXT: Dict[str, str] = {
    "py": ".py", "python": ".py", "python3": ".py", "py3": ".py", "js": ".js", "javascript": ".js", "jsx": ".jsx",
    "ts": ".ts", "typescript": ".ts", "tsx": ".tsx", "mjs": ".mjs", "cjs": ".cjs", "mts": ".mts", "cts": ".cts",
    "sh": ".sh", "bash": ".bash", "zsh": ".zsh", "shell": ".sh", "yaml": ".yaml", "yml": ".yml", "go": ".go", "golang": ".go",
    "rs": ".rs", "rust": ".rs", "java": ".java", "kt": ".kt", "kts": ".kts", "kotlin": ".kt", "swift": ".swift",
    "c": ".c", "h": ".h", "cc": ".cc", "cpp": ".cpp", "c++": ".cpp", "cxx": ".cxx", "hpp": ".hpp", "hh": ".hh",
    "cs": ".cs", "csharp": ".cs", "c#": ".cs", "php": ".php", "rb": ".rb", "ruby": ".rb", "toml": ".toml",
    "sql": ".sql", "psql": ".sql", "mysql": ".sql", "sqlite": ".sql", "css": ".css", "scss": ".scss", "less": ".less",
    "html": ".html", "htm": ".htm", "vue": ".vue", "svelte": ".svelte",
}

_RS_RAW_RE = re.compile(r'(?<![A-Za-z0-9_])[bc]?r(#*)"')
_RS_CHAR_RE = re.compile(r"'(?:\\(?:u\{[0-9A-Fa-f_]+\}|x[0-9A-Fa-f]{2}|[^\n])|[^'\\\n])'")
_SW_RAW_RE = re.compile(r'(#+)("""|")')
_CPP_RAW_RE = re.compile(r'(?<![A-Za-z0-9_])(?:u8|[LuU])?R"([^\s\\()]{0,16})\(')
_RB_END_RE = re.compile(r"\n=end(?:[ \t\r\n]|$)")
_SFC_OPEN_RE = re.compile(r'<(script|style|template)(?=[\s/>])((?:"[^"]*"|\'[^\']*\'|[^>"\'])*)>', re.I | re.S)
_TPL_TAG_RE = re.compile(r'<!--|<(/?)template(?=[\s/>])((?:"[^"]*"|\'[^\']*\'|[^>"\'])*)>', re.I | re.S)
_STYLE_LANG_RE = re.compile(r'\blang\s*=\s*["\']?\s*(scss|less)\b', re.I)

def _eol(text: str, i: int) -> int:
    return len(text) if (e := text.find("\n", i)) == -1 else e

def _skip_to(text: str, start: int, end_tok: str, line: int) -> Tuple[int, int]:
    pos = text.find(end_tok, start)
    end_i = len(text) if pos == -1 else pos + len(end_tok)
    return end_i, line + text[start:end_i].count("\n")

def _emit_line(out: List[Any], text: str, i: int, line: int, span_fn: SpanFn) -> int:
    end = _eol(text, i)
    out.append(span_fn(line, line, text[i:end], "line"))
    return end

def _emit_block(out: List[Any], text: str, i: int, line: int, span_fn: SpanFn, *, nested: bool = False) -> Tuple[int, int]:
    if not nested:
        end_i, end_ln = _skip_to(text, i + 2, "*/", line)
    else:
        depth, j, n, end_ln = 1, i + 2, len(text), line
        while j < n and depth > 0:
            if text.startswith("/*", j):
                depth, j = depth + 1, j + 2
            elif text.startswith("*/", j):
                depth, j = depth - 1, j + 2
            else:
                end_ln, j = end_ln + (1 if text[j] == "\n" else 0), j + 1
        end_i = j
    out.append(span_fn(line, end_ln, text[i:end_i], "block"))
    return end_i, end_ln

def _skip_str(text: str, i: int, delim: str, line: int, *, esc: bool = True, ml: bool = True, dbl: bool = False) -> Tuple[int, int]:
    n, dlen = len(text), len(delim)
    while i < n:
        ch = text[i]
        if esc and ch == "\\" and i + 1 < n:
            line, i = line + (1 if text[i + 1] == "\n" else 0), i + 2
        elif text.startswith(delim, i):
            if dbl and dlen == 1 and i + 1 < n and text[i + 1] == delim:
                i += 2
            else:
                return i + dlen, line
        elif ch == "\n" and not ml:
            return i, line
        else:
            line, i = line + (1 if ch == "\n" else 0), i + 1
    return n, line

def _is_cpp_digit_sep(text: str, i: int) -> bool:
    if not (0 < i < len(text) - 1 and text[i - 1] in _HEX_CHARS and text[i + 1] in _HEX_CHARS):
        return False
    k = i - 1
    while k > 0 and (text[k - 1].isalnum() or text[k - 1] in "_'."):
        k -= 1
    return text[k].isdigit() or (text[k] == "." and k + 1 < i and text[k + 1].isdigit())

def lex_c_family_comments(text: str, ext: str, span_fn: SpanFn) -> List[Any]:
    out, i, n, line, nested = [], 0, len(text), 1, (ext in _NESTED_BLK)
    if text.startswith("#!"):
        i = _emit_line(out, text, 0, 1, span_fn)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line, i = line + 1, i + 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i = _emit_line(out, text, i, line, span_fn)
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i, line = _emit_block(out, text, i, line, span_fn, nested=nested)
        elif ext == ".php" and ch == "#":
            i = (i + 2) if (i + 1 < n and text[i + 1] == "[") else _emit_line(out, text, i, line, span_fn)
        elif ext == ".go" and ch == "`":
            i, line = _skip_str(text, i + 1, "`", line, esc=False, ml=True)
        elif ext == ".rs" and ch in "rbc" and (m := _RS_RAW_RE.match(text, i)):
            i, line = _skip_to(text, m.end(), '"' + m.group(1), line)
        elif ext == ".swift" and ch == "#" and (m := _SW_RAW_RE.match(text, i)):
            i, line = _skip_to(text, m.end(), m.group(2) + m.group(1), line)
        elif ext in _CPP_EXTS and ch in "RLuU" and (m := _CPP_RAW_RE.match(text, i)):
            i, line = _skip_to(text, m.end(), f'){m.group(1)}"', line)
        elif ext == ".cs" and (text.startswith('@"', i) or text.startswith('@$"', i)):
            i, line = _skip_str(text, i + (3 if text.startswith('@$"', i) else 2), '"', line, esc=False, ml=True, dbl=True)
        elif ext in _TRIPLE_EXTS and text.startswith('"""', i):
            i, line = _skip_str(text, i + 3, '"""', line, esc=(ext not in (".kt", ".kts", ".cs")), ml=True)
        elif ch == '"':
            i, line = _skip_str(text, i + 1, '"', line, esc=True, ml=(ext in (".rs", ".php")))
        elif ch == "'" and ext != ".swift":
            if ext == ".rs":
                i = m.end() if (m := _RS_CHAR_RE.match(text, i)) else (i + 1)
            elif ext in _CPP_EXTS and _is_cpp_digit_sep(text, i):
                i += 1
            else:
                i, line = _skip_str(text, i + 1, "'", line, esc=True, ml=(ext == ".php"))
        else:
            i += 1
    return out

def lex_ruby_comments(text: str, span_fn: SpanFn) -> List[Any]:
    out, i, n, line = [], 0, len(text), 1
    while i < n:
        if (i == 0 or text[i - 1] == "\n") and text.startswith("=begin", i) and (i + 6 == n or text[i + 6] in " \t\r\n"):
            m = _RB_END_RE.search(text, i + 6)
            end_i = _eol(text, m.start() + 5) if m else n
            end_ln = line + text[i:end_i].count("\n")
            out.append(span_fn(line, end_ln, text[i:end_i], "block"))
            i, line = end_i, end_ln
        elif (ch := text[i]) == "\n":
            line, i = line + 1, i + 1
        elif ch in ("'", '"', "`"):
            i, line = _skip_str(text, i + 1, ch, line, esc=True, ml=True)
        elif ch == "#":
            i = _emit_line(out, text, i, line, span_fn)
        else:
            i += 1
    return out

def lex_toml_comments(text: str, span_fn: SpanFn) -> List[Any]:
    out, i, n, line = [], 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line, i = line + 1, i + 1
        elif text.startswith(('"""', "'''"), i):
            i, line = _skip_str(text, i + 3, text[i : i + 3], line, esc=(ch == '"'), ml=True)
        elif ch in ('"', "'"):
            i, line = _skip_str(text, i + 1, ch, line, esc=(ch == '"'), ml=False)
        elif ch == "#":
            i = _emit_line(out, text, i, line, span_fn)
        else:
            i += 1
    return out

def lex_sql_comments(text: str, span_fn: SpanFn) -> List[Any]:
    out, i, n, line = [], 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line, i = line + 1, i + 1
        elif ch in ("'", '"', "`"):
            i, line = _skip_str(text, i + 1, ch, line, esc=False, ml=(ch != "`"), dbl=True)
        elif ch == "-" and i + 1 < n and text[i + 1] == "-":
            i = _emit_line(out, text, i, line, span_fn)
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i, line = _emit_block(out, text, i, line, span_fn)
        else:
            i += 1
    return out

def lex_css_comments(text: str, ext: str, span_fn: SpanFn) -> List[Any]:
    out, i, n, line, allow_line = [], 0, len(text), 1, (ext in (".scss", ".less"))
    while i < n:
        ch = text[i]
        if ch == "\n":
            line, i = line + 1, i + 1
        elif ch in ("'", '"'):
            i, line = _skip_str(text, i + 1, ch, line, esc=True, ml=False)
        elif ch in "uU" and text[i : i + 4].lower() == "url(" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_-")):
            j = i + 4
            while j < n and text[j] != ")":
                if text[j] == "\\" and j + 1 < n:
                    line, j = line + (1 if text[j + 1] == "\n" else 0), j + 2
                elif text[j] in ("'", '"'):
                    j, line = _skip_str(text, j + 1, text[j], line, esc=True, ml=False)
                else:
                    line, j = line + (1 if text[j] == "\n" else 0), j + 1
            i = min(n, j + 1)
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i, line = _emit_block(out, text, i, line, span_fn)
        elif allow_line and ch == "/" and i + 1 < n and text[i + 1] == "/":
            i = _emit_line(out, text, i, line, span_fn)
        else:
            i += 1
    return out

def lex_html_comments(text: str, span_fn: SpanFn) -> List[Any]:
    out, i, line = [], 0, 1
    while (pos := text.find("<!--", i)) != -1:
        line += text[i:pos].count("\n")
        end_i, end_ln = _skip_to(text, pos + 4, "-->", line)
        out.append(span_fn(line, end_ln, text[pos:end_i], "html"))
        i, line = end_i, end_ln
    return out

def _find_tpl_end(text: str, start: int) -> Tuple[int, int]:
    depth, pos, n = 1, start, len(text)
    while pos < n and depth > 0 and (m := _TPL_TAG_RE.search(text, pos)):
        if m.group(0) == "<!--":
            pos = n if (ec := text.find("-->", m.end())) == -1 else ec + 3
        elif m.group(1) == "/":
            depth -= 1
            if depth == 0:
                return m.start(), m.end()
            pos = m.end()
        else:
            depth, pos = depth + (0 if m.group(2).rstrip().endswith("/") else 1), m.end()
    return n, n

def _extract_sfc_raw(text: str) -> Dict[str, List[Tuple[str, int, str]]]:
    raw: Dict[str, List[Tuple[str, int, str]]] = {"script": [], "style": [], "template": []}
    spans, pos, n = [], 0, len(text)
    while (lt := text.find("<", pos)) != -1:
        if text.startswith("<!--", lt):
            pos = n if (ec := text.find("-->", lt + 4)) == -1 else ec + 3
        elif not (m := _SFC_OPEN_RE.match(text, lt)):
            pos = lt + 1
        elif (attrs := m.group(2)).rstrip().endswith("/"):
            pos = m.end()
        else:
            tag, b_start = m.group(1).lower(), m.end()
            if tag == "template":
                b_end, after = _find_tpl_end(text, b_start)
            else:
                cm = re.search(rf"</{tag}\s*>", text[b_start:], re.I)
                b_end, after = (b_start + cm.start(), b_start + cm.end()) if cm else (n, n)
            blk, sln = text[b_start:b_end], 1 + text[:b_start].count("\n")
            if blk.startswith(("\r\n", "\n")):
                blk, sln = blk[2 if blk.startswith("\r\n") else 1 :], sln + 1
            raw[tag].append((blk, sln, attrs))
            spans.append((lt, after))
            pos = after
    cursor = 0
    for s, e in spans + [(n, n)]:
        if s > cursor and (chunk := text[cursor:s]).strip():
            sln = 1 + text[:cursor].count("\n")
            while chunk.startswith(("\r\n", "\n")):
                chunk, sln = chunk[2 if chunk.startswith("\r\n") else 1 :], sln + 1
            raw["template"].append((chunk, sln, ""))
        cursor = max(cursor, e)
    raw["template"].sort(key=lambda item: item[1])
    return raw

def extract_sfc_blocks(text: str) -> Dict[str, List[Tuple[str, int]]]:
    return {k: [(blk, sln) for blk, sln, _ in items] for k, items in _extract_sfc_raw(text).items()}

def lex_polyglot_comments(ext: str, text: str, span_fn: SpanFn, js_lex_fn: Optional[Callable[[str], Any]] = None) -> List[Any]:
    if ext in _C_EXTS:
        return lex_c_family_comments(text, ext, span_fn)
    if ext in _CSS_EXTS:
        return lex_css_comments(text, ext, span_fn)
    if ext in _SIMPLE_LEX:
        return _SIMPLE_LEX[ext](text, span_fn)
    if ext not in _SFC_EXTS:
        return []
    blocks, out = _extract_sfc_raw(text), []
    for blk, sln, _ in blocks["script"]:
        off = sln - 1
        if js_lex_fn is not None:
            res = js_lex_fn(blk)
            out.extend(sp._replace(line=sp.line + off, end_line=sp.end_line + off) for sp in (res[1] if isinstance(res, tuple) else res))
        else:
            out.extend(lex_c_family_comments(blk, ".ts", lambda s, e, r, k, o=off: span_fn(s + o, e + o, r, k)))
    for blk, sln, attrs in blocks["style"]:
        off = sln - 1
        out.extend(lex_css_comments(blk, ".scss" if _STYLE_LANG_RE.search(attrs) else ".css", lambda s, e, r, k, o=off: span_fn(s + o, e + o, r, k)))
    for blk, sln, _ in blocks["template"]:
        off = sln - 1
        out.extend(lex_html_comments(blk, lambda s, e, r, k, o=off: span_fn(s + o, e + o, r, k)))
    out.sort(key=lambda sp: (sp.line, sp.end_line))
    return out

_SIMPLE_LEX: Dict[str, Callable[[str, SpanFn], List[Any]]] = {
    ".rb": lex_ruby_comments, ".toml": lex_toml_comments, ".sql": lex_sql_comments,
    ".html": lex_html_comments, ".htm": lex_html_comments,
}
