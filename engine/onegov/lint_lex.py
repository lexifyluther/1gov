from __future__ import annotations

import ast, io, re, tokenize
from typing import List, NamedTuple, Optional, Set, Tuple

from onegov.lint_lex_polyglot import MD_FENCE_LANG_TO_EXT, POLYGLOT_COMMENT_EXTS, extract_sfc_blocks, lex_polyglot_comments

CommentSpan = NamedTuple("CommentSpan", [("line", int), ("end_line", int), ("text", str), ("kind", str), ("source", str)])
JsToken = NamedTuple("JsToken", [("kind", str), ("value", str), ("line", int)])
PyImport = NamedTuple("PyImport", [("module", str), ("names", Tuple[str, ...]), ("level", int), ("line", int)])

_SYNC_ANCHOR_RE = re.compile(r"^\s*<!--\s*1GOV:(?:SYNC:[A-Za-z0-9:._-]+|PROJECT-ROLES:(?:START|END)|PROGRESS:(?:START|END))\s*-->\s*$")
_LEGAL_SPDX_RE = re.compile(r"(?i)(?:spdx-license-identifier\s*:|copyright\s+(?:\(c\)|©)?\s*\d{4}|©\s*\d{4}|\bdistilled\s+from\b|\badapted\s+from\b.*third_party_notices|\bsee\s+third_party_notices\.md\b|\blicensed\s+under\s+the\b|\ball\s+rights\s+reserved\b)")
_PRAGMA_RE = re.compile(
    r"(?i)^(?:-\*-\s*coding\s*[:=]|coding\s*[:=]\s*[-\w.]+|type\s*:\s*ignore\b|noqa\b|pragma\s*:\s*no\s+cover\b|pylint\s*:|fmt\s*:|isort\s*:|pyright\s*:|mypy\s*:|/\s*<reference\b|"
    r"@ts-check\b|@jsx\b|shellcheck\b|(?://)?go:(?:build|embed|generate)\b|(?://\s*)?\+build\b|#!?\[(?:allow|expect)\(|#!?\[rustfmt::skip\]|rustfmt::skip\b|clang-format\b|nolint(?:nextline|begin|end)?\b|noinspection\b|@?suppresswarnings\b)"
)
_JUSTIFYING_RE = re.compile(
    r"(?i)(?:\bworkaround\b|\btemporary\s+(?:hack|fix|workaround)\b|\bquick\s+(?:hack|fix)\b|\btemp\s+fix\b|\bkludge\b|\bband[- ]?aid\b|\bmonkey[- ]?patch\b|\bhack\s+(?:to|for)\b|\bwe\s+(?:do|need|keep|add|use)\s+this\s+because\b|\bdoing\s+this\s+because\b|"
    r"\bthis\s+(?:is\s+here|is\s+needed|exists)\s+because\b|\bkeep(?:ing)?\s+this\s+just\s+in\s+case\b|\bjust\s+in\s+case\b|\bleft\s+here\s+for\s+now\b|\bfor\s+now\b|\bsorry\b|\bapologize\b|\bunfortunately\b|\bsadly\b|\bugly\s+but\b|"
    r"\bnote\s+that\s+we\s+intentionally\b|\bintentionally\s+(?:left|keeping|bypassing|skipping)\b|\bto\s+avoid\s+breaking\b|\bso\s+we\s+don'?t\s+break\b|\b(?:do\s+not|don'?t)\s+(?:touch|remove)\s+this\b|\bbackwards?\s+compat(?:ibility)?\s+hack\b)"
)
_INVARIANT_PREFIX_RE = re.compile(
    r"(?i)^(?:(?:why|safety)\s*:|o\([^)]+\)|(?:invariant|safety|precondition|postcondition|complexity|protocol|rfc\s*\d+|ieee[- ]?\d+|posix|lock\s+order|memory\s+order|security\s+boundary|wire\s+format|abi|utf-\d+|big-endian|little-endian|guarantees|requires|maintains|thread-safe|reentrant|monotonic|idempotent|zero-copy|cve-\d+)\b)"
)
_NARRATING_RE = re.compile(
    r"(?i)^(?:(?:(?:now|next|then|first|finally)\s+|step\s+\d+\s*[:.-]?\s*)?(?:increment|decrement|initialize|init|create|set|get|fetch|load|save|store|write|read|parse|format|convert|transform|"
    r"build|compute|calculate|check|verify|validate|ensure|assert|return|yield|raise|throw|handle|process|update|delete|remove|add|append|insert|push|pop|sort|filter|map|iterate|loop|walk|scan|find|search|extract|split|join|merge|close|open|start|"
    r"stop|run|call|invoke|execute|send|emit|log|print|render|mount|unmount|bind|unbind|import|export|define|declare|assign|reset|clear|clean|strip|trim|normalize|encode|decode|hash|sign|copy|clone)\b|"
    r"this\s+(?:function|method|class|module|helper|block|file|script|line|code|loop|check|variable|constant|section|component|hook)\b|(?:here|below|above)\s+we\b|(?:helper|utility)\s+(?:function|method|to|for)\b|"
    r"(?:returns?|gets?|sets?|checks?|handles?|computes?|creates?|updates?|deletes?|converts?|parses?|loads?|saves?|validates?|formats?|extracts?|builds?|calculates?|finds?|renders?)\s+(?:the|a|an|if|whether|that|true|false|none|null)\b|"
    r"(?:end|start|begin)\s+of\b|section\s*:|part\s+\d+\s*:|(?:note\s*:\s*(?:this|the|we|it)\b|explanation\s*:|description\s*:|summary\s*:|overview\s*:)|(?:if|when)\s+(?:the|a|an|it|there|we|this)\b|for\s+each\b|while\s+(?:the|it|we)\b)"
)
_VI_NARRATING_RE = re.compile(
    r"(?i)^(?:bước\s+\d+\s*[:.-]?\s*|(?:bước\s+\d+\s*[:.-]?\s*)?(?:khởi\s+tạo|tạo|lấy|đặt|gán|cập\s+nhật|xóa|xoá|thêm|kiểm\s+tra|xác\s+thực|trả\s+về|xử\s+lý|chuyển\s+đổi|tính\s+toán|đọc|ghi|lưu|tải|gửi|hiển\s+thị|đóng|mở|chạy|gọi|lặp|duyệt|lọc|sắp\s+xếp|tìm|tách|gộp|chuẩn\s+hóa|chuẩn\s+hoá)\b|"
    r"(?:hàm|phương\s+thức|lớp|biến|đoạn|khối|tệp|bước)\s+này\b|(?:nếu|khi|với\s+mỗi|trong\s+khi)\b)"
)
_NOUN_NARRATING_RE = re.compile(
    r"(?i)^(?:the\s+)?(?:helper|utility|wrapper|handler|callback|variable|constant|flag|counter|index|result|output|input|list|map|dict|array|object|config|state|cache|buffer|queue|loop|check|validation|logic|implementation|default|fallback)\s+"
    r"(?:for|to|that|which|is|stores|holds|tracks|contains|represents|handles|checks|returns)\b"
)

_WS_RE, _IDENT_RE = re.compile(r"[ \t\r\n]+"), re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_NUM_RE = re.compile(r"(?:0[xXbBoO][0-9A-Fa-f_]+|\d[\d_]*(?:\.[\d_]*)?(?:[eE][+-]?[\d_]+)?n?)")
_YAML_BLOCK_SCALAR_RE = re.compile(r"(?:^|[:\-]\s*)[|>][+-]?\d*[+-]?\s*(?:#.*)?$")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])")
_STOPWORDS = frozenset({"the", "and", "for", "with", "that", "this", "from", "into", "onto", "are", "was", "were", "has", "have", "had", "not", "but", "can", "will", "all", "any", "its", "our", "out", "use", "via", "per", "when", "then", "else", "only", "also", "just", "here", "there", "been", "being"})
_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
_SH_EXTS, _YAML_EXTS = frozenset({".sh", ".bash", ".zsh"}), frozenset({".yaml", ".yml"})
_CTRL_KW, _RE_AFTER_PUNCT = frozenset({"if", "while", "for", "with"}), frozenset({"(", "[", "{", ",", ";", ":", "?", "${", "=>"})
_RE_AFTER_KW = frozenset({"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "export", "default"})
_MULTI_OPS = ("===", "!==", "...", "??=", "&&=", "||=", "**=", ">>=", "<<=", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "=>", "**", "++", "--", "+=", "-=", "*=", "/=", "%=")

def strip_comment_body(raw: str, source: str) -> str:
    s = raw.strip()
    if source == "html":
        return s.removeprefix("<!--").removesuffix("-->").strip()
    if source == "block":
        if s.startswith("=begin"):
            lns = s.splitlines()
            lns = lns[:-1] if (lns and lns[-1].strip().startswith("=end")) else lns
            return "\n".join(x.strip() for x in lns[1:] if x.strip()).strip()
        inner = s.removeprefix("/*").removesuffix("*/")
        return "\n".join(ln for ln in (x.strip().lstrip("*").strip() for x in inner.splitlines()) if ln).strip()
    if source == "line":
        return s[3:].strip() if s.startswith(("///", "//!")) else (s[2:].strip() if s.startswith(("//", "--")) else s.lstrip("#").strip())
    return s

def classify_comment(raw: str, *, is_first_line: bool = False, source: str = "line", is_markdown: bool = False) -> str:
    if is_first_line and source == "line" and raw.lstrip().startswith("#!"):
        return "shebang"
    if source == "html" and _SYNC_ANCHOR_RE.match(raw):
        return "sync_anchor"
    if not (body := strip_comment_body(raw, source)):
        return "invariant"
    if _LEGAL_SPDX_RE.search(body):
        return "legal_spdx"
    if source != "docstring" and _PRAGMA_RE.match(body):
        return "pragma"
    if _JUSTIFYING_RE.search(body):
        return "justifying"
    return "invariant" if _INVARIANT_PREFIX_RE.match(body) else ("narrating" if (_NARRATING_RE.search(body) or _VI_NARRATING_RE.search(body) or _NOUN_NARRATING_RE.search(body)) else "invariant")

def _ident_words(text: str) -> Set[str]:
    return {w.lower() for w in re.findall(r"[A-Za-z]+", _CAMEL_RE.sub(r"\1\3 \2\4", text.replace("_", " ")))}

def _is_code_restatement(body: str, next_code_line: str) -> bool:
    if not body or not next_code_line or _INVARIANT_PREFIX_RE.match(body):
        return False
    c_words = {w for w in _ident_words(body) if len(w) >= 3 and w not in _STOPWORDS}
    if len(c_words) < 3:
        return False
    code_words = _ident_words(next_code_line)
    return bool(code_words) and (len(c_words & code_words) / len(c_words)) >= 0.60

def _apply_restatement(text: str, spans: List[CommentSpan]) -> List[CommentSpan]:
    if not spans:
        return spans
    lines = text.splitlines()
    n, rem = len(lines), {i + 1: ln for i, ln in enumerate(lines)}
    for sp in spans:
        parts = sp.text.splitlines()
        for ln in range(max(1, sp.line), min(n, sp.end_line) + 1):
            if sp.source == "docstring" or (sp.line < ln < sp.end_line):
                rem[ln] = ""
            elif ln == sp.line and parts:
                rem[ln] = rem[ln].replace(parts[0], "", 1)
            elif ln == sp.end_line and parts:
                rem[ln] = rem[ln].replace(parts[-1], "", 1)
    c_only = {ln for ln, txt in rem.items() if not txt.strip()}
    out: List[CommentSpan] = []
    for sp in spans:
        if sp.kind == "invariant" and 1 <= sp.line <= n:
            if sp.source == "docstring" and sp.line >= 2 and (sp.line - 1) not in c_only and lines[sp.line - 2].strip():
                tgt = lines[sp.line - 2]
            elif sp.line == sp.end_line and sp.line not in c_only and rem[sp.line].strip():
                tgt = rem[sp.line]
            else:
                tgt = next((lines[k - 1] for k in range(sp.end_line + 1, n + 1) if lines[k - 1].strip() and k not in c_only), "")
            if tgt and _is_code_restatement(strip_comment_body(sp.text, sp.source), tgt):
                sp = sp._replace(kind="narrating")
        out.append(sp)
    return out

def _make_span(line: int, end_line: int, raw: str, source: str) -> CommentSpan:
    return CommentSpan(line, end_line, raw, classify_comment(raw, is_first_line=(line == 1), source=source), source)

def _scan_js_str(text: str, i: int, quote: str, line: int) -> Tuple[str, int, int, bool]:
    n, j, out, is_tpl = len(text), i, [], (quote == "`")
    while j < n:
        ch = text[j]
        if ch == "\\" and j + 1 < n:
            line = line + 1 if text[j + 1] == "\n" else line
            out.append(text[j + 1]) if text[j + 1] != "\n" else None
            j += 2
        elif ch == quote:
            return "".join(out), j + 1, line, False
        elif is_tpl and ch == "$" and j + 1 < n and text[j + 1] == "{":
            return "".join(out), j + 2, line, True
        elif ch == "\n" and not is_tpl:
            return "".join(out), j, line, False
        else:
            line, j = line + (1 if ch == "\n" else 0), j + 1
            out.append(ch)
    return "".join(out), j, line, False

def _scan_js_regex(text: str, i: int) -> int:
    n, j, in_cls, esc = len(text), i + 1, False, False
    while j < n:
        ch = text[j]
        if ch in ("\n", "\r"):
            return -1
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch in ("[", "]"):
            in_cls = True if (ch == "[" and not in_cls) else (False if ch == "]" else in_cls)
        elif ch == "/" and not in_cls:
            j += 1
            while j < n and text[j].isalpha():
                j += 1
            return j
        j += 1
    return -1

def _can_start_regex(prev_tok: Optional[JsToken], closed_ctrl: bool, prev_ch: str) -> bool:
    if prev_ch == "<":
        return False
    return True if (prev_tok is None or prev_tok.kind == "op") else ((prev_tok.value in _RE_AFTER_PUNCT or (prev_tok.value == ")" and closed_ctrl)) if prev_tok.kind == "punct" else (prev_tok.kind == "ident" and prev_tok.value in _RE_AFTER_KW))

def _scan_js_comment(text: str, i: int, line: int, comments: List[CommentSpan]) -> Tuple[int, int]:
    n, ch = len(text), text[i]
    if ch == "#" and i == 0 and text.startswith("#!"):
        end = n if (e := text.find("\n", i)) == -1 else e
        comments.append(CommentSpan(1, 1, text[i:end], "shebang", "line"))
        return end, line
    if ch == "/" and i + 1 < n and text[i + 1] in ("/", "*"):
        if text[i + 1] == "/":
            end = n if (e := text.find("\n", i)) == -1 else e
            raw = text[i:end]
            comments.append(CommentSpan(line, line, raw, classify_comment(raw, source="line"), "line"))
            return end, line
        end = n if (e := text.find("*/", i + 2)) == -1 else e + 2
        raw = text[i:end]
        end_ln = line + raw.count("\n")
        comments.append(CommentSpan(line, end_ln, raw, classify_comment(raw, source="block"), "block"))
        return end, end_ln
    return -1, line

def _emit_tpl(text: str, start: int, line: int, tokens: List[JsToken], tpl_depths: List[int], is_open: bool) -> Tuple[JsToken, int, int]:
    chunk, nxt_i, nxt_ln, has_expr = _scan_js_str(text, start, "`", line)
    if has_expr:
        tokens.extend([JsToken("template_head" if is_open else "template_mid", chunk, line), JsToken("punct", "${", nxt_ln)])
        tpl_depths.append(0)
        return tokens[-1], nxt_i, nxt_ln
    tok = JsToken("string" if is_open else "template_tail", chunk, line)
    tokens.append(tok)
    return tok, nxt_i, nxt_ln

def lex_js_ts(text: str) -> Tuple[List[JsToken], List[CommentSpan]]:
    tokens, comments, tpl_depths, ctrl_parens, prev_tok = [], [], [], [], None
    closed_ctrl, i, n, line = False, 0, len(text), 1
    while i < n:
        if m_ws := _WS_RE.match(text, i):
            line, i = line + m_ws.group(0).count("\n"), m_ws.end()
            continue
        if (c_end := _scan_js_comment(text, i, line, comments))[0] != -1:
            i, line = c_end
            continue
        ch = text[i]
        if ch == "`":
            prev_tok, i, line = _emit_tpl(text, i + 1, line, tokens, tpl_depths, True)
            closed_ctrl = False
            continue
        if ch == "}" and tpl_depths and tpl_depths[-1] == 0:
            tpl_depths.pop()
            tokens.append(JsToken("punct", "}", line))
            prev_tok, i, line = _emit_tpl(text, i + 1, line, tokens, tpl_depths, False)
            closed_ctrl = False
            continue
        if ch in ("'", '"'):
            val, i, line, _ = _scan_js_str(text, i + 1, ch, line)
            prev_tok, closed_ctrl = JsToken("string", val, line), False
        elif ch == "/" and _can_start_regex(prev_tok, closed_ctrl, text[i - 1] if i > 0 else "") and (r_end := _scan_js_regex(text, i)) != -1:
            prev_tok, closed_ctrl, i = JsToken("regex", text[i:r_end], line), False, r_end
        elif ch in ("{", "}"):
            if tpl_depths:
                tpl_depths[-1] += 1 if ch == "{" else -1
            prev_tok, closed_ctrl, i = JsToken("punct", ch, line), False, i + 1
        elif m_id := _IDENT_RE.match(text, i):
            prev_tok, closed_ctrl, i = JsToken("ident", m_id.group(0), line), False, m_id.end()
        elif m_num := _NUM_RE.match(text, i):
            prev_tok, closed_ctrl, i = JsToken("number", m_num.group(0), line), False, m_num.end()
        elif mop := next((op for op in _MULTI_OPS if text.startswith(op, i)), ""):
            prev_tok, closed_ctrl, i = JsToken("punct" if mop == "=>" else "op", mop, line), False, i + len(mop)
        else:
            if ch == "(":
                ctrl_parens.append(prev_tok is not None and prev_tok.kind == "ident" and prev_tok.value in _CTRL_KW)
                prev_tok, closed_ctrl = JsToken("punct", "(", line), False
            elif ch == ")":
                closed_ctrl, prev_tok = (ctrl_parens.pop() if ctrl_parens else False), JsToken("punct", ")", line)
            else:
                prev_tok, closed_ctrl = JsToken("punct" if ch in "[].,;:?" else "op", ch, line), False
            i += 1
        tokens.append(prev_tok)
    return tokens, _apply_restatement(text, comments)

def _tokenize_py_comments(text: str) -> List[CommentSpan]:
    comments: List[CommentSpan] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                comments.append(CommentSpan(tok.start[0], tok.start[0], tok.string, classify_comment(tok.string, is_first_line=(tok.start[0] == 1), source="line"), "line"))
    except (tokenize.TokenError, IndentationError):
        return comments
    return comments

def _py_dyn_import(node: ast.Call) -> Optional[PyImport]:
    fn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
    a0 = (node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "name"), None)) if fn in ("import_module", "__import__") else None
    if not (isinstance(a0, ast.Constant) and isinstance(a0.value, str) and (raw := a0.value.strip())):
        return None
    dots, tail = len(raw) - len(raw.lstrip(".")), raw.lstrip(".")
    if fn == "__import__" and dots == 0 and isinstance((lv := node.args[4] if len(node.args) > 4 else next((kw.value for kw in node.keywords if kw.arg == "level"), None)), ast.Constant) and isinstance(lv.value, int) and lv.value > 0:
        dots = lv.value
    pkg = (node.args[1] if len(node.args) > 1 else next((kw.value for kw in node.keywords if kw.arg == "package"), None)) if fn == "import_module" else None
    if dots and isinstance(pkg, ast.Constant) and isinstance(pkg.value, str) and (ps := [p for p in pkg.value.strip().split(".") if p]):
        return PyImport(".".join(ps[: max(0, len(ps) - (dots - 1))] + ([tail] if tail else [])), (), 0, node.lineno)
    return PyImport(tail, (), dots, node.lineno) if (tail or dots) else None

def lex_python(text: str) -> Tuple[List[CommentSpan], List[PyImport]]:
    comments, imports = _tokenize_py_comments(text), []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return _apply_restatement(text, comments), imports
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body and isinstance(node.body[0], ast.Expr) and isinstance((val := node.body[0].value), ast.Constant) and isinstance(val.value, str):
            comments.append(CommentSpan(node.body[0].lineno, node.body[0].end_lineno or node.body[0].lineno, val.value, classify_comment(val.value, source="docstring"), "docstring"))
        elif isinstance(node, ast.Import):
            imports.extend(PyImport(a.name, (), 0, node.lineno) for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(PyImport(node.module or "", tuple(a.name for a in node.names), node.level or 0, node.lineno))
        elif isinstance(node, ast.Call) and (di := _py_dyn_import(node)):
            imports.append(di)
    comments.sort(key=lambda c: (c.line, c.end_line))
    return _apply_restatement(text, comments), imports

def _flush_md_fence(comments: List[CommentSpan], f_ext: str, f_start: int, f_buf: List[str]) -> None:
    if f_ext and f_buf:
        off = f_start - 1
        comments.extend(sp._replace(line=sp.line + off, end_line=sp.end_line + off) for sp in lex_file_comments(f_ext, "\n".join(f_buf)))

def lex_markdown_comments(text: str) -> List[CommentSpan]:
    comments, fence_ch, fence_len, f_ext, f_start, f_buf, in_html, html_start, html_buf = [], "", 0, "", 0, [], False, 0, []
    for idx, ln in enumerate(text.splitlines(), 1):
        if not in_html:
            stripped, indent = ln.lstrip(" "), len(ln) - len(ln.lstrip(" "))
            if fence_ch:
                if indent <= 3 and stripped.startswith(fence_ch * fence_len) and stripped.strip(fence_ch + " \t") == "":
                    _flush_md_fence(comments, f_ext, f_start, f_buf)
                    fence_ch, fence_len, f_ext, f_buf = "", 0, "", []
                elif f_ext:
                    f_buf.append(ln)
                continue
            if indent <= 3 and stripped.startswith(("```", "~~~")):
                fc, fl = stripped[0], len(stripped) - len(stripped.lstrip(stripped[0]))
                if fc == "~" or "`" not in stripped[fl:]:
                    info = stripped[fl:].strip().split()
                    fence_ch, fence_len, f_ext, f_start, f_buf = fc, fl, MD_FENCE_LANG_TO_EXT.get(info[0].lstrip(".").lower() if info else "", ""), idx + 1, []
                    continue
        pos, n = 0, len(ln)
        while pos < n:
            if in_html:
                if (end := ln.find("-->", pos)) == -1:
                    html_buf.append(ln[pos:])
                    break
                html_buf.append(ln[pos : end + 3])
                raw = "\n".join(html_buf)
                comments.append(CommentSpan(html_start, idx, raw, classify_comment(raw, source="html", is_markdown=True), "html"))
                in_html, html_buf, pos = False, [], end + 3
            elif ln[pos] == "`":
                run = len(ln[pos:]) - len(ln[pos:].lstrip("`"))
                pos = (close + run) if (close := ln.find("`" * run, pos + run)) != -1 else (pos + run)
            elif ln.startswith("<!--", pos):
                if (end := ln.find("-->", pos + 4)) != -1:
                    raw = ln[pos : end + 3]
                    comments.append(CommentSpan(idx, idx, raw, classify_comment(raw, source="html", is_markdown=True), "html"))
                    pos = end + 3
                else:
                    in_html, html_start, html_buf = True, idx, [ln[pos:]]
                    break
            else:
                pos += 1
    _flush_md_fence(comments, f_ext, f_start, f_buf)
    comments.sort(key=lambda c: (c.line, c.end_line))
    return comments

def lex_yaml_shell_comments(text: str, is_shell: bool = False) -> List[CommentSpan]:
    comments, block_indent = [], None
    for lineno, ln in enumerate(text.splitlines(), 1):
        if lineno == 1 and ln.startswith("#!"):
            comments.append(CommentSpan(1, 1, ln, "shebang", "line"))
            continue
        if not is_shell and block_indent is not None:
            if not ln.strip() or (len(ln) - len(ln.lstrip(" "))) > block_indent:
                continue
            block_indent = None
        in_sq, in_dq, esc, c_idx = False, False, False, -1
        for i, ch in enumerate(ln):
            if esc:
                esc = False
            elif ch == "\\" and (in_dq or (is_shell and not in_sq)):
                esc = True
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq and (i == 0 or ln[i - 1] in (" ", "\t")):
                c_idx = i
                break
        if c_idx != -1:
            raw = ln[c_idx:]
            comments.append(CommentSpan(lineno, lineno, raw, classify_comment(raw, is_first_line=(lineno == 1), source="line"), "line"))
        if not is_shell and _YAML_BLOCK_SCALAR_RE.search((ln[:c_idx] if c_idx != -1 else ln).rstrip()):
            block_indent = len(ln) - len(ln.lstrip(" "))
    return _apply_restatement(text, comments)

def lex_file_comments(ext: str, text: str) -> List[CommentSpan]:
    if ext in (".py", ".md") or ext in _JS_EXTS:
        return lex_python(text)[0] if ext == ".py" else (lex_markdown_comments(text) if ext == ".md" else lex_js_ts(text)[1])
    if ext in _SH_EXTS or ext in _YAML_EXTS:
        return lex_yaml_shell_comments(text, is_shell=(ext in _SH_EXTS))
    return _apply_restatement(text, lex_polyglot_comments(ext, text, _make_span, js_lex_fn=lex_js_ts)) if ext in POLYGLOT_COMMENT_EXTS else []
