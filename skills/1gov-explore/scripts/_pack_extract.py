"""Multi-language skeleton & long-function extractors for codemap-pack (adapted from repomix, MIT — see THIRD_PARTY_NOTICES.md)."""
from __future__ import annotations

import ast, json, re
from typing import Any, Dict, List, Optional, Sequence, Tuple

CHUNK_SEPARATOR = "⋮----"
_CTRL_KW = frozenset({"if", "for", "while", "switch", "catch", "return", "else", "do", "try", "match"})
_BRACE_PATTERNS: Dict[str, Tuple[Tuple[str, re.Pattern], ...]] = {
    "js": (
        ("import", re.compile(r"^\s*import\b")), ("reexport", re.compile(r"^\s*export\s+(?:\*|\{[^}]*\})\s+from\b")),
        ("class", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
        ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
        ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=")),
        ("enum", re.compile(r"^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)")),
        ("function", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)")),
        ("function", re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=>")),
        ("method", re.compile(r"^\s{2,}(?:public\s+|private\s+|protected\s+|static\s+|readonly\s+|async\s+|override\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{")),
    ),
    "go": (("package", re.compile(r"^\s*package\s+([A-Za-z_]\w*)")), ("import", re.compile(r"^\s*import\b")), ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\b")), ("function", re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\("))),
    "rust": (("import", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use|mod)\s+")), ("type", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type|union)\s+([A-Za-z_]\w*)")), ("impl", re.compile(r"^\s*(?:unsafe\s+)?impl\b[^{]*")), ("function", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+([A-Za-z_]\w*)"))),
    "jvm": (("import", re.compile(r"^\s*(?:package|import|using|namespace)\s+")), ("class", re.compile(r"^\s*(?:public|private|protected|internal|abstract|final|sealed|static|data|open|export|\s)*(?:class|interface|struct|enum|record|protocol|trait|object)\s+([A-Za-z_]\w*)")), ("function", re.compile(r"^\s*(?:public|private|protected|internal|static|final|override|async|virtual|suspend|synchronized|func|fun|def|\s)+(?:[A-Za-z0-9_<>,\[\]?.\s]+\s+)?([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[^{]+)?\{"))),
    "c": (("import", re.compile(r"^\s*#\s*(?:include|define)\b")), ("type", re.compile(r"^\s*(?:typedef\s+)?(?:struct|class|enum|union|namespace)\s+([A-Za-z_]\w*)")), ("function", re.compile(r"^(?:static\s+|inline\s+|extern\s+|virtual\s+|constexpr\s+)*[A-Za-z_][\w:*&<>\s]*?\b([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?\{"))),
    "sh": (("import", re.compile(r"^\s*(?:source|\.)\s+\S+")), ("function", re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\)\s*\{?")), ("function", re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_-]*)\s*\{"))),
}
_LANG_GROUP = {"javascript": "js", "typescript": "js", "go": "go", "rust": "rust", "java": "jvm", "kotlin": "jvm", "scala": "jvm", "csharp": "jvm", "swift": "jvm", "php": "jvm", "c": "c", "cpp": "c", "bash": "sh", "zsh": "sh"}


def count_lines(text: str) -> int:
    return (text.count("\n") + (0 if text.endswith("\n") else 1)) if text else 0


def _clip120(s: str, limit: int = 120) -> str:
    return s[: limit - 3] + "..." if len(s) > limit else s


def _summarize_imports(tokens: Sequence[str], s: int, e: int) -> str:
    uniq = list(dict.fromkeys(t.strip() for t in tokens if t and t.strip()))
    pref = f"L{s}: imports: " if s == e else f"[L{s}-L{e}] imports: "
    rows, cur, used = [], [], 0
    for idx, tok in enumerate(uniq):
        cand = (", ".join(cur + [tok])) if cur else tok
        if len(cand) <= 105:
            cur.append(tok)
            used = idx + 1
        elif not rows:
            rows.append(pref + (", ".join(cur) if cur else _clip120(tok, 105)))
            cur = [] if not cur else [tok]
            used = idx + 1
        else:
            break
    if cur and len(rows) < 2:
        rem = len(uniq) - used
        tail = f", +{rem} more" if rem > 0 else ""
        rows.append((pref if not rows else "  ") + ", ".join(cur) + tail)
    elif len(uniq) > used and rows:
        rows[-1] += f", +{len(uniq) - used} more"
    return "\n".join(rows) if rows else (pref + "(none)")


def _has_code_gap(lines: Optional[List[str]], prev_end: int, next_start: int) -> bool:
    if next_start <= prev_end + 1:
        return False
    if lines is None:
        return True
    for ln in lines[prev_end : min(len(lines), next_start - 1)]:
        st = ln.strip()
        if st and not st.startswith(("#", "//", "/*", "*")):
            return True
    return False


def _format_chunks(items: List[Tuple[int, int, str]], lines: Optional[List[str]] = None) -> str:
    by_s: Dict[int, Tuple[int, int, str]] = {}
    for s, e, t in items:
        if s not in by_s or len(t) > len(by_s[s][2]):
            by_s[s] = (s, e, t)
    out, prev = [], None
    for s, e, t in (by_s[k] for k in sorted(by_s)):
        if prev is not None and _has_code_gap(lines, prev, s):
            out.append(CHUNK_SEPARATOR)
        out.append(t)
        prev = max(prev or e, e)
    return "\n".join(out)


def _head_fallback(lines: List[str], limit: int = 12) -> str:
    kept = []
    for idx, ln in enumerate(lines, 1):
        if ln.strip():
            kept.append(f"L{idx}: {_clip120(ln.rstrip())}")
            if len(kept) >= limit:
                break
    if len(lines) > limit:
        kept.append(f"{CHUNK_SEPARATOR} ({len(lines)} total lines)")
    return "\n".join(kept)


def _find_brace_end(lines: List[str], start_idx: int) -> int:
    depth, opened, in_blk = 0, False, False
    for idx in range(start_idx, min(len(lines), start_idx + 2000)):
        ln, i, n, in_s = lines[idx], 0, len(lines[idx]), None
        while i < n:
            ch, nxt = ln[i], ln[i + 1] if i + 1 < n else ""
            if in_blk:
                if ch == "*" and nxt == "/":
                    in_blk = False
                    i += 2
                    continue
                i += 1
                continue
            if in_s is not None:
                i += 2 if ch == "\\" else 1
                if ch != "\\" and ch == in_s:
                    in_s = None
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_blk = True
                i += 2
                continue
            if ch in ("'", '"', "`"):
                in_s = ch
                i += 1
                continue
            if ch == "{":
                depth, opened = depth + 1, True
            elif ch == "}":
                depth -= 1
                if opened and depth <= 0:
                    return idx + 1
            i += 1
        if not opened and ";" in ln:
            return idx + 1
    return start_idx + 1


def _brace_imp_token(sig: str) -> str:
    m = re.search(r"""(?:from|import|use|mod|include)\s+[<"']?([A-Za-z0-9_./:@-]+)""", sig)
    return m.group(1) if m else _clip120(sig, 48)


def _extract_brace(lines: List[str], lang: str, max_fn: int) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    pats = _BRACE_PATTERNS[_LANG_GROUP[lang]]
    chunks, syms, longs, imps, imp_span, in_blk, idx, n = [], [], [], [], [0, 0], False, 0, len(lines)
    if lang in ("bash", "zsh") and n > 0 and lines[0].startswith("#!"):
        chunks.append((1, 1, f"L1: {lines[0].rstrip()}"))
    while idx < n:
        raw, st = lines[idx], lines[idx].strip()
        if in_blk or (st.startswith("/*") and "*/" not in st):
            in_blk = "*/" not in st
            idx += 1
            continue
        if not st or st.startswith("//") or (lang in ("bash", "zsh") and st.startswith("#")):
            idx += 1
            continue
        if lang == "go" and re.match(r"^\s*import\s*\(", raw):
            el = min(next((j + 1 for j in range(idx, n) if ")" in lines[j]), n), n)
            for gl in lines[idx + 1 : max(idx + 1, el - 1)]:
                gs = gl.strip().strip('"')
                if gs and not gs.startswith("//"):
                    imps.append(gs.split()[-1].strip('"'))
            imp_span = [imp_span[0] or (idx + 1), el]
            idx = el
            continue
        for kind, pat in pats:
            m = pat.match(raw)
            if not m:
                continue
            name = m.group(1) if m.lastindex and m.lastindex >= 1 else ""
            if kind in ("function", "method") and name in _CTRL_KW:
                continue
            sl = idx + 1
            if kind == "package":
                chunks.append((sl, sl, f"L{sl}: {_clip120(st, 100)}"))
            elif kind in ("import", "reexport"):
                el = next((j + 1 for j in range(idx + 1, min(n, idx + 40)) if "}" in lines[j] or "from " in lines[j]), sl) if (lang in ("javascript", "typescript") and "{" in raw and "}" not in raw) else sl
                imps.append(_brace_imp_token(" ".join(x.strip() for x in lines[idx:el])))
                imp_span = [imp_span[0] or sl, el]
                idx = el - 1
            else:
                el = _find_brace_end(lines, idx)
                hend = next((j + 1 for j in range(idx, min(el, idx + 6)) if "{" in lines[j] or ";" in lines[j]), sl)
                sline = " ".join(x.strip() for x in lines[idx:hend])
                bp = sline.find("{")
                if bp != -1 and not sline.startswith(("type ", "interface ")):
                    sline = sline[:bp].rstrip()
                if name:
                    syms.append({"kind": kind, "name": name, "start_line": sl, "end_line": el})
                if kind in ("function", "method") and (el - sl + 1) > max_fn:
                    longs.append({"name": name or f"anonymous@L{sl}", "start_line": sl, "end_line": el, "lines": el - sl + 1, "excess_lines": el - sl + 1 - max_fn})
                chunks.append((sl, el, f"[L{sl}-L{el}] {_clip120(sline)}"))
            break
        idx += 1
    if imps:
        chunks.append((imp_span[0], imp_span[1], _summarize_imports(imps, imp_span[0], imp_span[1])))
    return (_format_chunks(chunks, lines) if chunks else _head_fallback(lines)), syms, longs


def _py_hdr_1line(node: ast.AST, lines: List[str]) -> str:
    ln, decs, body = getattr(node, "lineno", 1), getattr(node, "decorator_list", []), getattr(node, "body", [])
    hs = min([ln] + [getattr(d, "lineno", ln) for d in decs])
    he = max(ln, (getattr(body[0], "lineno", ln + 1) if body else ln + 1) - 1)
    sig = " ".join(lines[i - 1].strip() for i in range(hs, min(he, len(lines)) + 1) if lines[i - 1].strip())
    return _clip120(sig or (lines[ln - 1].strip() if 1 <= ln <= len(lines) else ""))


def _extract_python(text: str, lines: List[str], max_fn: int) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    syms, longs, chunks, imps, imp_span = [], [], [], [], [0, 0]
    try:
        tree = ast.parse(text)
    except SyntaxError:
        out = []
        for idx, ln in enumerate(lines, 1):
            m = re.match(r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_]\w*)", ln)
            if m:
                syms.append({"kind": m.group(1), "name": m.group(2), "start_line": idx, "end_line": idx})
                out.append(f"L{idx}: {_clip120(ln.rstrip())}")
        return ("\n".join(out) if out else _head_fallback(lines)), syms, []

    def _visit(stmts: Sequence[ast.stmt], pref: str = "") -> None:
        for st in stmts:
            s, e = getattr(st, "lineno", 1), getattr(st, "end_lineno", getattr(st, "lineno", 1)) or getattr(st, "lineno", 1)
            if isinstance(st, ast.Import) and not pref:
                imps.extend(a.name for a in st.names)
                imp_span[0], imp_span[1] = (imp_span[0] or s), max(imp_span[1], e)
            elif isinstance(st, ast.ImportFrom) and not pref:
                mod = ("." * st.level) + (st.module or "")
                nms = [a.name for a in st.names]
                imps.append(f"{mod}({','.join(nms[:3])}{f',+{len(nms) - 3}' if len(nms) > 3 else ''})" if mod else ",".join(nms[:3]))
                imp_span[0], imp_span[1] = (imp_span[0] or s), max(imp_span[1], e)
            elif isinstance(st, ast.ClassDef):
                lbl, ind = f"{pref}{st.name}", ("  " if pref else "")
                syms.append({"kind": "class", "name": lbl, "start_line": s, "end_line": e})
                cdefs = [ch for ch in st.body if isinstance(ch, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))]
                ce = (min(getattr(ch, "lineno", e) for ch in cdefs) - 1) if cdefs else e
                chunks.append((s, max(s, ce), f"{ind}[L{s}-L{e}] {_py_hdr_1line(st, lines)}"))
                _visit(st.body, f"{lbl}.")
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lbl, length, ind = f"{pref}{st.name}", e - s + 1, ("  " if pref else "")
                syms.append({"kind": "method" if pref else "function", "name": lbl, "start_line": s, "end_line": e})
                if length > max_fn:
                    longs.append({"name": lbl, "start_line": s, "end_line": e, "lines": length, "excess_lines": length - max_fn})
                chunks.append((s, e, f"{ind}[L{s}-L{e}] {_py_hdr_1line(st, lines)}"))
            elif not pref and isinstance(st, (ast.Assign, ast.AnnAssign)) and 1 <= s <= len(lines):
                rl = lines[s - 1].strip()
                if rl and (re.match(r"^[A-Z][A-Z0-9_]*\s*[:=]", rl) or (isinstance(st, ast.AnnAssign) and "TypeAlias" in rl)):
                    chunks.append((s, e, f"L{s}: {_clip120(rl)}"))

    _visit(tree.body)
    if imps:
        chunks.append((imp_span[0], imp_span[1], _summarize_imports(imps, imp_span[0], imp_span[1])))
    return (_format_chunks(chunks, lines) if chunks else _head_fallback(lines)), syms, longs


def _extract_structured(text: str, lines: List[str], lang: str) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    if lang == "markdown":
        hs, in_f, fc, fl = [], False, "", 0
        for idx, ln in enumerate(lines, 1):
            st = ln.lstrip(" ")
            if len(ln) - len(st) <= 3 and (fm := re.match(r"^(`{3,}|~{3,})", st)):
                mk = fm.group(1)
                if not in_f:
                    in_f, fc, fl = True, mk[0], len(mk)
                    continue
                if mk[0] == fc and len(mk) >= fl and not st[len(mk) :].strip():
                    in_f = False
                    continue
            if not in_f and (m := re.match(r"^ {0,3}(#{1,6})(?:[ \t]+|$)(.*?)(?:[ \t]+#+[ \t]*)?$", ln)) and m.group(2).strip():
                hs.append((idx, len(m.group(1)), m.group(2).strip()))
        if not hs:
            return _head_fallback(lines), [], []
        syms = [{"kind": f"h{l}", "name": t, "start_line": s, "end_line": hs[i + 1][0] - 1 if i + 1 < len(hs) else len(lines)} for i, (s, l, t) in enumerate(hs)]
        rows = [f"[L{x['start_line']}-L{x['end_line']}] {'#' * int(x['kind'][1:])} {_clip120(x['name'], 96)}" for x in syms[:15]]
        if len(syms) > 15:
            rows.append(f"{CHUNK_SEPARATOR} (+{len(syms) - 15} headings)")
        return "\n".join(rows), syms, []
    if lang in ("yaml", "toml"):
        ents: List[Tuple[int, str, str, bool]] = []
        for idx, ln in enumerate(lines, 1):
            st = ln.strip()
            if not st or st.startswith("#"):
                continue
            if lang == "toml":
                m = re.match(r"^\s*(\[\[?[^\]]+\]\]?)", ln) or (re.match(r"^([A-Za-z0-9_.-]+)\s*=", ln) if not ln.startswith((" ", "\t")) else None)
                if m:
                    ents.append((idx, m.group(1), _clip120(st, 96), True))
            elif mt := re.match(r"^([A-Za-z0-9_.-]+)\s*:(.*)$", ln):
                val = mt.group(2).strip()
                ents.append((idx, mt.group(1), f"{mt.group(1)}: {_clip120(val, 72)}" if val else f"{mt.group(1)}:", True))
            elif ms := re.match(r"^  (-\s+(?:step_id|name|id|asset_path|skill_id)\s*:|[A-Za-z0-9_.-]+\s*:)(.*)$", ln):
                ents.append((idx, ms.group(1).strip(" :-"), _clip120(ln.rstrip(), 96), False))
        if not ents:
            return _head_fallback(lines), [], []
        syms = [{"kind": "key", "name": k, "start_line": s, "end_line": ents[i + 1][0] - 1 if i + 1 < len(ents) else len(lines)} for i, (s, k, _, _) in enumerate(ents)]
        top_idx = [i for i, e in enumerate(ents) if e[3]]
        chosen = sorted((top_idx + [i for i, e in enumerate(ents) if not e[3]])[:15])
        rows = [f"[L{ents[i][0]}-L{syms[i]['end_line']}] {ents[i][2]}" for i in chosen]
        if len(ents) > len(chosen):
            rows.append(f"{CHUNK_SEPARATOR} (+{len(ents) - len(chosen)} keys)")
        return "\n".join(rows), syms, []
    if lang == "json":
        try:
            d = json.loads(text)
        except ValueError:
            return _head_fallback(lines), [], []
        if not isinstance(d, dict):
            return f"JSON {type(d).__name__} (lines={len(lines)})", [], []
        kl = {m.group(1): i for i, ln in enumerate(lines, 1) for m in [re.match(r'^  "([^"]+)"\s*:', ln)] if m}
        syms = [{"kind": "json_key", "name": k, "start_line": kl.get(k, 1), "end_line": kl.get(k, 1)} for k in d]
        items = list(d.items())
        out = [f'L{kl.get(k, 1)}: "{k}": ' + (f"object({len(v)} keys)" if isinstance(v, dict) else f"array({len(v)} items)" if isinstance(v, list) else _clip120(json.dumps(v, ensure_ascii=False), 72)) for k, v in items[:15]]
        if len(items) > 15:
            out.append(f"{CHUNK_SEPARATOR} (+{len(items) - 15} keys)")
        return "\n".join(out), syms, []
    return _head_fallback(lines), [], []


def build_skeleton(text: str, lang: str, max_func_lines: int) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    lines = text.splitlines()
    if not lines:
        return "", [], []
    if lang == "python":
        return _extract_python(text, lines, max_func_lines)
    if lang in _LANG_GROUP:
        return _extract_brace(lines, lang, max_func_lines)
    return _extract_structured(text, lines, lang)
