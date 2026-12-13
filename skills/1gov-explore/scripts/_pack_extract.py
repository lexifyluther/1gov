"""Multi-language skeleton & long-function extractors for codemap-pack (adapted from repomix, MIT — see THIRD_PARTY_NOTICES.md)."""
from __future__ import annotations

import ast, json, re
from typing import Any, Dict, List, Sequence, Tuple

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


def _format_chunks(items: List[Tuple[int, int, str]]) -> str:
    by_s: Dict[int, Tuple[int, int, str]] = {}
    for s, e, t in items:
        if s not in by_s or len(t) > len(by_s[s][2]):
            by_s[s] = (s, e, t)
    out, prev = [], None
    for s, e, t in (by_s[k] for k in sorted(by_s)):
        if prev is not None and s > prev + 1:
            out.append(CHUNK_SEPARATOR)
        out.append(t)
        prev = max(prev or e, e)
    return "\n".join(out)


def _head_fallback(lines: List[str], limit: int = 15) -> str:
    kept = []
    for idx, ln in enumerate(lines, 1):
        if ln.strip():
            tr = ln.rstrip()
            kept.append(f"L{idx}: {tr[:157] + '...' if len(tr) > 160 else tr}")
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
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_s:
                    in_s = None
                i += 1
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
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth <= 0:
                    return idx + 1
            i += 1
        if not opened and ";" in ln:
            return idx + 1
    return start_idx + 1


def _extract_brace(lines: List[str], lang: str, max_fn: int) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    pats = _BRACE_PATTERNS[_LANG_GROUP[lang]]
    chunks, syms, longs, in_blk, idx, n = [], [], [], False, 0, len(lines)
    if lang in ("bash", "zsh") and n > 0 and lines[0].startswith("#!"):
        chunks.append((1, 1, f"L1: {lines[0].rstrip()}"))
    while idx < n:
        raw, st = lines[idx], lines[idx].strip()
        if in_blk:
            in_blk = "*/" not in st
            idx += 1
            continue
        if st.startswith("/*") and "*/" not in st:
            in_blk = True
            idx += 1
            continue
        if not st or st.startswith("//") or (lang in ("bash", "zsh") and st.startswith("#")):
            idx += 1
            continue
        if lang == "go" and re.match(r"^\s*import\s*\(", raw):
            end = idx
            while end < n and ")" not in lines[end]:
                end += 1
            el = min(end + 1, n)
            chunks.append((idx + 1, el, f"[L{idx + 1}-L{el}]\n" + "\n".join(lines[idx:el]).rstrip()))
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
            if kind in ("import", "reexport", "package"):
                el = sl
                if lang in ("javascript", "typescript") and "{" in raw and "}" not in raw:
                    el = next((j + 1 for j in range(idx + 1, min(n, idx + 40)) if "}" in lines[j] or "from " in lines[j]), sl)
                sig = " ".join(x.strip() for x in lines[idx:el])
                chunks.append((sl, el, f"L{sl}: {sig[:177] + '...' if len(sig) > 180 else sig}"))
                idx = el - 1
            else:
                el = _find_brace_end(lines, idx)
                sline = raw.rstrip()
                bp = sline.find("{")
                if bp != -1 and not sline.strip().startswith(("type ", "interface ")):
                    sline = sline[:bp].rstrip()
                if name:
                    syms.append({"kind": kind, "name": name, "start_line": sl, "end_line": el})
                if kind in ("function", "method") and (el - sl + 1) > max_fn:
                    longs.append({"name": name or f"anonymous@L{sl}", "start_line": sl, "end_line": el, "lines": el - sl + 1, "excess_lines": el - sl + 1 - max_fn})
                chunks.append((sl, sl, f"[L{sl}-L{el}] {sline[:177] + '...' if len(sline) > 180 else sline}"))
            break
        idx += 1
    return (_format_chunks(chunks) if chunks else _head_fallback(lines)), syms, longs


def _extract_python(text: str, lines: List[str], max_fn: int) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    syms, longs, chunks = [], [], []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        out = []
        for idx, ln in enumerate(lines, 1):
            m = re.match(r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_]\w*)", ln)
            if m:
                syms.append({"kind": m.group(1), "name": m.group(2), "start_line": idx, "end_line": idx})
                out.append(f"L{idx}: {ln.rstrip()}")
            elif re.match(r"^\s*(?:import|from)\s+", ln):
                out.append(f"L{idx}: {ln.rstrip()}")
        return ("\n".join(out) if out else _head_fallback(lines)), syms, []

    def _hdr(node: ast.AST) -> str:
        ln, decs, body = getattr(node, "lineno", 1), getattr(node, "decorator_list", []), getattr(node, "body", [])
        s = min([ln] + [getattr(d, "lineno", ln) for d in decs])
        e = max(ln, (getattr(body[0], "lineno", ln + 1) if body else ln + 1) - 1)
        hl = [lines[i - 1].rstrip() for i in range(s, min(e, len(lines)) + 1) if lines[i - 1].strip()]
        return "\n".join(hl or ([lines[ln - 1].rstrip()] if 1 <= ln <= len(lines) else []))

    def _visit(stmts: Sequence[ast.stmt], pref: str = "") -> None:
        for st in stmts:
            s, e = getattr(st, "lineno", 1), getattr(st, "end_lineno", getattr(st, "lineno", 1)) or getattr(st, "lineno", 1)
            if isinstance(st, (ast.Import, ast.ImportFrom)):
                chunks.append((s, e, f"L{s}: " + " ".join(lines[i - 1].strip() for i in range(s, min(e, len(lines)) + 1))))
            elif isinstance(st, ast.ClassDef):
                lbl = f"{pref}{st.name}"
                syms.append({"kind": "class", "name": lbl, "start_line": s, "end_line": e})
                chunks.append((s, s, f"[L{s}-L{e}]\n{_hdr(st)}"))
                _visit(st.body, f"{lbl}.")
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lbl, length = f"{pref}{st.name}", e - s + 1
                syms.append({"kind": "method" if pref else "function", "name": lbl, "start_line": s, "end_line": e})
                if length > max_fn:
                    longs.append({"name": lbl, "start_line": s, "end_line": e, "lines": length, "excess_lines": length - max_fn})
                chunks.append((s, s, f"[L{s}-L{e}]\n{_hdr(st)}"))
            elif not pref and isinstance(st, (ast.Assign, ast.AnnAssign)) and 1 <= s <= len(lines):
                rl = lines[s - 1].strip()
                if rl and (re.match(r"^[A-Z][A-Z0-9_]*\s*[:=]", rl) or (isinstance(st, ast.AnnAssign) and "TypeAlias" in rl)):
                    chunks.append((s, s, f"L{s}: {rl[:137] + '...' if len(rl) > 140 else rl}"))
    _visit(tree.body)
    return (_format_chunks(chunks) if chunks else _head_fallback(lines)), syms, longs


def build_skeleton(text: str, lang: str, max_func_lines: int) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    lines = text.splitlines()
    if not lines:
        return "", [], []
    if lang == "python":
        return _extract_python(text, lines, max_func_lines)
    if lang in _LANG_GROUP:
        return _extract_brace(lines, lang, max_func_lines)
    if lang == "markdown":
        hs, in_f, fc, fl = [], False, "", 0
        for idx, ln in enumerate(lines, 1):
            st = ln.lstrip(" ")
            if len(ln) - len(st) <= 3:
                fm = re.match(r"^(`{3,}|~{3,})", st)
                if fm:
                    mk = fm.group(1)
                    if not in_f:
                        in_f, fc, fl = True, mk[0], len(mk)
                        continue
                    if mk[0] == fc and len(mk) >= fl and not st[len(mk):].strip():
                        in_f = False
                        continue
            if not in_f:
                m = re.match(r"^ {0,3}(#{1,6})(?:[ \t]+|$)(.*?)(?:[ \t]+#+[ \t]*)?$", ln)
                if m and m.group(2).strip():
                    hs.append((idx, len(m.group(1)), m.group(2).strip()))
        if not hs:
            return _head_fallback(lines), [], []
        syms = [{"kind": f"h{l}", "name": t, "start_line": s, "end_line": hs[i + 1][0] - 1 if i + 1 < len(hs) else len(lines)} for i, (s, l, t) in enumerate(hs)]
        return "\n".join(f"[L{x['start_line']}-L{x['end_line']}] {'#' * int(x['kind'][1:])} {x['name']}" for x in syms), syms, []
    if lang in ("yaml", "toml"):
        ents = []
        for idx, ln in enumerate(lines, 1):
            st = ln.strip()
            if not st or st.startswith("#"):
                continue
            if lang == "toml":
                m = re.match(r"^\s*(\[\[?[^\]]+\]\]?)", ln) or (re.match(r"^([A-Za-z0-9_.-]+)\s*=", ln) if not ln.startswith((" ", "\t")) else None)
                if m:
                    ents.append((idx, m.group(1), st[:120]))
            else:
                mt = re.match(r"^([A-Za-z0-9_.-]+)\s*:(.*)$", ln)
                ms = None if mt else re.match(r"^  (-\s+(?:step_id|name|id|asset_path|skill_id)\s*:|[A-Za-z0-9_.-]+\s*:)(.*)$", ln)
                if mt:
                    ents.append((idx, mt.group(1), f"{mt.group(1)}: {mt.group(2).strip()[:80]}" if mt.group(2).strip() else f"{mt.group(1)}:"))
                elif ms:
                    ents.append((idx, ms.group(1).strip(" :-"), ln.rstrip()[:120]))
        if not ents:
            return _head_fallback(lines), [], []
        syms = [{"kind": "key", "name": k, "start_line": s, "end_line": ents[i + 1][0] - 1 if i + 1 < len(ents) else len(lines)} for i, (s, k, _) in enumerate(ents)]
        return "\n".join(f"[L{s}-L{syms[i]['end_line']}] {pr}" for i, (s, _, pr) in enumerate(ents)), syms, []
    if lang == "json":
        try:
            d = json.loads(text)
        except ValueError:
            return _head_fallback(lines), [], []
        if not isinstance(d, dict):
            return f"JSON {type(d).__name__} (lines={len(lines)})", [], []
        kl = {m.group(1): i for i, ln in enumerate(lines, 1) for m in [re.match(r'^  "([^"]+)"\s*:', ln)] if m}
        syms = [{"kind": "json_key", "name": k, "start_line": kl.get(k, 1), "end_line": kl.get(k, 1)} for k in d]
        out = [f'L{kl.get(k, 1)}: "{k}": ' + (f"object({len(v)} keys)" if isinstance(v, dict) else f"array({len(v)} items)" if isinstance(v, list) else json.dumps(v, ensure_ascii=False)[:80]) for k, v in d.items()]
        return "\n".join(out), syms, []
    return _head_fallback(lines), [], []
