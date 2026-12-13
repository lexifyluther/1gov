from __future__ import annotations

import json, os, posixpath
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.common import norm_rel, read_text_with_bom
from onegov.jsonc import loads_jsonc
from onegov.lint_lex import JsToken
from onegov.targets import path_is_within

BANNED_API_META: Dict[str, Tuple[str, str]] = {
    "useEffect": ("LINT_BANNED_API_USE_EFFECT", "Replace useEffect with derived state during render, explicit event handlers, or a framework loader/state-machine subscription."),
    "setTimeout": ("LINT_BANNED_API_SET_TIMEOUT", "Replace setTimeout with an explicit state machine, Promise/event transition, or an injected deterministic scheduler."),
}
_NON_RECV_KW = frozenset({"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "export", "default", "const", "let", "var"})
_GLOBAL_TIMER_RECEIVERS = frozenset({"window", "globalthis", "global", "self", "timers", "nodetimers", "timerspromises", "this"})
_SAFE_SETTIMEOUT_RECEIVERS = frozenset({"socket", "sock", "server", "srv", "req", "request", "res", "response", "client", "conn", "connection", "stream", "agent", "xhr", "http", "https", "net", "tls", "jest", "vi", "mocha", "test", "ctx", "page", "browser", "frame"})
_SAFE_SETTIMEOUT_SUFFIXES = ("socket", "server", "request", "response", "client", "stream", "conn", "connection")
_TIMER_MODULES, _DECL_KW = frozenset({"timers", "node:timers", "timers/promises", "node:timers/promises"}), frozenset({"function", "class", "type", "interface", "enum"})
_STMT_KW, _JS_EXTS = frozenset({"import", "export", "const", "let", "var", "function", "class", "interface", "type", "enum", "return", "if", "for", "while", "switch", "try", "throw"}), (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs", ".vue", ".svelte")
_TYPE_CONT_PREV = frozenset({"=", "|", "&", "=>", "?", ":", ",", "<", "(", "[", "{", ".", "extends", "keyof", "typeof", "readonly", "infer", "is", "asserts"})
_TYPE_CONT_NEXT, _CTRL_FLOW_KW = frozenset({"|", "&", "=>", "?", ":", "[", ".", "extends", "is"}), frozenset({"if", "while", "for", "switch", "with"})
_DESTR_PREV, _ARR_DESTR_PREV = frozenset({"const", "let", "var", ",", "(", "["}), frozenset({"const", "let", "var", ",", "(", "[", ";", "{", "}", "..."})
_TSCONFIG_CACHE: Dict[str, Tuple[Tuple[Tuple[str, int, int], ...], Tuple[str, Dict[str, List[str]]]]] = {}
_PKGDEPS_CACHE: Dict[str, Tuple[Tuple[int, int], FrozenSet[str]]] = {}

def _fold_str_expr(tokens: Sequence[JsToken], idx: int) -> Tuple[bool, str, int]:
    parts, n, j = [], len(tokens), idx
    while j < n:
        tok = tokens[j]
        if tok.kind == "string":
            parts.append(tok.value)
            j += 1
        elif tok.value == "(" and (inner := _fold_str_expr(tokens, j + 1))[0] and inner[2] < n and tokens[inner[2]].value == ")":
            parts.append(inner[1])
            j = inner[2] + 1
        elif tok.kind == "template_head":
            parts.append(tok.value)
            j, done = j + 1, False
            while not done and j < n and tokens[j].value == "${" and (iv := _fold_str_expr(tokens, j + 1))[0] and iv[2] + 1 < n and tokens[iv[2]].value == "}" and tokens[iv[2] + 1].kind in ("template_tail", "template_mid"):
                parts.extend((iv[1], tokens[iv[2] + 1].value))
                done, j = (tokens[iv[2] + 1].kind == "template_tail"), iv[2] + 2
            if not done:
                return False, "", idx
        else:
            return False, "", idx
        if not (j < n and tokens[j].kind == "op" and tokens[j].value == "+"):
            return True, "".join(parts), j
        j += 1
    return False, "", idx

def _fold_bracket_prop(tokens: Sequence[JsToken], open_idx: int) -> Tuple[str, int]:
    ok, val, j = _fold_str_expr(tokens, open_idx + 1) if (open_idx < len(tokens) and tokens[open_idx].value == "[") else (False, "", open_idx)
    return (val, j) if (ok and j < len(tokens) and tokens[j].value == "]") else ("", open_idx)

def _skip_ts_type_args(tokens: Sequence[JsToken], idx: int) -> int:
    n, depth, j = len(tokens), 0, idx
    while idx < n and tokens[idx].value == "<" and j < n and tokens[j].value not in (";", "{", "}"):
        depth += 1 if tokens[j].value == "<" else (-1 if tokens[j].value == ">" else 0)
        if depth == 0:
            return j + 1
        j += 1
    return idx

def _is_safe_settimeout_receiver(tokens: Sequence[JsToken], dot_idx: int, global_aliases: Set[str]) -> bool:
    r_idx = dot_idx - 2 if (0 < dot_idx < len(tokens) and tokens[dot_idx].value == "[" and dot_idx >= 2 and tokens[dot_idx - 1].value == "?.") else (dot_idx - 1)
    if not (0 <= r_idx < len(tokens) and 0 < dot_idx < len(tokens)) or tokens[r_idx].kind != "ident":
        return False
    rv, rlow = tokens[r_idx].value, tokens[r_idx].value.lower()
    return rv not in global_aliases and rlow not in _GLOBAL_TIMER_RECEIVERS and (rlow in _SAFE_SETTIMEOUT_RECEIVERS or rlow.endswith(_SAFE_SETTIMEOUT_SUFFIXES))

def _scan_to_delim(tokens: Sequence[JsToken], start: int, stops: Tuple[str, ...], *, angle: bool = True, ts_type: bool = False) -> int:
    opens, closes, n, j, d = ("{", "(", "[", "<") if angle else ("{", "(", "["), ("}", ")", "]", ">") if angle else ("}", ")", "]"), len(tokens), start, 0
    while j < n and d >= 0:
        if d == 0 and ((v := tokens[j].value) in stops or (ts_type and (v in (")", "]", "}") or (j > start and ((tokens[j].line > tokens[j - 1].line and tokens[j - 1].value not in _TYPE_CONT_PREV and v not in _TYPE_CONT_NEXT) or (v in _STMT_KW and tokens[j - 1].value not in _TYPE_CONT_PREV)))))):
            return j
        d, j = d + (1 if tokens[j].value in opens else (-1 if tokens[j].value in closes else 0)), j + 1
    return j if ts_type else -1

def _scan_type_imp_exp_end(tokens: Sequence[JsToken], start: int) -> int:
    n, k = len(tokens), start
    while k < n:
        if (v := tokens[k].value) == "{":
            k = n if (cj := _scan_to_delim(tokens, k + 1, ("}",), angle=False)) == -1 else (cj + (3 if (cj + 2 < n and tokens[cj + 1].value == "from" and tokens[cj + 2].kind == "string") else 1))
            return k + int(k < n and tokens[k].value == ";")
        if (v == "from" and k + 1 < n and tokens[k + 1].kind == "string") or v == ";" or (k > start and tokens[k].line > tokens[k - 1].line and tokens[k - 1].value not in (",", "*", "as") and v != "from"):
            k += 2 if v == "from" else int(v == ";")
            return k + int(v == "from" and k < n and tokens[k].value == ";")
        k += 1
    return n

def _collect_type_only_indices(tokens: Sequence[JsToken]) -> Set[int]:
    out, n, i = set(), len(tokens), 0
    while i < n:
        tok, not_mem = tokens[i], (i == 0 or tokens[i - 1].value not in (".", "?."))
        if tok.kind == "ident" and tok.value in ("import", "export"):
            if i + 2 < n and tokens[i + 1].value == "type" and tokens[i + 2].value not in (",", "from", "=") and not (tok.value == "export" and tokens[i + 2].kind == "ident" and i + 3 < n and tokens[i + 3].value in ("=", "<")):
                out.update(range(i, i := _scan_type_imp_exp_end(tokens, i + 2)))
                continue
            if (tok.value == "import" or (i + 1 < n and tokens[i + 1].value == "{")) and (j := _scan_to_delim(tokens, i + 1, ("{", ";", "from", "="), angle=False)) != -1 and tokens[j].value == "{":
                while (j := j + 1) < n and tokens[j].value != "}":
                    if tokens[j].value == "type" and j + 1 < n and tokens[j + 1].kind == "ident" and tokens[j + 1].value not in ("as", ",", "}"):
                        out.update(range(j, j + (sp := 4 if (j + 3 < n and tokens[j + 2].value == "as" and tokens[j + 3].kind == "ident") else 2)))
                        j += sp - 1
        elif not_mem and tok.kind == "ident" and tok.value == "interface" and i + 1 < n and tokens[i + 1].kind == "ident" and (j := _scan_to_delim(tokens, i + 2, ("{", ";"))) != -1 and tokens[j].value == "{":
            out.update(range(i, i := (ej + 1) if (ej := _scan_to_delim(tokens, j + 1, ("}",), angle=False)) != -1 else n))
            continue
        elif not_mem and tok.kind == "ident" and tok.value == "type" and i + 1 < n and tokens[i + 1].kind == "ident" and (eq_i := _skip_ts_type_args(tokens, i + 2)) < n and tokens[eq_i].value == "=":
            out.update(range(i, i := (end_i := _scan_to_delim(tokens, eq_i + 1, (";",), ts_type=True)) + int(end_i < n and tokens[end_i].value == ";")))
            continue
        elif tok.kind == "ident" and tok.value in ("const", "let", "var") and i + 2 < n and tokens[i + 1].kind == "ident" and tokens[i + 2].value == ":":
            out.update(range(i + 2, i := _scan_to_delim(tokens, i + 3, ("=", ";", ","), ts_type=True)))
            continue
        elif tok.kind == "ident" and tok.value == "as" and i + 1 < n and tokens[i + 1].kind == "ident" and tokens[i + 1].value in BANNED_API_META:
            out.add(i + 1)
        i += 1
    return out

def _match_rhs(tokens: Sequence[JsToken], r_idx: int, aliases: Dict[str, str], g_aliases: Set[str]) -> Tuple[str, bool]:
    n = len(tokens)
    while r_idx < n and tokens[r_idx].value in ("(", "await"):
        r_idx += 1
    if r_idx >= n or tokens[r_idx].kind != "ident":
        return "", False
    rhs = tokens[r_idx].value
    is_g = (rhs in ("require", "import") and r_idx + 3 < n and tokens[r_idx + 1].value == "(" and tokens[r_idx + 2].kind == "string" and tokens[r_idx + 2].value in _TIMER_MODULES and tokens[r_idx + 3].value == ")") or ((rhs.lower() in _GLOBAL_TIMER_RECEIVERS or rhs in g_aliases) and ((r_idx + 1 >= n or tokens[r_idx + 1].value not in (".", "?.", "[", "(")) or (r_idx + 2 < n and tokens[r_idx + 1].value in (".", "?.") and tokens[r_idx + 2].value.lower() in _GLOBAL_TIMER_RECEIVERS)))
    if rhs in BANNED_API_META or rhs in aliases:
        return (rhs if rhs in BANNED_API_META else aliases[rhs]), is_g
    if r_idx + 2 < n and tokens[r_idx + 1].value in (".", "?.") and (api := tokens[r_idx + 2].value) in BANNED_API_META:
        return ("" if (api == "setTimeout" and _is_safe_settimeout_receiver(tokens, r_idx + 1, g_aliases)) else api), is_g
    bi = r_idx + 2 if (r_idx + 1 < n and tokens[r_idx + 1].value == "?.") else (r_idx + 1)
    if bi < n and tokens[bi].value == "[" and (bp := _fold_bracket_prop(tokens, bi))[0] in BANNED_API_META:
        return ("" if (bp[0] == "setTimeout" and bp[1] == bi + 2 and _is_safe_settimeout_receiver(tokens, bi, g_aliases)) else bp[0]), is_g
    return "", is_g

def _scan_destructure_block(tokens: Sequence[JsToken], start_i: int) -> Tuple[List[Tuple[str, str, int, int]], List[str], int]:
    n, j, pat, arr_d, at_key, pairs, g_locs = len(tokens), start_i + 1, [True], 0, True, [], []
    while j < n and pat:
        tok, inp = tokens[j], pat[-1]
        if tok.value == "{":
            pat.append(sub := inp and (tokens[j - 1].value == ":" or (arr_d > 0 and tokens[j - 1].value in ("[", ","))))
            at_key, j = sub, j + 1
        elif tok.value == "}":
            pat.pop()
            at_key, j = False, j + 1
        elif tok.value == "[" and inp and at_key and (bp := _fold_bracket_prop(tokens, j))[0] in BANNED_API_META and bp[1] + 2 < n and tokens[bp[1] + 1].value == ":" and tokens[bp[1] + 2].kind == "ident":
            pairs.append((bp[0], tokens[bp[1] + 2].value, tokens[j + 1].line, bp[1] + 2))
            at_key, j = False, bp[1] + 3
        elif tok.value in ("[", "]", ","):
            arr_d, at_key, j = (arr_d + 1 if tok.value == "[" else (max(0, arr_d - 1) if tok.value == "]" else arr_d)), (inp if tok.value == "," else at_key), j + 1
        elif inp and at_key and tok.kind in ("ident", "string") and tok.value in BANNED_API_META:
            hc = j + 2 < n and tokens[j + 1].value == ":" and tokens[j + 2].kind == "ident"
            pairs.append((tok.value, tokens[j + 2].value if hc else tok.value, tok.line, j + 2 if hc else j))
            at_key, j = False, j + (3 if hc else (2 if (j + 1 < n and tokens[j + 1].value == ":") else 1))
        elif inp and at_key and tok.kind == "ident" and tok.value.lower() in _GLOBAL_TIMER_RECEIVERS and j + 2 < n and tokens[j + 1].value == ":" and tokens[j + 2].kind == "ident":
            g_locs.append(tokens[j + 2].value)
            at_key, j = False, j + 3
        else:
            at_key, j = (False if inp and at_key else at_key), j + 1
    cur_o, cur_c = start_i, j - 1
    while not pat:
        after = _scan_to_delim(tokens, cur_c + 2, ("=", ";", ",", ")", "]"), ts_type=True) if (cur_c + 1 < n and tokens[cur_c + 1].value == ":") else (cur_c + 1)
        if after < n and (tokens[after].value == "=" or (tokens[after].value in ("of", "in") and cur_o > 0 and tokens[cur_o - 1].value in ("const", "let", "var"))):
            return pairs, g_locs, j - 1
        encl, d = -1, 0
        for k in range(cur_o - 1, -1, -1):
            if d == 0 and (v := tokens[k].value) in ("(", "[", "{", ";"):
                encl = -1 if v == ";" else k
                break
            d += 1 if tokens[k].value in (")", "]", "}") else (-1 if tokens[k].value in ("(", "[", "{") else 0)
        if encl >= 0 and (ev := tokens[encl].value) in ("[", "(") and (ec := _scan_to_delim(tokens, encl + 1, ("]" if ev == "[" else ")",), angle=False)) != -1:
            if ev == "[" and (encl == 0 or tokens[encl - 1].value in _ARR_DESTR_PREV):
                cur_o, cur_c = encl, ec
                continue
            if ev == "(" and not (encl > 0 and tokens[encl - 1].value in _CTRL_FLOW_KW) and ec + 1 < n:
                ei = _scan_to_delim(tokens, ec + 2, ("=>", "{", ";"), ts_type=True) if (nt := tokens[ec + 1].value) == ":" else -1
                if nt in ("=>", "{") or ((ec + 2 < ei < n) and (tokens[ei].value == "{" or (tokens[ei].value == "=>" and not (encl > 0 and ((tokens[encl - 1].kind == "ident" and tokens[encl - 1].value != "async") or (tokens[encl - 1].value == "?" and tokens[ec + 2].value == "(" and tokens[ei - 1].value == ")")))))):
                    return pairs, g_locs, j - 1
        break
    return [], [], start_i

def _scan_js_aliases(tokens: Sequence[JsToken], emit: Callable[[str, int, str], None], *, type_only: Optional[Set[int]] = None, binding_sites: Optional[Set[int]] = None) -> Tuple[Dict[str, str], Set[str]]:
    aliases, g_aliases, tset, n, i, dlhs, didx = {}, set(), (type_only if type_only is not None else _collect_type_only_indices(tokens)), len(tokens), 0, "", -1
    def reg(api: str, loc: str, ln: int, bidx: int, msg: str) -> None:
        aliases[loc] = api
        binding_sites.add(bidx) if (binding_sites is not None and bidx >= 0) else None
        emit(api, ln, msg)
    while i < n:
        if i in tset:
            i += 1
            continue
        tok = tokens[i]
        if tok.kind == "ident" and tok.value == "import":
            j, ns_id, def_id = i + 1, "", (tokens[i + 1].value if (i + 1 < n and tokens[i + 1].kind == "ident" and tokens[i + 1].value != "from") else "")
            while j < n and tokens[j].value not in (";", "from", "="):
                if tokens[j].value == "*" and j + 2 < n and tokens[j + 1].value == "as" and tokens[j + 2].kind == "ident":
                    ns_id = tokens[j + 2].value
                elif tokens[j].value == "{":
                    while (j := j + 1) < n and tokens[j].value != "}":
                        if j not in tset and tokens[j].kind == "ident" and tokens[j].value in BANNED_API_META:
                            ha = j + 2 < n and tokens[j + 1].value == "as" and tokens[j + 2].kind == "ident"
                            reg(tokens[j].value, loc := (tokens[j + 2].value if ha else tokens[j].value), tokens[j].line, j + 2 if ha else j, f"Banned import of '{tokens[j].value}' as '{loc}'")
                j += 1
            if j + 1 < n and tokens[j].value == "from" and tokens[j + 1].kind == "string" and tokens[j + 1].value in _TIMER_MODULES:
                g_aliases.update(g for g in (ns_id, def_id) if g)
            i = j + 1
            continue
        if tok.kind == "ident" and tok.value in ("const", "let", "var") and i + 1 < n and tokens[i + 1].kind == "ident":
            dlhs, didx = tokens[i + 1].value, i + 1
        elif tok.value == ";" or (dlhs and i > didx and tok.value not in ("=", "!")):
            dlhs, didx = "", -1
        if tok.value == "{" and i > 0 and tokens[i - 1].value in _DESTR_PREV and (ds := _scan_destructure_block(tokens, i))[2] > i:
            for api, loc, ln, lidx in ds[0]:
                reg(api, loc, ln, lidx, f"Banned destructuring alias of '{api}' as '{loc}'")
            g_aliases.update(ds[1])
        if tok.value == "=" and 0 < i < n - 1:
            lhs, lidx = (dlhs, didx) if dlhs else ((tokens[i - 1].value, i - 1) if tokens[i - 1].kind == "ident" else ("", -1))
            if lhs:
                api, is_g = _match_rhs(tokens, i + 1, aliases, g_aliases)
                g_aliases.add(lhs) if is_g else None
                reg(api, lhs, tokens[i + 1].line, lidx, f"Banned variable alias '{lhs}' bound to '{api}'") if api else None
            dlhs, didx = "", -1
        i += 1
    return aliases, g_aliases

def check_js_banned_apis(rel: str, tokens: Sequence[JsToken], out: List[Dict[str, Any]], *, line_offset: int = 0) -> None:
    seen: Set[Tuple[str, int]] = set()
    def emit(api: str, line: int, reason: str) -> None:
        rid, guide = BANNED_API_META[api]
        if (rid, eff_ln := line + line_offset) not in seen:
            seen.add((rid, eff_ln))
            out.append({"rule_id": rid, "file": rel, "line": int(eff_ln), "reason": reason, "fix_guidance": guide})
    type_only, bsites, n = _collect_type_only_indices(tokens), set(), len(tokens)
    aliases, g_aliases = _scan_js_aliases(tokens, emit, type_only=type_only, binding_sites=bsites)
    for i, tok in enumerate(tokens):
        if i in type_only:
            continue
        prev, nxt = (tokens[i - 1] if i > 0 else None), (tokens[i + 1] if i + 1 < n else None)
        if tok.value == "[" and prev is not None and (prev.value in (")", "]", "?.") or (prev.kind == "ident" and prev.value not in _NON_RECV_KW)):
            prop, cj = _fold_bracket_prop(tokens, i)
            if prop in BANNED_API_META and not (prop == "setTimeout" and cj == i + 2 and _is_safe_settimeout_receiver(tokens, i, g_aliases)):
                emit(prop, tokens[i + 1].line, f"Banned bracket property access to '{prop}'")
        elif tok.kind == "ident":
            if prev is not None and prev.value in (".", "?."):
                if tok.value in BANNED_API_META and not (tok.value == "setTimeout" and _is_safe_settimeout_receiver(tokens, i - 1, g_aliases)):
                    emit(tok.value, tok.line, f"Banned member access/invocation of '{tok.value}'")
            elif i not in bsites and not (prev is not None and (prev.value in _DECL_KW or (prev.value == "*" and i >= 2 and tokens[i - 2].value == "function"))) and not (prev is not None and prev.value in ("{", ",") and nxt is not None and nxt.value == ":"):
                if api := (tok.value if tok.value in BANNED_API_META else aliases.get(tok.value, "")):
                    after = _skip_ts_type_args(tokens, i + 1)
                    is_c = after < n and (tokens[after].value == "(" or (tokens[after].value == "?." and after + 1 < n and tokens[after + 1].value == "("))
                    emit(api, tok.line, f"Banned invocation of '{api}' via '{tok.value}'" if is_c else f"Banned reference to '{api}' via '{tok.value}' in expression position")

def extract_js_imports(tokens: Sequence[JsToken]) -> List[Tuple[str, int]]:
    specs, n, i = [], len(tokens), 0
    while i < n:
        tok = tokens[i]
        if tok.kind == "ident" and tok.value == "import":
            if i + 6 < n and tokens[i + 1].value == "." and tokens[i + 2].value == "meta" and tokens[i + 3].value in (".", "?.") and tokens[i + 4].value == "resolve" and tokens[i + 5].value == "(" and tokens[i + 6].kind == "string":
                specs.append((tokens[i + 6].value, tokens[i + 6].line))
                i += 6
            elif i + 1 < n and tokens[i + 1].value == ".":
                i += 1
            elif i + 1 < n and tokens[i + 1].kind == "string":
                specs.append((tokens[i + 1].value, tokens[i + 1].line))
            elif i + 2 < n and tokens[i + 1].value == "(" and tokens[i + 2].kind == "string":
                specs.append((tokens[i + 2].value, tokens[i + 2].line))
            elif (k := next((j for j in range(i + 1, n) if tokens[j].value in (";", "=", "(", "import", "export") or (tokens[j].kind == "ident" and tokens[j].value == "from" and j + 1 < n and tokens[j + 1].kind == "string")), -1)) != -1 and tokens[k].value == "from":
                specs.append((tokens[k + 1].value, tokens[k + 1].line))
                i = k + 1
        elif tok.kind == "ident" and tok.value == "export" and i + 1 < n and tokens[i + 1].value in ("*", "{", "type") and (k := next((j for j in range(i + 1, n) if tokens[j].value in (";", "=", "(", "import", "export") or (tokens[j].kind == "ident" and tokens[j].value == "from" and j + 1 < n and tokens[j + 1].kind == "string")), -1)) != -1 and tokens[k].value == "from":
            specs.append((tokens[k + 1].value, tokens[k + 1].line))
            i = k + 1
        elif tok.kind == "ident" and tok.value == "require" and (i == 0 or tokens[i - 1].value not in (".", "?.")):
            if i + 5 < n and tokens[i + 1].value in (".", "?.") and tokens[i + 2].value == "resolve" and tokens[i + 3].value == "(" and tokens[i + 4].kind == "string" and tokens[i + 5].value in (")", ","):
                specs.append((tokens[i + 4].value, tokens[i + 4].line))
                i += 5
            elif i + 3 < n and tokens[i + 1].value == "(" and tokens[i + 2].kind == "string" and tokens[i + 3].value == ")":
                specs.append((tokens[i + 2].value, tokens[i + 2].line))
        i += 1
    return specs

def _safe_repo_file(cand: Path, rr: Path) -> Optional[Path]:
    return cr if ((cr := Path(os.path.realpath(str(cand)))).is_file() and path_is_within(cr, rr, strict_allow=True)[0] and path_is_within(Path(os.path.abspath(str(cand))), rr, strict_allow=True, follow_symlinks=False)[0]) else None

def _read_tsconfig_chain(cfg_p: Path, rr: Path, depth: int, seen: Set[str], sig: List[Tuple[str, int, int]]) -> Tuple[str, Dict[str, List[str]]]:
    if (key := str(cfg_p)) in seen or depth > 4:
        return "", {}
    seen.add(key)
    try:
        st = cfg_p.stat()
        sig.append((key, st.st_mtime_ns, st.st_size))
        data = loads_jsonc(raw) if (raw := read_text_with_bom(cfg_p)) is not None else None
    except (OSError, ValueError, json.JSONDecodeError):
        return "", {}
    if not isinstance(data, dict):
        return "", {}
    base_url, paths, ev = "", {}, data.get("extends")
    for ref in ([ev] if isinstance(ev, str) else ([x for x in ev if isinstance(x, str)] if isinstance(ev, list) else [])) if depth < 4 else ():
        if (r := ref.strip()) and "\x00" not in r and (b := Path(r) if r.startswith("/") else (cfg_p.parent / r)) and (pp := next((h for c in (b, *([b.with_suffix(".json")] if b.suffix.lower() != ".json" else ()), b / "tsconfig.json") if (h := _safe_repo_file(c, rr)) is not None), None)) is not None:
            pb, pm = _read_tsconfig_chain(pp, rr, depth + 1, seen, sig)
            base_url, _ = (pb or base_url), paths.update(pm)
    co, cdir = (data.get("compilerOptions") if isinstance(data.get("compilerOptions"), dict) else {}), (norm_rel(str(cfg_p.parent.relative_to(rr))) if cfg_p.parent != rr else "")
    if isinstance(co.get("baseUrl"), str) and (rb := co["baseUrl"].strip().replace("\\", "/")) and not (jb := posixpath.normpath(posixpath.join(cdir, rb) if cdir else rb)).startswith(".."):
        base_url = jb
    for pat, vals in (co.get("paths") or {}).items() if isinstance(co.get("paths"), dict) else ():
        if isinstance(pat, str) and isinstance(vals, list) and (cl := [(posixpath.normpath(posixpath.join(cdir, tv)) if (not base_url and cdir and not tv.startswith("/")) else tv) for v in vals if isinstance(v, str) and (tv := v.strip().replace("\\", "/"))]):
            paths[pat] = cl
    return base_url, paths

def load_tsconfig_paths(repo_root: Optional[Path]) -> Tuple[str, Dict[str, List[str]]]:
    if repo_root is None or (cfg := _safe_repo_file((rr := Path(os.path.realpath(str(repo_root)))) / "tsconfig.json", rr) or _safe_repo_file(rr / "jsconfig.json", rr)) is None:
        return "", {}
    if (cached := _TSCONFIG_CACHE.get(ck := str(rr))) is not None:
        try:
            if cached[0] and cached[0][0][0] == str(cfg) and all((Path(p).stat().st_mtime_ns, Path(p).stat().st_size) == (mt, sz) for p, mt, sz in cached[0]):
                return cached[1]
        except OSError:
            _TSCONFIG_CACHE.pop(ck, None)
    sig: List[Tuple[str, int, int]] = []
    res = _read_tsconfig_chain(cfg, rr, 0, set(), sig)
    _TSCONFIG_CACHE.clear() if len(_TSCONFIG_CACHE) > 128 else None
    _TSCONFIG_CACHE[ck] = (tuple(sig), res)
    return res

def load_package_deps(repo_root: Optional[Path]) -> FrozenSet[str]:
    if repo_root is None or (pkg_p := _safe_repo_file((rr := Path(os.path.realpath(str(repo_root)))) / "package.json", rr)) is None:
        return frozenset()
    try:
        st = pkg_p.stat()
        key, f_sig = str(pkg_p), (st.st_mtime_ns, st.st_size)
        if (cached := _PKGDEPS_CACHE.get(key)) is not None and cached[0] == f_sig:
            return cached[1]
        data = json.loads(read_text_with_bom(pkg_p) or "")
    except (OSError, ValueError, json.JSONDecodeError):
        return frozenset()
    res = frozenset(str(k).strip() for sect in ("dependencies", "devDependencies", "peerDependencies") if isinstance(data, dict) and isinstance(data.get(sect), dict) for k in data[sect] if isinstance(k, str) and k.strip())
    _PKGDEPS_CACHE.clear() if len(_PKGDEPS_CACHE) > 128 else None
    _PKGDEPS_CACHE[key] = (f_sig, res)
    return res

def _match_tsconfig_paths(spec: str, base_url: str, ts_paths: Dict[str, List[str]]) -> List[str]:
    best: Optional[Tuple[int, str, List[str]]] = None
    for pat, tgts in ts_paths.items():
        if "*" not in pat and pat == spec:
            best = (10**6, "", tgts)
            break
        if "*" in pat and (ps := pat.split("*", 1)) and spec.startswith(ps[0]) and spec.endswith(ps[1]) and len(spec) >= len(ps[0]) + len(ps[1]) and (best is None or len(ps[0]) > best[0]):
            best = (len(ps[0]), spec[len(ps[0]) : (len(spec) - len(ps[1])) if ps[1] else len(spec)], tgts)
    return [] if best is None else list(dict.fromkeys(nm for raw_t in best[2] for exp in (raw_t.replace("*", best[1]) if "*" in raw_t else raw_t,) for jx in (posixpath.join(base_url, exp) if (base_url and base_url != "." and not exp.startswith(("/", "../", f"{base_url}/"))) else exp,) if (nm := posixpath.normpath(jx).lstrip("/")) and not nm.startswith("..")))

def _has_local_target(root_dir: Path, spec: str, rr: Path) -> bool:
    top = spec.split("/", 1)[0]
    return bool(top and top not in (".", "..", "node_modules") and "\x00" not in spec) and any(cr.exists() and path_is_within(cr, rr, strict_allow=True)[0] and path_is_within(Path(os.path.abspath(str(c))), rr, strict_allow=True, follow_symlinks=False)[0] for c in (root_dir / top, root_dir / spec, *(root_dir / f"{spec}{ext}" for ext in _JS_EXTS)) for cr in (Path(os.path.realpath(str(c))),))

def resolve_js_targets(rel: str, spec: str, *, repo_root: Optional[Path] = None, canonical_pairs: Optional[Sequence[Any]] = None) -> List[Tuple[str, bool]]:
    if not (s := spec.strip()):
        return []
    if s.startswith(("./", "../")):
        return [(posixpath.normpath(posixpath.join(posixpath.dirname(rel), s) if posixpath.dirname(rel) else s).lstrip("/"), True)]
    base_url, ts_paths = load_tsconfig_paths(repo_root)
    if ts_hits := _match_tsconfig_paths(s, base_url, ts_paths):
        return [(t, True) for t in ts_hits]
    if s.startswith(("@/", "~/", "/")):
        tail = posixpath.normpath(s[2:] if s.startswith(("@/", "~/")) else s[1:]).lstrip("/")
        return [(tail, True), (f"src/{tail}", True)]
    if s[0] in ("#", "~", "$") and "/" in s[1:]:
        name, rest = s[1:].split("/", 1)
        return [(f"{name}/{rest}", True), (f"src/{name}/{rest}", True)] if (name and rest) else [(s, False)]
    if s.startswith("@") and "/" in s[1:]:
        pref, rest = s[1:].split("/", 1)
        layers, deps = {str(x).lower() for pair in (canonical_pairs or ()) if isinstance(pair, (list, tuple)) and len(pair) == 2 for x in pair}, load_package_deps(repo_root)
        return [(f"{pref}/{rest}", True), (f"src/{pref}/{rest}", True)] if (pref.lower() in layers and f"@{pref}" not in deps and f"@{pref}/{rest.split('/', 1)[0]}" not in deps) else [(s, False)]
    if repo_root is not None:
        rr = Path(os.path.realpath(str(repo_root)))
        if base_url and base_url != "." and (rr / base_url).is_dir() and _has_local_target(rr / base_url, s, rr):
            return [(posixpath.normpath(posixpath.join(base_url, s)).lstrip("/"), True)]
        return [(s, True)] if _has_local_target(rr, s, rr) else [(s, False)]
    return [(s, False)]
