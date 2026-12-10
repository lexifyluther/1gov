"""Pure-stdlib YAML subset parser for 1GOV policies, workflows, and role files."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_INT_RE = re.compile(r"\A[+-]?(?:0|[1-9][0-9]*)\Z")
_HEX_RE = re.compile(r"\A0x[0-9a-fA-F]+\Z")
_FLOAT_RE = re.compile(r"\A[+-]?(?:[0-9]+\.[0-9]*(?:[eE][+-]?[0-9]+)?|\.[0-9]+(?:[eE][+-]?[0-9]+)?|[0-9]+[eE][+-]?[0-9]+)\Z")
_BLOCK_HDR_RE = re.compile(r"\A([|>])([+-]?)([1-9]?)\Z")
_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "0": "\0"}


def _scan_unquoted(text: str, stop_kind: str) -> int:
    in_s = in_d = esc = False
    depth, n = 0, len(text)
    for i, ch in enumerate(text):
        if in_d:
            esc, in_d = (False, True) if esc else (ch == "\\", ch != '"')
        elif in_s:
            in_s = ch != "'"
        elif ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif stop_kind == "comment" and ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
            return i
        elif stop_kind == "colon":
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0 and (i + 1 == n or text[i + 1] in (" ", "\t")):
                return i
    return -1


def _strip_comment(line: str) -> str:
    idx = _scan_unquoted(line, "comment")
    return line[:idx] if idx != -1 else line


def _unescape_double(raw: str) -> str:
    out, i, n = [], 0, len(raw)
    while i < n:
        if raw[i] != "\\":
            out.append(raw[i]); i += 1; continue
        i += 1
        if i >= n:
            raise ValueError("Unterminated escape in double-quoted string")
        c = raw[i]
        if c in _ESCAPES:
            out.append(_ESCAPES[c]); i += 1
        elif c == "u" and i + 4 < n:
            out.append(chr(int(raw[i + 1 : i + 5], 16))); i += 5
        elif c == "x" and i + 2 < n:
            out.append(chr(int(raw[i + 1 : i + 3], 16))); i += 3
        else:
            out.append(c); i += 1
    return "".join(out)


def _read_quoted(text: str, pos: int) -> Tuple[str, int]:
    q, n, i = text[pos], len(text), pos + 1
    if q == "'":
        while i < n:
            if text[i] == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2; continue
                return text[pos + 1 : i].replace("''", "'"), i + 1
            i += 1
        raise ValueError("UNTERMINATED_QUOTED_SCALAR: single-quoted string")
    esc = False
    while i < n:
        ch = text[i]
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            return _unescape_double(text[pos + 1 : i]), i + 1
        i += 1
    raise ValueError("UNTERMINATED_QUOTED_SCALAR: double-quoted string")


def _parse_plain(tok: str) -> Any:
    if tok in ("", "null", "Null", "NULL", "~"):
        return None
    if tok in ("true", "True", "TRUE"):
        return True
    if tok in ("false", "False", "FALSE"):
        return False
    return int(tok) if _INT_RE.match(tok) else (int(tok, 16) if _HEX_RE.match(tok) else (float(tok) if _FLOAT_RE.match(tok) else tok))


class _FlowParser:
    def __init__(self, text: str) -> None:
        self.text, self.n, self.pos = text, len(text), 0

    def _ws(self) -> None:
        while self.pos < self.n and self.text[self.pos] in " \t\n\r":
            self.pos += 1

    def parse(self) -> Any:
        self._ws(); val = self._val(); self._ws()
        if self.pos != self.n:
            raise ValueError(f"Trailing flow tokens: {self.text[self.pos:]!r}")
        return val

    def _val(self, allow_colon: bool = False) -> Any:
        self._ws()
        if self.pos >= self.n:
            return None
        ch = self.text[self.pos]
        if ch in ('"', "'"):
            val, self.pos = _read_quoted(self.text, self.pos); return val
        if ch in "[{":
            return self._list() if ch == "[" else self._dict()
        start = self.pos
        while self.pos < self.n:
            c = self.text[self.pos]
            if c in ",]}" or (c == ":" and (not allow_colon or self.pos + 1 >= self.n or self.text[self.pos + 1] in " \t\n\r,[]{}")):
                break
            self.pos += 1
        return _parse_plain(self.text[start : self.pos].strip())

    def _list(self) -> List[Any]:
        self.pos += 1; items: List[Any] = []; self._ws()
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1; return items
        while self.pos < self.n:
            if self.text[self.pos] == ",":
                raise ValueError(f"Empty item before ',' at pos {self.pos}")
            items.append(self._val(allow_colon=True)); self._ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1; self._ws()
                if self.pos < self.n and self.text[self.pos] == "]":
                    self.pos += 1; return items
            elif self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1; return items
            else:
                raise ValueError(f"Expected ',' or ']' at pos {self.pos}")
        raise ValueError("Unterminated flow list '['")

    def _dict(self) -> Dict[Any, Any]:
        self.pos += 1; mapping: Dict[Any, Any] = {}; self._ws()
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1; return mapping
        while self.pos < self.n:
            if self.text[self.pos] == ":":
                raise ValueError(f"Empty flow mapping key at pos {self.pos}")
            key = self._val(allow_colon=False); self._ws()
            if key is None or (isinstance(key, str) and not key):
                raise ValueError(f"Invalid empty flow mapping key at pos {self.pos}")
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise ValueError(f"Expected ':' after {key!r} in flow mapping")
            self.pos += 1
            if key in mapping:
                raise ValueError(f"DUPLICATE_YAML_KEY: duplicate flow mapping key {key!r}")
            mapping[key] = self._val(allow_colon=True); self._ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1; self._ws()
                if self.pos < self.n and self.text[self.pos] == "}":
                    self.pos += 1; return mapping
            elif self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1; return mapping
            else:
                raise ValueError(f"Expected ',' or '}}' at pos {self.pos}")
        raise ValueError("Unterminated flow mapping '{'")


def _parse_scalar(token: str) -> Any:
    text = token.strip()
    if not text:
        return None
    if text[0] in ('"', "'"):
        val, end = _read_quoted(text, 0)
        if end != len(text):
            raise ValueError(f"UNTERMINATED_QUOTED_SCALAR: trailing chars in {text!r}")
        return val
    return _FlowParser(text).parse() if text[0] in "[{" else _parse_plain(text)


def _fold_block_lines(lines: List[str]) -> str:
    parts, empty_cnt, seen, prev_ind = [], 0, False, False
    for ln in lines:
        if ln == "":
            empty_cnt += 1; continue
        more_ind = ln[0] in (" ", "\t")
        if not seen:
            parts.append("\n" * empty_cnt) if empty_cnt else None; seen = True
        elif empty_cnt:
            parts.append("\n" * (empty_cnt + 1 if (prev_ind or more_ind) else empty_cnt))
        else:
            parts.append("\n" if (prev_ind or more_ind) else " ")
        parts.append(ln); empty_cnt, prev_ind = 0, more_ind
    return "".join(parts)


class _BlockParser:
    def __init__(self, text: str) -> None:
        self.raw_lines = [ln.rstrip("\r") for ln in text.split("\n")]
        self.n, self.idx, self.started, self.seen_doc_start, self.ended = len(self.raw_lines), 0, False, False, False

    def _peek(self) -> Optional[Tuple[int, str]]:
        while self.idx < self.n:
            raw = self.raw_lines[self.idx]
            stripped = _strip_comment(raw).strip()
            if not stripped:
                self.idx += 1; continue
            if stripped == "---" and not raw.startswith(" "):
                if self.started or self.seen_doc_start or self.ended:
                    raise ValueError(f"Line {self.idx + 1}: MULTI_DOC_YAML_UNSUPPORTED: unexpected '---' mid-document")
                self.seen_doc_start = True; self.idx += 1; continue
            if stripped == "..." and not raw.startswith(" "):
                self.ended = True; self.idx += 1
                while self.idx < self.n:
                    rem = _strip_comment(self.raw_lines[self.idx]).strip()
                    if rem:
                        raise ValueError(f"Line {self.idx + 1}: unexpected content after '...' end marker: {rem!r}")
                    self.idx += 1
                return None
            ws_len = len(raw) - len(raw.lstrip(" \t"))
            if "\t" in raw[:ws_len]:
                raise ValueError(f"Line {self.idx + 1}: tab indentation unsupported")
            indent = ws_len
            self.started = True
            return indent, stripped
        return None

    def parse(self) -> Any:
        first = self._peek()
        if first is None:
            return None
        root = self._node(first[0])
        rem = self._peek()
        if rem is not None:
            raise ValueError(f"Line {self.idx + 1}: unexpected trailing YAML content {rem[1]!r}")
        return root

    def _node(self, expected_indent: int) -> Any:
        pk = self._peek()
        if pk is None or pk[0] < expected_indent:
            return None
        if pk[1].startswith("-\t"):
            raise ValueError(f"Line {self.idx + 1}: tab after '-' list marker unsupported")
        if pk[1] == "-" or pk[1].startswith("- "):
            return self._list(pk[0])
        if _scan_unquoted(pk[1], "colon") != -1:
            return self._dict_into({}, pk[0])
        self.idx += 1
        return _parse_scalar(pk[1])

    def _block_scalar(self, header: str, parent_indent: int) -> str:
        m = _BLOCK_HDR_RE.match(header)
        if not m:
            raise ValueError(f"Invalid block scalar header: {header!r}")
        style, chomp, explicit = m.groups()
        b_ind, out = (parent_indent + int(explicit) if explicit else None), []
        while self.idx < self.n:
            raw = self.raw_lines[self.idx]
            if not raw.strip():
                out.append(""); self.idx += 1; continue
            ws_len = len(raw) - len(raw.lstrip(" \t"))
            ind = len(raw) - len(raw.lstrip(" "))
            if "\t" in raw[:ws_len] and (b_ind is None or ind < b_ind):
                raise ValueError(f"Line {self.idx + 1}: tab indentation unsupported in block scalar")
            if b_ind is None:
                if ind <= parent_indent:
                    break
                b_ind = ind
            elif ind < b_ind:
                break
            out.append(raw[b_ind:]); self.idx += 1
        blanks = 0
        while out and out[-1] == "":
            out.pop(); blanks += 1
        body = "\n".join(out) if style == "|" else _fold_block_lines(out)
        return body if chomp == "-" else (((body + "\n" * (1 + blanks)) if out else ("\n" * blanks)) if chomp == "+" else ((body + "\n") if out else ""))

    def _map_value(self, rest: str, key_indent: int) -> Any:
        if rest:
            return self._block_scalar(rest, key_indent) if _BLOCK_HDR_RE.match(rest) else _parse_scalar(rest)
        nxt = self._peek()
        if nxt is None:
            return None
        return self._node(nxt[0]) if nxt[0] > key_indent else (self._list(nxt[0]) if nxt[0] == key_indent and (nxt[1] == "-" or nxt[1].startswith("- ")) else None)

    def _dict_into(self, target: Dict[Any, Any], base_indent: int) -> Dict[Any, Any]:
        while (pk := self._peek()) is not None and pk[0] == base_indent and not (pk[1] == "-" or pk[1].startswith("- ")):
            if pk[1].startswith("-\t"):
                raise ValueError(f"Line {self.idx + 1}: tab indentation after '-' unsupported")
            c = _scan_unquoted(pk[1], "colon")
            if c == -1:
                raise ValueError(f"Line {self.idx + 1}: expected ':' in {pk[1]!r}")
            raw_k = pk[1][:c].strip()
            if not raw_k:
                raise ValueError(f"Line {self.idx + 1}: empty mapping key unsupported")
            key = _parse_scalar(raw_k)
            if key in target:
                raise ValueError(f"Line {self.idx + 1}: DUPLICATE_YAML_KEY: duplicate mapping key {key!r}")
            self.idx += 1
            target[key] = self._map_value(pk[1][c + 1 :].strip(), base_indent)
        return target

    def _list(self, base_indent: int) -> List[Any]:
        items: List[Any] = []
        while (pk := self._peek()) is not None and pk[0] == base_indent and (pk[1] == "-" or pk[1].startswith("- ")):
            after = _strip_comment(self.raw_lines[self.idx][base_indent + 1 :])
            ws_a = len(after) - len(after.lstrip(" \t"))
            if "\t" in after[:ws_a]:
                raise ValueError(f"Line {self.idx + 1}: tab indentation after '-' unsupported")
            stripped, col = after.strip(), base_indent + 1 + ws_a
            self.idx += 1
            if not stripped:
                nxt = self._peek(); items.append(self._node(nxt[0]) if nxt and nxt[0] > base_indent else None)
            elif _BLOCK_HDR_RE.match(stripped):
                items.append(self._block_scalar(stripped, base_indent))
            elif (c := _scan_unquoted(stripped, "colon")) != -1:
                rk = stripped[:c].strip()
                if not rk:
                    raise ValueError(f"Line {self.idx}: empty mapping key unsupported")
                items.append(self._dict_into({_parse_scalar(rk): self._map_value(stripped[c + 1 :].strip(), col)}, col))
            else:
                items.append(_parse_scalar(stripped))
        return items


def loads_yaml(text: str) -> Any:
    return _BlockParser(text).parse()


def load_yaml_file(path: Path) -> Any:
    return loads_yaml(Path(path).read_text(encoding="utf-8"))
