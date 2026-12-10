"""1GOV String-Aware JSONC Parser (strips UTF-8 BOM, // and /* */ comments, trailing commas)."""
from __future__ import annotations

import json
from typing import Any, List


def has_jsonc_comments(raw: str) -> bool:
    s = raw.lstrip("\ufeff")
    i, n, in_str, esc = 0, len(s), False, False
    while i < n:
        ch = s[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "/" and i + 1 < n and s[i + 1] in ("/", "*"):
            return True
        i += 1
    return False


def _strip_comments(s: str) -> str:
    out: List[str] = []
    i, n, in_str, esc = 0, len(s), False, False
    while i < n:
        ch = s[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and s[i + 1] == "/":
            i += 2
            while i < n and s[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and s[i + 1] == "*":
            end = s.find("*/", i + 2)
            if end == -1:
                raise json.JSONDecodeError("Unterminated block comment", s, i)
            nls = [c for c in s[i:end + 2] if c == "\n"]
            out.extend(nls if nls else [" "])
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_trailing_commas(s: str) -> str:
    out: List[str] = []
    i, n, in_str, esc = 0, len(s), False, False
    while i < n:
        ch = s[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and s[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < n and s[j] in ("}", "]"):
                i += 1
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def loads_jsonc(raw: str) -> Any:
    """Parse JSON or JSONC (with BOM, comments, trailing commas) cleanly; fail closed on invalid syntax."""
    cleaned = _strip_trailing_commas(_strip_comments(raw.lstrip("\ufeff")))
    return json.loads(cleaned)
