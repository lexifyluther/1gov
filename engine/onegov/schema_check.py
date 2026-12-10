"""Pure-stdlib JSON Schema Draft 2020-12 subset validator for 1GOV."""
from __future__ import annotations

import datetime as dt
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

from onegov import PLUGIN_ROOT
from onegov.common import is_int, is_num

_DATETIME_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})\Z")


@lru_cache(maxsize=16)
def load_schema(schema_name: str, plugin_root: Path = PLUGIN_ROOT) -> Dict[str, Any]:
    return json.loads((Path(plugin_root) / "schemas" / schema_name).read_text(encoding="utf-8"))


@lru_cache(maxsize=256)
def _compile_pattern(raw: str) -> re.Pattern:
    # Convert trailing `$` to `\Z` so strings ending with `\n` cannot bypass anchored patterns.
    pat = (raw[:-1] + r"\Z") if (raw.endswith("$") and not raw.endswith(r"\$")) else raw
    if pat.startswith("^"):
        pat = r"\A" + pat[1:]
    return re.compile(pat)


def _resolve_ref(ref: str, root: Dict[str, Any]) -> Dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported schema $ref: {ref!r}")
    cur: Any = root
    for seg in ref[2:].split("/"):
        cur = cur[seg.replace("~1", "/").replace("~0", "~")]
    if not isinstance(cur, dict):
        raise ValueError(f"Schema $ref {ref!r} did not resolve to object")
    return cur


def _matches_type(val: Any, expected: str) -> bool:
    checks = {
        "null": lambda v: v is None, "boolean": lambda v: isinstance(v, bool),
        "integer": is_int, "number": is_num, "string": lambda v: isinstance(v, str),
        "array": lambda v: isinstance(v, list), "object": lambda v: isinstance(v, dict),
    }
    return checks[expected](val) if expected in checks else False


def _valid_datetime(value: str) -> bool:
    if not _DATETIME_RE.match(value):
        return False
    norm = value.replace(" ", "T")
    if norm.endswith(("Z", "z")):
        norm = norm[:-1] + "+00:00"
    try:
        dt.datetime.fromisoformat(norm)
        return True
    except ValueError:
        return False


def _validate_scalars(val: Any, sch: Dict[str, Any], path: str, errs: List[str]) -> None:
    if "const" in sch and (type(val) is not type(sch["const"]) or val != sch["const"]):
        errs.append(f"{path}: expected const {sch['const']!r}, got {val!r}")
    if "enum" in sch and not any(type(val) is type(o) and val == o for o in sch["enum"]):
        errs.append(f"{path}: value {val!r} not in enum {sch['enum']!r}")
    if isinstance(val, str):
        if "minLength" in sch and len(val) < int(sch["minLength"]):
            errs.append(f"{path}: string shorter than minLength {sch['minLength']}")
        if "maxLength" in sch and len(val) > int(sch["maxLength"]):
            errs.append(f"{path}: string longer than maxLength {sch['maxLength']}")
        if "pattern" in sch and not _compile_pattern(str(sch["pattern"])).search(val):
            errs.append(f"{path}: string {val!r} does not match pattern {sch['pattern']!r}")
        if sch.get("format") == "date-time" and not _valid_datetime(val):
            errs.append(f"{path}: invalid RFC-3339 date-time {val!r}")
    elif is_num(val):
        if "minimum" in sch and val < sch["minimum"]:
            errs.append(f"{path}: {val} < minimum {sch['minimum']}")
        if "maximum" in sch and val > sch["maximum"]:
            errs.append(f"{path}: {val} > maximum {sch['maximum']}")


def _validate_containers(val: Any, sch: Dict[str, Any], root: Dict[str, Any], path: str, errs: List[str]) -> None:
    if isinstance(val, list):
        if "minItems" in sch and len(val) < int(sch["minItems"]):
            errs.append(f"{path}: array length {len(val)} < minItems {sch['minItems']}")
        if "maxItems" in sch and len(val) > int(sch["maxItems"]):
            errs.append(f"{path}: array length {len(val)} > maxItems {sch['maxItems']}")
        if sch.get("uniqueItems"):
            seen = [json.dumps(x, sort_keys=True, ensure_ascii=False) for x in val]
            if len(set(seen)) != len(seen):
                errs.append(f"{path}: array items must be unique")
        if isinstance(sch.get("items"), dict):
            for idx, item in enumerate(val):
                _walk(item, sch["items"], root, f"{path}[{idx}]", errs)
        if isinstance(sch.get("contains"), dict) and not any(not _probe(item, sch["contains"], root) for item in val):
            errs.append(f"{path}: array missing item matching 'contains' constraint")
    elif isinstance(val, dict):
        props = sch.get("properties") if isinstance(sch.get("properties"), dict) else {}
        for req in sch.get("required") or []:
            if req not in val:
                errs.append(f"{path}: missing required key '{req}'")
        addl = sch.get("additionalProperties", True)
        for k, v in val.items():
            cpath = f"{path}.{k}"
            if k in props:
                _walk(v, props[k], root, cpath, errs)
            elif addl is False:
                errs.append(f"{path}: unexpected additional property '{k}'")
            elif isinstance(addl, dict):
                _walk(v, addl, root, cpath, errs)


def _probe(val: Any, sch: Dict[str, Any], root: Dict[str, Any]) -> List[str]:
    sub: List[str] = []
    _walk(val, sch, root, "$", sub)
    return sub


def _walk(val: Any, sch: Dict[str, Any], root: Dict[str, Any], path: str, errs: List[str]) -> None:
    if "$ref" in sch:
        _walk(val, _resolve_ref(str(sch["$ref"]), root), root, path, errs)
        rest = {k: v for k, v in sch.items() if k != "$ref"}
        if rest:
            _walk(val, rest, root, path, errs)
        return
    if "type" in sch:
        allowed = sch["type"] if isinstance(sch["type"], list) else [sch["type"]]
        if not any(_matches_type(val, t) for t in allowed):
            errs.append(f"{path}: expected type {allowed}, got {type(val).__name__}")
            return
    _validate_scalars(val, sch, path, errs)
    _validate_containers(val, sch, root, path, errs)
    if isinstance(sch.get("not"), dict) and not _probe(val, sch["not"], root):
        errs.append(f"{path}: value must NOT match negated schema")
    if isinstance(sch.get("if"), dict):
        branch = sch.get("then") if not _probe(val, sch["if"], root) else sch.get("else")
        if isinstance(branch, dict):
            _walk(val, branch, root, path, errs)
    for sub in sch.get("allOf") or []:
        if isinstance(sub, dict):
            _walk(val, sub, root, path, errs)


def validate_against_schema(instance: Any, schema_name: str, plugin_root: Path = PLUGIN_ROOT) -> List[str]:
    """Validate an instance against a bundled schema under schemas/<schema_name>."""
    schema = load_schema(schema_name, Path(plugin_root).resolve())
    errs: List[str] = []
    _walk(instance, schema, schema, "$", errs)
    return errs
