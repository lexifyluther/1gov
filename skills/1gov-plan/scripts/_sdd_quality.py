from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from onegov.yamlish import load_yaml_file

ID_CORE = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
SDD_PREFIXES = ("REQ", "DES", "TASK", "ACC")
ID_RE = {p: re.compile(rf"(?<![A-Za-z0-9_-])({p}-{ID_CORE})(?![A-Za-z0-9_-])") for p in (*SDD_PREFIXES, "MS")}
DEFAULT_SIZE_CAPS: Dict[str, Any] = {
    "max_reqs_per_task": 6,
    "max_write_files_per_task": 10,
    "max_clauses_per_req": 4,
    "allow_multi_milestone_stage_spec": False,
}
VAGUE_ADJ_RE = re.compile(r"\b(?:fast|robust|scalable|intuitive|appropriate|reasonable|seamless|efficiently|nhanh chong|hop ly|phu hop|toi uu chung)\b")
OBS_SIGNAL_RE = re.compile(
    r"(?:<=|>=|==|!=|(?<![A-Za-z0-9_])[<>]=?\s*\d"
    r"|\b\d+(?:\.\d+)?\s*%"
    r"|(?:\$|(?i:usd)\s*)\d+(?:\.\d+)?\b"
    r"|\b\d+(?:\.\d+)?\s*(?i:usd|vnd|ms|us|µs|ns|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|kb|mb|gb|tb|kib|mib|gib|bytes?|px|em|rem|fps|hz|rps|qps|tps|rpm|lines?|loc|l|chars?|tokens?|giay|giây|phut|phút|gio|giờ)\b"
    r"|(?i:\b(?:exit(?:\s+code)?|m[aã]\s+tho[aá]t|http(?:\s+status)?|status\s+code)\s*[:=]?\s*\d+\b)"
    r"|\b[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+\b"
    r"|(?i:\b0\s*(?:l[oỗ]i|errors?|warnings?|violations?|fp|false[- ]positives?)\b))"
)
GWT_EN_RE = {k: re.compile(rf"(?:\*\*{k}:?\*\*|^\s*(?:[-*]\s*)?(?:\*\*)?{k}\b)", re.I | re.M) for k in ("Given", "When", "Then")}
GWT_VI_RE = {
    "Given": re.compile(r"(?:\*\*Cho:?\*\*|^\s*(?:[-*]\s*)?(?:\*\*)?Cho\b)", re.I | re.M),
    "When": re.compile(r"(?:\*\*Khi:?\*\*|^\s*(?:[-*]\s*)?(?:\*\*)?Khi\b)", re.I | re.M),
    "Then": re.compile(r"(?:\*\*Th[ìi]:?\*\*|^\s*(?:[-*]\s*)?(?:\*\*)?Thì\b)", re.I | re.M),
}
ACC_IMPL_LEAK_RE = re.compile(
    r'(?:^|[\s`("\'])(?:engine|src|lib|app|pkg|internal|cmd|skills|workflows|schemas)/[A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|go|rs|java|rb|sh|yaml|json)(?![A-Za-z0-9_])'
    r'|(?:^|[\s`("\'])(?:def|class|interface|struct|func)\s+[A-Za-z_][A-Za-z0-9_]*\s*[\(:{]'
)
_VACUOUS_THEN_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s+)?(?:\*\*)?(?:then|th[ìi])(?:\*\*)?\s*:?\s*(?:the\s+system|it|the\s+app|everything|he\s+thong)\s+"
    r"(?:works|succeeds|runs|functions|behaves|is\s+fine|hoat\s+dong)(?:\s+(?:properly|correctly|well|normally|smoothly|tot|binh\s+thuong))?\s*[.!]?\s*$"
)
_REQ_TECH_LEAK_RE = re.compile(
    r'(?:^|[\s`("\'])(?:engine|src|lib|app|pkg|internal|cmd)/[A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|go|rs|java|rb)(?![A-Za-z0-9_])'
    r'|\b(?:SELECT\s+\*\s+FROM|CREATE\s+TABLE|pip\s+install|npm\s+install)\b',
    re.I,
)
PROOF_ARTIFACT_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:proof[\s_-]+artifact|bang[\s_-]+chung)(?:\*\*)?\s*:", re.I)
REQ_META_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:priority|traces\s+to|source\s+clauses|bounded\s+by|primary\s+prevention\s+tier|stage\s+id|milestone(?:\s+ref)?|"
    r"uu\s+tien|truy\s+vet|dieu\s+khoan\s+nguon|rang\s+buoc|ma\s+chang|cot\s+moc(?:\s+tham\s+chieu)?)(?:\*\*)?\s*:"
)
REF_ID_RE = re.compile(rf"(?<![A-Za-z0-9_-])(?:REQ|DES|TASK|ACC|SC|NG|INV|INT|MS|AD|UNK|STAGE)-{ID_CORE}(?![A-Za-z0-9_-])")
_LIST_NUM_RE = re.compile(r"(?m)^\s*(?:[-*]\s+)?\d+[.)]\s+")
_VER_TOK_RE = re.compile(r"\bv\d+(?:\.\d+)*\b", re.I)
_STAGE_LABEL_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:stage\s+id|ma\s+chang)(?:\*\*)?\s*:$")
_STAGE_VAL_RE = re.compile(r"`?([A-Za-z0-9._-]+)`?")
_MS_LABEL_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:milestone(?:\s+ref)?|cot\s+moc(?:\s+tham\s+chieu)?|chang(?:\s+tham\s+chieu)?)(?:\*\*)?\s*:$")


def fold_text(text: str) -> str:
    norm = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D"))
    return "".join(ch for ch in norm if unicodedata.category(ch) != "Mn").lower()


def find_ids(prefix: str, text: str) -> List[str]:
    return [m.group(1).rstrip(".,;:") for m in ID_RE[prefix].finditer(text)]


def extract_stage_id(cleaned: str) -> str:
    for ln in cleaned.splitlines():
        if ":" in ln:
            lhs, rhs = ln.split(":", 1)
            if _STAGE_LABEL_RE.match(fold_text(lhs) + ":"):
                if m := _STAGE_VAL_RE.match(re.sub(r"^\s*\*\*\s*", "", rhs).strip()):
                    return m.group(1).rstrip(".,;:")
    return ""


def extract_milestone_refs(cleaned: str) -> List[str]:
    found: List[str] = []
    for ln in cleaned.splitlines():
        if ":" in ln:
            lhs, rhs = ln.split(":", 1)
            if _MS_LABEL_RE.match(fold_text(lhs) + ":"):
                found.extend(ms for ms in find_ids("MS", rhs) if ms not in found)
    return found


def field_lines(body: str, labels: Sequence[str]) -> List[str]:
    lines, out, i = body.splitlines(), [], 0
    pat = re.compile(r"^(\s*)(?:-\s+)?(?:\*\*)?(?:" + "|".join(fold_text(lb) for lb in labels) + r")(?:\s*\([^)]*\))?(?:\*\*)?\s*:")
    while i < len(lines):
        ln = lines[i]
        if ":" not in ln:
            i += 1
            continue
        lhs, rhs = ln.split(":", 1)
        m = pat.match(fold_text(lhs) + ":")
        if not m:
            i += 1
            continue
        base = len(m.group(1))
        val = re.sub(r"^\s*\*\*\s*", "", rhs).strip()
        if val:
            out.append(val)
        j = i + 1
        while j < len(lines) and lines[j].strip() and (len(lines[j]) - len(lines[j].lstrip(" "))) > base and not re.match(r"^\s*-\s+\*\*[^*]+\*\*\s*:", lines[j]):
            out.append(re.sub(r"^\s*-\s+", "", lines[j]).strip())
            j += 1
        i = j
    return out


def parse_policy_caps(policy_path: Optional[Path]) -> Dict[str, Any]:
    caps = dict(DEFAULT_SIZE_CAPS)
    if not policy_path or not policy_path.is_file():
        return caps
    try:
        data = load_yaml_file(policy_path)
    except (OSError, ValueError):
        return caps
    sc = data.get("size_caps") if isinstance(data, dict) else None
    if not isinstance(sc, dict):
        return caps
    for k in ("max_reqs_per_task", "max_write_files_per_task", "max_clauses_per_req"):
        if k in sc and isinstance(sc[k], int) and not isinstance(sc[k], bool) and sc[k] >= 1:
            caps[k] = sc[k]
    if "allow_multi_milestone_stage_spec" in sc and isinstance(sc["allow_multi_milestone_stage_spec"], bool):
        caps["allow_multi_milestone_stage_spec"] = sc["allow_multi_milestone_stage_spec"]
    return caps


def check_single_milestone_bduf(
    cleaned_docs: Sequence[Union[str, Tuple[str, str]]], caps: Dict[str, Any], errors: List[str],
) -> List[str]:
    active_ms = sorted(dict.fromkeys(
        ms for item in cleaned_docs for ms in extract_milestone_refs(item[1] if isinstance(item, tuple) else item)
    ))
    if len(active_ms) > 1 and not bool(caps.get("allow_multi_milestone_stage_spec", False)):
        errors.append(
            f"MULTI_MILESTONE_BDUF_FORBIDDEN: spec targets {len(active_ms)} milestones ({', '.join(active_ms)}); "
            "single milestone required unless policy size_caps.allow_multi_milestone_stage_spec is true."
        )
    return active_ms


def check_task_fanout_caps(
    tasks: Dict[str, Any], p_rows: Dict[str, Any], des_res: Dict[str, Any],
    scopes: Dict[str, List[str]], caps: Dict[str, Any], errors: List[str],
) -> Dict[str, Any]:
    max_reqs = max(1, int(caps.get("max_reqs_per_task", 6)))
    max_ws = max(1, int(caps.get("max_write_files_per_task", 10)))
    des_to_reqs: Dict[str, Set[str]] = {}
    for rid, dids in (des_res.get("req_to_des") or {}).items():
        for did in dids:
            des_to_reqs.setdefault(did, set()).add(rid)
    eff_map: Dict[str, List[str]] = {}
    ws_counts: Dict[str, int] = {}
    for tid, t in sorted(tasks.items()):
        pr = p_rows.get(tid)
        rl = field_lines(t["body"], ["covers", "requirements", "req", "traces to", "bao phu", "yeu cau"])
        explicit_reqs = set(find_ids("REQ", "\n".join(rl))) | set(pr["req"] if pr else [])
        dl = field_lines(t["body"], ["implements", "design", "des", "contract citation", "trien khai", "thiet ke"])
        cdes = set(find_ids("DES", "\n".join(dl) if dl else t["body"])) | set(pr["des"] if pr else []) or set(find_ids("DES", t["body"]))
        transitive_reqs = {rid for did in cdes for rid in des_to_reqs.get(did, set())}
        eff_reqs = sorted(explicit_reqs | transitive_reqs)
        eff_map[tid] = eff_reqs
        ws_n = len(scopes.get(tid, []))
        ws_counts[tid] = ws_n
        if len(eff_reqs) > max_reqs:
            errors.append(f"TASK_REQ_FANOUT_EXCEEDED ({tid}): covers {len(eff_reqs)} REQ-* via explicit|transitive union (max {max_reqs}): {', '.join(eff_reqs[:8])}.")
        if ws_n > max_ws:
            errors.append(f"TASK_WRITE_SCOPE_FANOUT_EXCEEDED ({tid}): declares {ws_n} write_scope paths (max {max_ws}).")
    return {"task_effective_reqs": eff_map, "task_write_scope_counts": ws_counts}


def _strip_proof_artifact_lines(body: str) -> str:
    kept, skip_ind = [], None
    for ln in body.splitlines():
        if skip_ind is not None and ln.strip() and (len(ln) - len(ln.lstrip(" "))) > skip_ind:
            continue
        skip_ind = None
        if PROOF_ARTIFACT_RE.match(fold_text(ln)):
            skip_ind = len(ln) - len(ln.lstrip(" "))
            continue
        kept.append(ln)
    return "\n".join(kept)


def _missing_gwt(body: str) -> List[str]:
    en_miss = [k for k in ("Given", "When", "Then") if not GWT_EN_RE[k].search(body)]
    if not en_miss:
        return []
    vi_lbl = {"Given": "Cho", "When": "Khi", "Then": "Thì"}
    vi_miss = [vi_lbl[k] for k in ("Given", "When", "Then") if not GWT_VI_RE[k].search(body)]
    if not vi_miss:
        return []
    return vi_miss if len(vi_miss) < len(en_miss) else en_miss


def check_spec_quality(ents: Dict[str, Dict[str, Dict[str, Any]]], phase: str, errors: List[str], warnings: List[str], strict: bool = False) -> None:
    q_dest = errors if strict else warnings
    for rid, r in sorted(ents["REQ"].items()):
        raw_prose = "\n".join(REF_ID_RE.sub("", ln) for ln in r["body"].splitlines() if not REQ_META_RE.match(fold_text(ln)))
        prose = _VER_TOK_RE.sub("", _LIST_NUM_RE.sub("", raw_prose))
        vague = VAGUE_ADJ_RE.findall(fold_text(prose))
        if vague and not OBS_SIGNAL_RE.search(prose):
            terms = ", ".join(dict.fromkeys(w.lower() for w in vague))
            q_dest.append(f"VAGUE_REQ_UNMEASURED ({rid}): vague term(s) [{terms}] without numeric threshold or observable signal ({r['file']}:{r['line']}).")
        if missing := _missing_gwt(r["body"]):
            q_dest.append(f"MISSING_GWT_CRITERIA ({rid}): missing {', '.join(missing)} ({r['file']}:{r['line']}).")
        if _VACUOUS_THEN_RE.search(fold_text(r["body"])) and not OBS_SIGNAL_RE.search(prose):
            q_dest.append(f"UNMEASURED_THEN_CLAUSE ({rid}): Then clause states vacuous success without observable signal ({r['file']}:{r['line']}).")
        if rleaks := [m.group(0).lstrip(" \t`(\"'") for m in _REQ_TECH_LEAK_RE.finditer(r["body"])]:
            q_dest.append(f"REQ_IMPL_LEAK ({rid}): internal source path or SQL/package command leaked [{', '.join(dict.fromkeys(rleaks))}] ({r['file']}:{r['line']}).")
    if phase == "tasks":
        for aid, a in sorted(ents["ACC"].items()):
            if missing := _missing_gwt(a["body"]):
                q_dest.append(f"MISSING_GWT_CRITERIA ({aid}): missing {', '.join(missing)} ({a['file']}:{a['line']}).")
            if _VACUOUS_THEN_RE.search(fold_text(a["body"])) and not OBS_SIGNAL_RE.search(a["body"]):
                q_dest.append(f"UNMEASURED_THEN_CLAUSE ({aid}): Then clause states vacuous success without observable signal ({a['file']}:{a['line']}).")
            leaks = [m.group(0).lstrip(" \t`(\"'") for m in ACC_IMPL_LEAK_RE.finditer(_strip_proof_artifact_lines(a["body"]))]
            if leaks:
                hits = ", ".join(dict.fromkeys(leaks))
                errors.append(f"ACC_IMPL_LEAK ({aid}): internal source path or code declaration leaked [{hits}] ({a['file']}:{a['line']}).")
