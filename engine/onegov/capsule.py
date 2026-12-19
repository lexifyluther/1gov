from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.common import allocate_codemap_tiers, estimate_tokens as _estimate_tokens, redact_secrets

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_TRAP_ID_RE = re.compile(r"\b((?:TRAP|DEC)-[A-Za-z0-9._-]+)\b")
_EXPLICIT_TAG_RE = re.compile(r"(?i)\b(?:tags?|subsystems?)\s*:\s*([^\n]+)")
_BRACKET_TAG_RE = re.compile(r"\[([a-z0-9][a-z0-9._-]{1,40})\]", re.IGNORECASE)
_CODE_SYM_RE = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(class|interface|type|struct|enum|function|fn|func|def)\s+([A-Za-z_][A-Za-z0-9_]*)")
_YAML_TOP_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:")
_UNTRUSTED_TAG_RE = re.compile(r"(?i)<\s*(/?)\s*untrusted_data\b")


def _index_markdown(lines: List[str]) -> List[Dict[str, Any]]:
    raw_h, in_f, fc, fl = [], False, "", 0
    for idx, line in enumerate(lines, 1):
        fm = _FENCE_RE.match(line)
        if fm:
            mk = fm.group(1)
            if not in_f:
                in_f, fc, fl = True, mk[0], len(mk)
            elif mk[0] == fc and len(mk) >= fl:
                in_f = False
            continue
        if not in_f:
            hm = _MD_HEADING_RE.match(line)
            if hm:
                raw_h.append((len(hm.group(1)), hm.group(2).strip(), idx))
    total = len(lines)
    return [
        {"title": t, "kind": f"h{lvl}", "start_line": s, "end_line": next((ns - 1 for nl, _, ns in raw_h[i + 1 :] if nl <= lvl), total)}
        for i, (lvl, t, s) in enumerate(raw_h)
    ]


def _index_python(text: str) -> Optional[List[Dict[str, Any]]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    span = lambda n: (min([getattr(n, "lineno", 1)] + [getattr(d, "lineno", getattr(n, "lineno", 1)) for d in getattr(n, "decorator_list", [])]), getattr(n, "end_lineno", getattr(n, "lineno", 1)) or getattr(n, "lineno", 1))
    entries: List[Dict[str, Any]] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            s, e = span(node)
            entries.append({"title": node.name, "kind": "class", "start_line": s, "end_line": e})
            for ch in node.body:
                if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cs, ce = span(ch)
                    entries.append({"title": f"{node.name}.{ch.name}", "kind": "method", "start_line": cs, "end_line": ce})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s, e = span(node)
            entries.append({"title": node.name, "kind": "function", "start_line": s, "end_line": e})
    return entries


def _index_generic(lines: List[str], suffix: str, min_lines: int) -> List[Dict[str, Any]]:
    is_yaml = suffix in (".yaml", ".yml")
    hits = [
        ((m.group(1), "yaml_key", i) if is_yaml else (m.group(2), m.group(1), i))
        for i, ln in enumerate(lines, 1)
        for m in [_YAML_TOP_KEY_RE.match(ln) if is_yaml else _CODE_SYM_RE.match(ln)] if m
    ]
    total = len(lines)
    if hits:
        return [{"title": t, "kind": k, "start_line": s, "end_line": max(s, hits[i + 1][2] - 1 if i + 1 < len(hits) else total)} for i, (t, k, s) in enumerate(hits)]
    chunk = max(50, min_lines // 2)
    return [{"title": f"L{s}-L{min(total, s + chunk - 1)}", "kind": "chunk", "start_line": s, "end_line": min(total, s + chunk - 1)} for s in range(1, total + 1, chunk)]


def build_index(file_path: Path, min_lines: int = 250) -> Dict[str, Any]:
    path = Path(file_path)
    text = path.read_text(encoding="utf-8", errors="replace")
    lines, suf = text.splitlines(), path.suffix.lower()
    entries = _index_markdown(lines) if suf in (".md", ".markdown", ".mdx") else ((_index_python(text) or _index_generic(lines, suf, min_lines)) if suf == ".py" else _index_generic(lines, suf, min_lines))
    return {"path": str(path), "total_lines": len(lines), "sharded": len(lines) >= min_lines, "entries": entries}


def _collect_trap_blocks(lines: List[str]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    for sec in _index_markdown(lines):
        if sec["kind"] not in ("h2", "h3", "h4"):
            continue
        sec_lines = lines[sec["start_line"] - 1 : sec["end_line"]]
        bullets = [(sec["start_line"] + off, ln) for off, ln in enumerate(sec_lines) if re.match(r"^\s*[-*]\s+.*\bTRAP-[A-Za-z0-9._-]+\b", ln)]
        if bullets and not _TRAP_ID_RE.search(sec["title"]):
            for ln_no, ln in bullets:
                tm, clean = _TRAP_ID_RE.search(ln), re.sub(r"^\s*[-*]\s+", "", ln).strip()
                blocks.append({"trap_id": tm.group(1) if tm else f"TRAP-L{ln_no}", "title": clean[:120], "body": clean, "start_line": ln_no, "end_line": ln_no})
            continue
        body = "\n".join(sec_lines).strip()
        tm = _TRAP_ID_RE.search(sec["title"]) or _TRAP_ID_RE.search(body)
        if tm or any(kw in sec["title"].lower() for kw in ("trap", "bẫy", "pitfall", "gotcha", "warning")) or _EXPLICIT_TAG_RE.search(body):
            blocks.append({"trap_id": tm.group(1) if tm else f"TRAP-L{sec['start_line']}", "title": sec["title"], "body": body, "start_line": sec["start_line"], "end_line": sec["end_line"]})
    return blocks


def extract_traps(decisions_doc: Path, subsystem_tags: List[str], max_injected: int = 5) -> List[Dict[str, Any]]:
    doc_path = Path(decisions_doc)
    if max_injected <= 0 or not doc_path.is_file():
        return []
    lines = doc_path.read_text(encoding="utf-8", errors="replace").splitlines()
    wanted = {t.strip().lower() for t in subsystem_tags if t and t.strip()}
    scored: List[Tuple[int, int, Dict[str, Any]]] = []
    for blk in _collect_trap_blocks(lines):
        explicit: Set[str] = {bm.group(1).lower() for bm in _BRACKET_TAG_RE.finditer(blk["body"])}
        for m in _EXPLICIT_TAG_RE.finditer(blk["body"]):
            explicit.update(tok.strip().lower() for tok in re.split(r"[,;/|\s]+", re.sub(r"[\[\]`'\"]", " ", m.group(1))) if tok.strip())
        blob = (blk["title"] + "\n" + blk["body"]).lower()
        if wanted:
            matched, score = [], 0
            for tag in sorted(wanted):
                if tag in explicit:
                    matched.append(tag)
                    score += 3
                elif re.search(rf"(?<![a-z0-9_]){re.escape(tag)}(?![a-z0-9_])", blob):
                    matched.append(tag)
                    score += 1
            if score == 0:
                continue
        else:
            if not blk["trap_id"].startswith("TRAP-"):
                continue
            matched, score = sorted(explicit), 1
        scored.append((score, blk["start_line"], {
            "trap_id": blk["trap_id"], "title": blk["title"], "matched_tags": matched,
            "summary": " ".join(blk["body"].splitlines()[:6]).strip()[:360],
            "start_line": blk["start_line"], "end_line": blk["end_line"],
        }))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[:max_injected]]


def fence_untrusted(source_label: str, content: str) -> str:
    safe_label = re.sub(r"[^A-Za-z0-9._:/-]", "_", (source_label or "unknown").strip())[:80] or "unknown"
    safe_body = _UNTRUSTED_TAG_RE.sub(lambda m: "&lt;/untrusted_data" if m.group(1) else "&lt;untrusted_data", content or "")
    return f'<untrusted_data source="{safe_label}">\n{safe_body}\n</untrusted_data>'


def _render_slice(item: Dict[str, Any]) -> Tuple[str, str, int]:
    raw_name, content = str(item.get("name") or item.get("title") or item.get("path") or "slice"), item.get("content")
    if content is None and item.get("path"):
        raw = Path(item["path"]).read_text(encoding="utf-8", errors="replace").splitlines()
        content = "\n".join(raw[max(1, int(item.get("start_line") or 1)) - 1 : int(item.get("end_line") or len(raw))])
    clean_body, h1 = redact_secrets(str(content or ""))
    clean_name, h2 = redact_secrets(raw_name)
    src_val = item.get("source")
    raw_src, h3 = redact_secrets(str(src_val)) if src_val else (clean_name, [])
    text = fence_untrusted(raw_src, clean_body) if item.get("untrusted") else clean_body
    rendered = f"### {clean_name}\n\n{text.strip()}\n"
    return clean_name, rendered, len(h1) + len(h2) + len(h3)


def _join_capsule(static_prefix: str, dyn_parts: List[str]) -> str:
    return static_prefix + ("\n" + "\n".join(dyn_parts) if dyn_parts else "")


def _fit_extra_slice(
    static_prefix: str, dyn_parts: List[str], sl: Dict[str, Any], max_tokens: int,
    meta: List[Dict[str, Any]], cur_chars: Optional[int] = None,
) -> Tuple[bool, int]:
    base_chars = cur_chars if cur_chars is not None else (len(static_prefix) + sum(1 + len(p) for p in dyn_parts))
    name, rendered, hits = _render_slice(sl)
    cost = _estimate_tokens(rendered)
    if (base_chars + 1 + len(rendered) + 3) // 4 <= max_tokens:
        dyn_parts.append(rendered)
        meta.append({"name": name, "kind": "extra", "tokens": cost, "included": True, "truncated": False})
        return False, hits
    ut_pos = rendered.find("<untrusted_data")
    is_unt = bool(sl.get("untrusted")) or (ut_pos != -1)
    suffix = "\n[...truncated]\n</untrusted_data>\n" if is_unt else "\n[...truncated]\n"
    rem = max(0, max_tokens * 4 - base_chars - 1 - len(suffix))
    tag_end = rendered.find(">\n", ut_pos) if ut_pos != -1 else -1
    min_cut = (tag_end + 10) if (is_unt and tag_end != -1) else 64
    if rem >= max(64, min_cut):
        close_pos = rendered.rfind("</untrusted_data>") if is_unt else -1
        cut_lim = min(rem, close_pos) if (is_unt and close_pos > tag_end) else rem
        body_cut = rendered[:cut_lim].rstrip()
        if is_unt and "</untrusted_data>" in body_cut:
            body_cut = body_cut.split("</untrusted_data>", 1)[0].rstrip()
        clip, h_clip = redact_secrets(body_cut + suffix)
        if (base_chars + 1 + len(clip) + 3) // 4 <= max_tokens:
            dyn_parts.append(clip)
            meta.append({"name": name, "kind": "extra", "tokens": _estimate_tokens(clip), "included": True, "truncated": True})
            return True, hits + len(h_clip)
    meta.append({"name": name, "kind": "extra", "tokens": cost, "included": False, "truncated": True})
    return True, hits


def assemble_capsule(
    role_id: str, prompt_core_path: Path, contract_slices: List[Dict[str, Any]],
    traps: List[Dict[str, Any]], max_tokens: int = 16000, extra_slices: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    core_path = Path(prompt_core_path)
    if not core_path.is_file():
        return {"ok": False, "error": f"PROMPT_CORE_NOT_FOUND: {core_path}", "estimated_tokens": 0, "max_tokens": max_tokens, "truncated": False, "markdown": "", "manifest": {"role_id": role_id, "sections": []}}
    core_txt, h_core = redact_secrets(core_path.read_text(encoding="utf-8", errors="replace").strip())
    clean_role, h_role = redact_secrets(str(role_id))
    core_block = f"# Role Core ({clean_role})\n\n{core_txt}\n"
    static_parts, total_hits = [core_block], len(h_core) + len(h_role)
    meta: List[Dict[str, Any]] = [{"name": redact_secrets(core_path.name)[0], "kind": "static_prompt", "tokens": _estimate_tokens(core_block), "included": True, "truncated": False}]
    if contract_slices:
        static_parts.append("## Locked Contracts\n")
        for sl in contract_slices:
            name, rendered, sh = _render_slice(sl)
            static_parts.append(rendered)
            total_hits += sh
            meta.append({"name": name, "kind": "static_contract", "tokens": _estimate_tokens(rendered), "included": True, "truncated": False})
    static_prefix, h_sp = redact_secrets("\n".join(static_parts))
    total_hits += len(h_sp)
    static_tokens = _estimate_tokens(static_prefix)
    manifest = {"role_id": clean_role, "static_prefix_tokens": static_tokens, "static_prefix_sha256": hashlib.sha256(static_prefix.encode("utf-8")).hexdigest(), "sections": meta}
    if static_tokens > max_tokens:
        return {"ok": False, "error": f"STATIC_PREFIX_EXCEEDS_MAX_TOKENS: {static_tokens} > {max_tokens}", "estimated_tokens": static_tokens, "max_tokens": max_tokens, "truncated": False, "markdown": "", "manifest": manifest}
    truncated, dyn_parts, dyn_meta_idxs, cur_chars = False, [], [], len(static_prefix)
    if traps:
        hdr, added, added_len, trap_idxs = "## Subsystem Trap Memory\n", [], 0, []
        for tr in traps:
            tname, hn = redact_secrets(str(tr.get("trap_id", "TRAP")))
            line, ht = redact_secrets(f"- **{tname}** ({tr.get('title', '')}): {tr.get('summary', '')}\n")
            if (cur_chars + 1 + len(hdr) + added_len + len(line) + 3) // 4 <= max_tokens:
                added.append(line)
                added_len += len(line)
                total_hits += len(hn) + len(ht)
                trap_idxs.append(len(meta))
                meta.append({"name": tname, "kind": "trap", "tokens": _estimate_tokens(line), "included": True, "truncated": False})
            else:
                truncated = True
                meta.append({"name": tname, "kind": "trap", "tokens": _estimate_tokens(line), "included": False, "truncated": True})
        if added:
            trap_blk = hdr + "".join(added)
            dyn_parts.append(trap_blk)
            cur_chars += 1 + len(trap_blk)
            dyn_meta_idxs.append(trap_idxs)
    for sl in extra_slices or []:
        pre_n, pre_m = len(dyn_parts), len(meta)
        sl_tr, sh = _fit_extra_slice(static_prefix, dyn_parts, sl, max_tokens, meta, cur_chars)
        if len(dyn_parts) > pre_n:
            cur_chars += 1 + len(dyn_parts[-1])
            dyn_meta_idxs.append([pre_m])
        truncated, total_hits = (truncated or sl_tr), total_hits + sh
    md, final_hits = redact_secrets(_join_capsule(static_prefix, dyn_parts))
    while dyn_parts and _estimate_tokens(md) > max_tokens:
        dyn_parts.pop()
        truncated = True
        for mi in (dyn_meta_idxs.pop() if dyn_meta_idxs else ()):
            meta[mi]["included"], meta[mi]["truncated"] = False, True
        md, final_hits = redact_secrets(_join_capsule(static_prefix, dyn_parts))
    est = _estimate_tokens(md)
    if est > max_tokens:
        return {"ok": False, "error": f"STATIC_PREFIX_EXCEEDS_MAX_TOKENS: {est} > {max_tokens}", "estimated_tokens": est, "max_tokens": max_tokens, "truncated": truncated, "markdown": "", "manifest": manifest}
    return {"ok": True, "estimated_tokens": est, "max_tokens": max_tokens, "truncated": truncated, "secrets_redacted": total_hits + len(final_hits), "markdown": md, "manifest": manifest}
