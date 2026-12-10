"""Directory tree, token budget allocation, Markdown rendering, and baseline builder for codemap-pack."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

from onegov.common import calc_md_fence, estimate_tokens, redact_secrets

from _explore_io import DOC_EXTENSIONS
from _pack_extract import CHUNK_SEPARATOR


def render_directory_tree(files: List[Dict[str, Any]]) -> str:
    root: Dict[str, Any] = {"d": {}, "f": {}}
    for e in files:
        parts = e["path"].split("/")
        cur = root
        for p in parts[:-1]:
            cur = cur["d"].setdefault(p, {"d": {}, "f": {}})
        cur["f"][parts[-1]] = e["lines"]
    out: List[str] = []
    def _w(node: Dict[str, Any], pref: str) -> None:
        for dn in sorted(node["d"]):
            out.append(f"{pref}{dn}/"); _w(node["d"][dn], pref + "  ")
        for fn in sorted(node["f"]):
            out.append(f"{pref}{fn} ({node['f'][fn]} lines)")
    _w(root, "")
    return "\n".join(out)


def _cap_text(text: str, max_tokens: int, notice: str) -> str:
    if estimate_tokens(text) <= max_tokens:
        return text
    lines, budget, kept, used = text.splitlines(), max(0, max_tokens - estimate_tokens(notice) - 2), [], 0
    for ln in lines:
        t = estimate_tokens(ln) + 1
        if used + t > budget:
            break
        kept.append(ln); used += t
    om = max(0, len(lines) - len(kept))
    if om > 0:
        kept.append(notice.format(omitted=om))
    out = "\n".join(kept).rstrip() + "\n"
    return (out[: max(0, max_tokens * 4 - 2)].rstrip() + "\n") if (max_tokens > 0 and estimate_tokens(out) > max_tokens) else out


def allocate_token_budget(entries: List[Dict[str, Any]], tree_str: str, max_tokens: int) -> Tuple[List[Tuple[Dict[str, Any], str]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    rem = max(0, max_tokens - estimate_tokens(tree_str) - 180)
    packed, truncs, omits, manifest = [], [], [], []
    for e in entries:
        body, btok = e["body"], e["est_tokens"] + 16
        if btok <= rem:
            rem -= btok; status, rend = "packed", body; packed.append((e, rend))
        elif rem >= 120:
            rend = _cap_text(body, max(32, rem - 16), f"{CHUNK_SEPARATOR} [TRUNCATED: {{omitted}} lines omitted; max_tokens={max_tokens}]").rstrip("\n")
            rem, status = 0, "truncated"
            truncs.append({"path": e["path"], "original_tokens": e["est_tokens"], "kept_tokens": estimate_tokens(rend)})
            packed.append((e, rend))
        else:
            status = "omitted"
            omits.append({"path": e["path"], "est_tokens": e["est_tokens"], "lines": e["lines"]})
        manifest.append({k: e[k] for k in ("path", "language", "lines", "size_bytes", "sha256", "raw_est_tokens", "est_tokens", "symbols", "needs_index_sharding", "redactions")} | {"status": status, "symbol_count": len(e["symbols"])})
    return packed, truncs, omits, manifest


def aggregate_stats(entries: List[Dict[str, Any]], truncs: List[Dict[str, Any]], omits: List[Dict[str, Any]], sens: List[str], max_tokens: int) -> Tuple[int, int, Dict[str, int], List[Dict[str, Any]], int, List[str]]:
    tot_lines, raw_toks = sum(e["lines"] for e in entries), sum(e["raw_est_tokens"] for e in entries)
    langs: Dict[str, int] = {}
    red_files, tot_red = [], 0
    for e in entries:
        langs[e["language"]] = langs.get(e["language"], 0) + 1
        if e["redactions"]:
            rc = sum(e["redactions"].values()); tot_red += rc
            red_files.append({"path": e["path"], "rules": e["redactions"], "count": rc})
    warns = []
    if truncs or omits:
        warns.append(f"Token budget ({max_tokens}) reached: {len(truncs)} truncated, {len(omits)} omitted.")
    if tot_red:
        warns.append(f"LAW-03.1 secret redaction masked {tot_red} secret(s) across {len(red_files)} file(s).")
    if sens:
        warns.append(f"LAW-03.1 skipped {len(sens)} sensitive credential file(s) without reading.")
    return tot_lines, raw_toks, langs, red_files, tot_red, warns


def render_codemap_markdown(
    repo_label: str, gen_at: str, mode: str, max_tokens: int, tree_str: str,
    entries: List[Dict[str, Any]], packed: List[Tuple[Dict[str, Any], str]],
    truncs: List[Dict[str, Any]], omits: List[Dict[str, Any]], bins: List[Dict[str, str]],
    sens: List[str], tot_lines: int, tot_red: int, raw_toks: int, warns: List[str],
) -> Tuple[str, int, float]:
    btree = _cap_text(tree_str or "(empty)", max(80, max_tokens // 3), "... [{omitted} tree line(s) sharded]").rstrip("\n")
    fence = calc_md_fence([btree] + [b for _, b in packed])
    parts = [
        f"# 1GOV Live Codebase Map — {repo_label}", "",
        f"- **Generated (UTC):** `{gen_at}` | **Mode:** `{mode}` | **Token Budget:** `{max_tokens}`",
        f"- **Files:** `{len(entries)}` scanned (`{len(packed)}` packed, `{len(truncs)}` truncated, `{len(omits)}` omitted, `{len(bins)}` binary, `{len(sens)}` sensitive)",
        f"- **Total Lines:** `{tot_lines}` | **Secret Redactions:** `{tot_red}`",
    ]
    if warns:
        parts.extend(["", "## Warnings", *[f"- {w}" for w in warns]])
    if truncs or omits:
        clips = [f"- `TRUNCATED` `{t['path']}` ({t['kept_tokens']}/{t['original_tokens']})" for t in truncs] + [f"- `OMITTED` `{o['path']}` ({o['lines']}L)" for o in omits]
        parts.extend(["", "## Budget-Clipped Files", _cap_text("\n".join(clips), max(40, max_tokens // 5), "- ... [{omitted} more in codemap.json]").rstrip("\n")])
    parts.extend(["", "## Directory Structure", f"{fence}text", btree, fence, "", "## Packed Files"])
    for e, body in packed:
        lh = e["language"] if e["language"] != "text" else ""
        parts.extend(["", f"### File: {e['path']} (L1-L{e['lines']}, {e['language']})", f"{fence}{lh}", body, fence])
    md = redact_secrets("\n".join(parts).rstrip() + "\n")[0]
    if max_tokens > 0 and estimate_tokens(md) > max_tokens:
        md = _cap_text(md, max_tokens, f"{CHUNK_SEPARATOR} [SHARDED: {{omitted}} lines omitted; max_tokens={max_tokens}]")
    ftok = estimate_tokens(md)
    return md, ftok, (round(1.0 - (ftok / raw_toks), 4) if raw_toks > 0 else 0.0)


def build_baseline_snapshot(schema_ver: str, shard_min: int, entries: List[Dict[str, Any]], langs: Dict[str, int], tot_lines: int, gen_at: str, repo_label: str, max_f: int, max_fn: int) -> Dict[str, Any]:
    ov_f = sorted(({"path": e["path"], "language": e["language"], "lines": e["lines"], "excess_lines": e["lines"] - max_f} for e in entries if e["lines"] > max_f), key=lambda x: (-x["lines"], x["path"]))
    ov_fn = sorted(({"path": e["path"], **lf} for e in entries for lf in e["long_functions"]), key=lambda x: (-x["lines"], x["path"], x["start_line"]))
    idx_c = sorted(({"path": e["path"], "lines": e["lines"], "language": e["language"]} for e in entries if e["needs_index_sharding"]), key=lambda x: (-x["lines"], x["path"]))
    code_e = [e for e in entries if Path(e["path"]).suffix.lower() not in DOC_EXTENSIONS]
    doc_e = [e for e in entries if Path(e["path"]).suffix.lower() in DOC_EXTENSIONS]
    return {
        "schema_version": schema_ver, "law_ref": "LAW-11.3", "captured_at_utc": gen_at, "repo_name": repo_label,
        "thresholds": {"new_file_max_lines": max_f, "new_function_max_lines": max_fn, "index_sharding_min_lines": shard_min},
        "totals": {"files": len(entries), "lines": tot_lines, "code_files": len(code_e), "code_lines": sum(e["lines"] for e in code_e), "doc_files": len(doc_e), "doc_lines": sum(e["lines"] for e in doc_e)},
        "languages": dict(sorted(langs.items())), "oversized_files_count": len(ov_f), "oversized_files": ov_f,
        "oversized_functions_count": len(ov_fn), "oversized_functions": ov_fn, "index_sharding_candidates": idx_c,
    }
