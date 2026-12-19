from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from onegov.common import allocate_codemap_tiers, calc_md_fence, estimate_tokens, redact_secrets

from _explore_io import DOC_EXTENSIONS, is_test_path
from _pack_extract import CHUNK_SEPARATOR


def load_graph_priority(out_dir: Path) -> Tuple[Set[str], Dict[str, int]]:
    dg_p = out_dir / "dep-graph.json"
    if not dg_p.is_file() or dg_p.is_symlink():
        return set(), {}
    try:
        dg = json.loads(dg_p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set(), {}
    if not isinstance(dg, dict):
        return set(), {}
    eps = {str(p) for p in (dg.get("live_entrypoints") or []) if isinstance(p, str)}
    scores: Dict[str, int] = {}
    for n in dg.get("nodes") or []:
        if isinstance(n, dict) and isinstance(n.get("path"), str):
            scores[n["path"]] = int(n.get("in_degree", 0)) * 2 + int(n.get("blast_radius", 0)) + int(n.get("out_degree", 0))
    for h in dg.get("hub_god_nodes") or []:
        if isinstance(h, dict) and isinstance(h.get("path"), str):
            scores[h["path"]] = max(scores.get(h["path"], 0), int(h.get("hub_score", 0)))
    return eps, scores


def priority_sort_key(entry: Dict[str, Any], live_eps: Set[str], hub_scores: Dict[str, int]) -> Tuple[int, int, str]:
    p, lang = entry["path"], entry["language"]
    is_doc = Path(p).suffix.lower() in DOC_EXTENSIONS
    is_code = lang not in ("markdown", "yaml", "toml", "json", "ini", "text", "") and not is_doc
    is_core = is_code and p.startswith(("engine/", "src/", "lib/", "app/", "pkg/", "cmd/", "skills/")) and not is_test_path(p)
    hs = hub_scores.get(p, 0)
    cat = 0 if p in live_eps else (1 if (is_core and hs > 0) else (2 if is_core else (3 if is_code else (4 if not is_doc else 5))))
    return (cat, -hs, p)


def render_directory_tree(files: List[Dict[str, Any]]) -> str:
    by_dir: Dict[str, List[Tuple[str, int]]] = {}
    for e in files:
        d, _, fn = e["path"].rpartition("/")
        by_dir.setdefault(d, []).append((fn, int(e["lines"])))
    out: List[str] = []
    for d in sorted(by_dir):
        lbl = "./" if not d else f"{d}/"
        out.append(f"{lbl}: " + ", ".join(f"{fn}({ln}L)" for fn, ln in sorted(by_dir[d])))
    return "\n".join(out)


def _cap_text(text: str, max_tokens: int, notice: str) -> str:
    if estimate_tokens(text) <= max_tokens:
        return text
    lines, budget, kept, used = text.splitlines(), max(0, max_tokens - estimate_tokens(notice) - 2), [], 0
    for ln in lines:
        t = estimate_tokens(ln) + 1
        if used + t > budget:
            break
        kept.append(ln)
        used += t
    om = max(0, len(lines) - len(kept))
    if om > 0:
        kept.append(notice.format(omitted=om))
    out = "\n".join(kept).rstrip() + "\n"
    return (out[: max(0, max_tokens * 4 - 2)].rstrip() + "\n") if (max_tokens > 0 and estimate_tokens(out) > max_tokens) else out


def _format_index_slot(e: Dict[str, Any]) -> Tuple[str, str]:
    if "idx_tier" in e and "idx_line" in e:
        return e["idx_tier"], e["idx_line"]
    if Path(e["path"]).suffix.lower() in DOC_EXTENSIONS or not e["symbols"]:
        return "path_index", redact_secrets(f"- `{e['path']}` ({e['lines']}L)")[0]
    s_items = [f"{s['name']}[L{s['start_line']}-L{s['end_line']}]" for s in e["symbols"][:6]]
    more = f", +{len(e['symbols']) - 6}" if len(e["symbols"]) > 6 else ""
    sym_s = ", ".join(s_items) + more
    if len(sym_s) > 130:
        sym_s = sym_s[:127] + "..."
    return "symbol_index", redact_secrets(f"- `{e['path']}` ({e['lines']}L): {sym_s}")[0]


def _fast_fence(btree: str, entries: List[Dict[str, Any]]) -> str:
    if all("max_bt" in e for e in entries):
        t_bt = len(calc_md_fence([btree])) - 1 if "`" in btree else 0
        return "`" * max(3, max([t_bt, *(int(e["max_bt"]) for e in entries)], default=0) + 1)
    return calc_md_fence([btree] + [e["body"] for e in entries])


def _format_skel_slot(e: Dict[str, Any], fence: str) -> str:
    lh = e["language"] if e["language"] != "text" else ""
    raw = f"### File: {e['path']} (L1-L{e['lines']}, {e['language']})\n{fence}{lh}\n{e['body']}\n{fence}"
    return raw if "max_bt" in e else redact_secrets(raw)[0]


def allocate_token_budget(
    entries: List[Dict[str, Any]], tree_str: str, max_tokens: int,
) -> Tuple[List[Tuple[Dict[str, Any], str, str]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int]]:
    btree = _cap_text(tree_str or "(empty)", max(48, max_tokens // 5), "... [{omitted} dir line(s) sharded]").rstrip("\n")
    fence = _fast_fence(btree, entries)
    idx_slots = [_format_index_slot(e) for e in entries]
    skel_slots = [_format_skel_slot(e, fence) for e in entries]
    dir_chars = len(f"\n## Directory Structure\n{fence}text\n{btree}\n{fence}\n")
    usable = max(0, max_tokens * 4 - dir_chars - 760)
    lvls, _ = allocate_codemap_tiers([len(il) + 1 for _, il in idx_slots], [len(s) + 2 for s in skel_slots], usable)
    tiers = ["omitted" if lv == 0 else (idx_slots[i][0] if lv == 1 else "skeleton") for i, lv in enumerate(lvls)]
    return _finalize_allocation(entries, tiers, idx_slots, skel_slots)


def _finalize_allocation(
    entries: List[Dict[str, Any]], tiers: List[str], idx_slots: List[Tuple[str, str]], skel_slots: List[str],
) -> Tuple[List[Tuple[Dict[str, Any], str, str]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int]]:
    packed: List[Tuple[Dict[str, Any], str, str]] = []
    omits: List[Dict[str, Any]] = []
    manifest: List[Dict[str, Any]] = []
    tcounts = {"skeleton": 0, "symbol_index": 0, "path_index": 0, "omitted": 0}
    for i, e in enumerate(entries):
        tier = tiers[i]
        tcounts[tier] += 1
        if tier == "skeleton":
            status = "packed"
            packed.append((e, tier, skel_slots[i]))
        elif tier in ("symbol_index", "path_index"):
            status = "packed"
            packed.append((e, tier, idx_slots[i][1]))
        else:
            status = "omitted"
            omits.append({"path": e["path"], "est_tokens": e["est_tokens"], "lines": e["lines"]})
        manifest.append(
            {k: e[k] for k in ("path", "language", "lines", "size_bytes", "sha256", "raw_est_tokens", "est_tokens", "symbols", "needs_index_sharding", "redactions")}
            | {"status": status, "tier": tier, "symbol_count": len(e["symbols"])}
        )
    return packed, [], omits, manifest, tcounts


def aggregate_stats(
    entries: List[Dict[str, Any]], truncs: List[Dict[str, Any]], omits: List[Dict[str, Any]], sens: List[str], max_tokens: int,
) -> Tuple[int, int, Dict[str, int], List[Dict[str, Any]], int, List[str]]:
    tot_lines, raw_toks = sum(e["lines"] for e in entries), sum(e["raw_est_tokens"] for e in entries)
    langs: Dict[str, int] = {}
    red_files, tot_red = [], 0
    for e in entries:
        langs[e["language"]] = langs.get(e["language"], 0) + 1
        if e["redactions"]:
            rc = sum(e["redactions"].values())
            tot_red += rc
            red_files.append({"path": e["path"], "rules": e["redactions"], "count": rc})
    warns = []
    if truncs or omits:
        warns.append(f"Token budget ({max_tokens}) reached: {len(truncs)} truncated, {len(omits)} omitted.")
    if tot_red:
        warns.append(f"LAW-03.1 secret redaction masked {tot_red} secret(s) across {len(red_files)} file(s).")
    if sens:
        warns.append(f"LAW-03.1 skipped {len(sens)} sensitive credential file(s) without reading.")
    return tot_lines, raw_toks, langs, red_files, tot_red, warns


def _assemble_markdown(
    repo_label: str, gen_at: str, mode: str, max_tokens: int, btree: str, fence: str,
    entries: List[Dict[str, Any]], packed: List[Tuple[Dict[str, Any], str, str]],
    truncs: List[Dict[str, Any]], omits: List[Dict[str, Any]], bins: List[Dict[str, str]],
    sens: List[str], tot_lines: int, tot_red: int, warns: List[str], tcounts: Dict[str, int],
) -> str:
    parts = [
        f"# 1GOV Live Codebase Map — {repo_label}", "",
        f"- **Generated (UTC):** `{gen_at}` | **Mode:** `{mode}` | **Token Budget:** `{max_tokens}`",
        f"- **Files:** `{len(entries)}` scanned (`{len(packed)}` packed [`{tcounts['skeleton']}` skeleton, `{tcounts['symbol_index']}` symbol_index, `{tcounts['path_index']}` path_index], `{len(truncs)}` truncated, `{len(omits)}` omitted, `{len(bins)}` binary, `{len(sens)}` sensitive)",
        f"- **Total Lines:** `{tot_lines}` | **Secret Redactions:** `{tot_red}`",
    ]
    if warns:
        parts.extend(["", "## Warnings", *[f"- {w}" for w in warns]])
    if truncs or omits:
        clips = [f"- `OMITTED` `{o['path']}` ({o['lines']}L)" for o in omits]
        parts.extend(["", "## Budget-Clipped Files", _cap_text("\n".join(clips), max(24, max_tokens // 8), "- ... [{omitted} more in codemap.json]").rstrip("\n")])
    parts.extend(["", "## Directory Structure", f"{fence}text", btree, fence])
    skels = [rend for _, tier, rend in packed if tier == "skeleton"]
    idxs = [rend for _, tier, rend in packed if tier != "skeleton"]
    if skels:
        parts.extend(["", "## Packed Files", *["\n" + s for s in skels]])
    if idxs:
        parts.extend(["", "## Compact Symbol & Path Index", *idxs])
    return redact_secrets("\n".join(parts).rstrip() + "\n")[0]


def render_codemap_bundle(
    repo_label: str, gen_at: str, mode: str, max_tokens: int, tree_str: str,
    entries: List[Dict[str, Any]], bins: List[Dict[str, str]], sens: List[str],
) -> Tuple[str, int, float, List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int], int, int, Dict[str, int], List[Dict[str, Any]], int, List[str]]:
    btree = _cap_text(tree_str or "(empty)", max(48, max_tokens // 5), "... [{omitted} dir line(s) sharded]").rstrip("\n")
    fence = _fast_fence(btree, entries)
    idx_slots = [_format_index_slot(e) for e in entries]
    skel_slots = [_format_skel_slot(e, fence) for e in entries]
    packed, truncs, omits, manifest, tcounts = allocate_token_budget(entries, tree_str, max_tokens)
    tiers = [m["tier"] for m in manifest]
    tot_lines, raw_toks, langs, red_files, tot_red, warns = aggregate_stats(entries, truncs, omits, sens, max_tokens)
    md = _assemble_markdown(repo_label, gen_at, mode, max_tokens, btree, fence, entries, packed, truncs, omits, bins, sens, tot_lines, tot_red, warns, tcounts)
    while estimate_tokens(md) > max_tokens:
        dem_skel = next((i for i in range(len(tiers) - 1, -1, -1) if tiers[i] == "skeleton"), -1)
        if dem_skel != -1:
            tiers[dem_skel] = idx_slots[dem_skel][0]
        else:
            dem_idx = next((i for i in range(len(tiers) - 1, -1, -1) if tiers[i] != "omitted"), -1)
            if dem_idx == -1:
                btree = _cap_text(btree, max(16, max_tokens // 10), "... [{omitted} sharded]").rstrip("\n")
                packed, truncs, omits, manifest, tcounts = _finalize_allocation(entries, tiers, idx_slots, skel_slots)
                tot_lines, raw_toks, langs, red_files, tot_red, warns = aggregate_stats(entries, truncs, omits, sens, max_tokens)
                md = _assemble_markdown(repo_label, gen_at, mode, max_tokens, btree, fence, entries, packed, truncs, omits, bins, sens, tot_lines, tot_red, warns, tcounts)
                if estimate_tokens(md) > max_tokens:
                    f_toks = (len(fence) + 5) // 4
                    capped = _cap_text(md, max(1, max_tokens - f_toks), "... [budget capped]")
                    if capped.count(fence) % 2 == 1:
                        capped = capped.rstrip("\n") + f"\n{fence}\n"
                    md = redact_secrets(capped)[0]
                break
            tiers[dem_idx] = "omitted"
        packed, truncs, omits, manifest, tcounts = _finalize_allocation(entries, tiers, idx_slots, skel_slots)
        tot_lines, raw_toks, langs, red_files, tot_red, warns = aggregate_stats(entries, truncs, omits, sens, max_tokens)
        md = _assemble_markdown(repo_label, gen_at, mode, max_tokens, btree, fence, entries, packed, truncs, omits, bins, sens, tot_lines, tot_red, warns, tcounts)
    ftok = estimate_tokens(md)
    ratio = round(1.0 - (ftok / raw_toks), 4) if raw_toks > 0 else 0.0
    return md, ftok, ratio, truncs, omits, manifest, tcounts, tot_lines, raw_toks, langs, red_files, tot_red, warns


def build_baseline_snapshot(
    schema_ver: str, shard_min: int, entries: List[Dict[str, Any]], langs: Dict[str, int],
    tot_lines: int, gen_at: str, repo_label: str, max_f: int, max_fn: int,
) -> Dict[str, Any]:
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
