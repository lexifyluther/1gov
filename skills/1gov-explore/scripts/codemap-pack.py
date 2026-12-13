#!/usr/bin/env python3
"""1GOV Bundled Incremental Codebase Packer (codemap-pack.py).
Distilled from yamadashy/repomix (MIT) & Graphify-Labs/graphify (MIT/Apache-2.0).
"""
from __future__ import annotations

import argparse, hashlib, json, os, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_DIR = Path(__file__).resolve().parent
_PS = Path(__file__).resolve().parents
for _p in (_DIR, *([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if str(_p) not in sys.path and (_p == _DIR or (_p / "onegov" / "common.py").is_file()):
        sys.path.insert(0, str(_p))

from onegov.common import check_agent_out_path, estimate_tokens, redact_obj, redact_secrets, resolve_repo_root, utc_now_iso
from _explore_io import (
    DOC_EXTENSIONS, MAX_FILE_BYTES, atomic_write_json, atomic_write_text,
    discover_files, language_from_path, load_json_cache, portable_root_label,
    read_text_file, save_json_cache, truncate_base64,
)
from _pack_extract import build_skeleton, count_lines
from _pack_render import (
    aggregate_stats, allocate_token_budget, build_baseline_snapshot,
    render_codemap_markdown, render_directory_tree,
)

SCHEMA_VERSION, CACHE_VERSION, INDEX_MIN_LINES = "2.3", 1, 250


def _count_redactions(hits: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for h in hits:
        k = str(h.get("kind", "SECRET")).lower()
        out[k] = out.get(k, 0) + 1
    return out


def _build_entry(rel: str, text: str, raw: bytes, sha: str, mode: str, max_fn: int) -> Dict[str, Any]:
    lang, lines = language_from_path(rel), count_lines(text)
    red_txt, hits = redact_secrets(text)
    cleaned = truncate_base64(red_txt)
    skel, syms, longs = build_skeleton(cleaned, lang, max_fn)
    body, extra_hits = redact_secrets(skel if mode == "skeleton" else cleaned)
    reds = _count_redactions(hits + extra_hits)
    return {
        "path": rel, "language": lang or "text", "lines": lines, "size_bytes": len(raw), "sha256": sha,
        "mode": mode, "max_func_lines": max_fn, "raw_est_tokens": estimate_tokens(cleaned),
        "est_tokens": estimate_tokens(body), "body": body, "symbols": syms, "long_functions": longs,
        "redactions": reds, "needs_index_sharding": lines >= INDEX_MIN_LINES,
    }


def run_pack(args: argparse.Namespace) -> Dict[str, Any]:
    repo, out_dir = Path(args.repo).resolve(), Path(args.out).resolve()
    if not repo.is_dir():
        raise SystemExit(redact_secrets(f"ERROR: --repo directory does not exist: {repo}")[0])
    if oerr := check_agent_out_path(out_dir, resolve_repo_root(str(repo))):
        raise SystemExit(redact_secrets(f"ERROR: {oerr}")[0])
    out_dir.mkdir(parents=True, exist_ok=True)
    mode, max_tok, max_f, max_fn, use_cache = args.mode, max(256, int(args.max_tokens)), int(args.max_file_lines), int(args.max_func_lines), bool(args.incremental)
    cache_p = out_dir / "codemap.cache.json"
    old_c = load_json_cache(cache_p, CACHE_VERSION) if use_cache else {}
    discovered, skipped_sens = discover_files(repo, out_dir)
    entries, skipped_bin, new_c, hits_n, miss_n = [], [], {}, 0, 0
    for fp in discovered:
        rel = fp.relative_to(repo).as_posix()
        txt, raw, reason = read_text_file(fp, MAX_FILE_BYTES)
        if reason is not None or txt is None or raw is None:
            skipped_bin.append({"path": rel, "reason": reason or "unreadable"})
            continue
        sha = hashlib.sha256(raw).hexdigest()
        c = old_c.get(rel) if use_cache else None
        if c and c.get("sha256") == sha and c.get("mode") == mode and c.get("max_func_lines") == max_fn:
            hits_n += 1
            entry = dict(c)
        else:
            miss_n += 1
            entry = _build_entry(rel, txt, raw, sha, mode, max_fn)
        new_c[rel] = entry
        entries.append(entry)
    entries.sort(key=lambda e: (1 if Path(e["path"]).suffix.lower() in DOC_EXTENSIONS else 0, e["path"]))
    pruned = len(set(old_c) - set(new_c)) if use_cache else 0
    if use_cache:
        save_json_cache(cache_p, redact_obj(new_c), CACHE_VERSION)
    tree_str, repo_lbl, gen_at = render_directory_tree(entries), portable_root_label(repo), utc_now_iso()
    packed, truncs, omits, manifest = allocate_token_budget(entries, tree_str, max_tok)
    tot_lines, raw_toks, langs, red_files, tot_red, warns = aggregate_stats(entries, truncs, omits, skipped_sens, max_tok)
    md_text, ftok, ratio = render_codemap_markdown(repo_lbl, gen_at, mode, max_tok, tree_str, entries, packed, truncs, omits, skipped_bin, skipped_sens, tot_lines, tot_red, raw_toks, warns)
    md_text = redact_secrets(md_text)[0]
    cache_stats = {"enabled": use_cache, "hits": hits_n, "misses": miss_n, "pruned": pruned}
    summary = {"total_files": len(entries), "packed_files": len(packed), "truncated_files": len(truncs), "omitted_files": len(omits), "skipped_binary": len(skipped_bin), "total_lines": tot_lines, "languages": dict(sorted(langs.items()))}
    cm_json = {"schema_version": SCHEMA_VERSION, "tool": "1gov-explore/codemap-pack", "generated_at_utc": gen_at, "repo_name": repo_lbl, "mode": mode, "max_tokens": max_tok, "estimated_tokens": ftok, "raw_estimated_tokens": raw_toks, "compression_ratio": ratio, "cache_stats": cache_stats, "security": {"secret_scanned": True, "redacted_count": tot_red, "redacted_files": red_files, "skipped_sensitive": skipped_sens}, "summary": summary, "warnings": warns, "truncated_files": truncs, "omitted_files": omits, "skipped_binary_files": skipped_bin, "files": manifest}
    atomic_write_text(out_dir / "codemap.md", md_text)
    atomic_write_json(out_dir / "codemap.json", redact_obj(cm_json))
    bl_p = None
    if args.snapshot_baseline:
        bl_p = out_dir / "baseline.json"
        atomic_write_json(bl_p, redact_obj(build_baseline_snapshot(SCHEMA_VERSION, INDEX_MIN_LINES, entries, langs, tot_lines, gen_at, repo_lbl, max_f, max_fn)))
    return redact_obj({"ok": True, "codemap_json": str(out_dir / "codemap.json"), "codemap_md": str(out_dir / "codemap.md"), "baseline_json": str(bl_p) if bl_p else None, "mode": mode, "estimated_tokens": ftok, "raw_estimated_tokens": raw_toks, "compression_ratio": ratio, "summary": summary, "cache_stats": cache_stats, "security": {"secret_scanned": True, "redacted_count": tot_red, "skipped_sensitive_count": len(skipped_sens)}, "warnings": warns})


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="codemap-pack.py", description="1GOV bundled incremental codebase packer.", allow_abbrev=False)
    for fl, kw in (("--repo", {"default": "."}), ("--out", {"required": True}), ("--mode", {"choices": ("skeleton", "full"), "default": "skeleton"}), ("--max-tokens", {"type": int, "default": 16000}), ("--incremental", {"action": "store_true"}), ("--snapshot-baseline", {"action": "store_true"}), ("--max-file-lines", {"type": int, "default": 400}), ("--max-func-lines", {"type": int, "default": 80}), ("--json", {"action": "store_true"})):
        p.add_argument(fl, **kw)
    args = p.parse_args(argv)
    res = run_pack(args)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        s = res["summary"]
        print(f"[codemap-pack] mode={res['mode']} files={s['total_files']} tokens={res['estimated_tokens']}/{args.max_tokens} redacted={res['security']['redacted_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
