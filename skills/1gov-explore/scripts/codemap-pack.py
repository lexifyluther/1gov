#!/usr/bin/env python3
"""1GOV Bundled Incremental Codebase Packer (codemap-pack.py).
Distilled from yamadashy/repomix (MIT) & Graphify-Labs/graphify (MIT/Apache-2.0).
"""
from __future__ import annotations

import argparse, hashlib, json, os, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_DIR = Path(__file__).resolve().parent
_PS = Path(__file__).resolve().parents
for _p in (_DIR, *([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if str(_p) not in sys.path and (_p == _DIR or (_p / "onegov" / "common.py").is_file()):
        sys.path.insert(0, str(_p))

from onegov.roles_session import is_agent_session
from _explore_io import (
    BINARY_EXTS, MAX_FILE_BYTES, atomic_write_text, discover_files_with_stat,
    is_stat_cache_hit, language_from_path, load_json_cache_envelope, portable_root_label,
    read_text_file, redact_path_fast, save_json_cache, truncate_base64, write_pre_redacted_json,
)
SCHEMA_VERSION, CACHE_VERSION, INDEX_MIN_LINES = "2.4", 2, 250


def _try_reuse_warm_outputs(
    out_dir: Path, entries: List[Dict[str, Any]], skipped_sens: List[str], mode: str, max_tok: int,
    cache_stats: Dict[str, Any], snap_bl: bool, max_f: int, max_fn: int, cmeta: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    cm_js_p, cm_md_p, dg_p = out_dir / "codemap.json", out_dir / "codemap.md", out_dir / "dep-graph.json"
    bl_p = (out_dir / "baseline.json") if snap_bl else None
    if not (cm_js_p.is_file() and not cm_js_p.is_symlink() and cm_md_p.is_file() and not cm_md_p.is_symlink()):
        return None
    if bl_p is not None and (not bl_p.is_file() or bl_p.is_symlink()):
        return None
    try:
        dg_ns, dg_sz = ((dg_st := dg_p.stat()).st_mtime_ns, dg_st.st_size) if (dg_p.is_file() and not dg_p.is_symlink()) else (0, 0)
    except OSError:
        return None
    w = cmeta.get("warm") if isinstance(cmeta, dict) else None
    if isinstance(w, dict) and w.get("schema_version") == SCHEMA_VERSION and w.get("mode") == mode and w.get("max_tokens") == max_tok and w.get("file_count") == len(entries) and w.get("skipped_sens") == skipped_sens and w.get("dg_ns") == dg_ns and w.get("dg_sz") == dg_sz and (not snap_bl or (w.get("snap_bl") and w.get("max_f") == max_f and w.get("max_fn") == max_fn)):
        try:
            jst, mst = cm_js_p.stat(), cm_md_p.stat()
            bl_ok = True if bl_p is None else ((bst := bl_p.stat()).st_mtime_ns == w.get("bl_ns") and bst.st_size == w.get("bl_sz"))
            if bl_ok and jst.st_mtime_ns == w.get("js_ns") and jst.st_size == w.get("js_sz") and mst.st_mtime_ns == w.get("md_ns") and mst.st_size == w.get("md_sz"):
                return {
                    "ok": True, "codemap_json": redact_path_fast(str(cm_js_p)), "codemap_md": redact_path_fast(str(cm_md_p)),
                    "baseline_json": redact_path_fast(str(bl_p)) if bl_p else None, "mode": mode,
                    "estimated_tokens": w.get("estimated_tokens", 0), "raw_estimated_tokens": w.get("raw_estimated_tokens", 0),
                    "compression_ratio": w.get("compression_ratio", 0.0), "summary": w.get("summary", {}), "cache_stats": cache_stats,
                    "security": {"secret_scanned": True, "redacted_count": w.get("redacted_count", 0), "skipped_sensitive_count": len(skipped_sens)},
                    "warnings": w.get("warnings", []),
                }
        except OSError:
            w = None
    if dg_ns != 0 or dg_sz != 0:
        return None
    try:
        ex = json.loads(cm_js_p.read_text(encoding="utf-8"))
        if not isinstance(ex, dict) or ex.get("schema_version") != SCHEMA_VERSION or ex.get("mode") != mode or ex.get("max_tokens") != max_tok or not isinstance((ecs := ex.get("cache_stats")), dict) or bool(ecs.get("enabled")) != bool(cache_stats.get("enabled")):
            return None
        if (ex.get("security") or {}).get("skipped_sensitive") != skipped_sens:
            return None
        if {f.get("path") for f in (ex.get("files") or []) if isinstance(f, dict)} != {e["path"] for e in entries}:
            return None
        if bl_p is not None:
            bex = json.loads(bl_p.read_text(encoding="utf-8"))
            th = bex.get("thresholds") if isinstance(bex, dict) else None
            if not isinstance(th, dict) or th.get("new_file_max_lines") != max_f or th.get("new_function_max_lines") != max_fn:
                return None
    except (OSError, ValueError):
        return None
    sec = ex.get("security") or {}
    return {
        "ok": True, "codemap_json": redact_path_fast(str(cm_js_p)), "codemap_md": redact_path_fast(str(cm_md_p)),
        "baseline_json": redact_path_fast(str(bl_p)) if bl_p else None, "mode": mode,
        "estimated_tokens": ex.get("estimated_tokens", 0), "raw_estimated_tokens": ex.get("raw_estimated_tokens", 0),
        "compression_ratio": ex.get("compression_ratio", 0.0), "summary": ex.get("summary", {}),
        "cache_stats": cache_stats,
        "security": {"secret_scanned": True, "redacted_count": sec.get("redacted_count", 0), "skipped_sensitive_count": len(skipped_sens)},
        "warnings": ex.get("warnings", []),
    }


def _count_redactions(hits: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for h in hits:
        k = str(h.get("kind", "SECRET")).lower()
        out[k] = out.get(k, 0) + 1
    return out


def _build_entry(rel: str, text: str, raw: bytes, sha: str, mode: str, max_fn: int, st: os.stat_result) -> Dict[str, Any]:
    from _pack_extract import build_skeleton, count_lines
    from _pack_render import _format_index_slot
    from onegov.common import calc_md_fence, estimate_tokens, redact_secrets
    lang, lines = language_from_path(rel), count_lines(text)
    red_txt, hits = redact_secrets(text)
    cleaned = truncate_base64(red_txt)
    skel, syms, longs = build_skeleton(cleaned, lang, max_fn)
    body, extra_hits = redact_secrets(skel if mode == "skeleton" else cleaned)
    reds = _count_redactions(hits + extra_hits)
    ent: Dict[str, Any] = {
        "path": rel, "language": lang or "text", "lines": lines,
        "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "size_bytes": len(raw),
        "sha256": sha, "mode": mode, "max_func_lines": max_fn,
        "raw_est_tokens": estimate_tokens(cleaned), "est_tokens": estimate_tokens(body),
        "body": body, "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "symbols": syms, "long_functions": longs,
        "redactions": reds, "needs_index_sharding": lines >= INDEX_MIN_LINES,
        "max_bt": (len(calc_md_fence([body])) - 1) if "`" in body else 0,
    }
    ent["idx_tier"], ent["idx_line"] = _format_index_slot(ent)
    return ent


def _scan_pack_entries(
    discovered: List[Tuple[str, Path, os.stat_result]], old_c: Dict[str, Dict[str, Any]],
    saved_ns: int, use_cache: bool, mode: str, max_fn: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]], Dict[str, Dict[str, Any]], int, int, int]:
    entries, skipped_bin, new_c, hits_n, miss_n, racy_hits = [], [], {}, 0, 0, 0
    for rel, fp, st in discovered:
        if fp.suffix.lower() in BINARY_EXTS or st.st_size > MAX_FILE_BYTES:
            skipped_bin.append({"path": rel, "reason": "binary_extension" if fp.suffix.lower() in BINARY_EXTS else "size_limit"})
            continue
        c = old_c.get(rel) if use_cache else None
        if use_cache and c and c.get("mode") == mode and c.get("max_func_lines") == max_fn and is_stat_cache_hit(c, st, saved_ns):
            hits_n += 1
            entry = c
        else:
            txt, raw, reason = read_text_file(fp, MAX_FILE_BYTES, st=st)
            if reason is not None or txt is None or raw is None:
                skipped_bin.append({"path": rel, "reason": reason or "unreadable"})
                continue
            sha = hashlib.sha256(raw).hexdigest()
            if c and c.get("sha256") == sha and c.get("mode") == mode and c.get("max_func_lines") == max_fn:
                hits_n += 1
                racy_hits += 1
                entry = {**c, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "size_bytes": st.st_size}
            else:
                from onegov.common import redact_obj
                miss_n += 1
                entry = redact_obj(_build_entry(rel, txt, raw, sha, mode, max_fn, st))
        new_c[rel] = entry
        entries.append(entry)
    return entries, skipped_bin, new_c, hits_n, miss_n, racy_hits


def _hydrate_missing_bodies(
    repo: Path, bodies_p: Path, entries: List[Dict[str, Any]], skipped_bin: List[Dict[str, str]],
    new_c: Dict[str, Dict[str, Any]], mode: str, max_fn: int,
) -> List[Dict[str, Any]]:
    if not any("body" not in e for e in entries):
        return entries
    from onegov.common import calc_md_fence, redact_obj, redact_secrets
    try:
        bmap = json.loads(bodies_p.read_text(encoding="utf-8")) if (bodies_p.is_file() and not bodies_p.is_symlink()) else {}
    except (OSError, ValueError):
        bmap = {}
    is_junc, kept = getattr(os.path, "isjunction", lambda _: False), []
    for e in entries:
        if "body" in e:
            kept.append(e)
            continue
        rel, bval, exp_sha = e["path"], (bmap.get(e["path"]) if isinstance(bmap, dict) else None), e.get("body_sha256")
        if isinstance(bval, str) and isinstance(exp_sha, str) and hashlib.sha256(bval.encode("utf-8")).hexdigest() == exp_sha and not redact_secrets(bval)[1]:
            e["body"] = bval
            e["max_bt"] = (len(calc_md_fence([bval])) - 1) if "`" in bval else 0
            kept.append(e)
            continue
        fp = repo / rel
        if fp.is_symlink() or is_junc(str(fp)):
            skipped_bin.append({"path": rel, "reason": "symlink"})
            new_c.pop(rel, None)
            continue
        try:
            st = fp.stat(follow_symlinks=False)
        except OSError:
            skipped_bin.append({"path": rel, "reason": "read_error"})
            new_c.pop(rel, None)
            continue
        txt, raw, reason = read_text_file(fp, MAX_FILE_BYTES, st=st)
        if reason is not None or txt is None or raw is None:
            skipped_bin.append({"path": rel, "reason": reason or "unreadable"})
            new_c.pop(rel, None)
            continue
        rebuilt = redact_obj(_build_entry(rel, txt, raw, hashlib.sha256(raw).hexdigest(), mode, max_fn, st))
        new_c[rel] = rebuilt
        kept.append(rebuilt)
    return kept


def _persist_pack_cache(
    out_dir: Path, cache_p: Path, bodies_p: Path, new_c: Dict[str, Dict[str, Any]], saved_ns: int, keep_ts: bool,
    mode: str, max_tok: int, n_ent: int, skipped_sens: List[str], snap_bl: bool, max_f: int, max_fn: int,
    cm_js_p: Path, cm_md_p: Path, bl_p: Optional[Path], ftok: int, raw_toks: int,
    ratio: float, summary: Dict[str, Any], tot_red: int, warns: List[str],
) -> None:
    from onegov.common import redact_obj
    write_pre_redacted_json(bodies_p, {rel: e.get("body", "") for rel, e in new_c.items()})
    dg_p = out_dir / "dep-graph.json"
    dg_ns, dg_sz = ((dg_st := dg_p.stat()).st_mtime_ns, dg_st.st_size) if (dg_p.is_file() and not dg_p.is_symlink()) else (0, 0)
    jst, mst, bst = cm_js_p.stat(), cm_md_p.stat(), (bl_p.stat() if bl_p is not None else None)
    wmeta = {
        "schema_version": SCHEMA_VERSION, "mode": mode, "max_tokens": max_tok, "file_count": n_ent,
        "skipped_sens": list(skipped_sens), "dg_ns": dg_ns, "dg_sz": dg_sz,
        "snap_bl": snap_bl, "max_f": max_f, "max_fn": max_fn,
        "js_ns": jst.st_mtime_ns, "js_sz": jst.st_size, "md_ns": mst.st_mtime_ns, "md_sz": mst.st_size,
        "bl_ns": bst.st_mtime_ns if bst else 0, "bl_sz": bst.st_size if bst else 0,
        "estimated_tokens": ftok, "raw_estimated_tokens": raw_toks, "compression_ratio": ratio,
        "summary": summary, "redacted_count": tot_red, "warnings": warns,
    }
    slim = {rel: {k: v for k, v in e.items() if k != "body"} for rel, e in new_c.items()}
    save_json_cache(cache_p, slim, CACHE_VERSION, saved_at_ns=(saved_ns if (keep_ts and saved_ns > 0) else None), meta={"warm": redact_obj(wmeta)})


def run_pack(args: argparse.Namespace) -> Dict[str, Any]:
    repo, out_dir = Path(args.repo).resolve(), Path(args.out).resolve()
    if not repo.is_dir():
        raise SystemExit(redact_path_fast(f"ERROR: --repo directory does not exist: {repo}"))
    if is_agent_session():
        from onegov.common_git import check_agent_out_path, resolve_repo_root
        if oerr := check_agent_out_path(out_dir, resolve_repo_root(str(repo))):
            raise SystemExit(redact_path_fast(f"ERROR: {oerr}"))
    out_dir.mkdir(parents=True, exist_ok=True)
    mode, max_tok = args.mode, max(256, int(args.max_tokens))
    max_f, max_fn, use_cache = int(args.max_file_lines), int(args.max_func_lines), bool(args.incremental)
    cache_p, bodies_p = out_dir / "codemap.cache.json", out_dir / "codemap.bodies.json"
    old_c, saved_ns, cmeta = load_json_cache_envelope(cache_p, CACHE_VERSION) if use_cache else ({}, 0, {})
    discovered, skipped_sens = discover_files_with_stat(repo, out_dir)
    entries, skipped_bin, new_c, hits_n, miss_n, racy_hits = _scan_pack_entries(discovered, old_c, saved_ns, use_cache, mode, max_fn)
    pruned = len(set(old_c) - set(new_c)) if use_cache else 0
    cache_stats = {"enabled": use_cache, "hits": hits_n, "misses": miss_n, "pruned": pruned, "racy_hits": racy_hits}
    clean_hit = miss_n == 0 and pruned == 0 and racy_hits == 0
    if use_cache and clean_hit:
        if warm := _try_reuse_warm_outputs(out_dir, entries, skipped_sens, mode, max_tok, cache_stats, bool(args.snapshot_baseline), max_f, max_fn, cmeta):
            return warm
    entries = _hydrate_missing_bodies(repo, bodies_p, entries, skipped_bin, new_c, mode, max_fn)
    from _pack_render import build_baseline_snapshot, load_graph_priority, priority_sort_key, render_codemap_bundle, render_directory_tree
    from onegov.common import redact_obj, redact_secrets, utc_now_iso
    live_eps, hub_scores = load_graph_priority(out_dir)
    entries.sort(key=lambda e: priority_sort_key(e, live_eps, hub_scores))
    tree_str, repo_lbl, gen_at = render_directory_tree(entries), redact_secrets(portable_root_label(repo))[0], utc_now_iso()
    md_text, ftok, ratio, truncs, omits, manifest, tcounts, tot_lines, raw_toks, langs, red_files, tot_red, warns = render_codemap_bundle(
        repo_lbl, gen_at, mode, max_tok, tree_str, entries, skipped_bin, skipped_sens,
    )
    packed_n = tcounts["skeleton"] + tcounts["symbol_index"] + tcounts["path_index"]
    summary = {
        "total_files": len(entries), "packed_files": packed_n, "truncated_files": len(truncs),
        "omitted_files": len(omits), "tier_counts": tcounts, "skipped_binary": len(skipped_bin),
        "total_lines": tot_lines, "languages": dict(sorted(langs.items())),
    }
    cm_json = {
        "schema_version": SCHEMA_VERSION, "tool": "1gov-explore/codemap-pack", "generated_at_utc": gen_at,
        "repo_name": repo_lbl, "mode": mode, "max_tokens": max_tok, "estimated_tokens": ftok,
        "raw_estimated_tokens": raw_toks, "compression_ratio": ratio, "cache_stats": cache_stats,
        "security": {"secret_scanned": True, "redacted_count": tot_red, "redacted_files": red_files, "skipped_sensitive": skipped_sens},
        "summary": summary, "warnings": warns, "truncated_files": truncs, "omitted_files": omits,
        "skipped_binary_files": skipped_bin, "files": manifest,
    }
    cm_md_p, cm_js_p = out_dir / "codemap.md", out_dir / "codemap.json"
    atomic_write_text(cm_md_p, md_text)
    write_pre_redacted_json(cm_js_p, cm_json)
    bl_p = (out_dir / "baseline.json") if args.snapshot_baseline else None
    if bl_p is not None:
        write_pre_redacted_json(bl_p, build_baseline_snapshot(SCHEMA_VERSION, INDEX_MIN_LINES, entries, langs, tot_lines, gen_at, repo_lbl, max_f, max_fn))
    if use_cache:
        _persist_pack_cache(out_dir, cache_p, bodies_p, new_c, saved_ns, clean_hit, mode, max_tok, len(entries), skipped_sens, bool(args.snapshot_baseline), max_f, max_fn, cm_js_p, cm_md_p, bl_p, ftok, raw_toks, ratio, summary, tot_red, warns)
    return redact_obj({
        "ok": True, "codemap_json": str(cm_js_p), "codemap_md": str(cm_md_p),
        "baseline_json": str(bl_p) if bl_p else None, "mode": mode, "estimated_tokens": ftok,
        "raw_estimated_tokens": raw_toks, "compression_ratio": ratio, "summary": summary, "cache_stats": cache_stats,
        "security": {"secret_scanned": True, "redacted_count": tot_red, "skipped_sensitive_count": len(skipped_sens)}, "warnings": warns,
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="codemap-pack.py", description="1GOV bundled incremental codebase packer.", allow_abbrev=False)
    for fl, kw in (
        ("--repo", {"default": "."}), ("--out", {"required": True}),
        ("--mode", {"choices": ("skeleton", "full"), "default": "skeleton"}),
        ("--max-tokens", {"type": int, "default": 16000}), ("--incremental", {"action": "store_true"}),
        ("--snapshot-baseline", {"action": "store_true"}), ("--max-file-lines", {"type": int, "default": 400}),
        ("--max-func-lines", {"type": int, "default": 80}), ("--json", {"action": "store_true"}),
    ):
        p.add_argument(fl, **kw)
    args = p.parse_args(argv)
    res = run_pack(args)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        s = res["summary"]
        print(f"[codemap-pack] mode={res['mode']} files={s['packed_files']}/{s['total_files']} tokens={res['estimated_tokens']}/{args.max_tokens} redacted={res['security']['redacted_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
