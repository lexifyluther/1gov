#!/usr/bin/env python3
"""1GOV Bundled Multi-Language Dependency Graph & Live Entrypoint Analyzer (dep-graph.py).
Distilled from Graphify-Labs/graphify (MIT & Apache-2.0). Zero external dependencies.
"""
from __future__ import annotations

import argparse, hashlib, json, os, posixpath, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_DIR = Path(__file__).resolve().parent
_PS = Path(__file__).resolve().parents
for _p in (_DIR, *([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if str(_p) not in sys.path and (_p == _DIR or (_p / "onegov" / "common.py").is_file()):
        sys.path.insert(0, str(_p))

from onegov.roles_session import is_agent_session
from _explore_io import (
    atomic_write_text, discover_code_files_with_stat, is_stat_cache_hit,
    is_test_path, load_go_module_path, load_json_cache_envelope, load_manifest_entrypoints,
    load_tsconfig_context, portable_root_label, redact_path_fast, save_json_cache, write_pre_redacted_json,
)

SCHEMA_VERSION, CACHE_VERSION = "2.4", 2


def _extract_all(
    code_files: Dict[str, Tuple[Path, str, os.stat_result]], old_cache: Dict[str, Dict[str, Any]],
    saved_at_ns: int, use_cache: bool,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]], int, int, int]:
    facts_map, new_cache, hits, misses, racy_hits = {}, {}, 0, 0, 0
    for rel in sorted(code_files):
        fp, lang, st = code_files[rel]
        cached = old_cache.get(rel) if use_cache else None
        if use_cache and cached and cached.get("language") == lang and is_stat_cache_hit(cached, st, saved_at_ns):
            hits += 1
            new_cache[rel] = facts_map[rel] = cached
            continue
        try:
            raw = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        sha = hashlib.sha256(raw).hexdigest()
        if cached and cached.get("sha256") == sha and cached.get("language") == lang:
            hits += 1
            racy_hits += 1
            facts = {**cached, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "size_bytes": st.st_size}
        else:
            misses += 1
            from _graph_extract import extract_language_facts
            txt = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
            imps, eps, empty_init = extract_language_facts(lang, txt)
            exec_bit = bool((st.st_mode & 0o111) if os.name != "nt" else os.access(str(fp), os.X_OK))
            from onegov.common import redact_obj
            facts = redact_obj({
                "path": rel, "language": lang, "sha256": sha,
                "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "size_bytes": st.st_size,
                "lines": txt.count("\n") + (0 if (not txt or txt.endswith("\n")) else 1),
                "is_test": is_test_path(rel),
                "is_empty_init": bool(empty_init and (rel.endswith("/__init__.py") or rel == "__init__.py")),
                "raw_imports": imps, "ep_signals": eps, "executable": exec_bit,
            })
        new_cache[rel] = facts_map[rel] = facts
    return facts_map, new_cache, hits, misses, racy_hits


def _try_warm_graph(w: Any, dg_js_p: Path, dg_md_p: Path, cstats: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not (isinstance(w, dict) and dg_js_p.is_file() and not dg_js_p.is_symlink() and dg_md_p.is_file() and not dg_md_p.is_symlink()):
        return None
    try:
        jst, mst = dg_js_p.stat(), dg_md_p.stat()
        if jst.st_mtime_ns == w.get("js_ns") and jst.st_size == w.get("js_sz") and mst.st_mtime_ns == w.get("md_ns") and mst.st_size == w.get("md_sz") and w.get("schema_version") == SCHEMA_VERSION:
            return {
                "ok": True, "dep_graph_json": redact_path_fast(str(dg_js_p)), "dep_graph_md": redact_path_fast(str(dg_md_p)),
                "entrypoint_mode": w["mode"], "summary": w["summary"], "cache_stats": cstats,
                "live_entrypoints": w["eps"], "hub_god_nodes": w["hubs5"], "cycles": w["cycles"], "orphan_dead_candidates": w["orphans"],
            }
    except OSError:
        return None
    return None


def run_graph(args: argparse.Namespace) -> Dict[str, Any]:
    repo, out_dir = Path(args.repo).resolve(), Path(args.out).resolve()
    if not repo.is_dir():
        raise SystemExit(redact_path_fast(f"ERROR: --repo directory does not exist: {repo}"))
    if is_agent_session():
        from onegov.common_git import check_agent_out_path, resolve_repo_root
        if oerr := check_agent_out_path(out_dir, resolve_repo_root(str(repo))):
            raise SystemExit(redact_path_fast(f"ERROR: {oerr}"))
    out_dir.mkdir(parents=True, exist_ok=True)
    use_cache, cpath = bool(args.incremental), out_dir / "dep-graph.cache.json"
    old_cache, saved_ns, cmeta = load_json_cache_envelope(cpath, CACHE_VERSION) if use_cache else ({}, 0, {})
    code_files = discover_code_files_with_stat(repo, out_dir)
    known = set(code_files)
    base_url, aliases = load_tsconfig_context(repo)
    go_mod = load_go_module_path(repo)
    if (repo / "package.json").is_file() or (repo / "Cargo.toml").is_file() or (repo / "pyproject.toml").is_file():
        from _graph_extract import resolve_js_candidate
        man_eps = load_manifest_entrypoints(repo, known, resolve_js_candidate)
    else:
        man_eps = {}
    sig = [args.entrypoints, base_url, aliases, go_mod, man_eps]
    facts, new_cache, hits, misses, racy_hits = _extract_all(code_files, old_cache, saved_ns, use_cache)
    pruned = len(set(old_cache) - set(new_cache)) if use_cache else 0
    cstats = {"enabled": use_cache, "hits": hits, "misses": misses, "pruned": pruned, "racy_hits": racy_hits}
    dg_js_p, dg_md_p = out_dir / "dep-graph.json", out_dir / "dep-graph.md"
    clean_hit = misses == 0 and pruned == 0 and racy_hits == 0
    if use_cache and clean_hit and cmeta.get("sig") == sig:
        if warm := _try_warm_graph(cmeta.get("warm"), dg_js_p, dg_md_p, cstats):
            return warm
    from _graph_analyze import build_graph_json, classify_orphans_and_untested, compute_module_communities, compute_nodes_and_hubs, compute_reachability, detect_entrypoints, find_runtime_cycles, render_graph_markdown
    from _graph_extract import build_dependency_edges
    from onegov.common import redact_obj, redact_secrets, utc_now_iso
    go_dirs: Dict[str, List[str]] = {}
    for rel, (_, lang, _) in code_files.items():
        if lang == "go" and not is_test_path(rel):
            go_dirs.setdefault(posixpath.dirname(rel), []).append(rel)
    edges, adj, rev, rt, loc_m, ext_m = build_dependency_edges(facts, known, base_url, aliases, go_mod, go_dirs)
    auto_rs, auto_eps, eps, mode = detect_entrypoints(facts, rev, man_eps, args.entrypoints)
    dist, orig = compute_reachability(eps, adj)
    live = sorted(dist)
    orphans, tests, untested = classify_orphans_and_untested(facts, adj, rev, live)
    nodes, hubs = compute_nodes_and_hubs(facts, adj, rev, loc_m, ext_m, eps, auto_rs, dist, orig)
    cycles, comms = find_runtime_cycles(list(facts), rt), compute_module_communities(list(facts), edges)
    gen, label = utc_now_iso(), redact_secrets(portable_root_label(repo))[0]
    gj = build_graph_json(SCHEMA_VERSION, gen, label, mode, cstats, facts, edges, eps, auto_eps, auto_rs, live, orphans, cycles, tests, untested, comms, hubs, nodes)
    md = render_graph_markdown(label, gen, mode, len(facts), len(tests), len(edges), eps, auto_rs, len(live), hubs, cycles, orphans, untested, comms)
    write_pre_redacted_json(dg_js_p, gj)
    atomic_write_text(dg_md_p, redact_secrets(md)[0])
    if use_cache:
        jst, mst = dg_js_p.stat(), dg_md_p.stat()
        wmeta = {
            "schema_version": SCHEMA_VERSION, "mode": mode, "summary": gj["summary"], "eps": eps, "hubs5": hubs[:5],
            "cycles": cycles, "orphans": [o["path"] for o in orphans],
            "js_ns": jst.st_mtime_ns, "js_sz": jst.st_size, "md_ns": mst.st_mtime_ns, "md_sz": mst.st_size,
        }
        save_json_cache(cpath, new_cache, CACHE_VERSION, saved_at_ns=(saved_ns if (clean_hit and saved_ns > 0) else None), meta={"sig": redact_obj(sig), "warm": redact_obj(wmeta)})
    return redact_obj({
        "ok": True, "dep_graph_json": str(dg_js_p), "dep_graph_md": str(dg_md_p),
        "entrypoint_mode": mode, "summary": gj["summary"], "cache_stats": cstats,
        "live_entrypoints": eps, "hub_god_nodes": hubs[:5], "cycles": cycles, "orphan_dead_candidates": [o["path"] for o in orphans],
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="dep-graph.py", description="1GOV bundled multi-language dependency graph & entrypoint analyzer (0-pip stdlib only).", allow_abbrev=False)
    p.add_argument("--repo", default=".")
    p.add_argument("--out", required=True)
    p.add_argument("--entrypoints", default=None)
    p.add_argument("--incremental", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    res = run_graph(args)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        s, c = res["summary"], res["cache_stats"]
        print(f"[dep-graph] files={s['total_code_files']} edges={s['total_edges']} entrypoints={s['entrypoints_count']} reachable={s['live_reachable_count']} orphans={s['orphan_dead_count']} cycles={s['cycle_count']} cache_hits={c['hits']}/{c['hits'] + c['misses']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
