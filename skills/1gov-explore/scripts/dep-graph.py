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

from onegov.common import check_agent_out_path, redact_obj, redact_secrets, resolve_repo_root, utc_now_iso
from _explore_io import (
    atomic_write_json, atomic_write_text, discover_code_files, is_test_path,
    load_go_module_path, load_json_cache, load_manifest_entrypoints,
    load_tsconfig_context, portable_root_label, save_json_cache,
)
from _graph_extract import build_dependency_edges, extract_language_facts, resolve_js_candidate
from _graph_analyze import (
    build_graph_json, classify_orphans_and_untested, compute_module_communities,
    compute_nodes_and_hubs, compute_reachability, detect_entrypoints,
    find_runtime_cycles, render_graph_markdown,
)

SCHEMA_VERSION, CACHE_VERSION = "2.3", 1


def _extract_all(code_files: Dict[str, Tuple[Path, str]], old_cache: Dict[str, Dict[str, Any]], use_cache: bool) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]], int, int]:
    facts_map, new_cache, hits, misses = {}, {}, 0, 0
    for rel in sorted(code_files):
        fp, lang = code_files[rel]
        try:
            raw = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        sha = hashlib.sha256(raw).hexdigest()
        cached = old_cache.get(rel) if use_cache else None
        if cached and cached.get("sha256") == sha and cached.get("language") == lang:
            hits += 1
            facts = dict(cached)
        else:
            misses += 1
            txt = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
            imps, eps, empty_init = extract_language_facts(lang, txt)
            facts = {
                "path": rel, "language": lang, "sha256": sha,
                "lines": txt.count("\n") + (0 if (not txt or txt.endswith("\n")) else 1),
                "is_test": is_test_path(rel),
                "is_empty_init": bool(empty_init and (rel.endswith("/__init__.py") or rel == "__init__.py")),
                "raw_imports": imps, "ep_signals": eps, "executable": bool(os.access(str(fp), os.X_OK)),
            }
        new_cache[rel] = facts_map[rel] = facts
    return facts_map, new_cache, hits, misses


def run_graph(args: argparse.Namespace) -> Dict[str, Any]:
    repo, out_dir = Path(args.repo).resolve(), Path(args.out).resolve()
    if not repo.is_dir():
        raise SystemExit(redact_secrets(f"ERROR: --repo directory does not exist: {repo}")[0])
    if oerr := check_agent_out_path(out_dir, resolve_repo_root(str(repo))):
        raise SystemExit(redact_secrets(f"ERROR: {oerr}")[0])
    out_dir.mkdir(parents=True, exist_ok=True)
    use_cache, cpath = bool(args.incremental), out_dir / "dep-graph.cache.json"
    old_cache = load_json_cache(cpath, CACHE_VERSION) if use_cache else {}

    code_files = discover_code_files(repo, out_dir)
    known = set(code_files)
    base_url, aliases = load_tsconfig_context(repo)
    go_mod, man_eps = load_go_module_path(repo), load_manifest_entrypoints(repo, known, resolve_js_candidate)
    go_dirs: Dict[str, List[str]] = {}
    for rel, (_, lang) in code_files.items():
        if lang == "go" and not is_test_path(rel):
            go_dirs.setdefault(posixpath.dirname(rel), []).append(rel)

    facts, new_cache, hits, misses = _extract_all(code_files, old_cache, use_cache)
    pruned = len(set(old_cache) - set(new_cache)) if use_cache else 0
    if use_cache:
        save_json_cache(cpath, redact_obj(new_cache), CACHE_VERSION)

    edges, adj, rev, rt, loc_m, ext_m = build_dependency_edges(facts, known, base_url, aliases, go_mod, go_dirs)
    auto_rs, auto_eps, eps, mode = detect_entrypoints(facts, rev, man_eps, args.entrypoints)
    dist, orig = compute_reachability(eps, adj)
    live = sorted(dist)
    orphans, tests, untested = classify_orphans_and_untested(facts, adj, rev, live)
    nodes, hubs = compute_nodes_and_hubs(facts, adj, rev, loc_m, ext_m, eps, auto_rs, dist, orig)
    cycles, comms = find_runtime_cycles(list(facts), rt), compute_module_communities(list(facts), edges)
    gen, label = utc_now_iso(), portable_root_label(repo)
    cstats = {"enabled": use_cache, "hits": hits, "misses": misses, "pruned": pruned}

    gj = build_graph_json(SCHEMA_VERSION, gen, label, mode, cstats, facts, edges, eps, auto_eps, auto_rs, live, orphans, cycles, tests, untested, comms, hubs, nodes)
    md = render_graph_markdown(label, gen, mode, len(facts), len(tests), len(edges), eps, auto_rs, len(live), hubs, cycles, orphans, untested, comms)
    atomic_write_json(out_dir / "dep-graph.json", redact_obj(gj))
    atomic_write_text(out_dir / "dep-graph.md", redact_secrets(md)[0])
    return redact_obj({
        "ok": True, "dep_graph_json": str(out_dir / "dep-graph.json"), "dep_graph_md": str(out_dir / "dep-graph.md"),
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
