"""Graph analytics (Tarjan SCC, cycles, blast radius, reachability) for dep-graph (adapted from graphify, MIT — see THIRD_PARTY_NOTICES.md)."""
from __future__ import annotations

import fnmatch
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

MAX_CYCLE_LEN, MAX_CYCLES_REPORTED = 6, 25
EP_STEMS = {"main", "index", "app", "cli", "server", "wsgi", "asgi", "manage", "__main__"}
EP_DIRS = {"bin", "cmd"}


def tarjan_scc(nodes: Sequence[str], adj: Dict[str, Set[str]]) -> List[List[str]]:
    ctr, idx, low, st, on, sccs = 0, {}, {}, [], set(), []
    for root in sorted(nodes):
        if root in idx:
            continue
        cs = [(root, sorted(adj.get(root, set())), 0)]
        idx[root] = low[root] = ctr
        ctr += 1
        st.append(root)
        on.add(root)
        while cs:
            v, nbrs, i = cs[-1]
            if i < len(nbrs):
                cs[-1] = (v, nbrs, i + 1)
                w = nbrs[i]
                if w not in idx:
                    idx[w] = low[w] = ctr
                    ctr += 1
                    st.append(w)
                    on.add(w)
                    cs.append((w, sorted(adj.get(w, set())), 0))
                elif w in on:
                    low[v] = min(low[v], idx[w])
            else:
                cs.pop()
                if cs:
                    low[cs[-1][0]] = min(low[cs[-1][0]], low[v])
                if low[v] == idx[v]:
                    comp = []
                    while True:
                        w = st.pop()
                        on.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(sorted(comp))
    return sccs


def find_runtime_cycles(nodes: Sequence[str], rt_adj: Dict[str, Set[str]], max_len: int = MAX_CYCLE_LEN, top_n: int = MAX_CYCLES_REPORTED) -> List[Dict[str, Any]]:
    seen, raw = set(), []
    def _rec(path: List[str]) -> None:
        t = tuple(path)
        if t not in seen:
            seen.add(t)
            raw.append(path)
    for u in sorted(nodes):
        if u in rt_adj.get(u, set()):
            _rec([u])
        if max_len >= 2:
            for v in sorted(rt_adj.get(u, set())):
                if u < v and u in rt_adj.get(v, set()):
                    _rec([u, v])
    if max_len >= 3:
        for comp in (c for c in tarjan_scc(nodes, rt_adj) if len(c) >= 3):
            cset = set(comp)
            sub = {u: sorted(rt_adj.get(u, set()) & cset) for u in comp}
            for start in comp:
                dfs = [(start, [start])]
                while dfs and len(raw) < top_n * 3:
                    cur, path = dfs.pop()
                    if len(path) >= max_len:
                        if start in sub[cur] and len(path) >= 3:
                            _rec(path)
                        continue
                    for nxt in sub[cur]:
                        if nxt == start and len(path) >= 3:
                            _rec(path)
                        elif nxt > start and nxt not in path:
                            dfs.append((nxt, path + [nxt]))
    raw.sort(key=lambda c: (len(c), c))
    return [{"cycle": c, "length": len(c), "why": "circular runtime dependency"} for c in raw[:top_n]]


def compute_blast_radius(node: str, rev: Dict[str, Set[str]]) -> int:
    vis, q = {node}, deque([node])
    while q:
        for p in rev.get(q.popleft(), set()):
            if p not in vis:
                vis.add(p)
                q.append(p)
    return len(vis) - 1


def compute_reachability(eps: Sequence[str], adj: Dict[str, Set[str]]) -> Tuple[Dict[str, int], Dict[str, str]]:
    dist, orig, q = {}, {}, deque()
    for ep in sorted(eps):
        if ep not in dist:
            dist[ep], orig[ep] = 0, ep
            q.append(ep)
    while q:
        cur = q.popleft()
        for nxt in sorted(adj.get(cur, set())):
            if nxt not in dist:
                dist[nxt], orig[nxt] = dist[cur] + 1, orig[cur]
                q.append(nxt)
    return dist, orig


def compute_module_communities(nodes: Sequence[str], edges: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups, ngrp = {}, {}
    for n in sorted(nodes):
        ps = n.split("/")
        g = "(root)" if len(ps) == 1 else (f"{ps[0]}/{ps[1]}" if ps[0] in ("src", "lib", "packages", "apps", "skills", "services") and len(ps) >= 3 else ps[0])
        groups.setdefault(g, []).append(n)
        ngrp[n] = g
    ic, cc = {g: 0 for g in groups}, {g: 0 for g in groups}
    for e in edges:
        gs, gt = ngrp.get(e["source"]), ngrp.get(e["target"])
        if gs and gt:
            if gs == gt:
                ic[gs] += 1
            else:
                cc[gs] += 1
                cc[gt] += 1
    out = [{"module": g, "file_count": len(groups[g]), "internal_edges": ic[g], "cross_module_edges": cc[g], "cohesion": round(ic[g] / (ic[g] + cc[g]), 3) if (ic[g] + cc[g]) else 1.0, "files": groups[g]} for g in sorted(groups)]
    return sorted(out, key=lambda x: (-x["file_count"], x["module"]))


def classify_orphans_and_untested(facts_map: Dict[str, Dict[str, Any]], adj: Dict[str, Set[str]], rev: Dict[str, Set[str]], live: List[str]) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    lset, orphans, tests = set(live), [], []
    for rel, f in sorted(facts_map.items()):
        if f["is_test"]:
            tests.append(rel)
            continue
        if rel not in lset and not f["is_empty_init"]:
            ind, outd = len(rev[rel]), len(adj[rel])
            orphans.append({"path": rel, "language": f["language"], "lines": f["lines"], "in_degree": ind, "out_degree": outd, "reason": "isolated_zero_edges" if (ind == 0 and outd == 0) else "unreachable_from_entrypoints"})
    t_imps, t_stems = set(), set()
    for tf in tests:
        t_imps.update(adj.get(tf, set()))
        st = Path(tf).stem.lower()
        if st.startswith("test_"):
            t_stems.add(st[5:])
        for suf in ("_test", ".test", ".spec"):
            if st.endswith(suf):
                t_stems.add(st[: -len(suf)])
    untested = [r for r in live if not facts_map[r]["is_test"] and not facts_map[r]["is_empty_init"] and r not in t_imps and Path(r).stem.lower() not in t_stems]
    return orphans, tests, untested


def detect_entrypoints(facts_map: Dict[str, Dict[str, Any]], rev: Dict[str, Set[str]], manifest_eps: Dict[str, List[str]], explicit_arg: Optional[str]) -> Tuple[Dict[str, List[str]], List[str], List[str], str]:
    auto_rs = {p: list(rs) for p, rs in manifest_eps.items() if p in facts_map}
    for rel, f in sorted(facts_map.items()):
        if f["is_test"]:
            continue
        ps, stem, ind, rs = rel.split("/"), Path(rel).stem.lower(), len(rev[rel]), list(f["ep_signals"])
        if any(d in EP_DIRS for d in ps[:-1]):
            rs.append("path:bin_or_cmd")
        elif stem in EP_STEMS:
            pdir = ps[-2].lower() if len(ps) >= 2 else ""
            if (stem == "index" and (len(ps) <= 2 or (pdir in ("src", "app", "pages") and ind == 0))) or (stem != "index" and (len(ps) <= 2 or pdir in ("src", "app", "cli") or ind == 0)):
                rs.append(f"path:{stem}")
        elif "shell:shebang" in rs and ind > 0:
            rs = [r for r in rs if r != "shell:shebang"]
        elif f["executable"] and ind == 0 and ("scripts" in ps[:-1] or len(ps) == 1):
            rs.append("executable_script")
        if rs:
            auto_rs.setdefault(rel, []).extend(rs)
    auto_eps = sorted(auto_rs)
    if not explicit_arg:
        return auto_rs, auto_eps, auto_eps, "auto"
    exp = []
    for tok in (t.strip().lstrip("./") for t in explicit_arg.split(",") if t.strip()):
        exp.extend([tok] if tok in facts_map else [p for p in sorted(facts_map) if fnmatch.fnmatchcase(p, tok)])
    return auto_rs, auto_eps, sorted(set(exp)), "explicit"


def compute_nodes_and_hubs(facts_map: Dict[str, Dict[str, Any]], adj: Dict[str, Set[str]], rev: Dict[str, Set[str]], loc_m: Dict[str, List[str]], ext_m: Dict[str, List[str]], eps: List[str], auto_rs: Dict[str, List[str]], dist: Dict[str, int], orig: Dict[str, str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    nodes, hubs, eset, lset = [], [], set(eps), set(dist)
    for rel, f in sorted(facts_map.items()):
        ind, outd, bl = len(rev[rel]), len(adj[rel]), compute_blast_radius(rel, rev)
        tot = ind + outd
        role = "test" if f["is_test"] else ("entrypoint" if rel in eset else ("live_module" if rel in lset else ("package_marker" if f["is_empty_init"] else "orphan_candidate")))
        nodes.append({"path": rel, "language": f["language"], "lines": f["lines"], "role": role, "in_degree": ind, "out_degree": outd, "total_degree": tot, "blast_radius": bl, "reachable": rel in lset, "entrypoint_distance": dist.get(rel), "reached_from": orig.get(rel), "entrypoint_reasons": sorted(set(auto_rs.get(rel, []))), "imports_local": sorted(loc_m[rel]), "imports_external": sorted(ext_m[rel])})
        if not f["is_test"] and tot >= 1:
            why = "central_bridge (high fan-in & fan-out domino risk)" if (ind >= 2 and outd >= 2) else ("domino_hub (high fan-in; changes cascade to dependents)" if (ind >= 2 or bl >= 2) else "orchestrator_hub (high fan-out coordinator)")
            hubs.append({"path": rel, "language": f["language"], "in_degree": ind, "out_degree": outd, "total_degree": tot, "blast_radius": bl, "hub_score": ind * 2 + bl + outd, "why": why})
    hubs.sort(key=lambda h: (-h["hub_score"], -h["in_degree"], -h["out_degree"], h["path"]))
    return nodes, hubs[:10]


def build_graph_json(ver: str, gen: str, label: str, mode: str, cstats: Dict[str, Any], facts: Dict[str, Any], edges: List[Dict[str, Any]], eps: List[str], auto_eps: List[str], auto_rs: Dict[str, List[str]], live: List[str], orphans: List[Dict[str, Any]], cycles: List[Dict[str, Any]], tests: List[str], untested: List[str], comms: List[Dict[str, Any]], hubs: List[Dict[str, Any]], nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "schema_version": ver, "tool": "1gov-explore/dep-graph", "generated_at_utc": gen, "repo_name": label,
        "entrypoint_mode": mode, "cache_stats": cstats,
        "summary": {"total_code_files": len(facts), "total_edges": len(edges), "entrypoints_count": len(eps), "live_reachable_count": len(live), "orphan_dead_count": len(orphans), "cycle_count": len(cycles), "test_files_count": len(tests), "untested_live_count": len(untested), "communities_count": len(comms)},
        "live_entrypoints": eps, "auto_detected_entrypoints": [{"path": p, "reasons": sorted(set(auto_rs[p]))} for p in auto_eps],
        "hub_god_nodes": hubs, "cycles": cycles, "live_reachable_files": live, "orphan_dead_candidates": orphans,
        "untested_live_files": untested, "communities": comms, "nodes": nodes, "edges": edges,
    }


def render_graph_markdown(label: str, gen: str, mode: str, total: int, tcnt: int, ecnt: int, eps: List[str], auto_rs: Dict[str, List[str]], lcnt: int, hubs: List[Dict[str, Any]], cycles: List[Dict[str, Any]], orphans: List[Dict[str, Any]], untested: List[str], comms: List[Dict[str, Any]]) -> str:
    md = [
        f"# 1GOV Dependency Graph Report — {label}", "",
        f"- **Generated (UTC):** `{gen}` | **Entrypoint Mode:** `{mode}`",
        f"- **Nodes:** `{total}` code files (`{tcnt}` tests) | **Local Edges:** `{ecnt}`",
        f"- **Live Entrypoints:** `{len(eps)}` | **Live Reachable:** `{lcnt}` | **Orphan / Dead Candidates (`LAW-11.1`):** `{len(orphans)}`",
        f"- **Runtime Cycles:** `{len(cycles)}` | **Untested Live Candidates (`LAW-11.3`):** `{len(untested)}`", "", "## Live Entrypoints",
    ]
    md += [f"- `{ep}` ({', '.join(sorted(set(auto_rs.get(ep, []))))})" if auto_rs.get(ep) else f"- `{ep}` (explicit)" for ep in eps] or ["- *(none detected — pass `--entrypoints <comma-list>` for libraries or custom runtimes)*"]
    md += ["", "## Top Hub / God-Nodes (Domino Blast Radius)"]
    md += (["| File | In | Out | Blast Radius | Role |", "|---|---:|---:|---:|---|"] + [f"| `{h['path']}` | {h['in_degree']} | {h['out_degree']} | {h['blast_radius']} | {h['why']} |" for h in hubs]) if hubs else ["- *(no connected hub nodes detected)*"]
    md += ["", "## Circular Dependencies (Runtime)"] + ([f"{i}. {' -> '.join(f'`{p}`' for p in c['cycle'] + [c['cycle'][0]])} (length {c['length']})" for i, c in enumerate(cycles, 1)] or ["- None detected."])
    md += ["", "## Orphan / Dead-Code Candidates (`LAW-11.1`)"] + ([f"- `{o['path']}` ({o['lines']}L, in={o['in_degree']}, out={o['out_degree']}, `{o['reason']}`)" for o in orphans] or ["- None — all non-test source files are reachable from live entrypoints."])
    md += ["", "## Untested Live Candidates (`LAW-11.3`)"] + ([f"- `{u}`" for u in untested[:30]] + ([f"- *... and {len(untested) - 30} more (see `dep-graph.json`)*"] if len(untested) > 30 else []) if untested else ["- None detected."])
    md += ["", "## Module Clusters"] + (["| Module | Files | Internal Edges | Cross Edges | Cohesion |", "|---|---:|---:|---:|---:|"] + [f"| `{c['module']}` | {c['file_count']} | {c['internal_edges']} | {c['cross_module_edges']} | {c['cohesion']:.2f} |" for c in comms[:15]] if comms else [])
    return "\n".join(md).rstrip() + "\n"
