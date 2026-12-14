#!/usr/bin/env python3
"""1GOV Stage 1 SDD Gate V0 Traceability, Policy Rigor & Parallel-Contract Checker.
Distilled from AWS Kiro SDD methodology & github/spec-kit (MIT); see THIRD_PARTY_NOTICES.md.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_SCRIPT_DIR = Path(__file__).resolve().parent
_PS = Path(__file__).resolve().parents
for _p in (
    _SCRIPT_DIR,
    *([_PS[3] / "engine"] if len(_PS) > 3 else []),
    *([_PS[2] / "_shared"] if len(_PS) > 2 else []),
    Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine",
):
    if str(_p) not in sys.path and (_p == _SCRIPT_DIR or (_p / "onegov" / "common.py").is_file()):
        sys.path.insert(0, str(_p))

from onegov.common import norm_rel, paths_overlap, redact_obj
from onegov.spec_audit import run_layer_a_spec_audit
from onegov.yamlish import load_yaml_file
from _sdd_quality import (
    ID_CORE, ID_RE, SDD_PREFIXES, check_single_milestone_bduf,
    check_spec_quality, check_task_fanout_caps, extract_stage_id,
    field_lines, find_ids, fold_text, parse_policy_caps,
)

HEAD_RE = re.compile(rf"^(#{{1,6}})\s+(?:\*\*)?((?:REQ|DES|TASK|ACC)-{ID_CORE})(?:\*\*)?(?:\s*\[P\])?(?=\s|$|[:—\-–\[(\).;,])")
BUL_RE = re.compile(rf"^(\s*)-\s+(?:\[[ xX]\]\s+)?(?:\*\*)?((?:REQ|DES|TASK|ACC)-{ID_CORE})(?:\*\*)?(?:\s*\[P\])?(?=\s*[:—\-–\[.;,]|\s+\S)")
ANY_HEAD_RE = re.compile(r"^(#{1,6})\s+")
TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
PH_RE = re.compile(r"\[NEEDS\s+CLARIFICATION[^\]]*\]|(?<![A-Za-z0-9_-])(?:TBD|TODO)(?![A-Za-z0-9_-])|(?i:(?<![A-Za-z0-9_-])(?:tbd|todo)\s*:)")
VALID_EV = {"screenshot_and_log", "api_trace", "cli_output", "eval_metrics", "infra_plan", "media_clip", "formal_proof_log", "spike_benchmark"}
NON_PATHS = {"", "none", "n/a", "na", "-", "—", "–", "add", "modify", "delete", "rename", "yes", "no", "true", "false", "seq", "sequential", "parallel"}


def strip_non_body(text: str) -> str:
    text = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    out, fence = [], None
    for ln in text.splitlines():
        s = ln.lstrip()
        if fence is None:
            m = re.match(r"^(`{3,}|~{3,})", s)
            fence = (m.group(1)[0], len(m.group(1))) if m else None
            out.append("" if fence else ln)
        else:
            fence = None if re.match(rf"^{re.escape(fence[0])}{{{fence[1]},}}\s*$", s) else fence
            out.append("")
    return "\n".join(out)


def extract_paths(frag: str) -> List[str]:
    clean = re.sub(r"\*?\((?:add|modify|delete|rename|new|update|existing)[^)]*\)\*?", "", frag, flags=re.I)
    bt = re.findall(r"`([^`]+)`", clean)
    cands = [p for it in bt for p in re.split(r"[,;]", it)] if bt else [c.strip().split()[0].rstrip(".,;:") for c in re.split(r"[,;]", clean) if c.strip()]
    out: List[str] = []
    for p in (norm_rel(r) for r in cands):
        if p and p.lower() not in NON_PATHS and " " not in p and not p.startswith(("http://", "https://")) and not re.match(r"^(REQ|DES|TASK|ACC|SC|NG|INV|INT|MS|AD|UNK|STAGE)-", p) and ("/" in p or "*" in p or "?" in p or bool(re.match(r"^[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,10}$", p))) and p not in out:
            out.append(p)
    return out


def parse_blocks(cleaned: str, src: str) -> Tuple[Dict[str, Dict[str, Dict[str, Any]]], List[Dict[str, Any]]]:
    ents: Dict[str, Dict[str, Dict[str, Any]]] = {p: {} for p in SDD_PREFIXES}
    dups, cur, buf = [], None, []

    def flush() -> None:
        nonlocal cur, buf
        if cur and cur[1] in ents[cur[0]]:
            ents[cur[0]][cur[1]]["body"] = "\n".join(buf)
        cur, buf = None, []

    def start(eid: str, ln: int, line: str, metric: int, kind: str) -> None:
        nonlocal cur, buf
        flush()
        cid = eid.rstrip(".,;:")
        pref = cid.split("-", 1)[0]
        if cid in ents[pref]:
            dups.append({"id": cid, "prefix": pref, "first_line": ents[pref][cid]["line"], "dup_line": ln, "file": src})
        else:
            ents[pref][cid] = {"id": cid, "prefix": pref, "line": ln, "file": src, "header": line, "body": ""}
        cur, buf = (pref, cid, metric, kind), [line]

    for ln, line in enumerate(cleaned.splitlines(), 1):
        hm, ah = HEAD_RE.match(line), ANY_HEAD_RE.match(line)
        if hm:
            start(hm.group(2), ln, line, len(hm.group(1)), "h")
        elif ah:
            if cur and (cur[3] == "b" or len(ah.group(1)) <= cur[2]):
                flush()
        elif cur is None or cur[3] == "b":
            bm = BUL_RE.match(line)
            if bm:
                ind = len(bm.group(1))
                buf.append(line) if (cur and cur[3] == "b" and ind > cur[2]) else start(bm.group(2), ln, line, ind, "b")
            elif cur and cur[3] == "b":
                flush() if (not line.strip() or (len(line) - len(line.lstrip(" "))) <= cur[2]) else buf.append(line)
        elif cur:
            buf.append(line)
    flush()
    return ents, dups


def parse_table_meta(cleaned: str, src: str, ents: Dict[str, Dict[str, Dict[str, Any]]], dups: List[Dict[str, Any]]) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    lines, p_rows, manifest, i = cleaned.splitlines(), {}, [], 0
    srow = lambda s: [c.strip() for c in s.strip().strip("|").split("|")]
    col = lambda hdrs, kws: next((idx for idx, h in enumerate(hdrs) if any(k in h for k in kws)), None)
    cell = lambda row, idx: row[idx] if idx is not None and idx < len(row) else ""
    while i < len(lines) - 1:
        if not ("|" in lines[i] and TABLE_SEP_RE.match(lines[i + 1])):
            i += 1
            continue
        nh, rows, j = [fold_text(h).strip() for h in srow(lines[i])], [], i + 2
        while j < len(lines) and "|" in lines[j] and lines[j].strip() and not TABLE_SEP_RE.match(lines[j]):
            rows.append((j + 1, srow(lines[j])))
            j += 1
        i = j
        if not nh:
            continue
        if ("task" in nh[0] or nh[0] == "id" or "tac vu" in nh[0]) and any(any(k in h for k in ("write_scope", "write scope", "parallel", "ownership", "pham vi ghi")) for h in nh[1:]):
            cp, cd = col(nh, ["parallel", "[p]", "song song"]), col(nh, ["depends", "after", "phu thuoc"])
            cs, cdes, creq = col(nh, ["write_scope", "write scope", "ownership", "files", "pham vi ghi"]), col(nh, ["des", "design", "contract", "implements", "thiet ke"]), col(nh, ["req", "covers", "yeu cau"])
            for rln, cells in rows:
                m = ID_RE["TASK"].search(cell(cells, 0))
                if not m:
                    continue
                tid, pv = m.group(1).rstrip(".,;:"), cell(cells, cp).strip("`").lower()
                if tid in p_rows:
                    dups.append({"id": tid, "prefix": "TASK", "first_line": p_rows[tid]["line"], "dup_line": rln, "file": src, "context": "parallel_contracts_table"})
                else:
                    p_rows[tid] = {"line": rln, "file": src, "raw": " | ".join(cells), "is_p": pv in {"[p]", "p", "yes", "true", "parallel"} or "[p]" in pv, "deps": sorted(set(find_ids("TASK", cell(cells, cd)))), "ws": extract_paths(cell(cells, cs)), "des": sorted(set(find_ids("DES", cell(cells, cdes)))), "req": sorted(set(find_ids("REQ", cell(cells, creq))))}
        elif any(k in nh[0] for k in ("path", "file", "module", "tep", "duong dan")) and any(any(k in h for k in ("des", "rigor", "action", "policy")) for h in nh[1:]):
            cr = col(nh, ["rigor", "label", "formal", "nhan"])
            for rln, cells in rows:
                manifest.extend({"path": p, "rigor": cell(cells, cr).strip("`").lower(), "line": rln} for p in extract_paths(cell(cells, 0)))
        elif "trace" not in " ".join(nh) and sum(1 for h in nh if any(k in h for k in ("req", "des", "task", "acc"))) < 3:
            for pref in (p for p in SDD_PREFIXES if not ents[p]):
                for rln, cells in rows:
                    m = ID_RE[pref].search(cell(cells, 0))
                    if m:
                        eid, raw = m.group(1).rstrip(".,;:"), " | ".join(cells)
                        dups.append({"id": eid, "prefix": pref, "first_line": ents[pref][eid]["line"], "dup_line": rln, "file": src}) if eid in ents[pref] else ents[pref].setdefault(eid, {"id": eid, "prefix": pref, "line": rln, "file": src, "header": raw, "body": raw})
    if not ents["TASK"] and p_rows:
        ents["TASK"] = {t: {"id": t, "prefix": "TASK", "line": r["line"], "file": r["file"], "header": r["raw"], "body": r["raw"]} for t, r in p_rows.items()}
    return p_rows, manifest


def parse_policy(policy_path: Path) -> Tuple[List[str], List[str], Optional[str]]:
    if not policy_path.is_file():
        return [], [], f"Policy file not found: {policy_path}"
    try:
        data = load_yaml_file(policy_path)
    except (OSError, ValueError) as exc:
        return [], [], f"Invalid policy YAML ({policy_path}): {exc}"
    rt = (data.get("risk_tiers") if isinstance(data, dict) and isinstance(data.get("risk_tiers"), dict) else {}) or (data if isinstance(data, dict) else {})
    norm_list = lambda key: list(dict.fromkeys(p for it in (rt.get(key) or []) if isinstance(it, str) for p in (norm_rel(it),) if p))
    return norm_list("v3_model_check_paths"), norm_list("v4_formal_proof_paths"), None


def check_design(reqs: Dict[str, Any], dess: Dict[str, Any], manifest: List[Dict[str, Any]], v3_g: List[str], v4_g: List[str], errors: List[str]) -> Dict[str, Any]:
    req_to_des, impacted, v3, v4, upgrades = {r: [] for r in sorted(reqs)}, set(), set(), set(), []
    if not dess:
        errors.append("Phase 'design' requires at least 1 DES-* definition (found 0).")
    for did, d in sorted(dess.items()):
        rl = field_lines(d["body"], ["satisfies", "traces to", "covers", "requirements", "dap ung", "truy vet", "yeu cau"])
        cited = sorted(set(find_ids("REQ", "\n".join(rl) if rl else d["body"])))
        if not cited:
            errors.append(f"Orphan design '{did}' ({d['file']}:{d['line']}): references no REQ-*.")
        for rid in cited:
            req_to_des[rid].append(did) if (rid in reqs and did not in req_to_des[rid]) else (errors.append(f"Ghost REQ reference '{rid}' in '{did}' ({d['file']}:{d['line']}).") if rid not in reqs else None)
        dpaths = [p for ln in field_lines(d["body"], ["impacted paths", "impacted_paths", "files", "paths", "tep anh huong", "duong dan"]) for p in extract_paths(ln)]
        impacted.update(dpaths)
        rb = " ".join(field_lines(d["body"], ["formal rigor label", "rigor label", "rigor", "nhan kiem chung"])).lower()
        if "model_check_required" in rb or re.search(r"\bv3\b", rb):
            v3.update(dpaths)
        if "formal_proof_required" in rb or re.search(r"\bv4\b", rb):
            v4.update(dpaths)
    for mp in manifest:
        impacted.add(mp["path"])
        if "model_check_required" in mp["rigor"] or re.search(r"\bv3\b", mp["rigor"]):
            v3.add(mp["path"])
        if "formal_proof_required" in mp["rigor"] or re.search(r"\bv4\b", mp["rigor"]):
            v4.add(mp["path"])
    errors.extend(f"Uncovered requirement '{r}': not satisfied by any DES-*." for r in sorted(reqs) if not req_to_des[r])
    for p in sorted(impacted):
        for rigor, globs, target in (("V3", v3_g, v3), ("V4", v4_g, v4)):
            for pat in globs:
                if paths_overlap(p, pat, dir_prefix=True):
                    if p not in target:
                        upgrades.append({"path": p, "rigor": rigor, "matched_glob": pat})
                    target.add(p)
    return {"req_to_des": req_to_des, "impacted": impacted, "v3": v3, "v4": v4, "upgrades": upgrades}


def _check_cycles_and_parallel(dep_g: Dict[str, set], scopes: Dict[str, List[str]], p_tasks: List[str], check_p: bool, errors: List[str]) -> List[Dict[str, str]]:
    reach, seen_cyc, conflicts = {}, set(), []
    for node in sorted(dep_g):
        vis, st = set(), list(dep_g[node])
        while st:
            cur = st.pop()
            if cur == node and (node,) not in seen_cyc:
                seen_cyc.add((node,))
                errors.append(f"Task dependency cycle: {node} -> {node}")
            elif cur != node and cur not in vis:
                vis.add(cur)
                for nxt in dep_g.get(cur, set()):
                    if nxt == node and tuple(sorted((node, cur))) not in seen_cyc:
                        seen_cyc.add(tuple(sorted((node, cur))))
                        errors.append(f"Task dependency cycle: {node} -> {cur} -> {node}")
                    elif nxt not in vis:
                        st.append(nxt)
        reach[node] = vis
    if check_p:
        errors.extend(f"Parallel task '{t}' [P] has empty write_scope." for t in p_tasks if not scopes.get(t))
        for i, t1 in enumerate(p_tasks):
            for t2 in p_tasks[i + 1 :]:
                if t2 not in reach.get(t1, set()) and t1 not in reach.get(t2, set()):
                    for p1 in scopes.get(t1, []):
                        for p2 in scopes.get(t2, []):
                            if paths_overlap(p1, p2, dir_prefix=True):
                                conflicts.append({"task_a": t1, "path_a": p1, "task_b": t2, "path_b": p2})
                                errors.append(f"Parallel write_scope collision: '{t1}' ('{p1}') vs '{t2}' ('{p2}').")
    return conflicts


def check_tasks(reqs: Dict[str, Any], dess: Dict[str, Any], tasks: Dict[str, Any], accs: Dict[str, Any], p_rows: Dict[str, Any], des_res: Dict[str, Any], v3_g: List[str], v4_g: List[str], check_p: bool, errors: List[str], warnings: List[str]) -> Dict[str, Any]:
    d2t, r2a, dep_g, scopes, p_tasks = {d: [] for d in sorted(dess)}, {r: [] for r in sorted(reqs)}, {t: set() for t in sorted(tasks)}, {}, []
    if not tasks:
        errors.append("Phase 'tasks' requires at least 1 TASK-* definition (found 0).")
    if not accs:
        errors.append("Phase 'tasks' requires at least 1 ACC-* definition (found 0).")
    errors.extend(f"Parallel Contracts table references undefined task '{t}'." for t in p_rows if t not in tasks)
    for tid, t in sorted(tasks.items()):
        pr = p_rows.get(tid)
        dl = field_lines(t["body"], ["implements", "design", "des", "contract citation", "trien khai", "thiet ke"])
        cdes = set(find_ids("DES", "\n".join(dl) if dl else t["body"])) | set(pr["des"] if pr else []) or set(find_ids("DES", t["body"]))
        if not cdes:
            errors.append(f"Orphan task '{tid}' ({t['file']}:{t['line']}): references no DES-*.")
        for did in sorted(cdes):
            d2t[did].append(tid) if (did in dess and tid not in d2t[did]) else (errors.append(f"Ghost DES reference '{did}' in '{tid}'.") if did not in dess else None)
        errors.extend(f"Ghost REQ reference '{r}' in '{tid}'." for r in sorted(set(find_ids("REQ", "\n".join(field_lines(t["body"], ["covers", "requirements", "req", "traces to", "bao phu", "yeu cau"])))) | set(pr["req"] if pr else [])) if r not in reqs)
        pl = field_lines(t["body"], ["parallel", "song song"])
        if "[p]" in t["header"].lower() or (pl and pl[0].strip().strip("`").lower() in {"yes", "true", "[p]", "p", "parallel"}) or bool(pr and pr["is_p"]):
            p_tasks.append(tid)
        for dep in sorted(set(find_ids("TASK", "\n".join(field_lines(t["body"], ["depends on", "depends_on", "after", "phu thuoc"])))) | set(pr["deps"] if pr else [])):
            dep_g[tid].add(dep) if dep in tasks else errors.append(f"Ghost dependency '{dep}' in '{tid}'.")
        scopes[tid] = list(dict.fromkeys([p for ln in field_lines(t["body"], ["write scope", "write_scope", "pham vi ghi"]) for p in extract_paths(ln)] + (pr["ws"] if pr else [])))
        des_res["v3"].update(p for p in scopes[tid] if any(paths_overlap(p, g, dir_prefix=True) for g in v3_g))
        des_res["v4"].update(p for p in scopes[tid] if any(paths_overlap(p, g, dir_prefix=True) for g in v4_g))
    errors.extend(f"Uncovered design '{d}': not implemented by any TASK-*." for d in sorted(dess) if not d2t[d])
    errors.extend(f"Broken traceability for '{r}': no REQ->DES->TASK path." for r in sorted(reqs) if not {t for d in des_res["req_to_des"].get(r, []) for t in d2t.get(d, [])})
    for aid, a in sorted(accs.items()):
        al = field_lines(a["body"], ["verifies", "covers", "traces to", "requirements", "xac minh", "bao phu"])
        cited = sorted(set(find_ids("REQ", "\n".join(al) if al else a["body"])) or set(find_ids("REQ", a["body"])))
        if not cited:
            errors.append(f"Orphan acceptance scenario '{aid}': references no REQ-*.")
        for rid in cited:
            r2a[rid].append(aid) if (rid in reqs and aid not in r2a[rid]) else (errors.append(f"Ghost REQ reference '{rid}' in '{aid}'.") if rid not in reqs else None)
        if (evk := _ev_kind(a)) and evk not in VALID_EV:
            warnings.append(f"Unrecognized evidence_kind '{evk}' in '{aid}'.")
    errors.extend(f"Uncovered requirement '{r}': not verified by any ACC-*." for r in sorted(reqs) if not r2a[r])
    conflicts = _check_cycles_and_parallel(dep_g, scopes, p_tasks, check_p, errors)
    return {"des_to_task": d2t, "req_to_acc": r2a, "scopes": scopes, "p_tasks": p_tasks, "conflicts": conflicts}


def _ev_kind(acc: Dict[str, Any]) -> str:
    ev = field_lines(acc["body"], ["evidence kind", "evidence_kind", "loai bang chung"])
    return ev[0].strip().strip("`").split()[0].strip("`").lower() if ev and ev[0].strip().strip("`").split() else ""


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="1GOV Gate V0 SDD traceability, policy V3/V4 rigor lock, and parallel contract checker.", allow_abbrev=False)
    ap.add_argument("--phase", required=True, choices=["requirements", "design", "tasks"])
    for fl in ("--spec", "--req", "--des", "--tasks", "--policy", "--repo", "--constitution", "--data-model", "--feature-dir"):
        ap.add_argument(fl)
    ap.add_argument("--check-parallel-contracts", action="store_true")
    ap.add_argument("--strict-quality", action="store_true")
    ap.add_argument("--strict-v24", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    phase, errors, warnings, docs, seen = args.phase, [], [], [], set()
    wanted = [args.req or args.spec] + ([args.des or args.spec] if phase in ("design", "tasks") else []) + ([args.tasks or args.spec] if phase == "tasks" else [])
    for ps in (x for x in wanted if x):
        p = Path(ps)
        if not p.is_file():
            errors.append(f"Input file not found: {p}")
        elif p.resolve() not in seen:
            seen.add(p.resolve())
            docs.append((str(ps), p.read_text(encoding="utf-8")))
    if not docs and not errors:
        errors.append(f"No input markdown file provided for phase '{phase}'.")
    pol_path = Path(args.policy) if args.policy else None
    v3_g, v4_g, perr = parse_policy(pol_path) if pol_path else ([], [], None)
    if perr:
        errors.append(perr)
    caps = parse_policy_caps(pol_path)
    ents, dups, p_rows, manifest, stage_id, cleaned_docs = {k: {} for k in SDD_PREFIXES}, [], {}, [], "", []
    for label, raw in docs:
        cleaned = strip_non_body(raw)
        cleaned_docs.append((label, cleaned))
        if not stage_id and (sid := extract_stage_id(cleaned)):
            stage_id = sid
        errors.extend(f"Unresolved placeholder {m.group(0).strip()} at {label}:{ln}" for ln, line in enumerate(cleaned.splitlines(), 1) for m in PH_RE.finditer(line))
        be, bd = parse_blocks(cleaned, label)
        tpr, tm = parse_table_meta(cleaned, label, be, bd)
        dups.extend(bd)
        manifest.extend(tm)
        for pref in SDD_PREFIXES:
            for eid, info in be[pref].items():
                dups.append({"id": eid, "prefix": pref, "first_line": ents[pref][eid]["line"], "dup_line": info["line"], "file": label}) if eid in ents[pref] else ents[pref].setdefault(eid, info)
        for tid, row in tpr.items():
            dups.append({"id": tid, "prefix": "TASK", "first_line": p_rows[tid]["line"], "dup_line": row["line"], "file": label, "context": "parallel_contracts_table"}) if tid in p_rows else p_rows.setdefault(tid, row)
    active = {"REQ"} | ({"DES"} if phase in ("design", "tasks") else set()) | ({"TASK", "ACC"} if phase == "tasks" else set())
    errors.extend(f"Duplicate {d['prefix']} ID '{d['id']}' at {d['file']}:{d['dup_line']}" for d in dups if d["prefix"] in active)
    if docs and not ents["REQ"]:
        errors.append("Phase 'requirements' requires at least 1 REQ-* definition (found 0).")
    active_ms = check_single_milestone_bduf(cleaned_docs, caps, errors) if docs else []
    des_res = check_design(ents["REQ"], ents["DES"], manifest, v3_g, v4_g, errors) if (phase in ("design", "tasks") and docs) else {"req_to_des": {}, "impacted": set(), "v3": set(), "v4": set(), "upgrades": []}
    tsk_res = check_tasks(ents["REQ"], ents["DES"], ents["TASK"], ents["ACC"], p_rows, des_res, v3_g, v4_g, args.check_parallel_contracts, errors, warnings) if (phase == "tasks" and docs) else {"des_to_task": {}, "req_to_acc": {}, "scopes": {}, "p_tasks": [], "conflicts": []}
    if phase == "tasks" and docs:
        check_task_fanout_caps(ents["TASK"], p_rows, des_res, tsk_res["scopes"], caps, errors)
    if docs:
        check_spec_quality(ents, phase, errors, warnings, strict=args.strict_quality)
    repo_root = Path(args.repo).resolve() if getattr(args, "repo", None) else (Path(docs[0][0]).resolve().parent if docs else Path.cwd())
    pol_data = load_yaml_file(pol_path) if (pol_path and pol_path.is_file()) else {}
    has_v24_markers = any(re.search(r"(?i)(?:preconditions|scenario[\s_]class|primary[\s_]channel)\s*:", str(a.get("body") or "")) for a in ents["ACC"].values())
    eff_v24 = bool(args.strict_v24 or args.constitution or args.data_model or args.feature_dir or (args.strict_quality and has_v24_markers))
    audit_res = run_layer_a_spec_audit(repo_root, docs, ents, policy=(pol_data if isinstance(pol_data, dict) else None), constitution_path=args.constitution, data_model_path=args.data_model, feature_dir=args.feature_dir, strict_v24=eff_v24) if docs else None
    if audit_res:
        errors.extend(e for e in audit_res["errors"] if e not in errors)
        warnings.extend(w for w in audit_res["warnings"] if w not in warnings)
    visual_acc_ids = sorted(aid for aid, a in ents["ACC"].items() if _ev_kind(a) == "screenshot_and_log")
    rep = {"schema_version": "2.4", "phase": phase, "stage_id": stage_id, "active_milestones": active_ms, "size_caps": caps, "has_visual_acc": bool(visual_acc_ids), "visual_acc_ids": visual_acc_ids, "passed": not errors, "counts": {"req": len(ents["REQ"]), "des": len(ents["DES"]), "task": len(ents["TASK"]), "acc": len(ents["ACC"]), "parallel_tasks": len(tsk_res["p_tasks"]), "impacted_paths": len(des_res["impacted"])}, "trace_refs": {f"{k.lower()}_ids": sorted(ents[k]) for k in SDD_PREFIXES}, "mappings": {"req_to_des": des_res["req_to_des"], "des_to_task": tsk_res["des_to_task"], "req_to_acc": tsk_res["req_to_acc"]}, "impacted_paths": sorted(des_res["impacted"]), "v3_modules": sorted(des_res["v3"]), "v4_modules": sorted(des_res["v4"]), "policy_enforced_upgrades": des_res["upgrades"], "task_write_scopes": tsk_res["scopes"], "parallel_tasks": tsk_res["p_tasks"], "parallel_conflicts": tsk_res["conflicts"], **({"spec_audit": audit_res} if audit_res else {}), "errors": errors, "warnings": warnings}
    print(json.dumps(redact_obj(rep), indent=2, ensure_ascii=False) if args.json else f"[1GOV V0 SDD-TRACE] phase={phase} status={'PASS' if rep['passed'] else 'FAIL'}")
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
