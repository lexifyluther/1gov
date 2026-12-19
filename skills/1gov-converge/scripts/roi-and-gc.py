#!/usr/bin/env python3
from __future__ import annotations

import argparse, contextlib, json, os, shutil, sys
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

_PS = Path(__file__).resolve().parents
for _p in ((*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine")):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break

from onegov.common import (
    atomic_write_text, check_agent_out_path, collect_state_holds, is_inside_any_git_repo, parse_utc, read_json,
    redact_obj, redact_secrets, resolve_repo_root, utc_now, utc_now_iso, worktree_is_held,
)

PROGRESS_START, PROGRESS_END = "<!-- 1GOV:PROGRESS:START -->", "<!-- 1GOV:PROGRESS:END -->"
PROTECTED_TOP_DIRS = {"inbox", "quarantine", "evidence", "waivers", "breakers"}
TEMP_CONTAINERS = {"worktrees", "tmp", "temp", "cache", "scratch", "runs"}
SEAL_MARKERS = {"phase1-seal.json", ".sealed"}


def cmd_sync_progress(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    doc_p, st_p = Path(args.doc).resolve(), Path(args.status_json).resolve()
    if oerr := check_agent_out_path(doc_p, resolve_repo_root(str(doc_p.parent))):
        return 1, {"error": oerr}
    if not doc_p.exists() or not st_p.exists():
        return 1, {"error": f"MISSING_INPUT: doc={doc_p.exists()} status={st_p.exists()}"}
    doc_txt = doc_p.read_text(encoding="utf-8")
    si, ei = doc_txt.find(PROGRESS_START), doc_txt.find(PROGRESS_END)
    if si == -1 or ei == -1 or ei <= si or doc_txt.count(PROGRESS_START) != 1 or doc_txt.count(PROGRESS_END) != 1:
        return 1, {"error": "PROGRESS_MARKERS_INVALID_OR_DUPLICATED"}
    sdata = json.loads(st_p.read_text(encoding="utf-8"))
    if isinstance(sdata, list):
        rows, upd = sdata, utc_now_iso()
    elif isinstance(sdata, dict):
        rows, upd = (sdata.get("stages") or sdata.get("items") or sdata.get("tasks") or []), str(sdata.get("updated_at_utc") or utc_now_iso())
    else:
        raise ValueError("INVALID_STATUS_JSON: expected object or list")
    done = sum(1 for r in rows if str(r.get("status", "")).lower() in {"done", "pass", "completed", "merged"})
    clean = lambda v, d="-": str(v or d).replace("|", "/")
    tbl = "\n".join([
        f"_Synced (UTC): `{upd}` · Completed: `{done}/{len(rows)}`_", "",
        "| ID | Stage / Task | Tier | Status | Note / Ref |", "| --- | --- | :---: | :---: | --- |",
        *[f"| `{clean(r.get('id') or r.get('stage_id') or r.get('task_id'))}` | {clean(r.get('name') or r.get('title'))} | `{clean(r.get('tier') or r.get('risk_tier'))}` | `{clean(r.get('status'), 'pending')}` | {clean(r.get('note') or r.get('ref') or r.get('owner_gate'))} |" for r in rows],
    ])
    new_txt = doc_txt[: si + len(PROGRESS_START)] + "\n" + redact_secrets(tbl)[0] + "\n" + doc_txt[ei:]
    if new_txt != doc_txt:
        atomic_write_text(doc_p, new_txt, secret_policy="redact")
    return 0, {"doc": str(doc_p), "updated": new_txt != doc_txt, "completed": done, "total": len(rows)}


def _classify_roi(reg_path: Path, tel_path: Path, win_n: int, max_oh: float) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    clauses, det_cl, det_gt, g2c = {}, set(), set(), {}
    for law in reg.get("laws", []):
        for cl in law.get("clauses", []):
            cid, is_det = cl["clause_id"], bool(cl.get("deterrence_class", False))
            gids = [g["gate_id"] for g in cl.get("gates", []) if isinstance(g, dict) and g.get("gate_id")]
            clauses[cid] = {"safety_class": cl.get("safety_class", "unknown"), "deterrence_class": is_det}
            if is_det:
                det_cl.add(cid)
            for gid in gids:
                g2c.setdefault(gid, set()).add(cid)
                if is_det:
                    det_gt.add(gid)
    tdata = json.loads(tel_path.read_text(encoding="utf-8"))
    flds = ("total_tasks", "rework_cycles", "escaped_defects", "total_defects", "product_tokens", "governance_tokens")
    if isinstance(tdata, dict) and isinstance(tdata.get("milestones"), list):
        milestones = tdata["milestones"]
    elif isinstance(tdata, dict) and isinstance(tdata.get("events"), list):
        grp: Dict[str, Dict[str, Any]] = {}
        for ev in tdata["events"]:
            mid = str(ev.get("milestone_id") or "M-default")
            b = grp.setdefault(mid, {"milestone_id": mid, "controls": [], **{k: 0 for k in flds}})
            for k in flds:
                b[k] += int(ev.get(k, 0) or 0)
            if ev.get("clause_id") or ev.get("gate_id"):
                b["controls"].append(ev)
        milestones = list(grp.values())
    else:
        raise ValueError("INVALID_TELEMETRY_JSON: expected 'milestones' or 'events'")
    win = milestones[-max(1, win_n) :]
    tot = {k: sum(int(m.get(k, 0) or 0) for m in win) for k in flds}
    oh = tot["governance_tokens"] / max(1, tot["product_tokens"] + tot["governance_tokens"])
    metrics = {"window_milestones_evaluated": len(win), "milestone_ids": [str(m.get("milestone_id") or "unknown") for m in win], **tot, "rework_rate": round(tot["rework_cycles"] / max(1, tot["total_tasks"]), 4), "escaped_defect_rate": round(tot["escaped_defects"] / max(1, tot["total_defects"]), 4), "governance_overhead_ratio": round(oh, 4), "max_overhead": max_oh, "overhead_exceeds_cap": oh > max_oh, "deterrence_clauses_total": len(det_cl)}
    stats: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for ms in win:
        mid = str(ms.get("milestone_id") or "unknown")
        for c in ms.get("controls", []):
            k = (str(c.get("clause_id") or "").strip(), str(c.get("gate_id") or "").strip())
            r = stats.setdefault(k, {"clause_id": k[0], "gate_id": k[1], "kind": str(c.get("kind") or "cognitive"), "runs": 0, "catches": 0, "overhead_tokens": 0, "milestones": set()})
            r["runs"] += int(c.get("runs", 1) or 0)
            r["catches"] += int(c.get("catches", 0) or 0)
            r["overhead_tokens"] += int(c.get("overhead_tokens", 0) or 0)
            r["milestones"].add(mid)
    cands, locked = [], []
    for (_, _), rec in sorted(stats.items()):
        cid, gid = rec["clause_id"], rec["gate_id"]
        linked = ({cid} if cid else set()) | g2c.get(gid, set())
        is_det = cid in det_cl or gid in det_gt or any(c in det_cl for c in linked)
        entry = {"clause_id": cid or (sorted(linked)[0] if linked else "UNMAPPED"), "gate_id": gid or "-", "kind": rec["kind"], "runs": rec["runs"], "catches": rec["catches"], "overhead_tokens": rec["overhead_tokens"], "milestones_observed": len(rec["milestones"])}
        if is_det:
            entry["lock_reason"] = "LOCKED_BY_LAW_18_DETERRENCE_CLASS"
            locked.append(entry)
        elif clauses.get(cid, {}).get("safety_class") != "safety_critical" and rec["catches"] == 0 and (rec["kind"] == "cognitive" or rec["overhead_tokens"] > 0) and (entry["milestones_observed"] >= max(1, win_n) or rec["runs"] >= 2):
            entry["proposal"] = "simplify_or_defer_cognitive_step"
            cands.append(entry)
    if any(c["clause_id"] in det_cl or c["gate_id"] in det_gt for c in cands):
        raise RuntimeError("LAW-18 VIOLATION: deterrence_class control leaked into pruning_candidates")
    return metrics, cands, locked


def cmd_emit_roi(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    rp, tp, op = Path(args.registry).resolve(), Path(args.telemetry).resolve(), Path(args.out).resolve()
    if oerr := check_agent_out_path(op, resolve_repo_root(str(op.parent))):
        return 1, {"error": oerr}
    if not rp.exists() or not tp.exists():
        return 1, {"error": f"MISSING_ROI_INPUT: registry={rp.exists()} telemetry={tp.exists()}"}
    m, cands, locked = _classify_roi(rp, tp, args.window_milestones, args.max_overhead)
    lines = [
        "# 1GOV Zero-Tax Governance ROI Report (`LAW-18`)", "", f"- **Generated (UTC):** `{utc_now_iso()}`",
        f"- **Window:** `{m['window_milestones_evaluated']}` milestone(s) | **Overhead:** `{m['governance_overhead_ratio']:.2%}` (cap `{m['max_overhead']:.2%}`)",
        f"- **Escaped Defect Rate:** `{m['escaped_defect_rate']:.2%}` | **Rework Rate:** `{m['rework_rate']:.2%}` | **Deterrence Lock:** `{m['deterrence_clauses_total']}` clauses",
        "", "## Cognitive Pruning Candidates (Non-Deterrence Only)",
        *(["| Clause | Gate | Runs | Catches | Overhead | Proposal |", "| --- | --- | ---: | ---: | ---: | --- |", *[f"| `{c['clause_id']}` | `{c['gate_id']}` | {c['runs']} | {c['catches']} | {c['overhead_tokens']} | `{c['proposal']}` |" for c in cands]] if cands else ["- None."]),
        "", "## Protected Deterrence Controls Observed (Never Pruned)",
        *([f"- `{i['clause_id']}` (`{i['gate_id']}`): `catches={i['catches']}` — `{i['lock_reason']}`" for i in locked] if locked else ["- None recorded in window."]),
    ]
    atomic_write_text(op, "\n".join(lines) + "\n", secret_policy="redact")
    return 0, redact_obj({"roi_report": str(op), "metrics": m, "pruning_candidates": cands, "deterrence_locked_controls": locked})


def _dir_size(path: Path) -> int:
    if path.is_symlink():
        return 0
    if path.is_file():
        return path.stat().st_size
    tot = 0
    for root, _, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = Path(root) / fn
            if not fp.is_symlink():
                with contextlib.suppress(OSError):
                    tot += fp.stat().st_size
    return tot


def _protected_reason(entry: Path, sd: Path, active_ids: Set[str], holds: Dict[str, Any]) -> str:
    rp = entry.relative_to(sd).parts
    if not rp or rp[0] not in TEMP_CONTAINERS:
        z = rp[0] if rp else "root"
        return f"protected_zone:{z}" if z in PROTECTED_TOP_DIRS else f"protected_non_temp:{z}"
    if len(rp) < 2:
        return f"temp_container_root:{rp[0]}"
    if entry.is_symlink():
        return "symlink"
    if any(p in active_ids for p in rp):
        return "active_id"
    if (entry.name.lower() in SEAL_MARKERS) if entry.is_file() else any(any(f.lower() in SEAL_MARKERS for f in fs) for _, _, fs in os.walk(entry, followlinks=False)):
        return "sealed_evidence"
    if rp[0] == "worktrees" and worktree_is_held(holds, str(entry)):
        return "protected_corrupt_inbox_or_quarantine" if holds["corrupt"] else "protected_inbox_or_quarantine"
    return ""


def _discover_active_ids(sd: Path) -> Set[str]:
    out: Set[str] = set()
    mc_p = sd / "telemetry" / "merge_clearances.json"
    mc = read_json(mc_p, default=None) if (mc_p.is_file() and not mc_p.is_symlink()) else None
    cleared = {str(c.get("task_id") or "").strip() for c in (mc.get("clearances") or ()) if isinstance(c, dict) and str(c.get("task_id") or "").strip()} if isinstance(mc, dict) else set()
    tdir = sd / "tasks"
    if tdir.is_dir() and not tdir.is_symlink():
        for fp in sorted(tdir.glob("*.json")):
            if fp.is_symlink():
                continue
            doc = read_json(fp, default=None)
            if not isinstance(doc, dict):
                out.add(fp.stem)
                continue
            tid = str(doc.get("task_id") or fp.stem).strip()
            if str(doc.get("status") or "").strip().lower() != "archived" and tid not in cleared:
                out.update(x for x in (tid, fp.stem) if x)
    sdir, now = sd / "scratch", utc_now()
    if sdir.is_dir() and not sdir.is_symlink():
        for sub in sorted(sdir.iterdir()):
            if not sub.is_dir() or sub.is_symlink():
                continue
            mp = sub / "spike-meta.json"
            if not mp.exists() or mp.is_symlink():
                continue
            doc = read_json(mp, default=None)
            if not isinstance(doc, dict):
                out.add(sub.name)
                continue
            try:
                exp = parse_utc(doc.get("expires_at_utc"))
            except ValueError:
                out.add(sub.name)
                continue
            if exp > now:
                out.update(x for x in (sub.name, str(doc.get("task_id") or "").strip()) if x)
    return out


def cmd_safe_gc(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    sd = Path(args.state_dir).resolve()
    if not sd.is_dir() or args.max_mb < 0:
        return 1, {"error": f"INVALID_GC_INPUT: state_dir={sd} max_mb={args.max_mb}"}
    if is_inside_any_git_repo(sd):
        return 1, {"error": f"STATE_DIR_INSIDE_REPO_FORBIDDEN: refusing safe-gc inside git repository {sd} (LAW-13.2)"}
    active_ids = {s.strip() for s in (args.active_ids or "").split(",") if s.strip()} | _discover_active_ids(sd)
    max_b, tot_before = int(args.max_mb * 1024 * 1024), _dir_size(sd)
    holds, cands, skipped = collect_state_holds(sd), [], []
    for ch in sorted(sd.iterdir()):
        rel = ch.relative_to(sd).as_posix()
        if ch.is_symlink() or not ch.is_dir() or ch.name not in TEMP_CONTAINERS:
            skipped.append({"path": rel, "reason": "symlink" if ch.is_symlink() else (f"protected_zone:{ch.name}" if ch.name in PROTECTED_TOP_DIRS else f"protected_non_temp:{ch.name}")})
            continue
        for sub in sorted(ch.iterdir()):
            srel, rsn = sub.relative_to(sd).as_posix(), _protected_reason(sub, sd, active_ids, holds)
            skipped.append({"path": srel, "reason": rsn}) if rsn else cands.append({"path": sub, "rel": srel, "size": _dir_size(sub), "mtime": sub.stat().st_mtime})
    cands.sort(key=lambda x: (x["mtime"], x["rel"]))
    proj, selected = tot_before, []
    for c in cands:
        if proj <= max_b:
            break
        t: Path = c["path"]
        rp = t.relative_to(sd).parts
        if t.is_symlink() or sd not in t.resolve().parents or len(rp) < 2 or rp[0] not in TEMP_CONTAINERS or _protected_reason(t, sd, active_ids, holds):
            skipped.append({"path": c["rel"], "reason": "protected_recheck"})
            continue
        if not args.dry_run:
            shutil.rmtree(t) if t.is_dir() else t.unlink()
        proj = max(0, proj - c["size"])
        selected.append({"path": c["rel"], "size_bytes": c["size"]})
    tot_after = proj if args.dry_run else _dir_size(sd)
    return 0, {"state_dir": str(sd), "dry_run": args.dry_run, "max_bytes": max_b, "total_before_bytes": tot_before, "total_after_bytes": tot_after, "reclaimed_bytes": sum(x["size_bytes"] for x in selected), "would_delete" if args.dry_run else "deleted": selected, "protected_skipped": skipped, "ceiling_exceeded_by_protected": tot_after > max_b}


def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV Convergence: Progress Sync, Zero-Tax ROI & Safe GC", allow_abbrev=False)
    sub, jf = ap.add_subparsers(dest="command", required=True), ("--json", {"action": "store_true", "dest": "as_json"})
    specs = {
        "sync-progress": (("--doc", {"required": True}), ("--status-json", {"required": True}), jf),
        "emit-roi": (("--registry", {"required": True}), ("--telemetry", {"required": True}), ("--out", {"required": True}), ("--window-milestones", {"type": int, "default": 2}), ("--max-overhead", {"type": float, "default": 0.20}), jf),
        "safe-gc": (("--state-dir", {"required": True}), ("--max-mb", {"type": float, "required": True}), ("--active-ids", {"default": ""}), ("--dry-run", {"action": "store_true"}), jf),
    }
    for name, fls in specs.items():
        sp = sub.add_parser(name, allow_abbrev=False)
        for fl, kw in fls:
            sp.add_argument(fl, **kw)
    args = ap.parse_args()
    try:
        code, payload = {"sync-progress": cmd_sync_progress, "emit-roi": cmd_emit_roi, "safe-gc": cmd_safe_gc}[args.command](args)
    except (ValueError, json.JSONDecodeError) as exc:
        code, payload = 1, {"error": str(exc)}
    payload = redact_obj(payload)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"[1gov-converge:{args.command}] {'PASS' if code == 0 else 'FAIL: ' + str(payload.get('error'))}")
    return code


if __name__ == "__main__":
    sys.exit(main())
