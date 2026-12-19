from __future__ import annotations

import json, os, plistlib, shutil, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from onegov.budget import release_task_budget
from onegov.common import atomic_write_json, collect_state_holds, is_agent_session, normalize_spec_key, read_json, redact_secrets, run_git, state_lock, utc_now, utc_now_iso, validate_safe_id, validate_state_dir, worktree_is_held
from onegov.platform_compat import is_path_within_case_aware, safe_home_dir
from onegov.roles_data import load_policy_docs_safe
from onegov.roles_flow import load_stage1_spec_approval
from onegov.router import load_workflow_state
from onegov.state import has_active_fraud_locks, list_inbox, load_gate_receipts

VALID_PERSONAS, VALID_LANGUAGES = ("dev", "pm_po", "vibecoder"), ("en", "vi", "auto")
VALID_SCOPES, RIGOR_ORDER = ("global", "repo"), ("V0", "V1", "V2", "V3", "V4")
STAGES: Tuple[Tuple[str, str, str, str], ...] = (
    ("discover", "1.1", "1.1 Discover", "stage1/discover"), ("explore", "1.2", "1.2 Explore", "stage1/explore"),
    ("plan", "1.3", "1.3 Plan", "stage1/plan"), ("build", "2.1", "2.1 Build", "stage2/build"),
    ("review", "2.3", "2.3 Review", "stage2/review"), ("verify", "2.4", "2.4 Verify", "stage2/verify"),
    ("converge", "2.5", "2.5 Converge", "stage2/converge"),
)
_STAGE_IDX = {sid: idx for idx, (sid, _, _, _) in enumerate(STAGES)}
_WF_TO_STAGE = {wf: sid for sid, _, _, wf in STAGES}
_PERSONA_IDX = {p: i for i, p in enumerate(VALID_PERSONAS)}
_TIER_S_SKIPPED = frozenset({"discover", "explore", "plan", "review", "verify"})
_POSIX_GENERIC_LOCALES = frozenset({"", "c", "c.utf-8", "c.utf8", "posix"})

_STAGE_TEXT: Dict[str, Dict[str, Tuple[str, str, str, str]]] = {
    "en": {
        "discover": ("Shaping Vision, measurable SC-*/INV-*/NG-*/INT-* contracts, and milestone roadmap.", "Aligning business goals, measurable success criteria, non-goals, and must-have scope.", "Clarifying your idea, what must be built, and what to leave out before coding.", "Term note: Success criteria (SC) define measurable goals; Non-Goals (NG) lock what stays out of scope."),
        "explore": ("Packing incremental codemap/dep-graph, Brownfield baseline, and optional isolated Spike.", "Mapping impacted product areas, legacy risk, and resolving unknowns early.", "Scanning existing project files safely so nothing important gets broken.", "Term note: A codemap summarizes key files; a Spike is a throwaway experiment to test an unknown."),
        "plan": ("Locking V0-gated REQ/DES/TASK/ACC specs, SSOT/UI wireframe, and independent spec review.", "Finalizing requirements, UI flow wireframes, acceptance checks, and Owner approval.", "Writing a step-by-step blueprint and checking it carefully before building.", "Term note: V0 checks that requirements, design, tasks, and acceptance tests stay linked before coding."),
        "build": ("Implementing scoped vertical slice in isolated worktree against V1-V4 gates.", "Building planned tasks in a safe branch with automated quality and test checks.", "Building your feature in a safe copy of the project with automatic safety checks.", "Term note: A worktree is an isolated copy of the repo for safe edits; V1-V4 are automated gates."),
        "review": ("Independent reviewer auditing clean diff capsule and raw gate logs (maker-checker).", "Independent quality and scope review verifying deliverables match locked criteria.", "A separate fresh reviewer is checking the new work for hidden bugs or shortcuts.", "Term note: Maker-checker means a fresh independent reviewer inspects the diff without builder bias."),
        "verify": ("Two-phase blind acceptance verification on live product with SHA-256 evidence seal.", "Live product acceptance check with sealed visual and behavioral proof.", "Testing the real running app like a user and capturing screenshots as proof.", "Term note: Blind verification tests the real running product first and seals proof with SHA-256."),
        "converge": ("Re-checking gates/waivers/anti-salami, completing merge, syncing docs, ROI, and safe GC.", "Final release check, merging verified work, updating roadmap progress, and cleanup.", "Running a final check, combining finished work into the project, and tidying up.", "Term note: Convergence verifies all gates pass, merges changes safely, and cleans temporary files."),
    },
    "vi": {
        "discover": ("Chốt Tầm nhìn, tiêu chí SC-*/INV-*/NG-*/INT-* kiểm chứng được và lộ trình cột mốc.", "Chốt mục tiêu sản phẩm, tiêu chí thành công đo được, giới hạn phạm vi và ý đồ lõi.", "Đang làm rõ ý tưởng, những điểm bạn bắt buộc phải có và việc chưa làm vội.", "Ghi chú thuật ngữ: Tiêu chí thành công (SC) là đích đo được; Việc không làm (NG) chặn làm lan man."),
        "explore": ("Đóng gói codemap/dep-graph tăng tiến, mốc Brownfield và chạy thử Spike cô lập.", "Khảo sát các vùng hệ thống bị ảnh hưởng và gỡ sớm các điểm chưa chắc chắn.", "Đang xem nhanh các tệp hiện có của dự án để tránh làm hỏng phần đang chạy tốt.", "Ghi chú thuật ngữ: Codemap là bản đồ tệp chính; Spike là thử nghiệm nháp tách biệt để kiểm chứng ý tưởng."),
        "plan": ("Khóa đặc tả REQ/DES/TASK/ACC qua cổng V0, bảng SSOT/wireframe và rà soát độc lập.", "Hoàn thiện yêu cầu, luồng giao diện, kịch bản nghiệm thu và chốt duyệt trước khi làm.", "Đang lập bản thiết kế chi tiết từng bước và kiểm tra kỹ trước khi bắt tay vào làm.", "Ghi chú thuật ngữ: Cổng V0 kiểm tra tự động để đảm bảo yêu cầu, thiết kế và bài kiểm thử khớp nhau 100%."),
        "build": ("Thi công lát cắt dọc đúng write_scope trong worktree cô lập qua thang cổng V1-V4.", "Triển khai hạng mục đã chốt trên nhánh riêng kèm kiểm tra chất lượng tự động.", "Đang xây tính năng mới trong bản sao an toàn và tự động chạy kiểm tra lỗi.", "Ghi chú thuật ngữ: Worktree là bản sao tách biệt để sửa an toàn; cổng V1-V4 là các chốt kiểm tra tự động."),
        "review": ("Reviewer độc lập kiểm tra diff capsule sạch và log cổng thô (maker-checker).", "Rà soát độc lập chất lượng và phạm vi để đảm bảo đúng cam kết ban đầu.", "Một người kiểm tra độc lập đang xem lại thay đổi để bắt lỗi ẩn hoặc làm tắt.", "Ghi chú thuật ngữ: Rà soát độc lập dùng một phiên mới hoàn toàn để kiểm tra chéo, tránh chủ quan."),
        "verify": ("Nghiệm thu mù 2 pha trên sản phẩm chạy thật kèm niêm phong bằng chứng SHA-256.", "Kiểm thử trực tiếp trên sản phẩm thật kèm ảnh chụp và nhật ký đã niêm phong.", "Đang chạy thử sản phẩm thật như người dùng và chụp ảnh màn hình làm bằng chứng.", "Ghi chú thuật ngữ: Nghiệm thu mù chạy thử sản phẩm thật trước rồi niêm phong ảnh/log bằng mã băm SHA-256."),
        "converge": ("Tái kiểm cổng/waiver/anti-salami, hợp nhất nhánh, đồng bộ tài liệu, ROI và dọn rác.", "Kiểm tra chốt lần cuối, gộp kết quả đã nghiệm thu, cập nhật lộ trình và dọn tệp tạm.", "Đang kiểm tra an toàn lần cuối, gộp tính năng hoàn chỉnh và dọn gọn tệp tạm.", "Ghi chú thuật ngữ: Hội tụ kiểm tra lại toàn bộ chốt an toàn, gộp bản hoàn chỉnh và dọn tệp tạm."),
    },
}

def global_profile_path(home: Optional[Path] = None) -> Path:
    return (Path(home).expanduser() if home is not None else safe_home_dir()) / ".local" / "state" / "1gov" / "global" / "owner_profile.json"

def _safe_read_dict(path: Path) -> Optional[Dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = read_json(path, default=None)
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None

def _apply_profile_doc(dst: Dict[str, Any], src: Dict[str, Any]) -> bool:
    applied = False
    for key, valid in (("persona", VALID_PERSONAS), ("language", VALID_LANGUAGES)):
        if isinstance(src.get(key), str) and src[key] in valid:
            dst[key], applied = src[key], True
    if isinstance(src.get("explain_terms"), bool):
        dst["explain_terms"], applied = src["explain_terms"], True
    if isinstance(src.get("updated_at_utc"), str) and src["updated_at_utc"].strip():
        dst["updated_at_utc"] = src["updated_at_utc"].strip()
    return applied

def load_owner_profile(state_dir: Optional[Path] = None, *, home: Optional[Path] = None) -> Dict[str, Any]:
    g_path = global_profile_path(home=home)
    profile: Dict[str, Any] = {"schema_version": "2.4", "persona": "dev", "language": "auto", "explain_terms": False, "configured": False, "source": "default", "updated_at_utc": None, "profile_path": str(g_path)}
    for src_name, path in (("global", g_path), *( (("repo", Path(state_dir) / "owner_profile.json"),) if state_dir is not None else () )):
        if (doc := _safe_read_dict(path)) is not None and _apply_profile_doc(profile, doc):
            profile.update({"configured": True, "source": src_name, "profile_path": str(path)})
    return profile

def save_owner_profile(persona: str, language: str = "auto", explain_terms: Optional[bool] = None, *, scope: str = "global", state_dir: Optional[Path] = None, home: Optional[Path] = None) -> Tuple[Path, Dict[str, Any]]:
    if is_agent_session():
        raise PermissionError("AGENT_SESSION_FORBIDDEN: agents cannot modify Owner communication profile (LAW-13.1)")
    p_val, l_val, s_val = str(persona or "").strip(), str(language or "").strip(), str(scope or "").strip()
    for code, val, allowed in (("INVALID_OWNER_PERSONA", p_val, VALID_PERSONAS), ("INVALID_OWNER_LANGUAGE", l_val, VALID_LANGUAGES), ("INVALID_PROFILE_SCOPE", s_val, VALID_SCOPES)):
        if val not in allowed:
            raise ValueError(f"{code}: {val!r} (expected one of {', '.join(allowed)})")
    if explain_terms is not None and not isinstance(explain_terms, bool):
        raise ValueError("INVALID_EXPLAIN_TERMS: expected boolean or None")
    if s_val == "repo":
        if state_dir is None or (verr := validate_state_dir(Path(state_dir))):
            raise ValueError("MISSING_STATE_DIR: scope='repo' requires state_dir" if state_dir is None else verr)
        target = Path(state_dir) / "owner_profile.json"
    else:
        target = global_profile_path(home=home)
    doc = {"schema_version": "2.4", "persona": p_val, "language": l_val, "explain_terms": bool((p_val != "dev") if explain_terms is None else explain_terms), "updated_at_utc": utc_now_iso()}
    with state_lock(target.parent, "owner_profile"):
        atomic_write_json(target, doc, secret_policy="reject")
    return target, doc

def _resolve_language(lang: str, *, _plist_path: Optional[Path] = None) -> str:
    if lang in ("en", "vi"):
        return lang
    for key in ("LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"):
        if raw := (os.environ.get(key) or "").strip().lower():
            head = raw.split(":", 1)[0] if key == "LANGUAGE" else raw
            if head.startswith("vi"):
                return "vi"
            if head not in _POSIX_GENERIC_LOCALES:
                return "en"
    pp = _plist_path if _plist_path is not None else (safe_home_dir() / "Library" / "Preferences" / ".GlobalPreferences.plist")
    if sys.platform != "darwin" or not pp.is_file() or pp.is_symlink():
        return "en"
    try:
        with pp.open("rb") as fh:
            prefs = plistlib.load(fh)
        langs = prefs.get("AppleLanguages") if isinstance(prefs, dict) else None
        return "vi" if (isinstance(langs, list) and langs and str(langs[0]).strip().lower().startswith("vi")) else "en"
    except (OSError, plistlib.InvalidFileException, ValueError, TypeError):
        return "en"

def _live_worktree_paths(repo: Path) -> Tuple[bool, Set[str], str]:
    proc, r_real = run_git(Path(repo), ["worktree", "list", "--porcelain"]), os.path.realpath(str(repo))
    paths = [os.path.realpath(ln[9:].rstrip("\r\n")) for ln in (proc.stdout or "").splitlines() if ln.startswith("worktree ")] if proc.returncode == 0 else []
    return (proc.returncode == 0), set(paths), (paths[0] if paths else r_real)
def _cleared_task_ids(state_dir: Path) -> Set[str]:
    doc = _safe_read_dict(Path(state_dir) / "telemetry" / "merge_clearances.json")
    return {str(c.get("task_id") or "").strip() for c in (doc.get("clearances") or ()) if isinstance(c, dict) and str(c.get("task_id") or "").strip()} if isinstance(doc, dict) else set()
def _is_branch_merged(repo: Path, branch: str) -> bool:
    br = (branch or "").strip()
    return bool(br and br not in ("HEAD", "(detached)")) and run_git(repo, ["show-ref", "--verify", "--quiet", f"refs/heads/{br}"]).returncode == 0 and run_git(repo, ["merge-base", "--is-ancestor", f"refs/heads/{br}", "HEAD"]).returncode == 0
def _task_wt_live(d: Dict[str, Any], wt_ok: bool, wt_paths: Set[str], main_real: str) -> bool:
    wt_raw = str(d.get("worktree_path") or "").rstrip("\r\n")
    return bool(wt_raw) and (wt_real := os.path.realpath(wt_raw)) != main_real and Path(wt_real).is_dir() and (not wt_ok or wt_real in wt_paths)

def _collect_tasks(state_dir: Path, repo: Optional[Path] = None, app: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    sd_p, tdir, tasks = Path(state_dir), Path(state_dir) / "tasks", []
    cleared = _cleared_task_ids(sd_p)
    wt_ok, wt_paths, main_real = _live_worktree_paths(repo) if repo is not None else (False, set(), "")
    for fp in sorted(tdir.glob("*.json")) if tdir.is_dir() else ():
        if (d := _safe_read_dict(fp)) is None:
            continue
        tid, mode = str(d.get("task_id") or fp.stem).strip(), str(d.get("mode") or "").strip()
        if str(d.get("status") or "").strip().lower() == "archived" or tid in cleared:
            continue
        if repo is not None and mode in ("isolated_worktree", "integrated_wave") and not _task_wt_live(d, wt_ok, wt_paths, main_real) and _is_branch_merged(repo, str(d.get("branch") or "")):
            continue
        tasks.append({"task_id": tid, "tier": str(d.get("tier") or "").upper() or None, "branch": d.get("branch"), "role": d.get("role") or d.get("target_role"), "updated_at_utc": d.get("updated_at_utc") or d.get("created_at_utc") or ""})
    tiers = [t["tier"] for t in sorted(tasks, key=lambda x: (str(x.get("updated_at_utc") or ""), x["task_id"])) if t.get("tier") in ("S", "M", "L")]
    app_tier = str((app or {}).get("tier") or "").strip().upper() if isinstance(app, dict) else ""
    return tasks, (tiers[-1] if tiers else (app_tier if app_tier in ("S", "M", "L") else None))

def _summarize_gates(state_dir: Path) -> Dict[str, Dict[str, Any]]:
    try:
        receipts = load_gate_receipts(state_dir)
    except (OSError, json.JSONDecodeError, ValueError):
        receipts = []
    out: Dict[str, Dict[str, Any]] = {}
    for rigor in RIGOR_ORDER:
        hits = [r for r in receipts if str(r.get("rigor") or "").strip().upper() == rigor]
        if not hits:
            out[rigor] = {"rigor": rigor, "status": "NOT_RUN", "passed": None, "skipped": False, "run_count": 0, "commit_sha": None, "phase": None, "backend": None, "recorded_at_utc": None}
            continue
        last, sk, ok = hits[-1], bool(hits[-1].get("skipped", False)), bool(hits[-1].get("passed", False))
        out[rigor] = {"rigor": rigor, "status": "SKIPPED" if sk else ("PASS" if ok else "FAIL"), "passed": ok, "skipped": sk, "run_count": len(hits), "commit_sha": last.get("commit_sha"), "phase": last.get("phase"), "backend": last.get("backend"), "recorded_at_utc": last.get("recorded_at_utc")}
    return out

def _collect_doc_links(repo: Path, policy: Dict[str, Any], app: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    docs_cfg = load_policy_docs_safe(repo, policy)
    cands: List[Path] = [repo / docs_cfg[k] for k in ("overview_roadmap_path", "current_stage_path", "decisions_traps_path")]
    if isinstance(app, dict):
        for rp in (*(app.get("pending_spec_files") or ()), *(app.get("spec_files_sha256") or {}).keys(), app.get("primary_tasks_path") or "", app.get("spec_doc_path") or ""):
            if s := str(rp).strip():
                cands.append(Path(s) if Path(s).is_absolute() else (repo / s))
    docs_dir, arch_real = repo / "docs", os.path.realpath(str(repo / docs_cfg["archive_dir"]))
    if docs_dir.is_dir():
        for pat in ("*.md", "*/*.md"):
            cands.extend(fp for fp in sorted(docs_dir.glob(pat)) if not is_path_within_case_aware(fp, Path(arch_real)))
    seen, links = set(), []
    for cand in cands:
        if cand.is_file() and not cand.is_symlink() and str(real := Path(os.path.realpath(str(cand)))) not in seen:
            seen.add(str(real))
            rel, uri = normalize_spec_key(real, repo), real.as_uri()
            links.append({"label": real.name, "rel_path": rel, "abs_path": str(real), "uri": uri, "markdown": f"[{rel}]({uri})"})
    return links

def _resolve_roadmap(wf: Dict[str, Any], app: Optional[Dict[str, Any]], tier: Optional[str]) -> Tuple[List[Dict[str, Any]], int, bool, bool]:
    wf_id, cur_step = str(wf.get("workflow_id") or "").strip(), str(wf.get("current_step_id") or "").strip()
    hist = wf.get("history") if isinstance(wf.get("history"), list) else []
    visited = {_WF_TO_STAGE[w] for h in hist if isinstance(h, dict) and (w := str(h.get("workflow_id") or "").strip()) in _WF_TO_STAGE} | ({_WF_TO_STAGE[wf_id]} if wf_id in _WF_TO_STAGE else set())
    skipped_set = (_TIER_S_SKIPPED - visited) if tier == "S" else frozenset()
    debug_active, completed = (wf_id == "stage2/debug"), False
    if wf_id in _WF_TO_STAGE:
        base_idx = _STAGE_IDX[_WF_TO_STAGE[wf_id]]
        nxt = next((i for i in range(base_idx + 1, len(STAGES)) if STAGES[i][0] not in skipped_set), None) if cur_step == "workflow_complete" else base_idx
        active_idx, completed = (base_idx, True) if (cur_step == "workflow_complete" and nxt is None) else (int(nxt), False)
    elif debug_active:
        prev_wf = next((w for h in reversed(hist) if isinstance(h, dict) and (w := str(h.get("workflow_id") or "").strip()) in _WF_TO_STAGE), "")
        active_idx = _STAGE_IDX[_WF_TO_STAGE[prev_wf]] if prev_wf else _STAGE_IDX["build"]
    elif isinstance(app, dict) and app.get("status") in ("approved", "pending_review"):
        active_idx = _STAGE_IDX["build" if app.get("status") == "approved" else "plan"]
    else:
        active_idx = _STAGE_IDX["build"] if tier == "S" else 0
    stages = [
        {"id": sid, "code": code, "label": label, "workflow_id": swf, "status": "SKIPPED/S" if sid in skipped_set else ("DONE" if (completed or idx < active_idx) else ("CURRENT" if idx == active_idx else "NEXT"))}
        for idx, (sid, code, label, swf) in enumerate(STAGES)
    ]
    return stages, active_idx, completed, debug_active

def _breaker_retry_sum(d: Dict[str, Any]) -> int:
    return sum(v for k in ("infra_retries", "tech_retries", "review_rounds_total", "logic_retries") if isinstance(v := d.get(k, 0), int) and not isinstance(v, bool) and v > 0)
def _collect_breakers(state_dir: Path) -> Dict[str, Any]:
    fraud_locks, bdir = has_active_fraud_locks(state_dir), Path(state_dir) / "breakers"
    active = sum(1 for fp in (sorted(bdir.glob("*.json")) if bdir.is_dir() else ()) if (d := _safe_read_dict(fp)) is None or d.get("fraud_locked") is True or (d.get("resolved") is not True and _breaker_retry_sum(d) > 0))
    return {"active_count": active, "fraud_lock_count": len(fraud_locks), "fraud_locks": fraud_locks}
def collect_stage_runtime_summary(state_dir: Path, repo: Path) -> Dict[str, Any]:
    sd_p, repo_p = Path(state_dir), Path(repo)
    tasks, breakers = _collect_tasks(sd_p, repo_p, app=load_stage1_spec_approval(sd_p))[0], _collect_breakers(sd_p)
    return {"active_task_count": len(tasks), "active_breaker_count": breakers["active_count"], "fraud_lock_count": breakers["fraud_lock_count"]}

def _is_task_archivable(d: Dict[str, Any], fp: Path, tid: str, repo_p: Path, cleared: Set[str], holds: Dict[str, Any], wt_ok: bool, wt_paths: Set[str], main_real: str) -> bool:
    wt_raw, br, mode = str(d.get("worktree_path") or "").rstrip("\r\n"), str(d.get("branch") or "").strip(), str(d.get("mode") or "").strip()
    hold_tgt = str(fp) if (mode == "current_branch" or not wt_raw or os.path.realpath(wt_raw) == main_real) else wt_raw
    if worktree_is_held(holds, hold_tgt, branch=br or None, task_id=tid) or _task_wt_live(d, wt_ok, wt_paths, main_real):
        return False
    if tid in cleared or str(d.get("status") or "").strip().lower() == "archived" or mode in ("isolated_worktree", "integrated_wave"):
        return True
    return mode != "current_branch" and ((bool(wt_raw) and not Path(os.path.realpath(wt_raw)).is_dir()) or _is_branch_merged(repo_p, br))

def archive_closed_stage_state(state_dir: Path, repo: Path, *, stage_id: Optional[str] = None) -> Dict[str, Any]:
    sd_p, repo_p = Path(state_dir), Path(repo)
    tdir, bdir = sd_p / "tasks", sd_p / "breakers"
    empty = lambda: {"archived": False, "archive_dir": None, "archived_tasks": [], "archived_breakers": [], "released_budgets": [], "preserved_fraud_locks": len(has_active_fraud_locks(sd_p))}
    if not tdir.is_dir() and not bdir.is_dir():
        return empty()
    cleared, holds, (wt_ok, wt_paths, main_real) = _cleared_task_ids(sd_p), collect_state_holds(sd_p), _live_worktree_paths(repo_p)
    elig_t = [(fp, str(d.get("task_id") or fp.stem).strip()) for fp in (sorted(tdir.glob("*.json")) if tdir.is_dir() else ()) if (d := _safe_read_dict(fp)) is not None and _is_task_archivable(d, fp, str(d.get("task_id") or fp.stem).strip(), repo_p, cleared, holds, wt_ok, wt_paths, main_real)]
    arch_tids = {tid for _, tid in elig_t}
    elig_b = [(fp, str(d.get("task_id") or fp.stem).strip()) for fp in (sorted(bdir.glob("*.json")) if bdir.is_dir() else ()) if (d := _safe_read_dict(fp)) is not None and d.get("fraud_locked") is False and (d.get("resolved") is True or _breaker_retry_sum(d) == 0 or str(d.get("task_id") or fp.stem).strip() in arch_tids)]
    if not elig_t and not elig_b:
        return empty()
    raw_sid = (stage_id or "").strip() or str((load_stage1_spec_approval(sd_p) or {}).get("stage_id") or "").strip()
    safe_sid = validate_safe_id("".join(c if c.isalnum() or c in "._-" else "-" for c in raw_sid).strip(".-")[:40] or "stage", "stage_id")
    ts, n = utc_now().strftime("%Y%m%dT%H%M%SZ"), 1
    dest = sd_p / "archive" / f"{safe_sid}-{ts}"
    while dest.exists():
        dest, n = sd_p / "archive" / f"{safe_sid}-{ts}-{n}", n + 1
    released: List[str] = []
    for sub_n, items in (("tasks", elig_t), ("breakers", elig_b)):
        if not items:
            continue
        (dest / sub_n).mkdir(parents=True, exist_ok=True)
        for fp, item_id in items:
            shutil.move(str(fp), str(dest / sub_n / fp.name))
            if sub_n == "tasks":
                try:
                    if release_task_budget(sd_p, validate_safe_id(item_id, "task_id")).get("released"):
                        released.append(item_id)
                except ValueError:
                    continue
    return {"archived": True, "archive_dir": str(dest), "archived_tasks": [t for _, t in elig_t], "archived_breakers": [b for _, b in elig_b], "released_budgets": released, "preserved_fraud_locks": len(has_active_fraud_locks(sd_p))}

def build_status_report(repo: Path, policy: Dict[str, Any], state_dir: Path, *, home: Optional[Path] = None) -> Dict[str, Any]:
    repo_p, sd_p = Path(repo), Path(state_dir)
    profile = load_owner_profile(sd_p, home=home)
    eff_lang, persona = _resolve_language(profile["language"]), profile["persona"]
    wf = load_workflow_state(sd_p) if (sd_p / "workflow_state.json").is_file() else {}
    app = load_stage1_spec_approval(sd_p)
    tasks, tier = _collect_tasks(sd_p, repo_p, app=app)
    stages, active_idx, completed, debug_active = _resolve_roadmap(wf, app, tier)
    prev_st = next((s for s in reversed(stages[:active_idx]) if s["status"] != "SKIPPED/S"), None)
    next_st = None if completed else next((s for s in stages[active_idx + 1 :] if s["status"] != "SKIPPED/S"), None)
    cur_txt = _STAGE_TEXT[eff_lang][stages[active_idx]["id"]]
    cur_stage: Dict[str, Any] = {
        **stages[active_idx], "completed": completed, "debug_active": debug_active, "workflow_step": wf.get("current_step_id"),
        "explanation": cur_txt[_PERSONA_IDX[persona]], "glossary_note": cur_txt[3] if profile["explain_terms"] else None,
    }
    try:
        pending_inbox = list_inbox(sd_p, status="pending")
    except (OSError, json.JSONDecodeError, ValueError):
        pending_inbox = []
    breakers, app_d = _collect_breakers(sd_p), (app if isinstance(app, dict) else {})
    spec_app = {"status": str(app_d.get("status") or "not_started"), "stage_id": app_d.get("stage_id"), "approved_files_count": len(app_d.get("spec_files_sha256") or {}), "pending_files_count": len(app_d.get("pending_spec_files") or []), "has_visual_acc": bool(app_d.get("has_visual_acc", False)), "visual_acc_ids": list(app_d.get("visual_acc_ids") or [])}
    return {
        "schema_version": "2.4", "repo": str(repo_p), "repo_name": repo_p.name, "state_dir": str(sd_p),
        "autonomy_mode": str((policy.get("autonomy") or {}).get("mode") or "A2").strip().upper(),
        "tier": tier or "M", "completed": completed, "debug_active": debug_active,
        "profile": profile, "effective_language": eff_lang, "stages": stages,
        "previous_stage": prev_st, "current_stage": cur_stage, "next_stage": next_st,
        "gates_v0_v4": _summarize_gates(sd_p), "spec_approval": spec_app,
        "active_task_count": len(tasks), "tasks": tasks, "pending_inbox_count": len(pending_inbox),
        "pending_inbox_ids": [str(it.get("item_id") or "") for it in pending_inbox],
        "active_breaker_count": breakers["active_count"], "fraud_lock_count": breakers["fraud_lock_count"],
        "breakers": breakers, "doc_links": _collect_doc_links(repo_p, policy, app),
    }

def render_status_markdown(report: Dict[str, Any]) -> str:
    prof, cur, app = report.get("profile") or {}, report.get("current_stage") or {}, report.get("spec_approval") or {}
    prev_lbl, cur_lbl = (report.get("previous_stage") or {}).get("label") or "-", cur.get("label") or "-"
    next_lbl = (report.get("next_stage") or {}).get("label") or ("Done" if report.get("completed") else "-")
    bar = " -> ".join(f"`[{s['status']}] {s['label']}`" for s in (report.get("stages") or []))
    app_str = f"`{app.get('status', 'not_started')}`" + (f" (`{app['stage_id']}`)" if app.get("stage_id") else "")
    lines = [
        f"# 1GOV Status — {report.get('repo_name') or 'repo'}",
        f"- **Autonomy:** `{report.get('autonomy_mode', 'A2')}` | **Tier:** `{report.get('tier', 'M')}` | **Stage 1 Spec:** {app_str} | **Profile:** `{prof.get('persona', 'dev')}` (`{report.get('effective_language', 'en')}`, `explain_terms={str(bool(prof.get('explain_terms', False))).lower()}`)",
        f"- **Roadmap:** {bar}",
        f"- **Flow:** `{prev_lbl}` -> **`{cur_lbl}`** -> `{next_lbl}`" + (" *(debug active)*" if report.get("debug_active") else ""),
        f"- **Current Step:** {cur.get('explanation') or ''}",
        *([f"  - *{cur['glossary_note']}*"] if cur.get("glossary_note") else []),
        "", "## Gates (`V0`-`V4`)", "| Gate | Status | Phase / Backend | Commit |", "| --- | --- | --- | --- |",
    ]
    lines.extend(
        f"| `{rigor}` | `{g.get('status', 'NOT_RUN')}` | `{' / '.join(x for x in (g.get('phase'), g.get('backend')) if x) or '-'}` | `{sha if (sha := str(g.get('commit_sha') or '-')) in ('-', 'UNBORN') else sha[:8]}` |"
        for rigor in RIGOR_ORDER for g in ((report.get("gates_v0_v4") or {}).get(rigor) or {},)
    )
    lines.extend([
        "", "## Runtime Signals",
        f"- **Active Tasks:** `{report.get('active_task_count', 0)}` | **Pending Inbox:** `{report.get('pending_inbox_count', 0)}` | **Active Breakers:** `{report.get('active_breaker_count', 0)}` | **Fraud Locks:** `{report.get('fraud_lock_count', 0)}`",
        "", "## Spec & Project Docs",
        *([f"- {dl['markdown']}" for dl in (report.get("doc_links") or [])] or ["- *(no spec docs found yet)*"]),
    ])
    return redact_secrets("\n".join(lines) + "\n")[0]

def _parse_bool_flag(val: Any) -> Optional[bool]:
    if val is None or isinstance(val, bool):
        return val
    if (low := str(val).strip().lower()) in ("true", "false"):
        return low == "true"
    raise ValueError(f"INVALID_EXPLAIN_TERMS: {val!r} (expected 'true' or 'false')")

def handle_profile_cli(args: Any, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    action = str(getattr(args, "action", "get") or "get").strip()
    if action == "get":
        prof = load_owner_profile(state_dir)
        return 0, {"command": "profile", "action": "get", "passed": True, "profile": prof, "summary": f"persona={prof['persona']} language={prof['language']} ({prof['source']})"}
    if action != "set":
        return 1, {"command": "profile", "action": action, "passed": False, "error": f"INVALID_PROFILE_ACTION: {action!r}"}
    if is_agent_session():
        return 1, {"command": "profile", "action": "set", "passed": False, "error": "AGENT_SESSION_FORBIDDEN: agents cannot run '1gov profile set' (LAW-13.1)"}
    p_arg, l_arg, e_arg, scope = getattr(args, "persona", None), getattr(args, "language", None), getattr(args, "explain_terms", None), str(getattr(args, "scope", "global") or "global").strip()
    if p_arg is None and l_arg is None and e_arg is None:
        return 1, {"command": "profile", "action": "set", "passed": False, "error": "PROFILE_SET_EMPTY: specify at least one of --persona, --language, --explain-terms"}
    try:
        cur, parsed_e = load_owner_profile(state_dir), _parse_bool_flag(e_arg)
        eff_e = parsed_e if parsed_e is not None else (None if p_arg is not None else bool(cur["explain_terms"]))
        path, doc = save_owner_profile(p_arg if p_arg is not None else cur["persona"], l_arg if l_arg is not None else cur["language"], eff_e, scope=scope, state_dir=state_dir)
    except (PermissionError, ValueError) as exc:
        return 1, {"command": "profile", "action": "set", "passed": False, "error": str(exc)}
    return 0, {"command": "profile", "action": "set", "passed": True, "scope": scope, "path": str(path), "profile": {**doc, "configured": True, "source": scope, "profile_path": str(path)}, "summary": f"profile saved ({scope}: persona={doc['persona']}, language={doc['language']})"}

def handle_status_cli(args: Any, repo: Path, policy: Dict[str, Any], state_dir: Path) -> Tuple[int, Dict[str, Any]]:
    report = build_status_report(repo, policy, state_dir)
    md, cur = render_status_markdown(report), report["current_stage"]
    summary = f"{cur['label']} [{cur['status']}] | autonomy={report['autonomy_mode']} | persona={report['profile']['persona']}/{report['effective_language']}"
    return 0, {"command": "status", "passed": True, "summary": summary, **report, "markdown": md}
