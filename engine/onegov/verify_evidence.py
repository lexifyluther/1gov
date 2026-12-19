from __future__ import annotations

import hashlib, json, os, re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from onegov.common import atomic_copy_file, atomic_write_json, atomic_write_text, file_sha256, is_int, parse_utc, read_json, redact_secrets, state_lock, utc_now_iso, validate_safe_id
from onegov.display_isolation import load_capture_manifest, record_capture_manifest_entry, record_verify_progress
from onegov.guard_cli_native import canonical_prompt_sha256, check_ingest_source_path, validate_browser_url, validate_native_browser_prompt
from onegov.platform_compat import is_path_within_case_aware, safe_home_dir
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.roles_data import load_role_capability
from onegov.roles_render import HOOK_FILTERED_CLIS
from onegov.roles_session import detect_native_cli
from onegov.verify_dossier import decode_image_info

_SAFE_OUT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,119}\Z")
_VP_RE = re.compile(r"\A([1-9]\d{1,4})[xX]([1-9]\d{1,4})\Z")
_UI_STATE_RE = re.compile(r"\A[A-Za-z0-9._-]{1,40}\Z")
_BEGIN_ACC_RE = re.compile(r"^===\s*BEGIN\s+(ACC-[A-Za-z0-9._-]+)(?:\s+\[([^\]]+)\])?\s*===\s*$")
_END_ACC_RE = re.compile(r"^===\s*END\s+(ACC-[A-Za-z0-9._-]+)\s*===\s*$")
_IMG_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
_MAX_TRANSCRIPT_BYTES = 16 * 1024 * 1024

def _find_unsealed_round(state_dir: Path, stage_id: str) -> Tuple[Optional[int], Optional[Path], Optional[Dict[str, Any]], Optional[str]]:
    sid = validate_safe_id(stage_id, "stage_id")
    rbase = Path(state_dir) / "verify" / sid / "rounds"
    if not rbase.is_dir() or rbase.is_symlink():
        return None, None, None, f"PHASE1_NOT_PREPARED: no verify rounds for '{sid}'"
    for rdir in reversed(sorted(p for p in rbase.glob("round-*") if p.is_dir() and not p.is_symlink())):
        if (Path(state_dir) / "evidence" / sid / "rounds" / rdir.name / "phase1-seal.json").is_file():
            continue
        ctx_p = rdir / "phase1-context.json"
        if ctx_p.is_file() and not ctx_p.is_symlink():
            doc = read_json(ctx_p, default=None)
            if isinstance(doc, dict) and verify_record_hmac({k: v for k, v in doc.items() if k != "context_hash"}, state_dir, sig_field="receipt_hmac")[0]:
                return int(doc.get("round") or int(rdir.name.split("-")[1])), rdir, doc, None
    return None, None, None, f"PHASE1_NOT_PREPARED_OR_ALREADY_SEALED: no unsealed phase1-context.json for '{sid}'"

def _extract_antigravity_ep1(
    source_real: Path, *, caller_conv_id: str, prepared_ns: int, policy: Mapping[str, Any], brain_dir: Optional[Path] = None,
) -> Tuple[bool, Optional[str]]:
    source_real = Path(source_real)
    broot = Path(brain_dir) if brain_dir is not None else (safe_home_dir() / ".gemini" / "antigravity" / "brain")
    if not caller_conv_id or broot.is_symlink() or not broot.is_dir():
        return False, None
    cdir = broot / caller_conv_id
    ldir = cdir / ".system_generated" / "logs"
    if any(p.is_symlink() for p in (cdir, cdir / ".system_generated", ldir)) or not ldir.is_dir():
        return False, None
    tpath = next((p for fn in ("transcript_full.jsonl", "transcript.jsonl") if (p := ldir / fn).is_file() and not p.is_symlink()), None)
    if tpath is None:
        return False, None
    browser_calls, matched_facts, read_bytes = {}, [], 0
    try:
        with tpath.open("rb") as fh:
            for raw_ln in fh:
                read_bytes += len(raw_ln)
                if read_bytes > _MAX_TRANSCRIPT_BYTES:
                    break
                try:
                    rec = json.loads(raw_ln.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                for tc in (rec.get("tool_calls") or []):
                    if isinstance(tc, dict) and str(tc.get("name") or tc.get("tool_name") or "").strip().lower() == "invoke_subagent":
                        args = tc.get("args") or tc.get("arguments") or {}
                        if isinstance(args, str):
                            try:
                                args = json.loads(args)
                            except json.JSONDecodeError:
                                args = {}
                        if isinstance(args, dict) and str(args.get("TypeName") or args.get("type_name") or "").strip().lower() == "browser":
                            if cid := str(tc.get("id") or tc.get("call_id") or "").strip():
                                browser_calls[cid] = True
                ref_id = str(rec.get("call_id") or rec.get("tool_use_id") or "").strip()
                txt = rec.get("content") if isinstance(rec.get("content"), str) else json.dumps(rec)
                if "BROWSER_HOST_FACTS" in txt and ref_id and ref_id in browser_calls:
                    facts = rec.get("browser_host_facts") if isinstance(rec.get("browser_host_facts"), dict) else None
                    if facts is None and isinstance(rec.get("content"), str):
                        try:
                            parsed = json.loads(rec["content"].split("BROWSER_HOST_FACTS", 1)[1].lstrip(": \n"))
                            facts = parsed if isinstance(parsed, dict) else None
                        except json.JSONDecodeError:
                            facts = None
                    if isinstance(facts, dict):
                        matched_facts.append(facts)
    except OSError:
        return False, None
    for f in matched_facts:
        for orig in (f.get("visited_origins") or []):
            if isinstance(orig, str) and orig.strip() and (uerr := validate_browser_url(orig.strip(), policy)):
                return False, f"FORBIDDEN_BROWSER_REDIRECT_ORIGIN: {uerr}"
        sub_cid = str(f.get("subagent_conversation_id") or f.get("conversation_id") or "").strip()
        shots = [str(s).strip() for s in (f.get("screenshots") or []) if isinstance(s, str) and s.strip()]
        if isinstance(f.get("latest_screenshot"), str) and f["latest_screenshot"].strip():
            shots.append(f["latest_screenshot"].strip())
        if any(Path(os.path.realpath(s)) == source_real for s in shots):
            return (False, "EVIDENCE_SUBAGENT_BRAIN_SYMLINK_FORBIDDEN") if (sub_cid and (broot / sub_cid).is_symlink()) else (True, None)
        if sub_cid and not (sdir := broot / sub_cid).is_symlink() and sdir.is_dir() and is_path_within_case_aware(source_real, sdir):
            return True, None
    return False, None
def _resolve_provenance(
    state_dir: Path, rdir: Path, source_real: Path, *, channel: str, prepared_ns: int, source_mtime_ns: int,
    policy: Mapping[str, Any], caller_conv_id: str = "", brain_dir: Optional[Path] = None, host_cli: Optional[str] = None,
) -> Tuple[str, bool, Optional[str]]:
    if channel in ("core_headless", "shell_capture"):
        return "EP-1", True, None
    sdir, rd, sreal = Path(state_dir), Path(rdir), Path(source_real)
    bdir = Path(brain_dir) if brain_dir is not None else None
    cli = host_cli if host_cli is not None else (detect_native_cli() or "")
    if cli == "antigravity" and channel in ("cli_native_browser", "cli_native_proxy"):
        ep1_ok, ep1_err = _extract_antigravity_ep1(sreal, caller_conv_id=caller_conv_id, prepared_ns=prepared_ns, policy=policy, brain_dir=bdir)
        if ep1_err:
            return "EP-3", False, ep1_err
        if ep1_ok:
            return "EP-1", True, None
    ts_list: List[int] = []
    for p, key, flt in ((sdir / "sessions" / "native-delegations.json", "delegations", True), (rd / "capture-attempts.json", "attempts", False)):
        doc = read_json(p, default=None)
        if isinstance(doc, dict) and verify_record_hmac(doc, sdir, sig_field="receipt_hmac")[0]:
            for row in (doc.get(key) or []):
                if isinstance(row, dict) and (not flt or row.get("subagent_type") == "browser"):
                    try:
                        ts_list.append(int(parse_utc(row.get("invoked_at_utc")).timestamp() * 1e9))
                    except ValueError:
                        continue
    valid_ts = [t for t in ts_list if t >= prepared_ns - 2_000_000_000]
    if valid_ts and source_mtime_ns >= min(valid_ts) - 2_000_000_000:
        return "EP-2", False, None
    if cli in HOOK_FILTERED_CLIS and channel in ("cli_native_browser", "cli_native_proxy"):
        return "EP-3", False, f"PROVENANCE_TIER_DOWNGRADE_FORBIDDEN: hook-filtered CLI '{cli}' requires EP-1 transcript or EP-2 PreToolUse attestation"
    return "EP-3", False, None
def register_browser_brief(
    repo: Path, state_dir: Path, stage_id: str, target_url: str, acc_ids: Sequence[str],
    prompt_text: str, *, policy: Mapping[str, Any], role_id: str = "verifier", verifier_session: Optional[str] = None,
) -> Dict[str, Any]:
    if role_id != "verifier":
        return {"passed": False, "error": f"FORBIDDEN_BRIEF_AUTHOR: role '{role_id}' cannot register browser brief (verifier only)"}
    rnum, rdir, ctx_doc, err = _find_unsealed_round(state_dir, stage_id)
    if err or rdir is None or ctx_doc is None or rnum is None:
        return {"passed": False, "error": err or "PHASE1_NOT_PREPARED"}
    if uerr := validate_browser_url(target_url, policy):
        return {"passed": False, "error": uerr}
    locked = set(ctx_doc.get("locked_acc_ids") or [])
    clean_accs = list(dict.fromkeys(str(a).strip() for a in acc_ids if str(a).strip()))
    if not clean_accs or any(a not in locked for a in clean_accs):
        return {"passed": False, "error": f"INVALID_BRIEF_ACC_IDS: acc_ids {clean_accs} must be a non-empty subset of locked_acc_ids"}
    if perr := validate_native_browser_prompt(prompt_text, policy, blind_active=True, locked_acc_content=str(ctx_doc.get("locked_acc_content") or ""), state_dir=state_dir):
        return {"passed": False, "error": perr}
    if len(clean_accs) > 1 and ("=== BEGIN ACC-" not in prompt_text or "=== END ACC-" not in prompt_text):
        return {"passed": False, "error": "MISSING_BATCH_LOG_DELIMITER_INSTRUCTION: multi-ACC browser brief must specify '=== BEGIN ACC-### ===' / '=== END ACC-### ===' markers"}
    bsha = canonical_prompt_sha256(prompt_text)
    bp = rdir / "browser-brief.json"
    if bp.is_symlink():
        return {"passed": False, "error": "BROWSER_BRIEF_SYMLINK_FORBIDDEN"}
    body = {
        "schema_version": "2.4", "stage_id": validate_safe_id(stage_id, "stage_id"), "round": rnum,
        "target_url": target_url.strip(), "acc_ids": clean_accs, "brief_sha256": bsha,
        "verifier_session": (verifier_session or str(ctx_doc.get("verifier_session") or "")).strip(),
        "registered_at_utc": utc_now_iso(),
    }
    atomic_write_json(bp, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="reject")
    return {"passed": True, "stage_id": body["stage_id"], "round": rnum, "brief_path": str(bp), "brief_sha256": bsha, "target_url": body["target_url"], "acc_ids": clean_accs}
def _split_batched_log(raw_text: str, locked_set: set[str]) -> Tuple[Dict[str, str], Optional[str]]:
    chunks: Dict[str, List[str]] = {}
    cur_acc: Optional[str] = None
    for ln in raw_text.splitlines():
        if bm := _BEGIN_ACC_RE.match(ln.strip()):
            aid = bm.group(1).strip()
            if aid not in locked_set:
                return {}, f"BATCH_LOG_UNKNOWN_ACC: '{aid}' is not a locked ACC-*"
            cur_acc = aid
            chunks.setdefault(aid, []).append(ln)
        elif em := _END_ACC_RE.match(ln.strip()):
            aid = em.group(1).strip()
            if cur_acc != aid:
                return {}, f"BATCH_LOG_MISMATCHED_END: got END '{aid}' while inside '{cur_acc}'"
            chunks[aid].append(ln)
            cur_acc = None
        elif cur_acc is not None:
            chunks[cur_acc].append(ln)
    if cur_acc is not None:
        return {}, f"BATCH_LOG_UNCLOSED_BLOCK: missing END marker for '{cur_acc}'"
    if not chunks:
        return {}, "BATCH_LOG_NO_MARKERS: no '=== BEGIN ACC-### ===' blocks found in batched runtime log"
    return {aid: "\n".join(lines) + "\n" for aid, lines in chunks.items()}, None
def _mark_attempts_ingested(state_dir: Path, rdir: Path, ingested_items: Sequence[Mapping[str, Any]]) -> None:
    ap = rdir / "capture-attempts.json"
    if not ap.is_file() or ap.is_symlink() or not ingested_items:
        return
    with state_lock(state_dir, f"cap-attempts-{rdir.parent.parent.name}"):
        doc = read_json(ap, default=None)
        if not isinstance(doc, dict) or not isinstance(doc.get("attempts"), list) or not verify_record_hmac(doc, state_dir, sig_field="receipt_hmac")[0]:
            return
        rows = [r for r in doc["attempts"] if isinstance(r, dict)]
        for it in ingested_items:
            att_id, aid, sha, src, out_n = str(it.get("attempt_id") or "").strip(), str(it.get("acc_id") or "").strip(), str(it.get("sha256") or "").strip(), str(it.get("source") or "").strip(), str(it.get("out_name") or "").strip()
            unm = [r for r in rows if not r.get("ingested")]
            hit = next((r for r in unm if att_id and str(r.get("attempt_id") or "").strip() == att_id), None)
            if hit is None:
                hit = next((r for r in unm if aid and str(r.get("acc_id") or "").strip() == aid and ((src and str(r.get("artifact_path") or "").strip() == src) or (out_n and Path(str(r.get("artifact_path") or "")).name == out_n) or (sha and str(r.get("artifact_sha256") or "").strip() == sha))), None)
            if hit is None:
                hit = next((r for r in unm if (aid and str(r.get("acc_id") or "").strip() == aid) or (not str(r.get("acc_id") or "").strip())), None)
            if hit is not None:
                hit["ingested"], hit["ingested_evidence_sha256"] = True, sha
        body = {k: v for k, v in doc.items() if k not in ("hmac_signed", "receipt_hmac")}
        body["updated_at_utc"] = utc_now_iso()
        atomic_write_json(ap, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="redact")
def _ingest_one_item(
    item: Mapping[str, Any], *, repo: Path, state_dir: Path, sid: str, rnum: int, rdir: Path,
    stg_dir: Path, cap: Any, policy: Dict[str, Any], locked_set: set[str], prepared_ns: int,
    seen_img_shas: Dict[str, Tuple[str, str, str]], caller_conv_id: str, brain_dir: Optional[Path], host_cli: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    aid, arole = str(item.get("acc_id") or "").strip(), str(item.get("artifact_role") or "cli_output").strip()
    channel, out_name = str(item.get("channel") or "cli_native_browser").strip(), str(item.get("out_name") or "").strip()
    viewport, ui_state = (str(item.get("viewport") or "").strip() or None), str(item.get("ui_state") or "default").strip()
    if aid not in locked_set:
        return None, f"INVALID_ACC_ID: '{aid}' is not in locked_acc_ids"
    if not _SAFE_OUT_RE.match(out_name):
        return None, f"INVALID_OUT_NAME: '{out_name}' must be a safe single filename"
    if not _UI_STATE_RE.match(ui_state):
        return None, f"INVALID_UI_STATE: '{ui_state}'"
    src_real, serr = check_ingest_source_path(Path(str(item.get("source") or "")), repo=repo, state_dir=state_dir, cap=cap, policy=policy, pre_seal=True, channel=channel)
    if serr or src_real is None:
        return None, serr or "INVALID_EVIDENCE_SOURCE_PATH"
    mtime_ns = src_real.stat().st_mtime_ns
    if mtime_ns < prepared_ns - 2_000_000_000:
        return None, f"STALE_EVIDENCE_MTIME: '{src_real.name}' predates phase1-context prepared_at_utc"
    tier, hf_ver, perr = _resolve_provenance(state_dir, rdir, src_real, channel=channel, prepared_ns=prepared_ns, source_mtime_ns=mtime_ns, policy=policy, caller_conv_id=caller_conv_id, brain_dir=brain_dir, host_cli=host_cli)
    if perr:
        return None, perr
    raw_bytes = src_real.read_bytes()
    sha = hashlib.sha256(raw_bytes).hexdigest()
    if arole == "screenshot" or src_real.suffix.lower() in _IMG_EXTS:
        img_info, ierr = decode_image_info(raw_bytes)
        if ierr or img_info is None:
            return None, ierr or "INVALID_VISUAL_IMAGE_FORMAT"
        _, w, h, degen = img_info
        if degen:
            return None, f"VISUAL_IMAGE_BLANK_OR_DEGENERATE: '{src_real.name}' is blank or solid-color"
        if viewport:
            vpm = _VP_RE.match(viewport)
            if not vpm:
                return None, f"INVALID_VIEWPORT: '{viewport}'"
            vw, vh = int(vpm.group(1)), int(vpm.group(2))
            if not any(abs(w - round(vw * d)) <= 4 and (abs(h - round(vh * d)) <= 4 or h >= round(vh * d)) for d in (1, 1.25, 1.5, 1.75, 2, 2.5, 3)):
                return None, f"VISUAL_IMAGE_VIEWPORT_MISMATCH: {w}x{h} != {vw}x{vh} at supported DPR"
        key = (aid, viewport or "", ui_state)
        if arole == "screenshot" and sha in seen_img_shas and seen_img_shas[sha] != key:
            return None, f"VISUAL_AUDIT_DUPLICATE_SCREENSHOT_HASH: '{out_name}' duplicates {seen_img_shas[sha]}"
        if arole == "screenshot":
            seen_img_shas[sha] = key
    else:
        txt = raw_bytes.decode("utf-8", errors="replace")
        if redact_secrets(txt)[1]:
            return None, f"SECRET_LEAK_BLOCKED: secret detected in '{src_real.name}'"
    dest = stg_dir / out_name
    if dest.is_symlink():
        return None, f"EVIDENCE_OUTSIDE_DIR_FORBIDDEN: symlink destination '{dest}'"
    stg_dir.mkdir(parents=True, exist_ok=True)
    atomic_copy_file(src_real, dest)
    record_capture_manifest_entry(state_dir, sid, rnum, acc_id=aid, evidence_file=dest, sha256=sha, size_bytes=len(raw_bytes), artifact_role=arole, viewport=viewport, ui_state=ui_state, channel=channel, provenance_tier=tier, host_facts_verified=hf_ver, source_mtime_ns=mtime_ns, round_scoped=True)
    record_verify_progress(state_dir, sid, rnum, status="in_progress", acc_id=aid, evidence_file=str(dest), sha256=sha, capture_manifest_required=True, artifact_role=arole, viewport=viewport, ui_state=ui_state, provenance_tier=tier)
    return {"acc_id": aid, "out_name": out_name, "dest": str(dest), "source": str(src_real), "attempt_id": str(item.get("attempt_id") or "").strip(), "sha256": sha, "artifact_role": arole, "channel": channel, "provenance_tier": tier, "host_facts_verified": hf_ver}, None
def ingest_verify_evidence(
    repo: Path, state_dir: Path, stage_id: str, *, policy: Dict[str, Any], role_id: str = "verifier",
    batch_manifest: Optional[Mapping[str, Any]] = None, acc_id: str = "", artifact_role: str = "screenshot",
    channel: str = "cli_native_browser", source: str = "", out_name: str = "", viewport: Optional[str] = None,
    ui_state: str = "default", caller_conv_id: str = "", brain_dir: Optional[Path] = None, host_cli: Optional[str] = None,
) -> Dict[str, Any]:
    sid = validate_safe_id(stage_id, "stage_id")
    rnum, rdir, ctx_doc, err = _find_unsealed_round(state_dir, sid)
    if err or rdir is None or ctx_doc is None or rnum is None:
        return {"passed": False, "error": err or "PHASE1_NOT_PREPARED"}
    if role_id == "orchestrator":
        bp = rdir / "browser-brief.json"
        bdoc = read_json(bp, default=None) if (bp.is_file() and not bp.is_symlink()) else None
        if not isinstance(bdoc, dict) or not verify_record_hmac(bdoc, state_dir, sig_field="receipt_hmac")[0]:
            return {"passed": False, "error": "FORBIDDEN_INGEST_ROLE: orchestrator ingestion requires active verifier-authored HMAC browser-brief.json"}
    elif role_id != "verifier":
        return {"passed": False, "error": f"FORBIDDEN_INGEST_ROLE: role '{role_id}' cannot ingest verification evidence"}
    cap = load_role_capability("verifier", policy=policy, repo_root=repo)
    locked_set = set(ctx_doc.get("locked_acc_ids") or [])
    prepared_ns = int(parse_utc(ctx_doc.get("prepared_at_utc")).timestamp() * 1e9)
    stg_dir = Path(state_dir) / "staging_evidence" / sid / f"round-{rnum:03d}"
    eff_conv = caller_conv_id or (os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    seen_shas: Dict[str, Tuple[str, str, str]] = {}
    if isinstance(prev_m := load_capture_manifest(state_dir, sid, round_num=rnum), dict):
        for ent in (prev_m.get("artifacts") or {}).values():
            if isinstance(ent, dict) and ent.get("artifact_role") == "screenshot" and ent.get("sha256"):
                seen_shas[str(ent["sha256"])] = (str(ent.get("acc_id") or ""), str(ent.get("viewport") or ""), str(ent.get("ui_state") or "default"))
    ingested: List[Dict[str, Any]] = []
    if batch_manifest is not None:
        bchan = str(batch_manifest.get("channel") or channel).strip()
        if isinstance(blog := batch_manifest.get("batched_runtime_log"), Mapping) and blog.get("source"):
            bsrc, berr = check_ingest_source_path(Path(str(blog["source"])), repo=repo, state_dir=state_dir, cap=cap, policy=policy, pre_seal=True, channel=bchan)
            if berr or bsrc is None:
                return {"passed": False, "error": berr or "INVALID_BATCH_LOG_SOURCE"}
            if (bmtime := bsrc.stat().st_mtime_ns) < prepared_ns - 2_000_000_000:
                return {"passed": False, "error": "STALE_EVIDENCE_MTIME: batched runtime log predates phase1-context"}
            raw_log = bsrc.read_text(encoding="utf-8", errors="replace")
            if redact_secrets(raw_log)[1]:
                return {"passed": False, "error": "SECRET_LEAK_BLOCKED: secret detected in batched runtime log"}
            btier, bhf, bperr = _resolve_provenance(state_dir, rdir, bsrc, channel=bchan, prepared_ns=prepared_ns, source_mtime_ns=bmtime, policy=policy, caller_conv_id=eff_conv, brain_dir=brain_dir, host_cli=host_cli)
            if bperr:
                return {"passed": False, "error": bperr}
            split_map, serr_l = _split_batched_log(raw_log, locked_set)
            if serr_l:
                return {"passed": False, "error": serr_l}
            stg_dir.mkdir(parents=True, exist_ok=True)
            for aid, body in sorted(split_map.items()):
                lp = stg_dir / f"{aid.lower()}-runtime.log"
                atomic_write_text(lp, body, secret_policy="reject")
                lsha = file_sha256(lp)
                record_capture_manifest_entry(state_dir, sid, rnum, acc_id=aid, evidence_file=lp, sha256=lsha, size_bytes=lp.stat().st_size, artifact_role="console_log", channel=bchan, provenance_tier=btier, host_facts_verified=bhf, source_mtime_ns=bmtime, round_scoped=True)
                record_verify_progress(state_dir, sid, rnum, status="in_progress", acc_id=aid, evidence_file=str(lp), sha256=lsha, capture_manifest_required=True, artifact_role="console_log", provenance_tier=btier)
                ingested.append({"acc_id": aid, "out_name": lp.name, "dest": str(lp), "sha256": lsha, "artifact_role": "console_log", "channel": bchan, "provenance_tier": btier, "host_facts_verified": bhf})
        items = batch_manifest.get("items") if isinstance(batch_manifest.get("items"), list) else []
        for it in items:
            if not isinstance(it, Mapping):
                return {"passed": False, "error": "INVALID_BATCH_MANIFEST_ITEM"}
            rec, ierr = _ingest_one_item({**it, "channel": it.get("channel") or bchan}, repo=repo, state_dir=state_dir, sid=sid, rnum=rnum, rdir=rdir, stg_dir=stg_dir, cap=cap, policy=policy, locked_set=locked_set, prepared_ns=prepared_ns, seen_img_shas=seen_shas, caller_conv_id=eff_conv, brain_dir=brain_dir, host_cli=host_cli)
            if ierr or rec is None:
                return {"passed": False, "error": ierr or "INGEST_ITEM_FAILED"}
            ingested.append(rec)
    else:
        rec, ierr = _ingest_one_item({"acc_id": acc_id, "artifact_role": artifact_role, "channel": channel, "source": source, "out_name": out_name, "viewport": viewport, "ui_state": ui_state}, repo=repo, state_dir=state_dir, sid=sid, rnum=rnum, rdir=rdir, stg_dir=stg_dir, cap=cap, policy=policy, locked_set=locked_set, prepared_ns=prepared_ns, seen_img_shas=seen_shas, caller_conv_id=eff_conv, brain_dir=brain_dir, host_cli=host_cli)
        if ierr or rec is None:
            return {"passed": False, "error": ierr or "INGEST_ITEM_FAILED"}
        ingested.append(rec)
    if proxy_items := [r for r in ingested if r["channel"] == "cli_native_proxy"]:
        _mark_attempts_ingested(state_dir, rdir, proxy_items)
    return {"passed": True, "stage_id": sid, "round": rnum, "staging_dir": str(stg_dir), "ingested_count": len(ingested), "ingested": ingested}
def record_visual_audit(repo: Path, state_dir: Path, stage_id: str, doc: Dict[str, Any], *, policy: Mapping[str, Any], role_id: str = "verifier") -> Dict[str, Any]:
    if role_id != "verifier":
        return {"passed": False, "error": f"FORBIDDEN_VISUAL_AUDIT_AUTHOR: role '{role_id}' cannot author visual-audit.json (verifier only)"}
    sid = validate_safe_id(stage_id, "stage_id")
    rnum, _, ctx_doc, err = _find_unsealed_round(state_dir, sid)
    if err or ctx_doc is None or rnum is None:
        return {"passed": False, "error": err or "PHASE1_NOT_PREPARED"}
    if doc.get("schema_version") != "2.4" or not isinstance(doc.get("audits"), list) or not doc["audits"]:
        return {"passed": False, "error": "INVALID_VISUAL_AUDIT_SCHEMA: expect schema_version '2.4' and non-empty audits[]"}
    if redact_secrets(json.dumps(doc, ensure_ascii=False))[1]:
        return {"passed": False, "error": "VISUAL_AUDIT_SECRET_IN_NOTE: secret detected in visual-audit payload"}
    stg_dir = Path(state_dir) / "staging_evidence" / sid / f"round-{rnum:03d}"
    man = load_capture_manifest(state_dir, sid, round_num=rnum) or {}
    arts = man.get("artifacts") if isinstance(man.get("artifacts"), dict) else {}
    seen_keys: set[Tuple[str, str, str]] = set()
    for ent in doc["audits"]:
        if not isinstance(ent, dict):
            return {"passed": False, "error": "INVALID_VISUAL_AUDIT_SCHEMA: entry must be an object"}
        aid, vp, st = str(ent.get("acc_id") or "").strip(), str(ent.get("viewport") or "").strip(), str(ent.get("ui_state") or "default").strip()
        if (aid, vp, st) in seen_keys:
            return {"passed": False, "error": f"VISUAL_AUDIT_DUPLICATE_ACC: duplicate ({aid}, {vp}, {st})"}
        seen_keys.add((aid, vp, st))
        img_rel = str(ent.get("image_path") or "").strip().replace("\\", "/")
        if not img_rel or img_rel not in arts or not (stg_dir / img_rel).is_file():
            return {"passed": False, "error": f"VISUAL_AUDIT_UNINDEXED_IMAGE: '{img_rel}' not in round capture-manifest.json"}
        if not is_int(ent.get("console_errors_count")) or ent["console_errors_count"] < 0 or not is_int(ent.get("failed_network_requests_count")) or ent["failed_network_requests_count"] < 0:
            return {"passed": False, "error": f"VISUAL_AUDIT_MISSING_ERROR_COUNTS: '{aid}' requires non-negative integer counts"}
    out_p = stg_dir / "visual-audit.json"
    if out_p.is_symlink():
        return {"passed": False, "error": "VISUAL_AUDIT_SYMLINK_FORBIDDEN"}
    atomic_write_json(out_p, doc, secret_policy="reject")
    return {"passed": True, "stage_id": sid, "round": rnum, "visual_audit_path": str(out_p), "audits_count": len(doc["audits"])}
resolve_provenance = _resolve_provenance
__all__ = ["ingest_verify_evidence", "record_visual_audit", "register_browser_brief", "resolve_provenance"]
