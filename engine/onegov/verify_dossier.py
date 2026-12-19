from __future__ import annotations

import hmac
import json
import os
import re
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from onegov.common import atomic_write_json, atomic_write_text, canonical_sha256, file_sha256, path_is_within, read_json, utc_now_iso, validate_safe_id
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.spec_audit import parse_acceptance_contract

_EXIT_CODE_RE = re.compile(r"(?m)^#\s*EXIT_CODE:\s*(-?\d+)\s*$")
_ACC_HEADER_RE = re.compile(r"(?m)^#\s*ACC:\s*(ACC-[A-Za-z0-9._-]+)\s*$")
_DESIGN_REF_LINE_RE = re.compile(r"(?im)^\s*(?:[-*]\s+)?(?:\*\*)?(?:design[\s_-]+reference|reference[\s_-]+image)(?:\*\*)?\s*:\s*`?([^`\n]+?)`?\s*$")
_LOG_LOAD_SIGNAL_RE = re.compile(r"(?i)(?:https?://|localhost|127\.0\.0\.1|\[::1\]|document|navigate|GET\s+/|POST\s+/|HTTP/\d|status[:=]\s*\d{3}|=== BEGIN ACC-)")
_CONSOLE_ERR_RE = re.compile(r"(?im)^(?:.*\[(?:console\.)?error\]|.*uncaught\s+(?:type|reference|syntax)?error|.*pageerror\b)")
_NET_FAIL_RE = re.compile(r"(?im)(?:status[:=]\s*[45]\d\d\b|\bHTTP/\d(?:\.\d)?\s+[45]\d\d\b|ERR_CONNECTION_|net::ERR_)")
_EMPTY_REF_VALS = frozenset({"", "none", "n/a", "na", "-"})
_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})


def decode_image_info(raw: bytes) -> Tuple[Optional[Tuple[str, int, int, bool]], Optional[str]]:
    n = len(raw)
    if n >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
        w, h = struct.unpack(">II", raw[16:24])
        pos, idat = 8, bytearray()
        while pos + 12 <= n:
            clen, ctype = struct.unpack(">I", raw[pos : pos + 4])[0], raw[pos + 4 : pos + 8]
            pos += 8
            if ctype == b"IDAT":
                idat.extend(raw[pos : pos + clen])
            pos += clen + 4
            if ctype == b"IEND":
                break
        degen = True
        if idat:
            try:
                s = zlib.decompressobj().decompress(bytes(idat), 65536)
                uniq = set(s)
                degen = (not s) or len(uniq) <= 4 or (len(uniq) <= 8 and (Counter(s).most_common(1)[0][1] / len(s)) >= 0.996)
            except zlib.error:
                degen = True
        if w < 64 or h < 64:
            return None, f"VISUAL_IMAGE_TOO_SMALL: {w}x{h}"
        if degen:
            return ("png", w, h, True), None
        return (("png", w, h, False), None) if n >= 512 else (None, f"VISUAL_IMAGE_TOO_SMALL: {n}B < 512B")
    if n < 512:
        return None, f"VISUAL_IMAGE_TOO_SMALL: {n}B < 512B"
    if raw[:2] == b"\xff\xd8":
        pos = 2
        while pos < n and raw[pos] == 0xFF:
            while pos < n and raw[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            m, pos = raw[pos], pos + 1
            if m in (0xD8, 0x01) or (0xD0 <= m <= 0xD7):
                continue
            if m in (0xD9, 0xDA) or pos + 2 > n or (sl := struct.unpack(">H", raw[pos : pos + 2])[0]) < 2 or pos + sl > n:
                break
            if m in _SOF_MARKERS and sl >= 7 and pos + 7 <= n:
                h, w = struct.unpack(">HH", raw[pos + 3 : pos + 7])
                degen = len(set(raw[24 : min(n, 4096)])) <= 6
                return (("jpeg", w, h, degen), None) if (w >= 64 and h >= 64) else (None, f"VISUAL_IMAGE_TOO_SMALL: {w}x{h}")
            pos += sl
    if n >= 30 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        ck, degen = raw[12:16], (len(set(raw[24 : min(n, 4096)])) <= 6)
        if ck == b"VP8 " and raw[23:26] == b"\x9d\x01\x2a":
            w, h = (v & 0x3FFF for v in struct.unpack("<HH", raw[26:30]))
            return (("webp", w, h, degen), None) if (w >= 64 and h >= 64) else (None, f"VISUAL_IMAGE_TOO_SMALL: {w}x{h}")
        if ck == b"VP8L" and raw[20] == 0x2F:
            bits = struct.unpack("<I", raw[21:25])[0]
            w, h = (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
            return (("webp", w, h, degen), None) if (w >= 64 and h >= 64) else (None, f"VISUAL_IMAGE_TOO_SMALL: {w}x{h}")
        if ck == b"VP8X":
            w, h = int.from_bytes(raw[24:27], "little") + 1, int.from_bytes(raw[27:30], "little") + 1
            return (("webp", w, h, degen), None) if (w >= 64 and h >= 64) else (None, f"VISUAL_IMAGE_TOO_SMALL: {w}x{h}")
    return None, "INVALID_VISUAL_IMAGE_FORMAT: unsupported or corrupt binary image"


def build_locked_design_refs(repo_root: Optional[Path], acc_blocks: Mapping[str, Sequence[str]]) -> Dict[str, Dict[str, str]]:
    if repo_root is None:
        return {}
    repo_real = Path(os.path.realpath(str(repo_root)))
    locked: Dict[str, Dict[str, str]] = {}
    for aid, lines in sorted(acc_blocks.items()):
        for m in _DESIGN_REF_LINE_RE.finditer("\n".join(lines)):
            raw = m.group(1).strip("`* \t").rstrip(".,;:")
            if raw.lower() in _EMPTY_REF_VALS or Path(raw).is_absolute() or ".." in Path(raw).parts:
                continue
            cand = repo_real / raw
            if cand.is_file() and not cand.is_symlink():
                creal = Path(os.path.realpath(str(cand)))
                in_r, rel = path_is_within(creal, repo_real, strict_allow=True)
                if in_r and rel:
                    locked[aid] = {"rel_path": rel, "sha256": file_sha256(creal)}
                    break
    return locked


def _parse_log_signals(fp: Path) -> Dict[str, Any]:
    try:
        txt = fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"has_load_signal": False, "console_errors": 0, "network_failures": 0, "exit_code": None, "header_acc": ""}
    em = _EXIT_CODE_RE.search(txt)
    am = _ACC_HEADER_RE.search(txt)
    return {
        "has_load_signal": bool(_LOG_LOAD_SIGNAL_RE.search(txt)),
        "console_errors": len(_CONSOLE_ERR_RE.findall(txt)),
        "network_failures": len(_NET_FAIL_RE.findall(txt)),
        "exit_code": int(em.group(1)) if em else None,
        "header_acc": am.group(1).strip() if am else "",
    }


def _match_artifact_acc_id(rel: str, fp: Path, locked_ids: Sequence[str], arts: Mapping[str, Any], vis_map: Mapping[str, str]) -> Optional[str]:
    if isinstance(entry := arts.get(rel), dict) and str(entry.get("acc_id") or "").strip() in locked_ids:
        return str(entry["acc_id"]).strip()
    if rel in vis_map and vis_map[rel] in locked_ids:
        return vis_map[rel]
    low = rel.lower()
    for aid in sorted(locked_ids, key=len, reverse=True):
        if aid.lower() in low or aid.lower().replace("-", "_") in low:
            return aid
    if fp.suffix.lower() in (".log", ".txt", ".out", ".err", ".json", ".md"):
        hdr = _parse_log_signals(fp)["header_acc"]
        if hdr in locked_ids:
            return hdr
    return locked_ids[0] if len(locked_ids) == 1 else None


def validate_per_acc_evidence_coverage(
    locked_acc_ids: Sequence[str], ev_dir: Path, ev_files: Sequence[Dict[str, Any]], *,
    manifest: Optional[Mapping[str, Any]] = None, visual_audit: Optional[Mapping[str, Any]] = None,
    acc_blocks: Optional[Mapping[str, Sequence[str]]] = None, verdict: str = "pass",
    capture_attempts: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    locked = list(dict.fromkeys(str(a).strip() for a in locked_acc_ids if str(a).strip()))
    arts = (manifest.get("artifacts") if isinstance(manifest, Mapping) and isinstance(manifest.get("artifacts"), Mapping) else {}) or {}
    vis_map: Dict[str, str] = {}
    if isinstance(visual_audit, Mapping) and isinstance(visual_audit.get("audits"), list):
        for ent in visual_audit["audits"]:
            if isinstance(ent, Mapping) and str(ent.get("acc_id") or "").strip():
                aid = str(ent["acc_id"]).strip()
                for k in ("image_path", "runtime_log_path", "reference_image_path"):
                    if isinstance(ent.get(k), str) and ent[k].strip():
                        vis_map[ent[k].strip().replace("\\", "/")] = aid
    contracts = {aid: parse_acceptance_contract(aid, "\n".join(lines)) for aid, lines in (acc_blocks or {}).items()}
    by_acc: Dict[str, List[Dict[str, Any]]] = {aid: [] for aid in locked}
    ev_refs: List[Dict[str, Any]] = []
    errors: List[str] = []
    ev_p = Path(ev_dir)
    for ef in ev_files:
        rel = str(ef.get("rel_path") or "")
        if rel in ("visual-audit.json", "capture-manifest.json", "acceptance-dossier.json", "acceptance-dossier.md"):
            continue
        fp = ev_p / rel
        aid = _match_artifact_acc_id(rel, fp, locked, arts, vis_map)
        if aid is None:
            continue
        m_ent = arts.get(rel) if isinstance(arts.get(rel), Mapping) else {}
        sig = _parse_log_signals(fp) if fp.suffix.lower() in (".log", ".txt", ".out", ".err") else {}
        exit_c = m_ent.get("exit_code") if isinstance(m_ent.get("exit_code"), int) else sig.get("exit_code")
        rec = {**ef, "acc_id": aid, "artifact_role": str(m_ent.get("artifact_role") or ef.get("kind") or "cli_output"), "channel": str(m_ent.get("channel") or "shell_capture"), "provenance_tier": str(m_ent.get("provenance_tier") or "EP-1"), "host_facts_verified": bool(m_ent.get("host_facts_verified", False)), "exit_code": exit_c, "console_errors": int(sig.get("console_errors") or 0), "network_failures": int(sig.get("network_failures") or 0)}
        by_acc[aid].append(rec)
        ev_refs.append({"subject_id": aid, "kind": ef.get("kind", "cli_output"), "path": rel[:260], "sha256": ef["sha256"], "secret_scanned": True})
        if verdict == "pass" and exit_c is not None:
            exp_exit = int((contracts.get(aid) or {}).get("expected_exit_code", 0))
            if exit_c != exp_exit:
                errors.append(f"NONZERO_PROBE_EXIT_CODE ({aid}): '{rel}' exit_code={exit_c} != expected {exp_exit}")
    if verdict == "pass":
        if missing := [aid for aid in locked if not by_acc[aid]]:
            errors.append(f"MISSING_PER_ACC_EVIDENCE: locked ACC-* lack dedicated 1:1 evidence: {', '.join(missing)}")
        for aid, con in contracts.items():
            if con.get("evidence_kind") == "screenshot_and_log" and aid in by_acc:
                logs = [x for x in by_acc[aid] if x["artifact_role"] in ("console_log", "network_log") or Path(x["rel_path"]).suffix.lower() in (".log", ".txt")]
                if logs and not any(_parse_log_signals(ev_p / x["rel_path"])["has_load_signal"] for x in logs):
                    errors.append(f"STUB_UI_RUNTIME_LOG ({aid}): UI runtime log lacks structured load/request metadata")
        if capture_attempts:
            omitted = [str(a.get("attempt_id") or idx) for idx, a in enumerate(capture_attempts) if not a.get("ingested")]
            if omitted:
                errors.append(f"PROXY_CAPTURE_ATTEMPT_OMITTED: un-ingested proxy capture attempt(s): {', '.join(omitted)}")
    return {"passed": not errors, "errors": errors, "by_acc": by_acc, "evidence_refs": ev_refs}


def _render_dossier_md(doc: Mapping[str, Any]) -> str:
    lines = [
        f"# Acceptance Verification Dossier — `{doc['stage_id']}` (Round {doc['round_number']})",
        "",
        f"- **Execution Mode:** `{doc['execution_mode']}`",
        f"- **Phase 1 Seal Hash:** `{doc['phase1_seal_hash']}`",
        f"- **Stage 2.1 V2 Receipt Hash:** `{doc.get('v2_test_receipt_hash') or 'none'}`",
        f"- **Stage 2.3 Review Seal Hash:** `{doc.get('review_packet_seal_hash') or 'none'}`",
        f"- **Provenance Tiers:** `EP-1={doc['provenance_summary'].get('EP-1', 0)}` · `EP-2={doc['provenance_summary'].get('EP-2', 0)}` · `EP-3={doc['provenance_summary'].get('EP-3', 0)}`",
        "",
        "## Per-Scenario Evidence Matrix",
        "| ACC ID | Verdict | Channels | Provenance | Artifacts | Runtime Errors |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in doc.get("per_acc_matrix") or []:
        lines.append(f"| `{row['acc_id']}` | `{row['verdict']}` | `{','.join(row.get('channels') or [])}` | `{','.join(row.get('provenance_tiers') or [])}` | {len(row.get('artifact_hashes') or {})} | {row.get('runtime_errors', 0)} |")
    if doc.get("ratchet_lineage"):
        lines.extend(["", "## Closed Defect Ratchet Lineage", "| Defect ID | Pre-Fix SHA | Ratchet Receipt |", "| --- | --- | --- |"])
        for rl in doc["ratchet_lineage"]:
            lines.append(f"| `{rl.get('defect_id', '')}` | `{rl.get('pre_fix_sha', '')}` | `{rl.get('receipt_ref', '')}` |")
    return "\n".join(lines) + "\n"


def resolve_stage2_lineage_hashes(state_dir: Path, commit_sha: str = "") -> Tuple[str, str]:
    sd, csha = Path(state_dir), (commit_sha or "").strip()
    v2_p, v2_h, rev_h = sd / "gates" / "v2-test-summary.json", "", ""
    if v2_p.is_file() and not v2_p.is_symlink() and isinstance(vdoc := read_json(v2_p, default=None), dict) and verify_record_hmac(vdoc, sd, sig_field="receipt_hmac")[0]:
        v_sha = str(vdoc.get("commit_sha") or "").strip()
        if not csha or (v_sha and v_sha == csha):
            v2_h = file_sha256(v2_p)
    hdir = sd / "handoffs"
    if hdir.is_dir() and not hdir.is_symlink():
        for fp in sorted(hdir.glob("review_packet.*.code.sealed.json")):
            if not fp.is_symlink() and isinstance(rdoc := read_json(fp, default=None), dict) and verify_record_hmac(rdoc, sd, sig_field="receipt_hmac")[0]:
                if not csha or str(rdoc.get("head_sha") or "").strip() == csha:
                    rev_h = file_sha256(fp)
                    break
    return v2_h, rev_h


def _infer_execution_mode(by_acc: Mapping[str, Sequence[Mapping[str, Any]]]) -> str:
    chans = {str(it.get("channel") or "") for items in by_acc.values() for it in items}
    if "cli_native_proxy" in chans:
        return "orchestrator_blind_proxy"
    if "cli_native_browser" in chans:
        return "direct_verifier_native"
    if "mcp_browser" in chans:
        return "mcp_browser"
    return "core_headless"


def compile_acceptance_dossier(
    state_dir: Path, stage_id: str, round_num: int, *, seal_doc: Mapping[str, Any], seal_hash: str,
    by_acc: Mapping[str, Sequence[Mapping[str, Any]]], execution_mode: str = "auto",
    v2_test_receipt_hash: str = "", review_packet_seal_hash: str = "",
    capture_attempts_total: int = 0, capture_attempts_ingested: int = 0,
    ratchet_lineage: Sequence[Mapping[str, Any]] = (),
    visual_audit: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    sid, rnum = validate_safe_id(stage_id, "stage_id"), max(1, int(round_num))
    rdir = Path(state_dir) / "verify" / sid / "rounds" / f"round-{rnum:03d}"
    md_p, js_p = rdir / "acceptance-dossier.md", rdir / "acceptance-dossier.json"
    if any(p.is_symlink() for p in (rdir, md_p, js_p)):
        raise ValueError(f"DOSSIER_SYMLINK_FORBIDDEN: symlink detected in '{rdir}'")
    auto_v2, auto_rev = resolve_stage2_lineage_hashes(Path(state_dir), str(seal_doc.get("target_commit_sha") or ""))
    eff_v2, eff_rev = (v2_test_receipt_hash or auto_v2), (review_packet_seal_hash or auto_rev)
    eff_mode = _infer_execution_mode(by_acc) if execution_mode == "auto" else execution_mode
    prov_sum = {"EP-1": 0, "EP-2": 0, "EP-3": 0}
    va_errs: Dict[str, int] = {}
    if isinstance(visual_audit, Mapping) and isinstance(visual_audit.get("audits"), list):
        for ent in visual_audit["audits"]:
            if isinstance(ent, Mapping) and (va_aid := str(ent.get("acc_id") or "").strip()):
                va_errs[va_aid] = va_errs.get(va_aid, 0) + int(ent.get("console_errors_count") or 0) + int(ent.get("failed_network_requests_count") or 0)
    matrix: List[Dict[str, Any]] = []
    verdict = str((seal_doc.get("payload") or {}).get("verdict") or "pass")
    for aid, items in sorted(by_acc.items()):
        chans, tiers, hashes, log_errs = [], [], {}, 0
        for it in items:
            pt = str(it.get("provenance_tier") or "EP-1")
            prov_sum[pt] = prov_sum.get(pt, 0) + 1
            if (ch := str(it.get("channel") or "shell_capture")) not in chans:
                chans.append(ch)
            if pt not in tiers:
                tiers.append(pt)
            hashes[str(it.get("rel_path") or "")] = str(it.get("sha256") or "")
            log_errs += int(it.get("console_errors") or 0) + int(it.get("network_failures") or 0)
        matrix.append({"acc_id": aid, "verdict": verdict, "channels": chans, "provenance_tiers": tiers, "artifact_hashes": hashes, "runtime_errors": max(log_errs, va_errs.get(aid, 0))})
    draft: Dict[str, Any] = {
        "schema_version": "2.4", "stage_id": sid, "round_number": rnum, "execution_mode": eff_mode,
        "phase1_seal_hash": str(seal_hash).strip().lower(), "v2_test_receipt_hash": eff_v2 or ("0" * 64),
        "review_packet_seal_hash": eff_rev or None,
        "provenance_summary": {**prov_sum, "capture_attempts_total": int(capture_attempts_total), "capture_attempts_ingested": int(capture_attempts_ingested)},
        "per_acc_matrix": matrix, "ratchet_lineage": list(ratchet_lineage), "compiled_at_utc": utc_now_iso(),
    }
    md_text = _render_dossier_md(draft)
    atomic_write_text(md_p, md_text, secret_policy="redact")
    md_sha = file_sha256(md_p)
    body = {**draft, "dossier_md_sha256": md_sha}
    signed = {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}
    atomic_write_json(js_p, signed, secret_policy="redact")
    return {"dossier_path": str(js_p), "dossier_md_path": str(md_p), "dossier_json_sha256": file_sha256(js_p), "dossier_md_sha256": md_sha, "provenance_summary": prov_sum}


def verify_acceptance_dossier(state_dir: Path, stage_id: str, round_num: int, *, expected_seal_hash: str = "") -> Dict[str, Any]:
    sid, rnum = validate_safe_id(stage_id, "stage_id"), max(1, int(round_num))
    rdir = Path(state_dir) / "verify" / sid / "rounds" / f"round-{rnum:03d}"
    md_p, js_p = rdir / "acceptance-dossier.md", rdir / "acceptance-dossier.json"
    if any(p.is_symlink() for p in (rdir, md_p, js_p)):
        return {"passed": False, "error": "DOSSIER_SYMLINK_FORBIDDEN"}
    if not js_p.is_file() or not md_p.is_file():
        return {"passed": False, "error": f"ACCEPTANCE_DOSSIER_MISSING: missing dossier in '{rdir}'"}
    doc = read_json(js_p, default=None)
    if not isinstance(doc, dict) or not verify_record_hmac(doc, state_dir, sig_field="receipt_hmac")[0]:
        return {"passed": False, "error": "ACCEPTANCE_DOSSIER_HMAC_INVALID"}
    if expected_seal_hash and not hmac.compare_digest(str(doc.get("phase1_seal_hash") or "").lower(), expected_seal_hash.strip().lower()):
        return {"passed": False, "error": "ACCEPTANCE_DOSSIER_SEAL_MISMATCH"}
    exp_md = str(doc.get("dossier_md_sha256") or "").strip().lower()
    if not exp_md or not hmac.compare_digest(file_sha256(md_p), exp_md):
        return {"passed": False, "error": "ACCEPTANCE_DOSSIER_MD_TAMPERED"}
    return {"passed": True, "dossier_path": str(js_p), "dossier_json_sha256": file_sha256(js_p), "dossier_md_sha256": exp_md, "provenance_summary": doc.get("provenance_summary") or {}}


__all__ = ["build_locked_design_refs", "compile_acceptance_dossier", "decode_image_info", "resolve_stage2_lineage_hashes", "validate_per_acc_evidence_coverage", "verify_acceptance_dossier"]
