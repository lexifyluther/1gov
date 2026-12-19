from __future__ import annotations

import hashlib, hmac, json, os, re, struct, sys, zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

_PS = Path(__file__).resolve().parents
for _p in (*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine"):
    if (_p / "onegov" / "common.py").is_file():
        str(_p) in sys.path or sys.path.insert(0, str(_p))
        break

from onegov.common import is_int, path_is_within, redact_secrets
from onegov.platform_compat import has_windows_drive_prefix
from onegov.verify_dossier import _parse_log_signals

REQUIRED_VISUAL_AXES: Tuple[str, ...] = ("alignment_ok", "no_clipping_or_overflow", "no_i18n_or_placeholder_leak", "visual_hierarchy_ok", "intent_fidelity_ok")
IMAGE_EXTS, MIN_IMAGE_BYTES, MIN_IMAGE_DIM = frozenset({".png", ".jpg", ".jpeg", ".webp"}), 512, 64
_ID_CORE = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_ACC_ID_RE = re.compile(rf"\AACC-{_ID_CORE}\Z")
_ACC_HEAD_RE = re.compile(rf"^(#{{1,6}})\s+(?:\*\*)?(ACC-{_ID_CORE})(?:\*\*)?(?=\s|$|[:—\-–\[(\)])")
_ACC_BUL_RE = re.compile(rf"^(\s*)-\s+(?:\[[ xX]\]\s+)?(?:\*\*)?(ACC-{_ID_CORE})(?:\*\*)?(?=\s*[:—\-–\[]|\s+\S)")
_PLAIN_ACC_RE = re.compile(r"(?<![A-Za-z0-9_./\\-])ACC-[A-Za-z0-9._-]+\b")
_EVIDENCE_SUFFIX_RE = re.compile(r"\.(?:log|json|png|jpg|jpeg|webp|txt|md|out|err|har|csv|mp4|webm|wav|mp3|yaml|yml|plan|tfplan|py|ts|js)\Z", re.I)
_ANY_HEAD_RE = re.compile(r"^(#{1,6})\s+")
_EV_KIND_RE = re.compile(r"^\s*(?:-\s+)?(?:\*\*)?evidence[\s_-]+kind(?:\s*\([^)]*\))?(?:\*\*)?\s*:\s*(?:\*\*)?(.+)$", re.I | re.M)
_DESIGN_REF_RE = re.compile(r"^\s*(?:-\s+)?(?:\*\*)?(?:design[\s_-]+reference|reference[\s_-]+image|figma|mockup)(?:\s*\([^)]*\))?(?:\*\*)?\s*:\s*(?:\*\*)?(.+)$", re.I | re.M)
_EMPTY_REF_VALS = frozenset({"", "none", "n/a", "na", "-"})
_VIEWPORT_RE = re.compile(r"\A([1-9]\d{1,4})[xX]([1-9]\d{1,4})\Z")
_UI_STATE_RE = re.compile(r"\A[A-Za-z0-9._-]{1,40}\Z")
_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})


def _strip_comments_and_fences(text: str) -> str:
    cleaned = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    out, fence = [], None
    for ln in cleaned.splitlines():
        s = ln.lstrip()
        if fence is None:
            m = re.match(r"^(`{3,}|~{3,})", s)
            fence = (m.group(1)[0], len(m.group(1))) if m else None
            out.append("" if fence else ln)
        else:
            fence = None if re.match(rf"^{re.escape(fence[0])}{{{fence[1]},}}\s*$", s) else fence
            out.append("")
    return "\n".join(out)


def _clean_acc_id(raw: str) -> Optional[str]:
    aid = raw.rstrip(".,;:")
    return aid if (_ACC_ID_RE.match(aid) and not _EVIDENCE_SUFFIX_RE.search(aid)) else None


def _parse_acc_blocks(acc_text: str) -> Dict[str, List[str]]:
    blocks: Dict[str, List[str]] = {}
    cur: Optional[Tuple[str, int, str]] = None
    for ln in _strip_comments_and_fences(acc_text or "").splitlines():
        hm, ah, bm = _ACC_HEAD_RE.match(ln), _ANY_HEAD_RE.match(ln), _ACC_BUL_RE.match(ln)
        if hm and (aid := _clean_acc_id(hm.group(2))):
            cur = (aid, len(hm.group(1)), "h")
            blocks.setdefault(cur[0], []).append(ln)
        elif ah:
            if cur and (cur[2] == "b" or len(ah.group(1)) <= cur[1]):
                cur = None
        elif bm and (bid := _clean_acc_id(bm.group(2))):
            ind = len(bm.group(1))
            cur = cur if (cur and cur[2] == "b" and ind > cur[1]) else (bid, ind, "b")
            blocks.setdefault(cur[0], []).append(ln)
        elif cur and cur[2] == "b" and (not ln.strip() or (len(ln) - len(ln.lstrip(" "))) <= cur[1]):
            cur = None
        elif cur:
            blocks[cur[0]].append(ln)
    return blocks


def extract_locked_acc_ids(acc_text: str) -> List[str]:
    if blocks := _parse_acc_blocks(acc_text):
        return sorted(blocks)
    cleaned = _strip_comments_and_fences(acc_text or "")
    return sorted({aid for m in _PLAIN_ACC_RE.finditer(cleaned) if (aid := _clean_acc_id(m.group(0)))})


def _is_visual_block(lines: Sequence[str]) -> bool:
    m = _EV_KIND_RE.search("\n".join(lines))
    return bool(m and (toks := m.group(1).strip().strip("`").split()) and toks[0].strip("`.,;:").lower() == "screenshot_and_log")


def extract_visual_acc_ids(acc_text: str) -> List[str]:
    return [aid for aid, lines in sorted(_parse_acc_blocks(acc_text).items()) if _is_visual_block(lines)]


def extract_visual_reference_acc_ids(acc_text: str) -> List[str]:
    has_ref = lambda body: any(m.group(1).strip("`* \t").rstrip(".,;:").strip("`* \t").lower() not in _EMPTY_REF_VALS for m in _DESIGN_REF_RE.finditer(body))
    return [aid for aid, lines in sorted(_parse_acc_blocks(acc_text).items()) if _is_visual_block(lines) and has_ref("\n".join(lines))]


def _decode_image_dims(raw: bytes) -> Optional[Tuple[str, int, int]]:
    n = len(raw)
    if n >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">I", raw[8:12])[0] == 13 and raw[12:16] == b"IHDR":
        w, h = struct.unpack(">II", raw[16:24])
        return ("png", w, h) if (w > 0 and h > 0) else None
    if n >= 4 and raw[:2] == b"\xff\xd8":
        pos = 2
        while pos < n and raw[pos] == 0xFF:
            while pos < n and raw[pos] == 0xFF:
                pos += 1
            if pos >= n:
                return None
            marker, pos = raw[pos], pos + 1
            if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if marker in (0xD9, 0xDA) or pos + 2 > n or (seg_len := struct.unpack(">H", raw[pos : pos + 2])[0]) < 2 or pos + seg_len > n:
                return None
            if marker in _SOF_MARKERS:
                if seg_len < 7 or pos + 7 > n:
                    return None
                h, w = struct.unpack(">HH", raw[pos + 3 : pos + 7])
                return ("jpeg", w, h) if (w > 0 and h > 0) else None
            pos += seg_len
        return None
    if n >= 25 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        chunk = raw[12:16]
        if chunk == b"VP8 " and n >= 30 and raw[23:26] == b"\x9d\x01\x2a":
            w, h = (v & 0x3FFF for v in struct.unpack("<HH", raw[26:30]))
            return ("webp", w, h) if (w > 0 and h > 0) else None
        if chunk == b"VP8L" and raw[20] == 0x2F:
            bits = struct.unpack("<I", raw[21:25])[0]
            return ("webp", (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
        if chunk == b"VP8X" and n >= 30 and struct.unpack("<I", raw[16:20])[0] >= 10:
            return ("webp", int.from_bytes(raw[24:27], "little") + 1, int.from_bytes(raw[27:30], "little") + 1)
    return None


def _is_degenerate_png(raw: bytes) -> bool:
    pos, idat = 8, bytearray()
    while pos + 12 <= len(raw):
        clen, ctype = struct.unpack(">I", raw[pos : pos + 4])[0], raw[pos + 4 : pos + 8]
        pos += 8
        if ctype == b"IDAT":
            idat.extend(raw[pos : pos + clen])
        pos += clen + 4
        if ctype == b"IEND":
            break
    if not idat:
        return True
    try:
        sample = zlib.decompressobj().decompress(bytes(idat), 65536)
    except zlib.error:
        return True
    if not sample:
        return True
    uniq = set(sample)
    if len(uniq) <= 4:
        return True
    top_cnt = Counter(sample).most_common(1)[0][1]
    return len(uniq) <= 8 and (top_cnt / len(sample)) >= 0.996


def inspect_image_binary(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    fp = Path(path)
    if not fp.is_file():
        return None, f"INVALID_VISUAL_IMAGE_FORMAT: missing image '{fp.name}'"
    try:
        raw = fp.read_bytes()
    except OSError as exc:
        return None, f"INVALID_VISUAL_IMAGE_FORMAT: unreadable image '{fp.name}': {exc}"
    if (decoded := _decode_image_dims(raw)) is None:
        return None, f"INVALID_VISUAL_IMAGE_FORMAT: '{fp.name}' is not a valid PNG, JPEG, or WebP binary image"
    fmt, w, h = decoded
    if len(raw) < MIN_IMAGE_BYTES or w < MIN_IMAGE_DIM or h < MIN_IMAGE_DIM:
        return None, f"VISUAL_IMAGE_TOO_SMALL: '{fp.name}' is {w}x{h} ({len(raw)}B); require >={MIN_IMAGE_DIM}x{MIN_IMAGE_DIM} and >={MIN_IMAGE_BYTES}B"
    degen = _is_degenerate_png(raw) if fmt == "png" else (len(set(raw[24 : min(len(raw), 4096)])) <= 6)
    return {"format": fmt, "width": w, "height": h, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "degenerate": degen}, None


def _resolve_audit_image(raw: Any, ev_real: Path, err_code: str, aid: str) -> Tuple[Optional[Path], Optional[str], bool, Optional[str]]:
    if not isinstance(raw, str) or not raw.strip():
        return None, None, False, f"{err_code}: invalid image path for '{aid}'"
    norm = raw.strip().replace("\\", "/")
    if Path(norm).is_absolute() or has_windows_drive_prefix(norm) or ".." in Path(norm).parts:
        return None, None, False, f"{err_code}: traversal or absolute path '{raw}' for '{aid}'"
    cand_p = ev_real / norm
    parts = cand_p.relative_to(ev_real).parts
    is_sym = any(ev_real.joinpath(*parts[:i]).is_symlink() for i in range(1, len(parts) + 1))
    cand_real = Path(os.path.realpath(str(cand_p)))
    inside, rel = path_is_within(cand_real, ev_real, strict_allow=True)
    if not inside or not rel or cand_real.suffix.lower() not in IMAGE_EXTS:
        return None, None, is_sym, f"{err_code}: '{raw}' is not a valid image inside evidence_dir"
    return cand_real, rel, is_sym, None


def _validate_note(raw: Any, aid: str, err_code: str, field: str) -> Optional[str]:
    if not isinstance(raw, str) or not (5 <= len(raw.strip()) <= 160):
        return f"{err_code}: '{aid}' {field} must be 5..160 chars"
    return f"VISUAL_AUDIT_SECRET_IN_NOTE: secret detected in {field} for '{aid}'" if redact_secrets(raw)[1] else None


def _validate_reference_parity(
    entry: Dict[str, Any], aid: str, ev_real: Path, valid_imgs: Dict[str, Dict[str, Any]],
    img_real: Path, img_rel: str, img_sym: bool, ref_id_set: Set[str],
    locked_design_refs: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> Tuple[List[Dict[str, str]], bool, Optional[str]]:
    if not (aid in ref_id_set or entry.get("reference_image_path") is not None or "design_reference_parity" in entry):
        if img_sym:
            return [], False, f"VISUAL_AUDIT_INVALID_IMAGE_PATH: symlink forbidden for image_path on '{aid}'"
        opt_note = entry.get("reference_diff_note")
        return ([], False, _validate_note(opt_note, aid, "VISUAL_AUDIT_MISSING_REFERENCE_DIFF_NOTE", "reference_diff_note")) if opt_note is not None else ([], False, None)
    raw_ref = entry.get("reference_image_path")
    if raw_ref is None or (isinstance(raw_ref, str) and not raw_ref.strip()):
        return [], False, f"VISUAL_AUDIT_MISSING_REFERENCE_IMAGE: reference_image_path required for '{aid}'"
    ref_real, ref_rel, ref_sym, rerr = _resolve_audit_image(raw_ref, ev_real, "VISUAL_AUDIT_INVALID_REFERENCE_IMAGE_PATH", aid)
    if rerr or ref_real is None or ref_rel is None:
        return [], False, rerr or f"VISUAL_AUDIT_INVALID_REFERENCE_IMAGE_PATH: invalid reference_image_path for '{aid}'"
    if img_sym or ref_sym:
        return [], False, f"VISUAL_AUDIT_REFERENCE_SAME_AS_CAPTURE: symlink forbidden on capture or reference image for '{aid}'"
    if ref_rel not in valid_imgs:
        return [], False, f"VISUAL_AUDIT_INVALID_REFERENCE_IMAGE_PATH: '{raw_ref}' is not a validated image inside evidence_dir"
    if ref_real == img_real or valid_imgs[ref_rel]["sha256"] == valid_imgs[img_rel]["sha256"]:
        return [], False, f"VISUAL_AUDIT_REFERENCE_SAME_AS_CAPTURE: reference_image_path must differ from image_path in path and content for '{aid}'"
    if isinstance(locked_design_refs, Mapping) and isinstance(lref := locked_design_refs.get(aid), Mapping) and (lsha := str(lref.get("sha256") or "").strip().lower()):
        if not hmac.compare_digest(valid_imgs[ref_rel]["sha256"], lsha):
            return [], False, f"VISUAL_AUDIT_LOCKED_REFERENCE_MISMATCH: reference image for '{aid}' does not match locked Design Reference SHA-256"
    if not isinstance(parity := entry.get("design_reference_parity"), bool):
        return [], False, f"VISUAL_AUDIT_INVALID_AXIS: '{aid}.design_reference_parity' must be boolean"
    raw_diff = entry.get("reference_diff_note")
    if (parity is False or (raw_diff is not None and (not isinstance(raw_diff, str) or raw_diff.strip()))) and (derr := _validate_note(raw_diff, aid, "VISUAL_AUDIT_MISSING_REFERENCE_DIFF_NOTE", "reference_diff_note")):
        return [], False, derr
    return ([{"acc_id": aid, "axis": "design_reference_parity"}] if parity is False else []), True, None


def _check_v24_entry_strict(
    entry: Dict[str, Any], aid: str, vp_m: re.Match[str], ui_state: str, ev_real: Path,
    meta: Dict[str, Any], seen_img_shas: Dict[str, Tuple[str, str, str]], verdict: str,
) -> Optional[str]:
    vp_w, vp_h = int(vp_m.group(1)), int(vp_m.group(2))
    w, h = int(meta["width"]), int(meta["height"])
    if not any(abs(w - round(vp_w * d)) <= 4 and (abs(h - round(vp_h * d)) <= 4 or h >= round(vp_h * d)) for d in (1, 1.25, 1.5, 1.75, 2, 2.5, 3)):
        return f"VISUAL_IMAGE_VIEWPORT_MISMATCH: '{aid}' image {w}x{h} does not match viewport {vp_w}x{vp_h} at supported DPR"
    if meta.get("degenerate"):
        return f"VISUAL_IMAGE_BLANK_OR_DEGENERATE: '{aid}' screenshot appears blank or solid-color"
    key, sha = (aid, f"{vp_w}x{vp_h}", ui_state), str(meta["sha256"])
    if sha in seen_img_shas and seen_img_shas[sha] != key and not bool(entry.get("shared_baseline_exempt")):
        return f"VISUAL_AUDIT_DUPLICATE_SCREENSHOT_HASH: '{aid}' ({vp_w}x{vp_h}|{ui_state}) duplicates {seen_img_shas[sha]}"
    seen_img_shas[sha] = key
    ce, fn = entry.get("console_errors_count"), entry.get("failed_network_requests_count")
    if not is_int(ce) or ce < 0 or not is_int(fn) or fn < 0:
        return f"VISUAL_AUDIT_MISSING_ERROR_COUNTS: '{aid}' requires non-negative integer console_errors_count and failed_network_requests_count"
    if isinstance(rlp := entry.get("runtime_log_path"), str) and rlp.strip():
        norm = rlp.strip().replace("\\", "/")
        cand = ev_real / norm
        if Path(norm).is_absolute() or has_windows_drive_prefix(norm) or ".." in Path(norm).parts or not cand.is_file() or cand.is_symlink() or not path_is_within(Path(os.path.realpath(str(cand))), ev_real, strict_allow=True)[0]:
            return f"VISUAL_AUDIT_INVALID_RUNTIME_LOG: '{aid}' runtime_log_path '{rlp}' invalid"
        sig = _parse_log_signals(cand)
        if sig["console_errors"] > ce or sig["network_failures"] > fn:
            return f"VISUAL_AUDIT_LOG_ERROR_MISMATCH: '{aid}' log has console={sig['console_errors']}/net={sig['network_failures']} > declared {ce}/{fn}"
    if verdict == "pass" and (ce > 0 or fn > 0) and not bool(entry.get("errors_budget_exempt")):
        return f"VISUAL_AUDIT_RUNTIME_ERRORS_EXCEEDED: '{aid}' console_errors={ce}, failed_network={fn} for pass verdict"
    return None


def _validate_audit_entry(
    entry: Any, ev_real: Path, valid_imgs: Dict[str, Dict[str, Any]], seen_acc: Set[str],
    seen_keys: Set[Tuple[str, str, str]], seen_img_shas: Dict[str, Tuple[str, str, str]],
    ref_id_set: Set[str], is_v24: bool, verdict: str,
    locked_design_refs: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> Tuple[List[Dict[str, str]], bool, Optional[str]]:
    if not isinstance(entry, dict):
        return [], False, "INVALID_VISUAL_AUDIT_SCHEMA: each audit entry must be a JSON object"
    if not isinstance(raw_aid := entry.get("acc_id"), str) or not _ACC_ID_RE.match(aid := raw_aid.strip()):
        return [], False, f"VISUAL_AUDIT_INVALID_ACC_ID: invalid acc_id {raw_aid!r}"
    if not isinstance(vp := entry.get("viewport"), str) or not (vp_m := _VIEWPORT_RE.match(vp.strip())):
        return [], False, f"VISUAL_AUDIT_INVALID_VIEWPORT: '{aid}' requires WxH viewport (got {vp!r})"
    ui_state = str(entry.get("ui_state") or "default").strip()
    if not _UI_STATE_RE.match(ui_state):
        return [], False, f"VISUAL_AUDIT_INVALID_UI_STATE: '{aid}' invalid ui_state {ui_state!r}"
    key = (aid, f"{vp_m.group(1)}x{vp_m.group(2)}", ui_state)
    if (not is_v24 and aid in seen_acc) or (is_v24 and key in seen_keys):
        return [], False, f"VISUAL_AUDIT_DUPLICATE_ACC: duplicate audit entry for '{key if is_v24 else aid}'"
    img_real, rel, img_sym, ierr = _resolve_audit_image(entry.get("image_path"), ev_real, "VISUAL_AUDIT_INVALID_IMAGE_PATH", aid)
    if ierr or img_real is None or rel is None or rel not in valid_imgs:
        return [], False, ierr or f"VISUAL_AUDIT_INVALID_IMAGE_PATH: '{entry.get('image_path')}' is not a validated image inside evidence_dir"
    if nerr := _validate_note(entry.get("note") if "note" in entry else entry.get("notes"), aid, "VISUAL_AUDIT_INVALID_NOTE", "visual-audit note"):
        return [], False, nerr
    if is_v24 and (serr := _check_v24_entry_strict(entry, aid, vp_m, ui_state, ev_real, valid_imgs[rel], seen_img_shas, verdict)):
        return [], False, serr
    failed: List[Dict[str, str]] = []
    for axis in REQUIRED_VISUAL_AXES:
        if not isinstance(val := entry.get(axis), bool):
            return [], False, f"VISUAL_AUDIT_INVALID_AXIS: '{aid}.{axis}' must be boolean"
        if val is False:
            failed.append({"acc_id": aid, "axis": axis})
    ref_failed, ref_checked, rerr = _validate_reference_parity(entry, aid, ev_real, valid_imgs, img_real, rel, img_sym, ref_id_set, locked_design_refs)
    if rerr:
        return [], False, rerr
    seen_acc.add(aid)
    seen_keys.add(key)
    return failed + ref_failed, ref_checked, None


def validate_visual_evidence(
    ev_dir: Path, visual_acc_ids: Sequence[str], verdict: str, *,
    visual_reference_acc_ids: Sequence[str] = (),
    locked_design_refs: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> Dict[str, Any]:
    ref_ids = sorted({str(x).strip() for x in (visual_reference_acc_ids or ()) if str(x).strip()})
    req_ids = sorted({*(str(x).strip() for x in (visual_acc_ids or ()) if str(x).strip()), *ref_ids})
    if not req_ids:
        return {"passed": True, "required": False, "visual_acc_ids": [], "visual_reference_acc_ids": [], "validated_images": [], "audits_verified": 0, "reference_parity_checked": 0}
    fail = lambda err, **kw: {"passed": False, "required": True, "error": err, "visual_acc_ids": req_ids, "visual_reference_acc_ids": ref_ids, **kw}
    if verdict not in ("pass", "fail", "quarantined_fraud"):
        return fail(f"INVALID_VERDICT: expected 'pass', 'fail', or 'quarantined_fraud', got {verdict!r}")
    ev_real = Path(os.path.realpath(str(ev_dir)))
    if not ev_real.is_dir():
        return fail(f"EVIDENCE_DIR_NOT_FOUND: {ev_dir}")
    valid_imgs: Dict[str, Dict[str, Any]] = {}
    for fp in sorted(p for p in ev_real.rglob("*") if p.is_file() and p.suffix.lower() in IMAGE_EXTS):
        fp_real = Path(os.path.realpath(str(fp)))
        inside, rel = path_is_within(fp_real, ev_real, strict_allow=True)
        if not inside or not rel:
            return fail(f"VISUAL_IMAGE_ESCAPE: '{fp.name}' escapes evidence_dir")
        meta, err = inspect_image_binary(fp_real)
        if err or meta is None:
            return fail(err or "INVALID_VISUAL_IMAGE_FORMAT")
        valid_imgs[rel] = {**meta, "rel_path": rel}
    if not valid_imgs:
        return fail("MISSING_VISUAL_SCREENSHOT: require >=1 valid PNG/JPEG/WebP screenshot")
    audit_p, audit_real = ev_real / "visual-audit.json", Path(os.path.realpath(str(ev_real / "visual-audit.json")))
    if not audit_p.is_file() or audit_p.is_symlink() or not path_is_within(audit_real, ev_real, strict_allow=True)[0]:
        return fail("MISSING_VISUAL_AUDIT_JSON: visual-audit.json required in evidence_dir")
    try:
        doc = json.loads(audit_real.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return fail(f"INVALID_VISUAL_AUDIT_JSON: {exc}")
    if not isinstance(doc, dict) or doc.get("schema_version") not in ("2.2", "2.3", "2.4") or not isinstance(doc.get("audits"), list) or not doc["audits"]:
        return fail("INVALID_VISUAL_AUDIT_SCHEMA: expect schema_version in ('2.2','2.3','2.4') and non-empty audits[]")
    if "display_isolation" in doc and (not isinstance(doc["display_isolation"], dict) or not isinstance(doc["display_isolation"].get("mode"), str)):
        return fail("INVALID_VISUAL_AUDIT_SCHEMA: display_isolation must be an object with string mode")
    is_v24 = True
    seen_acc, seen_keys, seen_shas, failed_checks, ref_checked, ref_set = set(), set(), {}, [], 0, set(ref_ids)
    for entry in doc["audits"]:
        entry_failed, is_ref, err = _validate_audit_entry(entry, ev_real, valid_imgs, seen_acc, seen_keys, seen_shas, ref_set, is_v24, verdict, locked_design_refs)
        if err:
            return fail(err)
        failed_checks.extend(entry_failed)
        ref_checked += int(is_ref)
    if missing := sorted(set(req_ids) - seen_acc):
        return fail(f"VISUAL_AUDIT_MISSING_ACC: missing entries for {', '.join(missing)}", missing_visual_acc_ids=missing)
    if verdict == "pass" and failed_checks:
        return fail("VISUAL_AUDIT_CHECK_FAILED_FOR_PASS_VERDICT: all 5 visual axes and design_reference_parity must be true for --verdict pass", failed_checks=failed_checks)
    return {"passed": True, "required": True, "visual_acc_ids": req_ids, "visual_reference_acc_ids": ref_ids, "validated_images": list(valid_imgs.values()), "audits_verified": len(seen_keys if is_v24 else seen_acc), "reference_parity_checked": ref_checked, "failed_checks": failed_checks, "audit_doc": doc}
