"""1GOV Stage 2.4 — Pure-Stdlib Visual Binary Image & 5-Axis Anti-Forgery Audit."""
from __future__ import annotations

import json, os, re, struct, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_PS = Path(__file__).resolve().parents
for _p in (
    *([_PS[3] / "engine"] if len(_PS) > 3 else []),
    *([_PS[2] / "_shared"] if len(_PS) > 2 else []),
    Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine",
):
    if (_p / "onegov" / "common.py").is_file():
        if str(_p) not in sys.path:
            sys.path.insert(0, str(_p))
        break

from onegov.common import path_is_within, redact_secrets

REQUIRED_VISUAL_AXES: Tuple[str, ...] = (
    "alignment_ok", "no_clipping_or_overflow", "no_i18n_or_placeholder_leak",
    "visual_hierarchy_ok", "intent_fidelity_ok",
)
IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
MIN_IMAGE_BYTES, MIN_IMAGE_DIM = 512, 64
_ID_CORE = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_ACC_ID_RE = re.compile(rf"\AACC-{_ID_CORE}\Z")
_ACC_HEAD_RE = re.compile(rf"^(#{{1,6}})\s+(?:\*\*)?(ACC-{_ID_CORE})(?:\*\*)?(?=\s|$|[:—\-–\[(\)])")
_ACC_BUL_RE = re.compile(rf"^(\s*)-\s+(?:\[[ xX]\]\s+)?(?:\*\*)?(ACC-{_ID_CORE})(?:\*\*)?(?=\s*[:—\-–\[]|\s+\S)")
_ANY_HEAD_RE = re.compile(r"^(#{1,6})\s+")
_EV_KIND_RE = re.compile(r"^\s*(?:-\s+)?(?:\*\*)?evidence[\s_-]+kind(?:\s*\([^)]*\))?(?:\*\*)?\s*:\s*(?:\*\*)?(.+)$", re.I | re.M)
_VIEWPORT_RE = re.compile(r"\A[1-9]\d{1,4}[xX][1-9]\d{1,4}\Z")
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


def extract_visual_acc_ids(acc_text: str) -> List[str]:
    blocks: Dict[str, List[str]] = {}
    cur: Optional[Tuple[str, int, str]] = None
    for ln in _strip_comments_and_fences(acc_text or "").splitlines():
        hm, ah, bm = _ACC_HEAD_RE.match(ln), _ANY_HEAD_RE.match(ln), _ACC_BUL_RE.match(ln)
        if hm:
            cur = (hm.group(2), len(hm.group(1)), "h")
            blocks.setdefault(cur[0], []).append(ln)
        elif ah:
            if cur and (cur[2] == "b" or len(ah.group(1)) <= cur[1]):
                cur = None
        elif bm:
            ind = len(bm.group(1))
            cur = cur if (cur and cur[2] == "b" and ind > cur[1]) else (bm.group(2), ind, "b")
            blocks.setdefault(cur[0], []).append(ln)
        elif cur and cur[2] == "b":
            if not ln.strip() or (len(ln) - len(ln.lstrip(" "))) <= cur[1]:
                cur = None
            else:
                blocks[cur[0]].append(ln)
        elif cur:
            blocks[cur[0]].append(ln)
    out: List[str] = []
    for aid, lines in sorted(blocks.items()):
        m = _EV_KIND_RE.search("\n".join(lines))
        toks = m.group(1).strip().strip("`").split() if m else []
        if toks and toks[0].strip("`.,;:").lower() == "screenshot_and_log":
            out.append(aid)
    return out


def _decode_png(raw: bytes) -> Optional[Tuple[str, int, int]]:
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    if struct.unpack(">I", raw[8:12])[0] != 13 or raw[12:16] != b"IHDR":
        return None
    w, h = struct.unpack(">II", raw[16:24])
    return ("png", w, h) if (w > 0 and h > 0) else None


def _decode_jpeg(raw: bytes) -> Optional[Tuple[str, int, int]]:
    n, pos = len(raw), 2
    if n < 4 or raw[:2] != b"\xff\xd8":
        return None
    while pos < n:
        if raw[pos] != 0xFF:
            return None
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return None
        marker, pos = raw[pos], pos + 1
        if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if marker in (0xD9, 0xDA) or pos + 2 > n:
            return None
        seg_len = struct.unpack(">H", raw[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            return None
        if marker in _SOF_MARKERS:
            if seg_len < 7 or pos + 7 > n:
                return None
            h, w = struct.unpack(">HH", raw[pos + 3 : pos + 7])
            return ("jpeg", w, h) if (w > 0 and h > 0) else None
        pos += seg_len
    return None


def _decode_webp(raw: bytes) -> Optional[Tuple[str, int, int]]:
    if len(raw) < 25 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        return None
    chunk = raw[12:16]
    if chunk == b"VP8 " and len(raw) >= 30 and raw[23:26] == b"\x9d\x01\x2a":
        rw, rh = struct.unpack("<HH", raw[26:30])
        w, h = rw & 0x3FFF, rh & 0x3FFF
        return ("webp", w, h) if (w > 0 and h > 0) else None
    if chunk == b"VP8L" and raw[20] == 0x2F:
        bits = struct.unpack("<I", raw[21:25])[0]
        return ("webp", (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
    if chunk == b"VP8X" and len(raw) >= 30 and struct.unpack("<I", raw[16:20])[0] >= 10:
        return ("webp", int.from_bytes(raw[24:27], "little") + 1, int.from_bytes(raw[27:30], "little") + 1)
    return None


def inspect_image_binary(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    fp = Path(path)
    if not fp.is_file():
        return None, f"INVALID_VISUAL_IMAGE_FORMAT: missing image '{fp.name}'"
    try:
        raw = fp.read_bytes()
    except OSError as exc:
        return None, f"INVALID_VISUAL_IMAGE_FORMAT: unreadable image '{fp.name}': {exc}"
    decoded = _decode_png(raw) or _decode_jpeg(raw) or _decode_webp(raw)
    if decoded is None:
        return None, f"INVALID_VISUAL_IMAGE_FORMAT: '{fp.name}' is not a valid PNG, JPEG, or WebP binary image"
    fmt, w, h = decoded
    if len(raw) < MIN_IMAGE_BYTES or w < MIN_IMAGE_DIM or h < MIN_IMAGE_DIM:
        return None, f"VISUAL_IMAGE_TOO_SMALL: '{fp.name}' is {w}x{h} ({len(raw)}B); require >={MIN_IMAGE_DIM}x{MIN_IMAGE_DIM} and >={MIN_IMAGE_BYTES}B"
    return {"format": fmt, "width": w, "height": h, "size_bytes": len(raw)}, None


def _validate_audit_entry(
    entry: Any, ev_real: Path, valid_imgs: Dict[str, Dict[str, Any]], seen_acc: Set[str],
) -> Tuple[List[Dict[str, str]], Optional[str]]:
    if not isinstance(entry, dict):
        return [], "INVALID_VISUAL_AUDIT_SCHEMA: each audit entry must be a JSON object"
    aid = entry.get("acc_id")
    if not isinstance(aid, str) or not _ACC_ID_RE.match(aid.strip()):
        return [], f"VISUAL_AUDIT_INVALID_ACC_ID: invalid acc_id {aid!r}"
    aid = aid.strip()
    if aid in seen_acc:
        return [], f"VISUAL_AUDIT_DUPLICATE_ACC: duplicate audit entry for '{aid}'"
    img_raw = entry.get("image_path")
    if not isinstance(img_raw, str) or not img_raw.strip():
        return [], f"VISUAL_AUDIT_INVALID_IMAGE_PATH: missing image_path for '{aid}'"
    img_norm = img_raw.strip().replace("\\", "/")
    if Path(img_norm).is_absolute() or ".." in Path(img_norm).parts:
        return [], f"VISUAL_AUDIT_INVALID_IMAGE_PATH: traversal or absolute path '{img_raw}' for '{aid}'"
    cand_real = Path(os.path.realpath(str(ev_real / img_norm)))
    inside, rel = path_is_within(cand_real, ev_real, strict_allow=True)
    if not inside or not rel or cand_real.suffix.lower() not in IMAGE_EXTS or rel not in valid_imgs:
        return [], f"VISUAL_AUDIT_INVALID_IMAGE_PATH: '{img_raw}' is not a validated image inside evidence_dir"
    vp = entry.get("viewport")
    if not isinstance(vp, str) or not _VIEWPORT_RE.match(vp.strip()):
        return [], f"VISUAL_AUDIT_INVALID_VIEWPORT: '{aid}' requires WxH viewport (got {vp!r})"
    raw_note = entry.get("note") if "note" in entry else entry.get("notes")
    if not isinstance(raw_note, str) or not (5 <= len(raw_note.strip()) <= 160):
        return [], f"VISUAL_AUDIT_INVALID_NOTE: '{aid}' note must be 5..160 chars"
    if redact_secrets(raw_note)[1]:
        return [], f"VISUAL_AUDIT_SECRET_IN_NOTE: secret detected in visual-audit note for '{aid}'"
    failed: List[Dict[str, str]] = []
    for axis in REQUIRED_VISUAL_AXES:
        val = entry.get(axis)
        if not isinstance(val, bool):
            return [], f"VISUAL_AUDIT_INVALID_AXIS: '{aid}.{axis}' must be boolean"
        if val is False:
            failed.append({"acc_id": aid, "axis": axis})
    seen_acc.add(aid)
    return failed, None


def validate_visual_evidence(ev_dir: Path, visual_acc_ids: Sequence[str], verdict: str) -> Dict[str, Any]:
    req_ids = sorted({str(x).strip() for x in visual_acc_ids if str(x).strip()})
    if not req_ids:
        return {"passed": True, "required": False, "visual_acc_ids": [], "validated_images": [], "audits_verified": 0}
    if verdict not in ("pass", "fail"):
        return {"passed": False, "required": True, "error": f"INVALID_VERDICT: expected 'pass' or 'fail', got {verdict!r}", "visual_acc_ids": req_ids}
    ev_real = Path(os.path.realpath(str(ev_dir)))
    if not ev_real.is_dir():
        return {"passed": False, "required": True, "error": f"EVIDENCE_DIR_NOT_FOUND: {ev_dir}", "visual_acc_ids": req_ids}
    valid_imgs: Dict[str, Dict[str, Any]] = {}
    for fp in sorted(p for p in ev_real.rglob("*") if p.is_file() and p.suffix.lower() in IMAGE_EXTS):
        fp_real = Path(os.path.realpath(str(fp)))
        inside, rel = path_is_within(fp_real, ev_real, strict_allow=True)
        if not inside or not rel:
            return {"passed": False, "required": True, "error": f"VISUAL_IMAGE_ESCAPE: '{fp.name}' escapes evidence_dir", "visual_acc_ids": req_ids}
        meta, err = inspect_image_binary(fp_real)
        if err or meta is None:
            return {"passed": False, "required": True, "error": err or "INVALID_VISUAL_IMAGE_FORMAT", "visual_acc_ids": req_ids}
        valid_imgs[rel] = {**meta, "rel_path": rel}
    if not valid_imgs:
        return {"passed": False, "required": True, "error": "MISSING_VISUAL_SCREENSHOT: require >=1 valid PNG/JPEG/WebP screenshot", "visual_acc_ids": req_ids}
    audit_p = ev_real / "visual-audit.json"
    audit_real = Path(os.path.realpath(str(audit_p)))
    if not audit_p.is_file() or not path_is_within(audit_real, ev_real, strict_allow=True)[0]:
        return {"passed": False, "required": True, "error": "MISSING_VISUAL_AUDIT_JSON: visual-audit.json required in evidence_dir", "visual_acc_ids": req_ids}
    try:
        doc = json.loads(audit_real.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"passed": False, "required": True, "error": f"INVALID_VISUAL_AUDIT_JSON: {exc}", "visual_acc_ids": req_ids}
    if not isinstance(doc, dict) or doc.get("schema_version") != "2.2" or not isinstance(doc.get("audits"), list) or not doc["audits"]:
        return {"passed": False, "required": True, "error": "INVALID_VISUAL_AUDIT_SCHEMA: expect schema_version='2.2' and non-empty audits[]", "visual_acc_ids": req_ids}
    seen_acc, failed_checks = set(), []
    for entry in doc["audits"]:
        entry_failed, err = _validate_audit_entry(entry, ev_real, valid_imgs, seen_acc)
        if err:
            return {"passed": False, "required": True, "error": err, "visual_acc_ids": req_ids}
        failed_checks.extend(entry_failed)
    missing = sorted(set(req_ids) - seen_acc)
    if missing:
        return {"passed": False, "required": True, "error": f"VISUAL_AUDIT_MISSING_ACC: missing entries for {', '.join(missing)}", "missing_visual_acc_ids": missing, "visual_acc_ids": req_ids}
    if verdict == "pass" and failed_checks:
        return {"passed": False, "required": True, "error": "VISUAL_AUDIT_CHECK_FAILED_FOR_PASS_VERDICT: all 5 visual axes must be true for --verdict pass", "failed_checks": failed_checks, "visual_acc_ids": req_ids}
    return {"passed": True, "required": True, "visual_acc_ids": req_ids, "validated_images": list(valid_imgs.values()), "audits_verified": len(seen_acc), "failed_checks": failed_checks}
