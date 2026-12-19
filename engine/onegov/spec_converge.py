from __future__ import annotations

import ast
import hashlib
import hmac
import os
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from onegov.common import atomic_write_json, file_sha256, is_protected_governance_rel, normalize_spec_key, path_is_within, read_json, read_text_with_bom, redact_secrets, state_lock, utc_now_iso, validate_safe_id
from onegov.platform_compat import is_path_within_case_aware
from onegov.receipt_auth import sign_record
from onegov.roles_data import load_policy_docs_safe
from onegov.state import load_stage1_spec_approval

_GAP_TYPES = frozenset({"missing", "partial", "contradicts", "unrequested"})
_TASK_WS_RE = re.compile(r"(?im)^\s*(?:[-*]\s+)?(?:\*\*)?Write\s+Scope(?:\*\*)?\s*:\s*(.+)$")
_SOURCE_REF_RE = re.compile(r"\A(?:REQ|DES|ACC|US|SC|TASK|AD)-[A-Za-z0-9._-]+|CONSTITUTION(?::[A-Za-z0-9._-]+)?\Z")
_SPECKIT_T_RE = re.compile(r"\bT(\d{3,})\b")
_STUB_RAISE = "NotImplemented" + "Error"


def _has_ast_stub(py_path: Path) -> bool:
    txt = read_text_with_bom(py_path)
    if not txt:
        return False
    try:
        tree = ast.parse(txt, filename=str(py_path))
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body[1:] if (node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)) else node.body
            if len(body) == 1:
                st = body[0]
                if isinstance(st, ast.Pass) or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis):
                    return True
                if isinstance(st, ast.Raise) and st.exc is not None and _STUB_RAISE in ast.dump(st.exc):
                    return True
    return False


def _layer_a_fs_ast_delta(repo: Path, spec_text: str) -> List[Dict[str, Any]]:
    repo_real = Path(os.path.realpath(str(repo)))
    gaps: List[Dict[str, Any]] = []
    seen_paths: set[str] = set()
    for m in _TASK_WS_RE.finditer(spec_text or ""):
        for raw_tok in m.group(1).split(","):
            tok = raw_tok.strip().strip("`*\"' ").rstrip(".,;:")
            if not tok or any(ch in tok for ch in "*?[") or tok.startswith(("/", "~")) or ".." in Path(tok).parts:
                continue
            if tok in seen_paths or tok.startswith(("specs/", "docs/")):
                continue
            seen_paths.add(tok)
            fp = repo_real / tok
            if not fp.exists():
                gaps.append({
                    "gap_id": f"GAP-LA-{len(gaps) + 1:03d}", "gap_type": "missing", "source_ref": "TASK-SCOPE",
                    "evidence_path": tok, "implements_des": "DES-001", "covers_req": "REQ-001",
                    "write_scope": [tok], "summary": f"Declared write_scope file '{tok}' missing from codebase",
                    "done_check": f"Implement '{tok}' and pass unit tests",
                })
            elif fp.is_file() and fp.suffix.lower() == ".py" and _has_ast_stub(fp):
                gaps.append({
                    "gap_id": f"GAP-LA-{len(gaps) + 1:03d}", "gap_type": "partial", "source_ref": "TASK-SCOPE",
                    "evidence_path": tok, "implements_des": "DES-001", "covers_req": "REQ-001",
                    "write_scope": [tok], "summary": f"Python file '{tok}' contains stub/unimplemented function body",
                    "done_check": f"Replace stub in '{tok}' with real implementation and passing tests",
                })
    return gaps


def _validate_cognitive_findings(repo: Path, findings: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if findings is None:
        return [], None
    if not isinstance(findings, Mapping) or not isinstance(findings.get("gaps"), list):
        return [], "INVALID_CONVERGE_FINDINGS: expected JSON object with gaps[]"
    repo_real = Path(os.path.realpath(str(repo)))
    out: List[Dict[str, Any]] = []
    for idx, g in enumerate(findings["gaps"]):
        if not isinstance(g, Mapping):
            return [], f"INVALID_CONVERGE_GAP[{idx}]: must be object"
        gtype = str(g.get("gap_type") or "").strip()
        if gtype not in _GAP_TYPES:
            return [], f"INVALID_CONVERGE_GAP_TYPE[{idx}]: '{gtype}' not in {sorted(_GAP_TYPES)}"
        sref = str(g.get("source_ref") or "").strip()
        if not _SOURCE_REF_RE.match(sref):
            return [], f"INVALID_CONVERGE_SOURCE_REF[{idx}]: '{sref}' must cite a spec/constitution ID"
        ep = str(g.get("evidence_path") or "").strip().replace("\\", "/")
        if not ep or Path(ep).is_absolute() or ".." in Path(ep).parts:
            return [], f"INVALID_CONVERGE_EVIDENCE_PATH[{idx}]: '{ep}' must be safe repo-relative path"
        if gtype != "missing":
            cand = repo_real / ep
            if not cand.exists() or cand.is_symlink() or not path_is_within(Path(os.path.realpath(str(cand))), repo_real, strict_allow=True)[0]:
                return [], f"MISSING_CONVERGE_EVIDENCE_PATH[{idx}]: '{ep}' does not exist inside repo"
        ws = [str(x).strip() for x in (g.get("write_scope") or [ep]) if str(x).strip()]
        out.append({
            "gap_id": str(g.get("gap_id") or f"GAP-LB-{idx + 1:03d}").strip(), "gap_type": gtype,
            "source_ref": sref, "evidence_path": ep,
            "implements_des": str(g.get("implements_des") or "DES-001").strip(),
            "covers_req": str(g.get("covers_req") or (sref if sref.startswith("REQ-") else "REQ-001")).strip(),
            "write_scope": ws, "summary": str(g.get("summary") or f"Close {gtype} gap on {ep}").strip()[:180],
            "done_check": str(g.get("done_check") or f"Verify {sref} behavior on {ep} with passing tests").strip()[:180],
        })
    return out, None


def _resolve_target_spec_doc(repo: Path, policy: Dict[str, Any], app: Optional[Mapping[str, Any]], fmt: str, doc_override: Optional[str]) -> Path:
    if doc_override and str(doc_override).strip():
        p = Path(str(doc_override).strip())
        return p if p.is_absolute() else (repo / p)
    if fmt == "speckit":
        fmeta = read_json(repo / ".specify" / "feature.json", default=None)
        if isinstance(fmeta, dict):
            fdir_s = str(fmeta.get("feature_directory") or fmeta.get("feature_dir") or "").strip()
            if fdir_s:
                cand = (Path(fdir_s) if Path(fdir_s).is_absolute() else (repo / fdir_s)) / "tasks.md"
                if cand.is_file() and not cand.is_symlink():
                    return cand
        cands = sorted((repo / "specs").glob("*/tasks.md")) if (repo / "specs").is_dir() else []
        if cands:
            return cands[0]
    if isinstance(app, Mapping) and str(app.get("primary_tasks_path") or "").strip():
        pt = Path(str(app["primary_tasks_path"]).strip())
        return pt if pt.is_absolute() else (repo / pt)
    return repo / load_policy_docs_safe(repo, policy)["current_stage_path"]


def _format_append_block(gaps: Sequence[Mapping[str, Any]], round_num: int, fmt: str, existing_text: str) -> Tuple[str, List[str]]:
    sep = "\n" if (existing_text and not existing_text.endswith("\n")) else ""
    tids: List[str] = []
    if fmt == "speckit":
        max_n = max((int(m.group(1)) for m in _SPECKIT_T_RE.finditer(existing_text)), default=0)
        lines = [f"{sep}\n## Phase Convergence {round_num}: Gap Closure\n"]
        for i, g in enumerate(gaps, 1):
            tid = f"T{max_n + i:03d}"
            tids.append(tid)
            ws = ", ".join(g.get("write_scope") or [g["evidence_path"]])
            lines.append(f"- [ ] {tid} [{g['gap_type']}] {g['summary']} (`{g['source_ref']}`) | `Write Scope`: `{ws}` | `Done Check`: {g['done_check']}")
        return "\n".join(lines) + "\n", tids
    lines = [f"{sep}\n## Convergence Round {round_num}\n"]
    for i, g in enumerate(gaps, 1):
        tid = f"TASK-CONV-{round_num}-{i:02d}"
        tids.append(tid)
        ws = ", ".join(g.get("write_scope") or [g["evidence_path"]])
        lines.extend([
            f"### {tid} — {g['summary']}",
            f"- Implements: {g['implements_des']}",
            f"- Covers: {g['covers_req']}",
            f"- Write Scope: {ws}",
            f"- Gap Type: {g['gap_type']}",
            f"- Source Ref: {g['source_ref']}",
            f"- Done Check: {g['done_check']}",
            "",
        ])
    return "\n".join(lines), tids


def _atomic_write_bytes_exact(doc_p: Path, payload: bytes) -> None:
    tmp_p = doc_p.parent / f".{doc_p.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        with tmp_p.open("wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_p, doc_p)
    except Exception:
        tmp_p.unlink(missing_ok=True)
        raise


def _verify_and_append_prefix_locked(
    repo: Path, state_dir: Path, doc_p: Path, gaps: Sequence[Mapping[str, Any]],
    max_rounds: int, fmt: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if doc_p.is_symlink() or not doc_p.is_file():
        return None, f"CONVERGE_SPEC_DOC_MISSING: '{doc_p}' not found or symlink"
    with state_lock(state_dir, "stage1-spec-approval"):
        app = load_stage1_spec_approval(state_dir)
        if isinstance(app, dict) and app.get("status") == "tampered":
            return None, str(app.get("error") or "STAGE1_SPEC_APPROVAL_HMAC_INVALID")
        cur_round = int((app or {}).get("convergence_round") or 0)
        if cur_round >= max_rounds:
            return None, f"CONVERGENCE_ROUND_CAP_EXCEEDED: round {cur_round} reached max_convergence_rounds={max_rounds}; Owner escalation required"
        next_round = cur_round + 1
        orig_bytes = doc_p.read_bytes()
        spec_key = normalize_spec_key(doc_p, repo)
        prefix_sha, prefix_len = hashlib.sha256(orig_bytes).hexdigest(), len(orig_bytes)
        if isinstance(app, dict) and app.get("status") == "approved":
            p_shas = app.get("stage1_prefix_sha256") if isinstance(app.get("stage1_prefix_sha256"), dict) else {}
            p_lens = app.get("stage1_prefix_byte_len") if isinstance(app.get("stage1_prefix_byte_len"), dict) else {}
            if spec_key in p_shas and spec_key in p_lens:
                exp_psha, exp_plen = str(p_shas[spec_key]).strip().lower(), int(p_lens[spec_key])
                if len(orig_bytes) < exp_plen or not hmac.compare_digest(hashlib.sha256(orig_bytes[:exp_plen]).hexdigest(), exp_psha):
                    return None, f"STAGE1_PREFIX_TAMPERED: locked Stage 1 prefix of '{doc_p.name}' was modified"
                prefix_sha, prefix_len = exp_psha, exp_plen
            elif isinstance(sf := app.get("spec_files_sha256"), dict) and spec_key in sf:
                exp_full = str(sf[spec_key]).strip().lower()
                if not hmac.compare_digest(hashlib.sha256(orig_bytes).hexdigest(), exp_full):
                    return None, f"STAGE1_PREFIX_TAMPERED: approved spec '{doc_p.name}' drifted before convergence"
                prefix_sha, prefix_len = exp_full, len(orig_bytes)
        block, appended_ids = _format_append_block(gaps, next_round, fmt, orig_bytes.decode("utf-8", errors="replace"))
        if redact_secrets(block)[1]:
            return None, "SECRET_LEAK_BLOCKED: secret detected in convergence append block"
        new_bytes = orig_bytes + block.encode("utf-8")
        if not hmac.compare_digest(hashlib.sha256(new_bytes[:prefix_len]).hexdigest(), prefix_sha):
            return None, "STAGE1_PREFIX_TAMPERED: append operation failed prefix invariance check"
        _atomic_write_bytes_exact(doc_p, new_bytes)
        new_full_sha = file_sha256(doc_p)
        if isinstance(app, dict) and app.get("status") == "approved":
            upd = {k: v for k, v in app.items() if k not in ("hmac_signed", "receipt_hmac")}
            sf_map = dict(upd.get("spec_files_sha256") or {})
            sf_map[spec_key] = new_full_sha
            ps_map, pl_map = dict(upd.get("stage1_prefix_sha256") or {}), dict(upd.get("stage1_prefix_byte_len") or {})
            ps_map.setdefault(spec_key, prefix_sha)
            pl_map.setdefault(spec_key, prefix_len)
            upd.update({
                "schema_version": "2.4", "spec_files_sha256": sf_map,
                "stage1_prefix_sha256": ps_map, "stage1_prefix_byte_len": pl_map,
                "convergence_round": next_round, "updated_at_utc": utc_now_iso(),
            })
            if normalize_spec_key(Path(str(upd.get("spec_doc_path") or "")), repo) == spec_key:
                upd["spec_doc_sha256"] = new_full_sha
            atomic_write_json(state_dir / "stage1_spec_approval.json", {**upd, "hmac_signed": True, "receipt_hmac": sign_record(upd, state_dir)}, secret_policy="redact")
    return {"appended_task_ids": appended_ids, "bytes_modified": len(new_bytes) - len(orig_bytes), "stage1_prefix_sha256": prefix_sha, "stage1_prefix_byte_len": prefix_len, "updated_full_sha256": new_full_sha, "convergence_round": next_round}, None


def assess_convergence(
    repo: Path, state_dir: Path, stage_id: str, policy: Dict[str, Any], *,
    cognitive_findings: Optional[Any] = None, apply_append: bool = False, fmt: str = "1gov", doc_override: Optional[str] = None,
) -> Dict[str, Any]:
    sid = validate_safe_id(stage_id, "stage_id")
    app = load_stage1_spec_approval(state_dir)
    if isinstance(app, dict) and app.get("status") == "tampered":
        return {"passed": False, "error": app.get("error") or "STAGE1_SPEC_APPROVAL_HMAC_INVALID", "stage_id": sid}
    doc_p = _resolve_target_spec_doc(repo, policy, app, fmt, doc_override)
    if doc_p.is_symlink() or not is_path_within_case_aware(doc_p, repo):
        return {"passed": False, "error": f"CONVERGE_SPEC_DOC_OUTSIDE_REPO: '{doc_p}' must be a regular file inside repo", "stage_id": sid}
    if is_protected_governance_rel(normalize_spec_key(doc_p, repo)):
        return {"passed": False, "error": f"CONVERGE_PROTECTED_PATH_FORBIDDEN: '{doc_p}' is a protected governance file", "stage_id": sid}
    spec_text = read_text_with_bom(doc_p) if doc_p.is_file() else ""
    cur_round = int((app or {}).get("convergence_round") or 0)
    max_rounds = int((policy.get("autonomy") or {}).get("max_convergence_rounds", 2))
    la_gaps = _layer_a_fs_ast_delta(repo, spec_text or "")
    lb_gaps, lb_err = _validate_cognitive_findings(repo, cognitive_findings)
    if lb_err:
        return {"passed": False, "error": lb_err, "stage_id": sid}
    merged: List[Dict[str, Any]] = []
    seen_k: set[Tuple[str, str]] = set()
    for g in (*la_gaps, *lb_gaps):
        k = (g["gap_type"], g["evidence_path"])
        if k not in seen_k:
            seen_k.add(k)
            merged.append(g)
    conv_out = "converged" if not merged else ("round_cap_exceeded" if cur_round >= max_rounds else "tasks_appended")
    outcome = "converged" if not merged else ("tasks_appended" if apply_append else "gaps_found")
    res: Dict[str, Any] = {
        "passed": True, "stage_id": sid, "doc_path": str(doc_p), "format": fmt,
        "convergence_round": cur_round, "max_convergence_rounds": max_rounds,
        "outcome": outcome, "convergence_outcome": conv_out, "gaps": merged, "appended_task_ids": [], "bytes_modified": 0,
    }
    if merged and apply_append:
        if cur_round >= max_rounds:
            return {**res, "passed": False, "outcome": "round_cap_exceeded", "convergence_outcome": "round_cap_exceeded", "error": f"CONVERGENCE_ROUND_CAP_EXCEEDED: round {cur_round} reached max_convergence_rounds={max_rounds}; Owner escalation required"}
        app_res, aerr = _verify_and_append_prefix_locked(repo, state_dir, doc_p, merged, max_rounds, fmt)
        if aerr or app_res is None:
            is_cap = bool(aerr and "CONVERGENCE_ROUND_CAP_EXCEEDED" in aerr)
            return {**res, "passed": False, "outcome": "round_cap_exceeded" if is_cap else "error", "convergence_outcome": "round_cap_exceeded" if is_cap else conv_out, "error": aerr or "CONVERGE_APPEND_FAILED"}
        res.update(app_res)
    pkt_p = Path(state_dir) / "handoffs" / f"converge_assessment.{sid}.json"
    if not pkt_p.parent.is_symlink() and not pkt_p.is_symlink():
        pkt = {**res, "recorded_at_utc": utc_now_iso()}
        atomic_write_json(pkt_p, {**pkt, "hmac_signed": True, "receipt_hmac": sign_record(pkt, state_dir)}, secret_policy="redact")
    return res


__all__ = ["assess_convergence"]
