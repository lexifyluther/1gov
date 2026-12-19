#!/usr/bin/env python3
from __future__ import annotations

import argparse, difflib, json, os, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PS = Path(__file__).resolve().parents
for _p in ((*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine")):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _capsule_render import (
    allocate_contract_budgets as _allocate_contract_budgets,
    budget_unified_diff as _budget_unified_diff,
    redact_text as _redact,
    render_and_clamp_markdown,
    render_markdown,
    strip_contract_narrative as _strip_contract_narrative,
    truncate_tokens as _truncate_tokens,
)
from onegov.common import (
    atomic_write_json, atomic_write_text, check_agent_out_path, decode_bytes_with_bom,
    estimate_tokens, file_sha256, normalize_spec_key, path_is_within, redact_obj,
    resolve_repo_root, resolve_state_dir, run_git, utc_now_iso,
)
from onegov.receipt_auth import capsule_hmac_binding, sign_record
from onegov.session_attest import evaluate_maker_checker_assurance

SCHEMA_VERSION = "2.4"
NARRATIVE_EXTS = {".md", ".markdown", ".rst", ".adoc", ".html", ".htm", ".docx", ".pdf"}
ALLOWED_LOG_EXTS = {".log", ".txt", ".out", ".err", ".tap", ".xml", ".json", ".junit", ".csv"}
NARRATIVE_KEYWORDS = ("narrative", "explanation", "walkthrough", "rationale", "persuasion", "commentary", "justification", "summary", "pr-body", "pr_body", "pr-desc", "builder-note", "builder_note", "builder-report", "builder_report", "architect-note", "architect_note", "author-note", "author_note", "notes")
STRIPPED_JSON_KEYS = {"narrative", "explanation", "rationale", "walkthrough", "commentary", "persuasion", "justification", "builder_notes", "notes", "summary_prose"}

def parse_changed_files(repo: Path, base: str) -> List[Dict[str, Any]]:
    st = run_git(repo, ["diff", "--name-status", "--find-renames", "-z", base])
    if st.returncode != 0:
        raise ValueError(f"git diff --name-status failed: {st.stderr.strip()}")
    ns = run_git(repo, ["diff", "--numstat", "--find-renames", "-z", base])
    if ns.returncode != 0:
        raise ValueError(f"git diff --numstat failed: {ns.stderr.strip()}")
    actions: Dict[str, str] = {}
    st_toks, si = st.stdout.split("\x00"), 0
    while si < len(st_toks):
        code = st_toks[si]
        if not code:
            si += 1
            continue
        if code.startswith(("R", "C")) and si + 2 < len(st_toks):
            actions[st_toks[si + 2]] = "renamed" if code.startswith("R") else "added"
            si += 3
        elif si + 1 < len(st_toks):
            actions[st_toks[si + 1]] = {"A": "added", "M": "modified", "D": "deleted"}.get(code[:1], "modified")
            si += 2
        else:
            si += 1
    changed: List[Dict[str, Any]] = []
    ns_toks, ni = ns.stdout.split("\x00"), 0
    while ni < len(ns_toks):
        tok = ns_toks[ni]
        if not tok:
            ni += 1
            continue
        parts = tok.split("\t", 2)
        if len(parts) < 3:
            ni += 1
            continue
        if parts[2] == "" and ni + 2 < len(ns_toks):
            old_raw, raw = ns_toks[ni + 1], ns_toks[ni + 2]
            ni += 3
        else:
            old_raw, raw = parts[2], parts[2]
            ni += 1
        if parts[0] == "-" or parts[1] == "-":
            op = run_git(repo, ["show", f"{base}:{old_raw}"], text=False)
            fp = repo / raw
            old_t = decode_bytes_with_bom(op.stdout if op.returncode == 0 else b"")
            new_t = decode_bytes_with_bom(fp.read_bytes() if fp.is_file() else b"")
            if old_t is not None and new_t is not None:
                ops = difflib.SequenceMatcher(None, old_t.splitlines(), new_t.splitlines()).get_opcodes()
                la = sum(j2 - j1 for tg, _, _, j1, j2 in ops if tg in ("insert", "replace"))
                ld = sum(i2 - i1 for tg, i1, i2, _, _ in ops if tg in ("delete", "replace"))
            else:
                la, ld = 0, 0
        else:
            la, ld = (int(parts[0]) if parts[0].isdigit() else 0), (int(parts[1]) if parts[1].isdigit() else 0)
        changed.append({"path": raw[:260], "action": actions.get(raw, "modified"), "lines_added": la, "lines_deleted": ld})
    return changed

def _sanitize_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _sanitize_json(v) for k, v in obj.items() if k.lower() not in STRIPPED_JSON_KEYS}
    return [_sanitize_json(x) for x in obj] if isinstance(obj, list) else obj

def collect_raw_logs(logs_dir: Optional[str], max_tokens: int) -> Tuple[List[Dict[str, Any]], List[str], int, List[str]]:
    if not logs_dir:
        return [], [], 0, []
    root = Path(logs_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Logs directory does not exist: {root}")
    logs, stripped, total_red, kinds_set, rem = [], [], 0, set(), max_tokens
    for fp in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = fp.relative_to(root)
        ext = rel.suffix.lower()
        if ext in NARRATIVE_EXTS or ext not in ALLOWED_LOG_EXTS or any(k in rel.as_posix().lower() for k in NARRATIVE_KEYWORDS):
            stripped.append(rel.as_posix())
            continue
        raw = fp.read_bytes()
        if b"\x00" in raw[:4096]:
            stripped.append(rel.as_posix())
            continue
        text = raw.decode("utf-8", errors="replace")
        if ext == ".json":
            try:
                text = json.dumps(_sanitize_json(json.loads(text)), separators=(",", ":"), sort_keys=True, ensure_ascii=False)
            except json.JSONDecodeError:
                text = "[malformed-json-raw]\n" + text
        clean, cnt, ks = _redact(text)
        total_red += cnt
        kinds_set.update(ks)
        capped, trunc = _truncate_tokens(clean, rem)
        rem = max(0, rem - estimate_tokens(capped))
        logs.append({"file": rel.as_posix(), "truncated": trunc, "content": capped})
    return logs, stripped, total_red, sorted(kinds_set)

def _collect_untracked_diff(repo: Path, changed: List[Dict[str, Any]]) -> str:
    seen = {str(c.get("path") or "") for c in changed}
    ut = run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"])
    if ut.returncode != 0:
        return ""
    chunks: List[str] = []
    for rel in sorted(p for p in (ut.stdout or "").split("\x00") if p and p not in seen):
        fp = repo / rel
        if fp.is_symlink() or not fp.is_file():
            continue
        text = decode_bytes_with_bom(fp.read_bytes())
        if text is None:
            changed.append({"path": rel[:260], "action": "added", "lines_added": 0, "lines_deleted": 0, "untracked": True})
            chunks.append(f"diff --git a/{rel} b/{rel}\nnew file mode 100644\nBinary files /dev/null and b/{rel} differ\n")
        else:
            lines = text.splitlines()
            changed.append({"path": rel[:260], "action": "added", "lines_added": len(lines), "lines_deleted": 0, "untracked": True})
            body = "\n".join(f"+{ln}" for ln in lines)
            hdr = f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(lines)} @@\n"
            chunks.append(hdr + (body + "\n" if body else ""))
    return "".join(chunks)

def _load_git_diff(repo: Path, base: str, is_upstream: bool) -> Tuple[Optional[str], List[Dict[str, Any]], str, Optional[str]]:
    head = run_git(repo, ["rev-parse", "HEAD"])
    if head.returncode != 0:
        if not is_upstream:
            return None, [], "", f"INVALID_GIT_REPO: {head.stderr.strip()}"
        wt = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
        if wt.returncode != 0 or (wt.stdout or "").strip() != "true":
            return None, [], "", f"INVALID_GIT_REPO: {head.stderr.strip() or wt.stderr.strip()}"
        return "UNBORN", [], "", None
    head_rev = head.stdout.rstrip("\r\n")
    if is_upstream and run_git(repo, ["rev-parse", "--verify", f"{base}^{{commit}}"]).returncode != 0:
        return head_rev, [], "", None
    changed = parse_changed_files(repo, base)
    df = run_git(repo, ["diff", "--text", base])
    if df.returncode != 0:
        return None, [], "", f"GIT_DIFF_FAILED: {df.stderr.strip()}"
    diff_txt = df.stdout
    if not is_upstream:
        ut_diff = _collect_untracked_diff(repo, changed)
        if ut_diff:
            diff_txt = diff_txt + ("\n" if diff_txt and not diff_txt.endswith("\n") else "") + ut_diff
    return head_rev, changed, diff_txt, None

def _load_contracts(
    contract_arg: Optional[str], max_tokens: int, c_share: float, repo: Path, *, budget_override: Optional[int] = None,
) -> Tuple[str, bool, int, List[str], str, str, Dict[str, str]]:
    if not contract_arg or not contract_arg.strip():
        return "", False, 0, [], "", "", {}
    files: List[Path] = []
    seen_real: set = set()
    for raw in (x.strip() for x in contract_arg.split(",") if x.strip()):
        rp = Path(raw)
        cp = rp.resolve() if rp.is_absolute() else ((repo / rp).resolve() if (repo / rp).is_file() else rp.resolve())
        if not cp.is_file():
            raise ValueError(f"Contract file does not exist: {cp}")
        rk = os.path.realpath(str(cp))
        if rk not in seen_real:
            seen_real.add(rk)
            files.append(cp)
    if not files:
        return "", False, 0, [], "", "", {}
    c_path, c_sha = str(files[0]), file_sha256(files[0])
    sf_sha, sections, tot_cnt, kinds = {}, [], 0, set()
    for cp in files:
        key, sha = normalize_spec_key(cp, repo), file_sha256(cp)
        sf_sha[key] = sha
        clean_c, cnt, ks = _redact(_strip_contract_narrative(cp.read_text(encoding="utf-8", errors="replace")))
        tot_cnt += cnt
        kinds.update(ks)
        sections.append((key, clean_c))
    c_budget = min(max_tokens, max(128, budget_override if budget_override is not None else int(max_tokens * c_share)))
    if len(sections) == 1:
        c_txt, c_tr = _truncate_tokens(sections[0][1], c_budget)
    else:
        combined = "\n\n".join(f"=== CONTRACT FILE: {k} ===\n{txt}" for k, txt in sections)
        if estimate_tokens(combined) <= c_budget:
            c_txt, c_tr = combined, False
        else:
            budgets = _allocate_contract_budgets(sections, c_budget)
            parts = [f"=== CONTRACT FILE: {k} ===\n{_truncate_tokens(txt, b)[0]}" for (k, txt), b in zip(sections, budgets)]
            c_txt, _ = _truncate_tokens("\n\n".join(parts), c_budget)
            c_tr = True
    return c_txt, c_tr, tot_cnt, sorted(kinds), c_path, c_sha, sf_sha

def _resolve_capsule_state_dir(repo_root: Path, out_dir: Path, state_dir_arg: Optional[str]) -> Path:
    if state_dir_arg and str(state_dir_arg).strip():
        return resolve_state_dir(repo_root, state_dir_arg)
    if os.environ.get("ONEGOV_STATE_DIR", "").strip():
        return resolve_state_dir(repo_root, None)
    if out_dir.name == "review" and out_dir.parent.name == "capsules" and not path_is_within(out_dir.parent.parent, repo_root)[0]:
        return out_dir.parent.parent
    return resolve_state_dir(repo_root, None)

def build_capsule(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    b = (getattr(args, "author_session", "") or "").strip() or (getattr(args, "builder_session", "") or "").strip()
    r = (args.reviewer_session or "").strip()
    if not b or not r:
        return 1, {"error": "INVALID_SESSION_ID: --author-session/--builder-session and --reviewer-session are required"}
    if b == r:
        return 1, {"error": "MAKER_CHECKER_VIOLATION: author/builder session and reviewer_session must be distinct (LAW-14.1)", "builder_session": b, "author_session": b, "reviewer_session": r}
    if args.max_tokens < 256:
        return 1, {"error": "INVALID_MAX_TOKENS: --max-tokens must be >= 256"}
    repo = Path(args.repo).resolve()
    if not repo.exists():
        return 1, {"error": f"REPO_NOT_FOUND: {repo}"}
    out_dir, repo_root = Path(args.out).resolve(), resolve_repo_root(str(repo))
    if oerr := check_agent_out_path(out_dir, repo_root):
        return 1, {"error": oerr}
    state_dir = _resolve_capsule_state_dir(repo_root, out_dir, getattr(args, "state_dir", None))
    min_tier = str(getattr(args, "min_maker_checker_tier", None) or "MC-3").strip().upper()
    mc = evaluate_maker_checker_assurance(state_dir, b, r, phase="prepare", min_tier_override=min_tier)
    if not mc.get("passed"):
        return 1, {"error": mc.get("error") or "MAKER_CHECKER_ASSURANCE_FAILED", "maker_checker_verified": False, "assurance_tier": mc.get("assurance_tier"), "assurance_label": mc.get("assurance_label"), "maker_checker_assurance": mc}
    subj = (getattr(args, "subject", None) or "code").strip()
    is_upstream = subj in ("vision_prd", "sdd_spec")
    c_share, l_share = (0.65, 0.15) if is_upstream else (0.20, 0.25)
    head_rev, changed, raw_diff, gerr = _load_git_diff(repo, args.base, is_upstream)
    if gerr or head_rev is None:
        return 1, {"error": gerr or "INVALID_GIT_REPO"}
    logs, stripped, l_cnt, l_ks = collect_raw_logs(args.logs_dir, min(args.max_tokens, max(64 if is_upstream else 128, int(args.max_tokens * l_share))))
    used_logs_and_header = 220 + sum(estimate_tokens(x["content"]) for x in logs)
    c_override = min(max(128, args.max_tokens - used_logs_and_header - 64), max(int(args.max_tokens * 0.85), args.max_tokens - used_logs_and_header - 256)) if is_upstream else None
    c_txt, c_tr, c_cnt, c_ks, c_path, c_sha, sf_sha = _load_contracts(args.contract, args.max_tokens, c_share, repo, budget_override=c_override)
    d_clean, d_cnt, d_ks = _redact(raw_diff)
    cap_diff, d_tr = _budget_unified_diff(d_clean, max(64 if is_upstream else 128, args.max_tokens - used_logs_and_header - estimate_tokens(c_txt)) * 4)
    gross = sum(x["lines_added"] + x["lines_deleted"] for x in changed)
    cap: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "generated_at_utc": utc_now_iso(), "maker_checker_verified": True,
        "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"], "maker_checker_assurance": mc,
        "review_subject": subj, "contract_budget_share": c_share, "contract_path": c_path, "contract_sha256": c_sha, "spec_files_sha256": sf_sha,
        "builder_session": b, "author_session": b, "reviewer_session": r, "base_ref": args.base, "head_rev": head_rev,
        "changed_files": changed, "gross_churn_lines": gross, "contract_excerpt": c_txt, "contract_truncated": c_tr,
        "raw_gate_logs": logs, "stripped_narrative_files": stripped, "diff_truncated": d_tr,
        "redactions_applied": {"count": c_cnt + l_cnt + d_cnt, "kinds": sorted(set(c_ks + l_ks + d_ks))},
        "max_tokens": args.max_tokens, "estimated_tokens": 0,
    }
    md_text = render_and_clamp_markdown(cap, cap_diff, d_clean, args.max_tokens)
    cap["hmac_signed"] = True
    cap["capsule_hmac"] = sign_record(capsule_hmac_binding(cap), state_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    md_p, js_p = out_dir / "review-capsule.md", out_dir / "review-capsule.json"
    atomic_write_text(md_p, md_text, secret_policy="redact")
    atomic_write_json(js_p, cap, secret_policy="redact")
    return 0, {
        "maker_checker_verified": True, "assurance_tier": mc["assurance_tier"], "assurance_label": mc["assurance_label"],
        "maker_checker_assurance": mc, "review_subject": subj, "contract_budget_share": c_share, "contract_path": c_path,
        "contract_sha256": c_sha, "spec_files_sha256": sf_sha, "capsule_md": str(md_p), "capsule_json": str(js_p),
        "changed_files_count": len(changed), "gross_churn_lines": gross, "stripped_narrative_count": len(stripped),
        "redactions_count": cap["redactions_applied"]["count"], "estimated_tokens": cap["estimated_tokens"],
        "capsule_sha256": cap["capsule_sha256"], "hmac_signed": True, "capsule_hmac": cap["capsule_hmac"],
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV Clean Review Capsule Builder", allow_abbrev=False)
    for fl, kw in (("--repo", {"required": True}), ("--base", {"default": "HEAD"}), ("--subject", {"default": "code", "choices": ["code", "vision_prd", "sdd_spec"]}), ("--builder-session", {"default": ""}), ("--author-session", {"default": ""}), ("--reviewer-session", {"required": True}), ("--contract", {"default": None}), ("--logs-dir", {"default": None}), ("--out", {"required": True}), ("--state-dir", {"default": None}), ("--max-tokens", {"type": int, "default": 16000}), ("--min-maker-checker-tier", {"default": "MC-3", "choices": ["MC-1", "MC-2", "MC-3"]}), ("--verify-maker-checker", {"action": "store_true"}), ("--json", {"action": "store_true", "dest": "as_json"})):
        ap.add_argument(fl, **kw)
    args = ap.parse_args()
    try:
        code, payload = build_capsule(args)
    except ValueError as exc:
        code, payload = 1, {"error": str(exc)}
    payload = redact_obj(payload)
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"[1gov-review:capsule] {'PASS' if code == 0 else 'FAIL'} {payload.get('error', '')}")
    return code

if __name__ == "__main__":
    sys.exit(main())
