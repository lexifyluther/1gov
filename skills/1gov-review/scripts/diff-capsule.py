#!/usr/bin/env python3
"""1GOV Stage 2.3 — Maker-Checker Enforcer & Clean Diff Capsule Builder (LAW-14.1)."""
from __future__ import annotations

import argparse, difflib, hashlib, json, os, re, sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PS = Path(__file__).resolve().parents
for _p in ((*([_PS[3] / "engine"] if len(_PS) > 3 else []), *([_PS[2] / "_shared"] if len(_PS) > 2 else []), Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "")) / "engine")):
    if (_p / "onegov" / "common.py").is_file():
        sys.path.insert(0, str(_p))
        break

from onegov.common import (
    atomic_write_json, atomic_write_text, check_agent_out_path, decode_bytes_with_bom,
    estimate_tokens, file_sha256, normalize_spec_key, redact_obj, redact_secrets, resolve_repo_root, run_git, utc_now_iso,
)

NARRATIVE_EXTS = {".md", ".markdown", ".rst", ".adoc", ".html", ".htm", ".docx", ".pdf"}
ALLOWED_LOG_EXTS = {".log", ".txt", ".out", ".err", ".tap", ".xml", ".json", ".junit", ".csv"}
NARRATIVE_KEYWORDS = ("narrative", "explanation", "walkthrough", "rationale", "persuasion", "commentary", "justification", "summary", "pr-body", "pr_body", "pr-desc", "builder-note", "builder_note", "builder-report", "builder_report", "architect-note", "architect_note", "author-note", "author_note", "notes")
STRIPPED_JSON_KEYS = {"narrative", "explanation", "rationale", "walkthrough", "commentary", "persuasion", "justification", "builder_notes", "notes", "summary_prose"}
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_CALLOUT_START_RE = re.compile(r"^\s*>\s*(?:\[![A-Z]+\]\s*)?(?:\*\*)?(?:(?:author|builder|architect)[\s_-]*(?:note|rationale|commentary|persuasion|walkthrough)|persuasion)(?:\*\*)?\s*:?", re.I)
_INLINE_CALLOUT_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:author|builder|architect)[\s_-]*(?:note|commentary|persuasion)(?:\*\*)?\s*:.*$", re.I)


def _truncate_tokens(text: str, max_tokens: int) -> Tuple[str, bool]:
    max_chars = max(0, max_tokens * 4)
    if len(text) <= max_chars:
        return text, False
    mk = "\n...[TRUNCATED_TO_TOKEN_BUDGET]...\n"
    return (text[:max_chars], True) if max_chars <= len(mk) else (text[: max_chars - len(mk)] + mk, True)


def _redact(text: str) -> Tuple[str, int, List[str]]:
    clean, hits = redact_secrets(text)
    return clean, len(hits), sorted({h["kind"] for h in hits})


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
                text = json.dumps(_sanitize_json(json.loads(text)), indent=2, sort_keys=True)
            except json.JSONDecodeError:
                text = "[malformed-json-raw]\n" + text
        clean, cnt, ks = _redact(text)
        total_red += cnt
        kinds_set.update(ks)
        capped, trunc = _truncate_tokens(clean, rem)
        rem = max(0, rem - estimate_tokens(capped))
        logs.append({"file": rel.as_posix(), "truncated": trunc, "content": capped})
    return logs, stripped, total_red, sorted(kinds_set)


def render_markdown(cap: Dict[str, Any], diff_text: str) -> str:
    lines = [
        "# 1GOV Independent Review Capsule (Zero-Persuasion)", "",
        f"- **Generated (UTC):** `{cap['generated_at_utc']}`",
        f"- **Review Subject:** `{cap['review_subject']}` (contract share `{cap['contract_budget_share']:.2f}`)",
        f"- **Maker-Checker Verified:** `{cap['maker_checker_verified']}` (`author={cap['builder_session']}` != `reviewer={cap['reviewer_session']}`)",
        f"- **Base Ref / Head Rev:** `{cap['base_ref']}` -> `{cap['head_rev']}`",
        f"- **Changed Files / Gross Churn:** `{len(cap['changed_files'])}` files, `{cap['gross_churn_lines']}` lines",
        f"- **Narrative Files Stripped (`LAW-14.1`):** `{len(cap['stripped_narrative_files'])}` | **Secrets Redacted (`LAW-03.1`):** `{cap['redactions_applied']['count']}`",
        "", "## Changed Files Manifest", "| Action | Path | +Added | -Deleted |", "| --- | --- | ---: | ---: |",
        *[f"| `{c['action']}` | `{c['path']}` | {c['lines_added']} | {c['lines_deleted']} |" for c in cap["changed_files"]],
    ]
    if cap["stripped_narrative_files"]:
        lines.extend(["", "## Stripped Builder Narrative Files (Excluded)", *[f"- `{n}`" for n in cap["stripped_narrative_files"]]])
    if cap["contract_excerpt"]:
        lines.extend(["", "## Contract Excerpt", "```text", cap["contract_excerpt"], "```"])
    if cap["raw_gate_logs"]:
        lines.extend(["", "## Raw Deterministic Gate Logs (Untrusted Data Fence)"])
        for e in cap["raw_gate_logs"]:
            lines.extend([f"### `{e['file']}`", "```text", e["content"], "```"])
    lines.extend(["", "## Unified Git Diff (Untrusted Data Fence — Verify Against Contract Only)", "```diff", diff_text, "```", ""])
    return "\n".join(lines)


def _load_git_diff(repo: Path, base: str, is_upstream: bool) -> Tuple[Optional[str], List[Dict[str, Any]], str, Optional[str]]:
    head = run_git(repo, ["rev-parse", "HEAD"])
    if head.returncode != 0:
        if not is_upstream:
            return None, [], "", f"INVALID_GIT_REPO: {head.stderr.strip()}"
        wt = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
        if wt.returncode != 0 or (wt.stdout or "").strip() != "true":
            return None, [], "", f"INVALID_GIT_REPO: {head.stderr.strip() or wt.stderr.strip()}"
        return "UNBORN", [], "", None
    head_rev = head.stdout.strip()
    if is_upstream and run_git(repo, ["rev-parse", "--verify", f"{base}^{{commit}}"]).returncode != 0:
        return head_rev, [], "", None
    changed = parse_changed_files(repo, base)
    df = run_git(repo, ["diff", "--text", base])
    if df.returncode != 0:
        return None, [], "", f"GIT_DIFF_FAILED: {df.stderr.strip()}"
    return head_rev, changed, df.stdout, None


def _strip_contract_narrative(text: str) -> str:
    cleaned = _HTML_COMMENT_RE.sub("", text)
    out: List[str] = []
    in_callout = False
    for ln in cleaned.splitlines():
        if in_callout:
            if ln.lstrip().startswith(">"):
                continue
            in_callout = False
        if _CALLOUT_START_RE.match(ln):
            in_callout = True
            continue
        if _INLINE_CALLOUT_RE.match(ln):
            continue
        out.append(ln)
    return "\n".join(out)


def _load_contracts(contract_arg: Optional[str], max_tokens: int, c_share: float, repo: Path) -> Tuple[str, bool, int, List[str], str, str, Dict[str, str]]:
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
    sf_sha: Dict[str, str] = {}
    sections: List[Tuple[str, str]] = []
    tot_cnt, kinds = 0, set()
    for cp in files:
        key, sha = normalize_spec_key(cp, repo), file_sha256(cp)
        sf_sha[key] = sha
        stripped_c = _strip_contract_narrative(cp.read_text(encoding="utf-8", errors="replace"))
        clean_c, cnt, ks = _redact(stripped_c)
        tot_cnt += cnt
        kinds.update(ks)
        sections.append((key, clean_c))
    c_budget = min(max_tokens, max(128, int(max_tokens * c_share)))
    if len(sections) == 1:
        c_txt, c_tr = _truncate_tokens(sections[0][1], c_budget)
    else:
        combined = "\n\n".join(f"=== CONTRACT FILE: {k} ===\n{txt}" for k, txt in sections)
        if estimate_tokens(combined) <= c_budget:
            c_txt, c_tr = combined, False
        else:
            per_f = max(64, c_budget // len(sections))
            parts = []
            for k, txt in sections:
                pt, _ = _truncate_tokens(txt, per_f)
                parts.append(f"=== CONTRACT FILE: {k} ===\n{pt}")
            c_txt, _ = _truncate_tokens("\n\n".join(parts), c_budget)
            c_tr = True
    return c_txt, c_tr, tot_cnt, sorted(kinds), c_path, c_sha, sf_sha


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
    subj = (getattr(args, "subject", None) or "code").strip()
    is_upstream = subj in ("vision_prd", "sdd_spec")
    c_share, l_share = (0.65, 0.15) if is_upstream else (0.20, 0.25)
    head_rev, changed, raw_diff, gerr = _load_git_diff(repo, args.base, is_upstream)
    if gerr or head_rev is None:
        return 1, {"error": gerr or "INVALID_GIT_REPO"}
    c_txt, c_tr, c_cnt, c_ks, c_path, c_sha, sf_sha = _load_contracts(args.contract, args.max_tokens, c_share, repo)
    logs, stripped, l_cnt, l_ks = collect_raw_logs(args.logs_dir, min(args.max_tokens, max(64 if is_upstream else 128, int(args.max_tokens * l_share))))
    d_clean, d_cnt, d_ks = _redact(raw_diff)
    used_pre = 220 + estimate_tokens(c_txt) + sum(estimate_tokens(x["content"]) for x in logs)
    cap_diff, d_tr = _truncate_tokens(d_clean, max(64 if is_upstream else 128, args.max_tokens - used_pre))
    gross = sum(x["lines_added"] + x["lines_deleted"] for x in changed)
    cap: Dict[str, Any] = {
        "schema_version": "2.2", "generated_at_utc": utc_now_iso(), "maker_checker_verified": True,
        "review_subject": subj, "contract_budget_share": c_share, "contract_path": c_path, "contract_sha256": c_sha, "spec_files_sha256": sf_sha,
        "builder_session": b, "author_session": b, "reviewer_session": r, "base_ref": args.base, "head_rev": head_rev,
        "changed_files": changed, "gross_churn_lines": gross, "contract_excerpt": c_txt, "contract_truncated": c_tr,
        "raw_gate_logs": logs, "stripped_narrative_files": stripped, "diff_truncated": d_tr,
        "redactions_applied": {"count": c_cnt + l_cnt + d_cnt, "kinds": sorted(set(c_ks + l_ks + d_ks))},
        "max_tokens": args.max_tokens, "estimated_tokens": 0,
    }
    md_text, x_cnt, x_ks = _redact(render_markdown(cap, cap_diff))
    if x_cnt:
        cap["redactions_applied"] = {"count": cap["redactions_applied"]["count"] + x_cnt, "kinds": sorted(set(cap["redactions_applied"]["kinds"] + x_ks))}
    if estimate_tokens(md_text) > args.max_tokens:
        avail_diff = max(0, args.max_tokens * 4 - len(_redact(render_markdown(cap, ""))[0]))
        cap_diff, d_tr = _truncate_tokens(d_clean, avail_diff // 4)
        cap["diff_truncated"] = d_tr
        md_text, _, _ = _redact(render_markdown(cap, cap_diff))
        if estimate_tokens(md_text) > args.max_tokens:
            md_text, _ = _truncate_tokens(md_text, args.max_tokens)
            cap["diff_truncated"] = True
    cap["estimated_tokens"] = estimate_tokens(md_text)
    cap["capsule_sha256"] = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
    out_dir = Path(args.out).resolve()
    if oerr := check_agent_out_path(out_dir, resolve_repo_root(str(repo))):
        return 1, {"error": oerr}
    out_dir.mkdir(parents=True, exist_ok=True)
    md_p, js_p = out_dir / "review-capsule.md", out_dir / "review-capsule.json"
    atomic_write_text(md_p, md_text, secret_policy="redact")
    atomic_write_json(js_p, cap, secret_policy="redact")
    return 0, {"maker_checker_verified": True, "review_subject": subj, "contract_budget_share": c_share, "contract_path": c_path, "contract_sha256": c_sha, "spec_files_sha256": sf_sha, "capsule_md": str(md_p), "capsule_json": str(js_p), "changed_files_count": len(changed), "gross_churn_lines": gross, "stripped_narrative_count": len(stripped), "redactions_count": cap["redactions_applied"]["count"], "estimated_tokens": cap["estimated_tokens"], "capsule_sha256": cap["capsule_sha256"]}


def main() -> int:
    ap = argparse.ArgumentParser(description="1GOV Clean Review Capsule Builder", allow_abbrev=False)
    for fl, kw in (("--repo", {"required": True}), ("--base", {"default": "HEAD"}), ("--subject", {"default": "code", "choices": ["code", "vision_prd", "sdd_spec"]}), ("--builder-session", {"default": ""}), ("--author-session", {"default": ""}), ("--reviewer-session", {"required": True}), ("--contract", {"default": None}), ("--logs-dir", {"default": None}), ("--out", {"required": True}), ("--max-tokens", {"type": int, "default": 16000}), ("--json", {"action": "store_true", "dest": "as_json"})):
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
