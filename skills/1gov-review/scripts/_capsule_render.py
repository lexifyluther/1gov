from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Tuple

from onegov.common import estimate_tokens, redact_secrets

_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_CALLOUT_START_RE = re.compile(r"^\s*>\s*(?:\[![A-Z]+\]\s*)?(?:\*\*)?(?:(?:author|builder|architect)[\s_-]*(?:note|rationale|commentary|persuasion|walkthrough)|persuasion)(?:\*\*)?\s*:?", re.I)
_INLINE_CALLOUT_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:author|builder|architect)[\s_-]*(?:note|commentary|persuasion)(?:\*\*)?\s*:.*$", re.I)

def truncate_tokens(text: str, max_tokens: int) -> Tuple[str, bool]:
    max_chars = max(0, max_tokens * 4)
    if len(text) <= max_chars:
        return text, False
    mk = "\n...[TRUNCATED_TO_TOKEN_BUDGET]...\n"
    return (text[:max_chars], True) if max_chars <= len(mk) else (text[: max_chars - len(mk)] + mk, True)

def redact_text(text: str) -> Tuple[str, int, List[str]]:
    clean, hits = redact_secrets(text)
    return clean, len(hits), sorted({h["kind"] for h in hits})

def strip_contract_narrative(text: str) -> str:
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

def allocate_contract_budgets(sections: List[Tuple[str, str]], c_budget: int) -> List[int]:
    n = len(sections)
    hdr_toks = sum(estimate_tokens(f"=== CONTRACT FILE: {k} ===\n") + 2 for k, _ in sections)
    avail = max(n * 64, c_budget - hdr_toks)
    sizes = [max(1, estimate_tokens(txt)) for _, txt in sections]
    alloc, rem_idx, rem_b = [0] * n, list(range(n)), avail
    while rem_idx:
        rem_tot = sum(sizes[i] for i in rem_idx)
        fitted = [i for i in rem_idx if sizes[i] <= max(64, int(rem_b * sizes[i] / max(1, rem_tot)))]
        if not fitted:
            for i in rem_idx:
                alloc[i] = max(64, int(rem_b * sizes[i] / max(1, rem_tot)))
            break
        for i in fitted:
            alloc[i] = sizes[i]
            rem_b = max(0, rem_b - sizes[i])
            rem_idx.remove(i)
    return alloc

def render_markdown(cap: Dict[str, Any], diff_text: str) -> str:
    tier, label = str(cap.get("assurance_tier") or "").strip(), str(cap.get("assurance_label") or "").strip()
    mc_note = f"; assurance={tier}/{label}" if tier else ""
    lines = [
        "# 1GOV Independent Review Capsule (Zero-Persuasion)", "",
        f"- **Generated (UTC):** `{cap['generated_at_utc']}`",
        f"- **Review Subject:** `{cap['review_subject']}` (contract share `{cap['contract_budget_share']:.2f}`)",
        f"- **Maker-Checker Verified:** `{cap['maker_checker_verified']}` (`author={cap['builder_session']}` != `reviewer={cap['reviewer_session']}`{mc_note})",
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

def render_and_clamp_markdown(cap: Dict[str, Any], cap_diff: str, d_clean: str, max_tokens: int) -> str:
    md_text, x_cnt, x_ks = redact_text(render_markdown(cap, cap_diff))
    if x_cnt:
        cap["redactions_applied"] = {"count": cap["redactions_applied"]["count"] + x_cnt, "kinds": sorted(set(cap["redactions_applied"]["kinds"] + x_ks))}
    if estimate_tokens(md_text) > max_tokens:
        avail_diff = max(0, max_tokens * 4 - len(redact_text(render_markdown(cap, ""))[0]))
        cap_diff, d_tr = truncate_tokens(d_clean, avail_diff // 4)
        cap["diff_truncated"] = d_tr
        md_text, _, _ = redact_text(render_markdown(cap, cap_diff))
        if estimate_tokens(md_text) > max_tokens:
            md_text, _ = truncate_tokens(md_text, max_tokens)
            cap["diff_truncated"] = True
    cap["estimated_tokens"] = estimate_tokens(md_text)
    cap["capsule_sha256"] = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
    return md_text

__all__ = ["allocate_contract_budgets", "redact_text", "render_and_clamp_markdown", "render_markdown", "strip_contract_narrative", "truncate_tokens"]
