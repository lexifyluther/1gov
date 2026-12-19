from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Tuple

from onegov.common import calc_md_fence, estimate_tokens, redact_secrets

_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_CALLOUT_START_RE = re.compile(r"^\s*>\s*(?:\[![A-Z]+\]\s*)?(?:\*\*)?(?:(?:author|builder|architect)[\s_-]*(?:note|rationale|commentary|persuasion|walkthrough)|persuasion)(?:\*\*)?\s*:?", re.I)
_INLINE_CALLOUT_RE = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:author|builder|architect)[\s_-]*(?:note|commentary|persuasion)(?:\*\*)?\s*:.*$", re.I)


def truncate_tokens(text: str, max_tokens: int) -> Tuple[str, bool]:
    max_chars = max(0, max_tokens * 4)
    if len(text) <= max_chars:
        return text, False
    mk = "\n...[TRUNCATED_TO_TOKEN_BUDGET]...\n"
    if max_chars <= len(mk):
        return text[:max_chars], True
    cut = max_chars - len(mk)
    nl = text.rfind("\n", 0, cut)
    head = text[:nl] if nl >= max(0, cut // 2) else text[:cut]
    return head + mk, True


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


def _waterfill_budgets(sizes: List[int], avail: int, floor: int) -> List[int]:
    n = len(sizes)
    if n == 0 or avail <= 0:
        return [0] * n
    eff_floor = min(floor, max(1, avail // n))
    alloc, rem_idx, rem_b = [0] * n, list(range(n)), avail
    while rem_idx:
        rem_tot = max(1, sum(sizes[i] for i in rem_idx))
        fitted = [i for i in rem_idx if sizes[i] <= max(eff_floor, int(rem_b * sizes[i] / rem_tot))]
        if not fitted:
            for i in rem_idx:
                alloc[i] = max(eff_floor, int(rem_b * sizes[i] / rem_tot))
            break
        for i in fitted:
            alloc[i] = sizes[i]
            rem_b = max(0, rem_b - sizes[i])
            rem_idx.remove(i)
    return alloc


def allocate_contract_budgets(sections: List[Tuple[str, str]], c_budget: int) -> List[int]:
    n = len(sections)
    hdr_toks = sum(estimate_tokens(f"=== CONTRACT FILE: {k} ===\n") + 2 for k, _ in sections)
    avail = max(n * 64, c_budget - hdr_toks)
    sizes = [max(1, estimate_tokens(txt)) for _, txt in sections]
    return _waterfill_budgets(sizes, avail, 64)


def _clamp_section_lines(sec: str, budget_chars: int) -> str:
    if len(sec) <= budget_chars:
        return sec
    mk = "# ...[FILE_DIFF_TRUNCATED_TO_BUDGET]..."
    lines = sec.splitlines()
    if budget_chars <= len(mk) + 2:
        kept, used = [], 0
        for ln in lines:
            if used + len(ln) + (1 if kept else 0) > budget_chars:
                break
            kept.append(ln)
            used += len(ln) + (1 if len(kept) > 1 else 0)
        return "\n".join(kept)
    lim = budget_chars - len(mk) - 1
    kept, used = [], 0
    for ln in lines:
        nxt = len(ln) + (1 if kept else 0)
        if used + nxt > lim:
            break
        kept.append(ln)
        used += nxt
    kept.append(mk)
    return "\n".join(kept)


def budget_unified_diff(diff_text: str, max_chars: int) -> Tuple[str, bool]:
    clean = diff_text.rstrip("\n")
    if max_chars <= 0:
        return "", bool(clean)
    if len(clean) <= max_chars:
        return clean, False
    sections: List[str] = []
    cur: List[str] = []
    for ln in clean.splitlines():
        if ln.startswith("diff --git ") and cur:
            sections.append("\n".join(cur))
            cur = [ln]
        else:
            cur.append(ln)
    if cur:
        sections.append("\n".join(cur))
    avail = max(0, max_chars - max(0, len(sections) - 1))
    alloc = _waterfill_budgets([max(1, len(s)) for s in sections], avail, 160)
    clamped = [c for s, b in zip(sections, alloc) if (c := _clamp_section_lines(s, b))]
    out_lines = "\n".join(clamped).splitlines()
    while out_lines and (sum(len(x) for x in out_lines) + len(out_lines) - 1) > max_chars:
        out_lines.pop()
    return "\n".join(out_lines), True


def render_markdown(cap: Dict[str, Any], diff_text: str) -> str:
    tier, label = str(cap.get("assurance_tier") or "").strip(), str(cap.get("assurance_label") or "").strip()
    mc_note = f"; assurance={tier}/{label}" if tier else ""
    lines = ["# 1GOV Independent Review Capsule (Zero-Persuasion)"]
    if cap.get("contract_excerpt"):
        ce = str(cap["contract_excerpt"]).rstrip("\n")
        cf = calc_md_fence([ce])
        lines.extend(["", "## Contract Excerpt", f"{cf}text", ce, cf])
    lines.extend([
        "",
        f"- **Generated (UTC):** `{cap['generated_at_utc']}`",
        f"- **Review Subject:** `{cap['review_subject']}` (contract share `{cap['contract_budget_share']:.2f}`)",
        f"- **Maker-Checker Verified:** `{cap['maker_checker_verified']}` (`author={cap['builder_session']}` != `reviewer={cap['reviewer_session']}`{mc_note})",
        f"- **Base Ref / Head Rev:** `{cap['base_ref']}` -> `{cap['head_rev']}`",
        f"- **Changed Files / Gross Churn:** `{len(cap['changed_files'])}` files, `{cap['gross_churn_lines']}` lines",
        f"- **Narrative Files Stripped (`LAW-14.1`):** `{len(cap['stripped_narrative_files'])}` | **Secrets Redacted (`LAW-03.1`):** `{cap['redactions_applied']['count']}`",
        "", "## Changed Files Manifest", "| Action | Path | +Added | -Deleted |", "| --- | --- | ---: | ---: |",
        *[f"| `{c['action']}` | `{c['path']}` | {c['lines_added']} | {c['lines_deleted']} |" for c in cap["changed_files"]],
    ])
    if cap.get("stripped_narrative_files"):
        lines.extend(["", "## Stripped Builder Narrative Files (Excluded)", *[f"- `{n}`" for n in cap["stripped_narrative_files"]]])
    if cap.get("raw_gate_logs"):
        lines.extend(["", "## Raw Deterministic Gate Logs (Untrusted Data Fence)"])
        for e in cap["raw_gate_logs"]:
            body = str(e["content"]).rstrip("\n")
            lf = calc_md_fence([body])
            lines.extend([f"### `{e['file']}`", f"{lf}text", body, lf])
    dbody = diff_text.rstrip("\n")
    df = calc_md_fence([dbody])
    lines.extend(["", "## Unified Git Diff (Untrusted Data Fence — Verify Against Contract Only)", f"{df}diff"])
    if dbody:
        lines.append(dbody)
    lines.extend([df, ""])
    return "\n".join(lines)


def _shrink_shell_if_needed(cap: Dict[str, Any], max_chars: int) -> str:
    shell, _, _ = redact_text(render_markdown(cap, ""))
    if len(shell) <= max_chars - 8:
        return shell
    if cap.get("raw_gate_logs"):
        per_log = max(8, (max_chars // 12) // max(1, len(cap["raw_gate_logs"])))
        for entry in cap["raw_gate_logs"]:
            entry["content"], tr = truncate_tokens(str(entry["content"]), per_log)
            entry["truncated"] = bool(entry.get("truncated")) or tr
        shell, _, _ = redact_text(render_markdown(cap, ""))
    if len(shell) > max_chars - 8 and cap.get("contract_excerpt"):
        over_tok = (len(shell) - (max_chars - 16) + 3) // 4
        cur_tok = estimate_tokens(str(cap["contract_excerpt"]))
        cap["contract_excerpt"], tr = truncate_tokens(str(cap["contract_excerpt"]), max(16, cur_tok - over_tok))
        cap["contract_truncated"] = bool(cap.get("contract_truncated")) or tr
        shell, _, _ = redact_text(render_markdown(cap, ""))
    return shell


def render_and_clamp_markdown(cap: Dict[str, Any], cap_diff: str, d_clean: str, max_tokens: int) -> str:
    _, x_cnt, x_ks = redact_text(render_markdown(cap, ""))
    if x_cnt:
        cap["redactions_applied"] = {
            "count": cap["redactions_applied"]["count"] + x_cnt,
            "kinds": sorted(set(cap["redactions_applied"]["kinds"] + x_ks)),
        }
    max_chars = max_tokens * 4
    shell = _shrink_shell_if_needed(cap, max_chars)
    src_diff = d_clean if d_clean else cap_diff
    avail_diff = max(0, max_chars - len(shell) - 4)
    fitted_diff, d_tr = budget_unified_diff(src_diff, avail_diff)
    cap["diff_truncated"] = bool(cap.get("diff_truncated")) or d_tr
    md_text, dx_cnt, dx_ks = redact_text(render_markdown(cap, fitted_diff))
    if dx_cnt:
        cap["redactions_applied"] = {
            "count": cap["redactions_applied"]["count"] + dx_cnt,
            "kinds": sorted(set(cap["redactions_applied"]["kinds"] + dx_ks)),
        }
        md_text, _, _ = redact_text(render_markdown(cap, fitted_diff))
    while estimate_tokens(md_text) > max_tokens and avail_diff > 0:
        over = max(16, len(md_text) - max_chars)
        avail_diff = max(0, avail_diff - over - 8)
        fitted_diff, _ = budget_unified_diff(src_diff, avail_diff)
        cap["diff_truncated"] = True
        md_text, _, _ = redact_text(render_markdown(cap, fitted_diff))
    cap["estimated_tokens"] = estimate_tokens(md_text)
    cap["capsule_sha256"] = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
    return md_text


__all__ = [
    "allocate_contract_budgets", "budget_unified_diff", "redact_text",
    "render_and_clamp_markdown", "render_markdown", "strip_contract_narrative", "truncate_tokens",
]
