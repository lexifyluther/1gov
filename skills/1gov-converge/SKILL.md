---
name: 1gov-converge
description: Stage 2.5 pre-merge gate re-check, anti-salami enforcement, A4 arbitration, two-layer cryptographic prefix-locked codebase-vs-spec convergence, safe GC, and Zero-Tax ROI telemetry.
---

# `/1gov-converge` — Merge Gate, Prefix-Locked Convergence & Safe GC (`v2.4`)

- **Roles:** `1gov-orchestrator` *(+ read-only `1gov-reviewer`/`1gov-scout` for Layer B codebase-vs-spec audit; `1gov-arbitrator` solely for bounded `A4` scope appeals)*.
- **Local Skill Assets:** `templates/milestone-brief.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Run Merge Completion Gate (0 tokens):**
   `1gov merge complete --repo . --task-id <TASK-ID> --verify-waivers --verify-all-gates --check-anti-salami --verify-mandatory-skills --record-s-merge --json`
   *(For Tier `M`/`L`, include `--review-handoff <review.json>`; for Tier `L`, also include `--verify-stage <STAGE-ID>`.)*
2. **A4 Scope Appeal (only if appealed in `A4`):** Delegate to **`1gov-arbitrator`** (read-only) to adjudicate using `templates/milestone-brief.md` (cannot override `V0`–`V4`, Red Lines, or fraud locks).
3. **Two-Layer Codebase-vs-Spec Convergence (`M`/`L` milestones):**
   - **Layer A (0 tokens):** Run `1gov converge assess --repo . --stage-id <STAGE-ID> --json` to detect missing `write_scope` files and AST stubs directly against the repo (ignoring `[x]` checkboxes).
   - **Layer B (Read-Only Cognitive Audit):** Delegate read-only **`1gov-reviewer`** or **`1gov-scout`** to audit present-state codebase against Constitution + locked Specs (`REQ-*`/`DES-*`/`ACC-*`), emitting typed `gaps[]` (`missing`/`partial`/`contradicts`/`unrequested`).
   - **Cryptographic Prefix-Locked Append (`orchestrator` only):** If actionable gaps exist, run:
     `1gov converge assess --repo . --stage-id <STAGE-ID> --findings-json <findings.json> --apply-append --json` *(add `--format speckit` for `.specify/` repos)*.
   - Converged repos perform a **0-byte no-op**. Any edit to locked Stage 1 prefix bytes fails closed (`STAGE1_PREFIX_TAMPERED`); exceeding `autonomy.max_convergence_rounds` (default `2`) halts with `CONVERGENCE_ROUND_CAP_EXCEEDED` for Owner escalation.
4. **Emit ROI Telemetry & Safe GC (0 tokens):**
   `1gov converge finalize --repo . --task-id <TASK-ID> --sync-progress --emit-roi --safe-gc --json`
5. **Owner Handoff:** Surface pending decisions via `1gov inbox list --repo . --json` and deliver the concise milestone brief per `A1`–`A4`.
