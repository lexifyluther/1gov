---
name: 1gov-converge
description: Stage 2.5 pre-merge gate re-check, anti-salami enforcement, A4 arbitration, macro goal alignment, safe GC, and Zero-Tax ROI telemetry. Auto-invoked before merge & milestone close or runnable standalone.
---

# `/1gov-converge` — Merge Gate, Macro Convergence & Safe GC

- **Roles:** `1gov-orchestrator` *(+ `1gov-arbitrator` solely for bounded `A4` scope appeals)*.
- **Local Skill Assets:** `templates/milestone-brief.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Run Merge Completion Gate (0 tokens):**
   `1gov merge complete --repo . --task-id <TASK-ID> --verify-waivers --verify-all-gates --check-anti-salami --verify-mandatory-skills --record-s-merge --json`
   *(For Tier `M`/`L`, include `--review-handoff <review.json>`; for Tier `L`, also include `--verify-stage <STAGE-ID>`.)*
2. **A4 Scope Appeal (only if appealed in `A4`):** Delegate to **`1gov-arbitrator`** (read-only) to adjudicate using `templates/milestone-brief.md` (cannot override `V0`–`V4`, Red Lines, or fraud locks).
3. **Macro Convergence (`M`/`L` milestones):** Evaluate the real running product against original goals & Non-Goals using `templates/milestone-brief.md`.
4. **Emit ROI Telemetry & Safe GC (0 tokens):**
   `1gov converge finalize --repo . --task-id <TASK-ID> --sync-progress --emit-roi --safe-gc --json`
5. **Owner Handoff:** Surface any pending decisions via `1gov inbox list --repo . --json` and deliver the concise milestone brief per `A1`–`A4`.
