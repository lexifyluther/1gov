---
name: 1gov-explore
description: Stage 1.2 incremental codebase packing, dependency graph mapping, Brownfield baseline, and isolated Spike. Auto-invoked inside /1gov or runnable standalone.
---

# `/1gov-explore` — Codebase Scout, Dependency Graph & Spike

- **Roles:** `1gov-scout` *(read-only)* + `1gov-architect` *(time-boxed Spike only when `high_unknowns > 0`)*.
- **Local Skill Assets:** `templates/impact-and-spike.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. Generate 0-token incremental codemap, dependency graph, and Brownfield baseline:
   `1gov codemap refresh --repo . --incremental --snapshot-baseline --json`
2. Delegate to **`1gov-scout`** (read-only): read the generated codemap & dependency graph outputs (never brute-force scan the whole repo) and fill `templates/impact-and-spike.md` with impacted paths, live entrypoints vs. dead code, untested legacy flows, and technical unknowns.
3. If `high_unknowns` is non-empty:
   - Prepare isolated scratchpad: `1gov spike prepare --repo . --task-id <TASK-ID> --timeout-min 30 --isolated-scratch --enforce-timeout --json`
   - Delegate to **`1gov-architect`** to run a throwaway probe inside the returned `work_dir` and record measured results in `templates/impact-and-spike.md`.
4. Seal & clean up Spike scratchpad:
   `1gov handoff seal --repo . --type explore_packet --input <packet.json> --verify-mandatory-skills --cleanup-spike-scratch --json`
