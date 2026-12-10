---
name: 1gov-build
description: Stage 2.1 vertical-slice implementation inside an isolated Git worktree with scoped writes, terse execution rules, code honesty gate, and V1-V4 verification. Auto-invoked inside /1gov or runnable standalone.
---

# `/1gov-build` — Isolated Vertical-Slice Implementation

- **Role:** `1gov-builder` *(scoped to task `write_scope` inside the prepared worktree)*.
- **Local Skill Assets:** `rules/terse-exec.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Prepare Worktree & Capsule (0 tokens):**
   `1gov worktree prepare --repo . --role builder --task-id <TASK-ID> --tier <S|M|L> --task-scope "<globs>" --tasks <tasks-contracts.md> --build-capsule --inject-traps --check-parallel-contracts --json`
2. For Tier `M`/`L`, refresh the codemap incrementally: `1gov codemap refresh --repo . --incremental --task-id <TASK-ID> --json`.
3. **Implement:** Delegate to **`1gov-builder`** following `rules/terse-exec.md` inside the worktree's `write_scope`, wiring real entrypoints and tests.
4. **Run Verification Gates (0 tokens):**
   - Always (`S`/`M`/`L`): `1gov gate run --repo <worktree> --rigor V1 --task-id <TASK-ID> --verify-write-scope --classify-risk --reap-children --json`
   - Tier `M`/`L`: `1gov gate run --repo <worktree> --rigor V2 --task-id <TASK-ID> --test-cmd "<runner cmd>" --counter-metric-cmd "<metric cmd>" --check-counter-metrics --json`
   - Policy-labeled `V3`/`V4`: `1gov gate run --repo <worktree> --rigor V3,V4 --impl-phase --formal-cmd "<toolchain cmd>" --json`
5. Seal the handoff: `1gov handoff seal --repo <worktree> --type build_packet --input <packet.json> --verify-mandatory-skills --json`.
