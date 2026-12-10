---
name: 1gov-verify
description: Stage 2.4 two-phase blind acceptance verification on the real built product with SHA-256 evidence sealing, visual audit, and Phase 2 cross-check. Auto-invoked for Tier L and Tier M UI inside /1gov or runnable standalone.
---

# `/1gov-verify` — Two-Phase Blind Product Verification

- **Role:** `1gov-verifier` *(no source writes; must use a distinct session from `1gov-builder`)*.
- **Triggers:** Mandatory for **Tier `L`** changes and **Tier `M` UI** changes (`Evidence Kind: screenshot_and_log` in locked `ACC-*`).
- **Local Skill Assets:** `rules/domain-evidence-matrix.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Prepare Phase 1 Blind Context (0 tokens):**
   `1gov verify prepare-phase1 --repo . --stage-id <STAGE-ID> --task-id <TASK-ID> --builder-session <b-id> --verifier-session <v-id> --acc-file <tasks-contracts.md> --target-ref HEAD --blind-to-builder-logs --verify-maker-checker --json`
2. **Phase 1 — Blind Live Testing & Visual Audit:** Delegate to **`1gov-verifier`** to run the real built product against locked `ACC-*` criteria without reading builder logs, collecting minimal domain proofs per `rules/domain-evidence-matrix.md`. For every `screenshot_and_log` `ACC-*`, capture genuine PNG/JPEG/WebP screenshots (`>= 64x64`, `>= 512B`), visually inspect them directly, and emit `<evidence-dir>/visual-audit.json` (`schema_version: "2.2"`, all 5 boolean axes: `alignment_ok`, `no_clipping_or_overflow`, `no_i18n_or_placeholder_leak`, `visual_hierarchy_ok`, `intent_fidelity_ok`).
3. **Seal Phase 1 Evidence (0 tokens):**
   `1gov verify seal-phase1 --repo . --stage-id <STAGE-ID> --verdict <pass|fail> --evidence-dir <dir> --tested-acc "<ACC-001,...>" --scan-secrets --hash-evidence --verify-mandatory-skills --json`
   *(Enforces real binary image decoding + 100% 5-axis `visual-audit.json` coverage; any `false` axis blocks `--verdict pass` — seal honestly with `--verdict fail` when visual defects exist.)*
4. **Phase 2 — Cross-Check & Finalize:** After Phase 1 is sealed, let **`1gov-verifier`** inspect internal/CI logs, list any `escaped_defect_ids`, and run:
   `1gov verify finalize --repo . --stage-id <STAGE-ID> --handoff <phase2.json> --reap-children --json`
   Route escaped defects to `1gov-debug` (Ratchet lock); `confirmed_fraud` quarantines (exit `2`).
