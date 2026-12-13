---
name: 1gov-verify
description: Stage 2.4 two-phase blind acceptance verification on the real built product with SHA-256 evidence sealing, visual audit, and Phase 2 cross-check. Auto-invoked for Tier L and Tier M UI inside /1gov or runnable standalone.
---

# `/1gov-verify` — Two-Phase Blind Product Verification

- **Role:** `1gov-verifier` *(no source writes; must use a distinct attested session from `1gov-builder`, enforced via 3-tier Maker-Checker assurance)*.
- **Triggers:** Mandatory for **Tier `L`** changes and **Tier `M` UI** changes (`Evidence Kind: screenshot_and_log` in locked `ACC-*`).
- **Local Skill Assets:** `rules/domain-evidence-matrix.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Prepare or Resume Phase 1 Blind Context (0 tokens):**
   `1gov verify prepare-phase1 --repo . --stage-id <STAGE-ID> --task-id <TASK-ID> --builder-session <b-id> --verifier-session <v-id> --acc-file <tasks-contracts.md> --target-ref HEAD --blind-to-builder-logs --verify-maker-checker --json`
   - Resuming an interrupted unsealed round returns `resumed: true`, `valid_evidence`, and `re_capture_required_acc_ids` without discarding intact proofs.
   - Round 2+ requires a fresh HMAC-sealed passing `debug_packet` (`fix_delegated_to_builder: false`) plus a `stage_id`+`task_id`+`HEAD`-bound `ratchet-verify.py` receipt; any prior `quarantined_fraud` round locks immediately (exit `2`, `VERIFY_ROUND_FRAUD_LOCKED`).
2. **Phase 1 — Blind Live Capture & Visual Audit:**
   - Delegate to **`1gov-verifier`** to test the real built product against locked `ACC-*` without reading builder logs, following `rules/domain-evidence-matrix.md`.
   - Capture command proofs via Layer 5 display-isolated runner into external staging (`<state-dir>/staging_evidence/<STAGE-ID>/`), which updates HMAC-signed `capture-manifest.json` and `progress.json`:
     `1gov verify capture --repo . --stage-id <STAGE-ID> --acc-id <ACC-001> --out-name <acc-001.log> --cmd "<live-probe>" --json`
   - For every `screenshot_and_log` `ACC-*`, capture real PNG/JPEG/WebP screenshots (`>= 64x64`, `>= 512B`, zero symlinks), inspect them directly, and emit `<evidence-dir>/visual-audit.json` (`schema_version: "2.3"`):
     - Required `audits[]` keys: `acc_id`, `image_path`, `viewport` (`WxH`), `note` (`5..160` chars, secret-free), and all 5 boolean axes (`alignment_ok`, `no_clipping_or_overflow`, `no_i18n_or_placeholder_leak`, `visual_hierarchy_ok`, `intent_fidelity_ok`).
     - **Design-Reference Parity:** When a locked visual `ACC-*` declares `Design Reference:`, `Reference Image:`, `Figma:`, or `Mockup:` (listed in `visual_reference_acc_ids`), ALSO provide `reference_image_path` (valid image inside `<evidence-dir>`, zero symlinks, distinct path and SHA-256 from `image_path`), boolean `design_reference_parity`, and secret-free `reference_diff_note` (`5..160` chars) whenever `false`.
3. **Seal Phase 1 Evidence (0 tokens):**
   `1gov verify seal-phase1 --repo . --stage-id <STAGE-ID> --verdict <pass|fail> --evidence-dir <dir> --tested-acc "<ACC-001,...>" --handoff <phase1.json> --scan-secrets --hash-evidence --verify-mandatory-skills --json`
   - **`invoked_internal_skills[].executed_by` rule:** set `"executed_by": "agent"` for `agent_mandatory_call` rules (`skills/1gov-verify/rules/domain-evidence-matrix.md`); **omit** `layer5_auto_run` scripts (`skills/1gov-verify/scripts/phase1-seal.py`) so Layer 5 auto-merges verified receipts, or set `"executed_by": "layer5"`.
   - Enforces `EVIDENCE_OUTSIDE_DIR_FORBIDDEN` unconditionally, rejects unindexed/tampered/deleted `capture-manifest.json` staging artifacts (`UNINDEXED_STAGING_ARTIFACT`, `CAPTURE_MANIFEST_HASH_MISMATCH`, `CAPTURE_MANIFEST_DELETED_TAMPER`), validates Maker-Checker assurance without tier downgrade, decodes binary images + 100% visual/reference parity (any `false` blocks `--verdict pass` — seal honestly with `--verdict fail`), and marks round `progress.json` `sealed`.
4. **Phase 2 — Cross-Check & Finalize:**
   - First verify seal integrity (`1gov verify verify-seal --repo . --stage-id <STAGE-ID> --json`), then let **`1gov-verifier`** inspect internal/CI logs and emit `verify_phase2_report` with required `payload` fields `phase1_seal_hash` (64-hex SHA-256), `escaped_defect_ids` (`[]` or defect IDs), and `requires_ratchet` (`true|false`), then run:
     `1gov verify finalize --repo . --stage-id <STAGE-ID> --handoff <phase2.json> --reap-children --json`
   - Route escaped defects to `1gov-debug` (Ratchet lock); `confirmed_fraud` quarantines (exit `2`).
