---
name: 1gov-verify
description: Stage 2.4 two-phase blind acceptance verification on the real built product with 1:1 per-ACC evidence, native browser batched capture, honest EP-1/2/3 provenance, SHA-256 sealing, visual audit, and external HMAC Acceptance Dossier.
---

# `/1gov-verify` — Two-Phase Blind Product Verification (`v2.4`)

- **Role:** `1gov-verifier` *(read-only, distinct attested session from `1gov-builder`, 3-tier Maker-Checker assurance)*.
- **Triggers:** Mandatory for **Tier `L`** changes and **Tier `M` UI** changes (`Evidence Kind: screenshot_and_log` in locked `ACC-*`). Tier `M` non-UI verifies HMAC `v2-test-summary.json` (`test_count_total > 0`).
- **Local Skill Assets:** `rules/domain-evidence-matrix.md` *(beside this `SKILL.md`)*.

## Execution Steps
1. **Discover Active CLI Capabilities & Prepare Phase 1 (0 tokens):**
   - `1gov ecosystem discover --repo . --role verifier --json` *(checks Tier-1 native browser, Mode A/B/C, fallback chain, and provenance tier `EP-1`/`EP-2`/`EP-3`)*.
   - `1gov verify prepare-phase1 --repo . --stage-id <STAGE-ID> --task-id <TASK-ID> --builder-session <b-id> --verifier-session <v-id> --acc-file <tasks-contracts.md> --target-ref HEAD --blind-to-builder-logs --verify-maker-checker --json`
   - Locks repo-local `Design Reference:` SHA-256 hashes and allocates round-scoped `<state-dir>/staging_evidence/<STAGE-ID>/round-NNN/`. Round 2+ requires passing `debug_packet` plus 100% prior `escaped_defect_ids` ratchet coverage anchored to `prev_round.commit_sha`.
2. **Phase 1 — Blind Live Capture (Batched Native `/browser` or Layer-5 Probe) & Visual Audit:**
   - Start ephemeral preview with cache-isolated env (`TMPDIR`, `VITE_CACHE_DIR`, `NEXT_CACHE_DIR`, `XDG_CACHE_HOME` under `<state-dir>/runtime/<STAGE-ID>/`) to guarantee zero working-tree drift.
   - **UI Scenarios (`screenshot_and_log`):**
     - **Mode A (Direct):** `1gov-verifier` runs one batched multi-viewport native browser pass (`=== BEGIN ACC-### [<vp>|<state>] ===` ... `=== END ACC-### ===` log markers) and calls `1gov verify ingest-evidence --repo . --stage-id <STAGE-ID> --batch-manifest - --json`.
     - **Mode B (Verifier-Authored Hash-Locked Proxy):** Blind `1gov-verifier` registers batched prompt via `1gov verify register-brief --repo . --stage-id <STAGE-ID> --target-url <url> --acc-ids <ACC-001,...> --input - --json`; `1gov-orchestrator` relays verbatim (Layer 5 enforces exact `brief_sha256` match) and runs `ingest-evidence --batch-manifest -`; `1gov-verifier` audits all `capture_attempts[]`.
     - **Mode C (Core Fallback):** `1gov verify capture --repo . --stage-id <STAGE-ID> --acc-id <ACC-001> --out-name <acc-001.log> --cmd "<live-probe>" --json`.
   - **Visual Audit (Safe Stdin Pipe):** `1gov-verifier` inspects every screenshot and writes `visual-audit.json` (`schema_version: "2.4"`, keyed by `(acc_id, viewport, ui_state)` with 5 axes + log-verified `console_errors_count`/`failed_network_requests_count` + locked `design_reference_parity`) via:
     `1gov verify record-visual-audit --repo . --stage-id <STAGE-ID> --input - --json`
3. **Seal Phase 1 Evidence & Emit External HMAC Dossier (0 tokens):**
   `1gov verify seal-phase1 --repo . --stage-id <STAGE-ID> --verdict <pass|fail> --evidence-dir <round-dir> --tested-acc "<ACC-001,...>" --handoff <phase1.json> --scan-secrets --hash-evidence --verify-mandatory-skills --json`
   - Enforces 1:1 per-`ACC-*` coverage (`V4`), non-blank DPR-matched unique screenshots, structured UI runtime logs, `expected_exit_code`, 100% `capture_attempts[]` ingestion, and compiles acyclic HMAC-signed `acceptance-dossier.{json,md}`.
4. **Phase 2 — Cross-Check & Finalize:**
   - Verify seal & dossier (`1gov verify verify-seal --repo . --stage-id <STAGE-ID> --json`), let **`1gov-verifier`** inspect internal/CI logs, emit `verify_phase2_report` (binding `phase1_seal_hash`, `dossier_json_sha256`, `dossier_md_sha256`, `escaped_defect_ids`, `requires_ratchet`), and run:
     `1gov verify finalize --repo . --stage-id <STAGE-ID> --handoff <phase2.json> --reap-children --json`
