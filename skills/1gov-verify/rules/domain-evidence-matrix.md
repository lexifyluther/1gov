# 1GOV Domain-Appropriate Evidence Matrix (`1gov-verify`)

> **Policy (`LAW-14.2`, `LAW-14.3`):** Capture the **lightest natural proof** that truthfully demonstrates live product behavior against locked `ACC-*` during **Phase 1 (Blind)**. Never bloat storage with unnecessary recordings.

## Evidence Selection by Product Domain

| Product Domain | `evidence_refs[].kind` | Mandatory Lightweight Evidence | Forbidden Bloat |
| --- | --- | --- | --- |
| **UI / Web / Desktop / Mobile** | `screenshot_and_log` | Real rendered screenshots (`.png`/`.jpg`/`.jpeg`/`.webp`, `>= 64x64`, `>= 512B`, viewport DPR-matched & non-blank) + structured per-`ACC-*` console & network logs + `visual-audit.json` (`schema_version: "2.4"`, keyed by `(acc_id, viewport, ui_state)`, 5 axes + log-verified `console_errors_count`/`failed_network_requests_count` + locked `design_reference_parity` when mockup exists) | Renamed logs, tiny/blank pixels, duplicate screenshots across states, un-ingested proxy captures, or full-session video for static pages |
| **API / Backend / Services** | `api_trace` | Redacted request/response trace + HTTP/RPC status codes + persisted DB/queue state delta | Unredacted dumps with live tokens/PII |
| **CLI / Libraries / Tooling** | `cli_output` | Exact invoked command + captured `stdout`/`stderr` + numeric exit code + output file diff | Hand-typed prose summaries without raw output |
| **Data / ML / AI Pipelines** | `eval_metrics` | Reproducible metric table on independent/held-out dataset + seed, dataset hash & config ref | Metrics cherry-picked on training fixtures |
| **Infra / IaC / Cloud / CI** | `infra_plan` | `dry-run` / `plan` diff output + static security/policy validation log | Applying unapproved mutations to live prod |
| **Motion / Real-Time / Audio (Exception)** | `media_clip` | Short targeted video/audio clip (`<= 15s`) **ONLY** when continuous motion, animation timing, streaming, or audio is a core tested `ACC-*` | Using `media_clip` when screenshots + logs suffice |

## Hard Verification & Hygiene Rules
1. **Phase 1 Blind Lock (`LAW-14.2`):** Run every `ACC-*` on the live build **before** viewing builder logs, build handoffs, or review notes; seal via `1gov verify seal-phase1 --handoff <phase1.json> --verify-mandatory-skills --scan-secrets --hash-evidence --json`.
2. **Mandatory Skill Receipt Rules (`v0-mandatory-skill-usage`):** In `invoked_internal_skills[]`, set `"executed_by": "agent"` for `agent_mandatory_call` rules (`skills/1gov-verify/rules/domain-evidence-matrix.md`); omit `layer5_auto_run` scripts (`phase1-seal.py`) so Layer 5 auto-merges verified receipts, or set `"executed_by": "layer5"`.
3. **Secret-Free Guarantee (`LAW-03.1`):** All evidence files and audit notes (`note`, `reference_diff_note`) must pass deterministic secret scanning before sealing; any leaked key/token blocks sealing immediately.
4. **External State Only (`LAW-13.2`):** Store all evidence and `phase1-seal.json` strictly under external state (`<state-dir>/evidence/<stage-id>/`) — never commit into Git.
5. **Tamper-Evident Chain & Phase 2 Report:** Phase 2 cross-check MUST start with `phase1-seal.py verify-seal`; any post-seal mutation invalidates verification and requires a clean rerun. Emit `verify_phase2_report` with `phase1_seal_hash`, `escaped_defect_ids`, and `requires_ratchet`.
6. **Escaped Defects:** Any defect caught in Phase 1/2 that bypassed earlier gates MUST route to `1gov-debug` for a mandatory Ratchet proof (`LAW-09.3`).

## Mandatory Visual Inspection, 5-Axis Audit & Design-Reference Parity (`screenshot_and_log`)
Applies to all **Tier `L`** changes and **Tier `M` UI** changes with locked `Evidence Kind: screenshot_and_log` `ACC-*` scenarios:
1. **Binary Image Proof:** Capture genuine rendered screenshots (`.png`, `.jpg`, `.jpeg`, or `.webp`; `>= 64x64` px and `>= 512` bytes, zero symlinks). `phase1-seal.py` mechanically decodes PNG/JPEG/WebP headers and rejects renamed logs, corrupt files, tiny dummy pixels, or symlinks.
2. **Direct Visual Inspection (`schema_version: "2.3"`):** Visually inspect EVERY captured screenshot before sealing and write `<evidence-dir>/visual-audit.json` (`schema_version: "2.3"`; `"2.2"` remains accepted for legacy non-reference audits) with one `audits[]` entry per visual `ACC-*`:
   - Required fields: `acc_id` (`ACC-*`), `image_path` (relative path inside `evidence_dir`), `viewport` (`WxH`, e.g. `"1280x800"`), `note` (`5..160` chars, secret-free).
   - **All 5 boolean axes (strict `true`/`false`):** `alignment_ok`, `no_clipping_or_overflow`, `no_i18n_or_placeholder_leak`, `visual_hierarchy_ok`, `intent_fidelity_ok`.
3. **Design-Reference Parity (`Design Reference:`, `Reference Image:`, `Figma:`, or `Mockup:`):** Required whenever a locked visual `ACC-*` declares a design reference (`visual_reference_acc_ids`) OR whenever `reference_image_path` / `design_reference_parity` is supplied:
   - `reference_image_path`: mandatory relative path inside `evidence_dir` (`VISUAL_AUDIT_MISSING_REFERENCE_IMAGE` if missing), valid PNG/JPEG/WebP (`>= 64x64`, `>= 512B`), zero symlinks on either image, and distinct from `image_path` in **both** canonical path and SHA-256 content hash (`VISUAL_AUDIT_REFERENCE_SAME_AS_CAPTURE` on same-file, byte-copy, hardlink, or symlink cheats).
   - `design_reference_parity`: mandatory boolean (`true`/`false`); whenever `false`, `reference_diff_note` (`5..160` chars, secret-free; `VISUAL_AUDIT_MISSING_REFERENCE_DIFF_NOTE` / `VISUAL_AUDIT_SECRET_IN_NOTE`) is required.
   - Non-mockup visual `ACC-*` lacking a design reference may omit `reference_image_path`, `design_reference_parity`, and `reference_diff_note`.
4. **Verdict Gate:** Sealing `--verdict pass` requires ALL 5 visual axes, log-verified zero runtime error budget, AND locked `design_reference_parity` (when applicable) to be `true` across 100% of `(acc_id, viewport, ui_state)` entries, plus 1:1 per-`ACC-*` evidence coverage and 100% ingestion of `capture_attempts[]`.

## Batched Native Browser Protocol, 3-Mode Ladder & Honest Provenance (`v2.4`)
1. **3-Mode Blind Execution Ladder (`1gov ecosystem discover`):**
   - **Mode A (`direct_verifier_native`):** Verifier invokes native browser directly on hook-filtered CLIs.
   - **Mode B (`orchestrator_blind_proxy`, `fallback_only`):** When delegated `1gov-verifier` lacks nested subagent capability, fresh blind `1gov-verifier` authors the batched prompt and registers it via `1gov verify register-brief --input -`; `1gov-orchestrator` relays the exact canonical prompt verbatim (Layer 5 rejects any byte drift with `PROXY_BRIEF_HASH_MISMATCH`) and ingests artifacts via `1gov verify ingest-evidence --batch-manifest -`; `1gov-verifier` inspects ALL `capture_attempts[]`, writes `visual-audit.json` via `1gov verify record-visual-audit --input -`, and seals Phase 1.
   - **Mode C (`core_headless`):** Deterministic fallback via `1gov verify capture` (`core:playwright_headless` / `core:chrome_headless`).
2. **Low-Token Batched Pass & Log Splitting:** Group compatible UI scenarios by `isolation_group` into ONE multi-scenario, multi-viewport native browser pass; wrap console/network dumps in `=== BEGIN ACC-### [<vp>|<state>] ===` ... `=== END ACC-### ===` so `ingest-evidence --batch-manifest -` splits 1:1 per-`ACC-*` logs in 1 CLI turn.
3. **Cache-Isolated Ephemeral Preview:** Inject `TMPDIR`, `VITE_CACHE_DIR`, `NEXT_CACHE_DIR`, and `XDG_CACHE_HOME` under `<state-dir>/runtime/<stage-id>/` before starting any ephemeral preview server, and reap it on seal/finalize (`0` working-tree drift, `0` background daemons).
4. **Honest 3-Tier Provenance (`EP-1`/`EP-2`/`EP-3`) & External Dossier:** Only `EP-1` (Layer-5 `verify capture` or direct `call_id`-paired host transcript `BROWSER_HOST_FACTS`) sets `host_facts_verified: true`; `EP-2` marks `pretool_invocation_attested: true` (`host_facts_verified: false`); `EP-3` applies only to non-hook CLIs. `seal-phase1` compiles HMAC-signed external `acceptance-dossier.{json,md}` immediately after sealing.
