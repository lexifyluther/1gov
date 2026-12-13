# 1GOV Domain-Appropriate Evidence Matrix (`1gov-verify`)

> **Policy (`LAW-14.2`, `LAW-14.3`):** Capture the **lightest natural proof** that truthfully demonstrates live product behavior against locked `ACC-*` during **Phase 1 (Blind)**. Never bloat storage with unnecessary recordings.

## Evidence Selection by Product Domain

| Product Domain | `evidence_refs[].kind` | Mandatory Lightweight Evidence | Forbidden Bloat |
| --- | --- | --- | --- |
| **UI / Web / Desktop / Mobile** | `screenshot_and_log` | Real rendered screenshots (`.png`/`.jpg`/`.jpeg`/`.webp`, `>= 64x64`, `>= 512B`) + browser/app console & network logs + `visual-audit.json` (`schema_version: "2.3"`, 5 axes + `design_reference_parity` when mockup exists) | Renamed logs, tiny stub pixels, copied/symlinked reference captures, or full-session video for static pages |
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
4. **Verdict Gate:** Sealing `--verdict pass` requires ALL 5 visual axes AND `design_reference_parity` (when applicable) to be `true` across 100% of visual `ACC-*` (`VISUAL_AUDIT_CHECK_FAILED_FOR_PASS_VERDICT`). If any visual or design-reference defect exists, set the failing field to `false` (with `reference_diff_note` for parity drift) and seal honestly with `--verdict fail` so defects route to `1gov-debug`.
