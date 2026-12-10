# 1GOV Domain-Appropriate Evidence Matrix (`1gov-verify`)

> **Policy (`LAW-14.2`, `LAW-14.3`):** Capture the **lightest natural proof** that truthfully demonstrates live product behavior against locked `ACC-*` during **Phase 1 (Blind)**. Never bloat storage with unnecessary recordings.

## Evidence Selection by Product Domain

| Product Domain | `evidence_refs[].kind` | Mandatory Lightweight Evidence | Forbidden Bloat |
| --- | --- | --- | --- |
| **UI / Web / Desktop / Mobile** | `screenshot_and_log` | Real rendered screenshots (`.png`/`.jpg`/`.jpeg`/`.webp`, `>= 64x64`, `>= 512B`) + browser/app console & network logs + 5-axis `visual-audit.json` | Renamed logs, tiny stub pixels, or full-session video for static pages |
| **API / Backend / Services** | `api_trace` | Redacted request/response trace + HTTP/RPC status codes + persisted DB/queue state delta | Unredacted dumps with live tokens/PII |
| **CLI / Libraries / Tooling** | `cli_output` | Exact invoked command + captured `stdout`/`stderr` + numeric exit code + output file diff | Hand-typed prose summaries without raw output |
| **Data / ML / AI Pipelines** | `eval_metrics` | Reproducible metric table on independent/held-out dataset + seed, dataset hash & config ref | Metrics cherry-picked on training fixtures |
| **Infra / IaC / Cloud / CI** | `infra_plan` | `dry-run` / `plan` diff output + static security/policy validation log | Applying unapproved mutations to live prod |
| **Motion / Real-Time / Audio (Exception)** | `media_clip` | Short targeted video/audio clip (`<= 15s`) **ONLY** when continuous motion, animation timing, streaming, or audio is a core tested `ACC-*` | Using `media_clip` when screenshots + logs suffice |

## Hard Verification & Hygiene Rules
1. **Phase 1 Blind Lock (`LAW-14.2`):** Run every `ACC-*` on the live build **before** viewing builder logs, build handoffs, or review notes; seal via `phase1-seal.py seal`.
2. **Secret-Free Guarantee (`LAW-03.1`):** All evidence files must pass deterministic secret scanning before sealing; any leaked key/token blocks sealing immediately.
3. **External State Only (`LAW-13.2`):** Store all evidence and `phase1-seal.json` strictly under external state (`<state-dir>/evidence/<stage-id>/`) — never commit into Git.
4. **Tamper-Evident Chain:** Phase 2 cross-check MUST start with `phase1-seal.py verify-seal`; any post-seal mutation invalidates verification and requires a clean rerun.
5. **Escaped Defects:** Any defect caught in Phase 1/2 that bypassed earlier gates MUST route to `1gov-debug` for a mandatory Ratchet proof (`LAW-09.3`).

## Mandatory Visual Inspection & 5-Axis Audit (`screenshot_and_log`)
Applies to all **Tier `L`** changes and **Tier `M` UI** changes with locked `Evidence Kind: screenshot_and_log` `ACC-*` scenarios:
1. **Binary Image Proof:** Capture genuine rendered screenshots (`.png`, `.jpg`, `.jpeg`, or `.webp`; `>= 64x64` px and `>= 512` bytes). `phase1-seal.py` mechanically decodes PNG/JPEG/WebP headers and rejects renamed logs, corrupt files, or tiny dummy pixels.
2. **Direct Visual Inspection:** Visually inspect EVERY captured screenshot before sealing and write `<evidence-dir>/visual-audit.json` (`schema_version: "2.2"`) with one entry per visual `ACC-*`:
   - `acc_id` (`ACC-*`), `image_path` (relative path inside `evidence_dir`), `viewport` (`WxH`, e.g. `"1280x800"`), `note` (`5..160` chars, secret-free).
   - **All 5 boolean axes (strict `true`/`false`):** `alignment_ok`, `no_clipping_or_overflow`, `no_i18n_or_placeholder_leak`, `visual_hierarchy_ok`, `intent_fidelity_ok`.
3. **Verdict Gate:** Sealing `--verdict pass` requires ALL 5 axes to be `true` across 100% of visual `ACC-*`. If any visual defect exists, set the failing axis to `false` and seal honestly with `--verdict fail` so defects route to `1gov-debug`.
