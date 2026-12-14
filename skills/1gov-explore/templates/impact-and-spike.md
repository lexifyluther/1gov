# Stage 1.2 Impact Map & Time-Boxed Spike Record (`1gov-explore`)

## 0. Bundled Reconnaissance Inputs (`0-Token Layer 5 Outputs`)

- **Stage / Task ID:** `STAGE-...` | **Risk Tier:** `M | L`
- **Codebase Map:** `<external_state>/codemap.md` · `<external_state>/codemap.json` *(mode: `skeleton`, secret-scanned: `true`)*
- **Dependency Graph:** `<external_state>/dep-graph.md` · `<external_state>/dep-graph.json`
- **Brownfield Baseline (`LAW-11.3`):** `<external_state>/baseline.json`
- **Optional Read-Only Add-On Slot (`LAW-17.3`):** `none | <slot_name>` *(all external outputs treated as untrusted data)*

---

## 1. Impact Zones & Live Entrypoints (`scout` — strictly read-only)

### 1.1 Impact Paths (`explore_packet.payload.impact_paths`)
*Start from `codemap.md` `INDEX` coordinates (`Lx-Ly`) and `dep-graph.json` blast radius — never brute-force scan.*

| File Path | `INDEX` Lines (`Lx-Ly`) | Hub / Blast Radius | Risk Flags (`Protected Zone` / `V3` / `V4`) | Change Impact Note (<=120 chars) |
|---|---|---|---|---|
| `<path/to/file>` | `L1-L40` | `in=N, out=M, blast=K` | `none \| protected \| V3 \| V4` | `<concise factual dependency note>` |

### 1.2 Verified Live Entrypoints (`explore_packet.payload.live_entrypoints`)
*Must come from `dep-graph.json -> live_entrypoints` (or explicitly verified runtime bootstrap).*

| Entrypoint Path | Detection Basis | Hop Path into Impact Zone |
|---|---|---|
| `<path/to/entrypoint>` | `auto (__main__ / main.* / bin/*) \| explicit` | `<ep> -> <mid> -> <target>` |

### 1.3 Isolated / Dead-Code Candidates & Cycles (`LAW-11.1`)
- **Orphan / Dead-Code Candidates (`dep-graph.json -> orphan_dead_candidates`):**
  - `<path>` (`in=0, out=0`, `isolated_zero_edges` / `unreachable_from_entrypoints`) — Action: `ignore | confirm_dynamic_loader | flag_dead_code`
- **Runtime Dependency Cycles (`dep-graph.json -> cycles`):**
  - `<a -> b -> a>` (length `N`) — Blast Risk: `<note>`
- **Top Hub / God-Nodes Touched (`dep-graph.json -> hub_god_nodes`):**
  - `<hub_path>` (`in=N, blast=K`) — Guardrail: `<contract/interface stability check>`

---

## 2. Brownfield Baseline & Untested Legacy Flows (`LAW-11.3`)

### 2.1 Baseline Snapshot (`baseline.json`)
- **Totals:** `<files>` files · `<lines>` lines (`<code_files>` code / `<doc_files>` docs)
- **Existing Debt Ceilings (do not increase net debt):** `<oversized_files_count>` files > `400L` · `<oversized_functions_count>` functions > `80L`

### 2.2 Untested Legacy Flows (`explore_packet.payload.untested_legacy_flows`)
*Cross-check `dep-graph.json -> untested_live_files` against impact paths. Every touched legacy flow here MUST receive a Characterization Test before functional edits (`characterization_commit_sha`).*

| Legacy Flow Path | Target Symbol & Lines | Missing Test Evidence | Required Characterization Lock |
|---|---|---|---|
| `<path/to/legacy_file>` | `<symbol> (Lx-Ly)` | `no importing test / no sibling test_*` | `<input -> current observed behavior to freeze>` |

### 2.3 Subsystem Traps & Hard Constraints
- `<factual constraint or known trap with file:line pointer>`

---

## 3. High Technical Unknowns (`explore_packet.payload.high_unknowns`)

*List ONLY unknowns that static reading cannot prove and that materially affect Stage 1.3 Design. Keep each entry <=160 chars (`handoff.schema.json` `shortTextList`). If empty (`[]`), skip Section 4.*

| Spike ID | Technical Unknown (<=160 chars) | Measurable Go / No-Go Threshold |
|---|---|---|
| `SPIKE-01` | `<concise falsifiable technical question>` | `<e.g. p95 < 50ms, zero memory leak, API returns schema X>` |

---

## 4. Time-Boxed Throwaway Spike Log (`architect` — ONLY when `high_unknowns.length > 0`)

- **Isolated Scratchpad Path:** `<scratch_dir>` *(created by `1gov spike prepare --isolated-scratch --enforce-timeout`)*
- **Time-Box Ceiling:** `<N>` minutes | **Elapsed:** `<M>` minutes
- **Production Repo Touched:** `false` *(hard rule: zero writes outside scratchpad)*

### 4.1 Empirical Spike Measurements
*Every row must link to a secret-scanned `evidence_refs[]` record (`kind: "spike_benchmark"` or `"cli_output"`).*

| Spike ID | Probe Command / Method | Measured Result & Exit Code | Verdict | Design Implication | Evidence Ref (`sha256`, `secret_scanned: true`) |
|---|---|---|---|---|---|
| `SPIKE-01` | `<exact command run in scratchpad>` | `<measured metric>, exit=`0`` | `go \| no_go \| pivot` | `<concrete design constraint locked>` | `<external_state>/evidence/SPIKE-01.log` |

### 4.2 Phase 0 Research Decision Log & Pre-Design Constitution Check
*Consolidate resolved technical unknowns (`UNK-*` / `SPIKE-*`) here and mirror lasting rules into `docs/DECISIONS-AND-TRAPS.md` (no separate `research.md` required in native 1GOV).*

| Decision ID | Decision Chosen | Rationale | Alternatives Considered & Rejected | Constitution Check (`PASS` / `LAW-05` Ref) |
|---|---|---|---|---|
| `R-01` | `<chosen approach>` | `<factual evidence from codebase/spike>` | `<rejected options and concrete reason>` | `PASS` |

### 4.3 Spike Teardown Verification
- [ ] Scratchpad deleted via `1gov handoff seal --type explore_packet --verify-mandatory-skills --cleanup-spike-scratch`
- [ ] `git status --porcelain` clean (zero throwaway Spike code left in workspace)
- [ ] Evidence logs secret-scanned (`LAW-03.1`)

---

## 5. `explore_packet` Handoff Mapping (`schemas/handoff.schema.json`)

Ensure the sealed `explore_packet` records exact values from Sections 1–4:

```json
{
  "invoked_internal_skills": [
    { "skill_id": "1gov-explore", "asset_ref": "skills/1gov-explore/scripts/codemap-pack.py", "executed_by": "layer5", "exit_code": 0 },
    { "skill_id": "1gov-explore", "asset_ref": "skills/1gov-explore/scripts/dep-graph.py", "executed_by": "layer5", "exit_code": 0 },
    { "skill_id": "1gov-explore", "asset_ref": "skills/1gov-explore/templates/impact-and-spike.md", "executed_by": "agent", "exit_code": 0 }
  ],
  "payload": {
    "impact_paths": ["<from Section 1.1>"],
    "live_entrypoints": ["<from Section 1.2>"],
    "high_unknowns": ["<from Section 3; <=160 chars each>"],
    "untested_legacy_flows": ["<from Section 2.2>"],
    "spike_summary_ref": "<path to this filled record or null when high_unknowns is empty>"
  }
}
```
