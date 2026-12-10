<!-- Distilled from github/spec-kit (MIT), bmad-code-org/BMAD-METHOD (MIT) & Kiro SDD; see THIRD_PARTY_NOTICES.md -->
<!-- SDD Step 2/3 Template (stage1/plan -> author_design -> gate_v0_design_and_formal_labels).
     Scope: CURRENT STAGE ONLY. Every REQ-* from Step 1 MUST be mapped by >=1 DES-* (100% coverage, 0 ghost REQs).
     Every file/module touched MUST appear in `impacted_paths` so Gate V0 mechanically locks policy V3/V4 rigor labels
     from `.1gov/policy.yaml` (`risk_tiers.v3_model_check_paths`, `risk_tiers.v4_formal_proof_paths`).
     Gate V0 Blocker: run `sdd-trace-check.py --phase design --policy .1gov/policy.yaml` before Step 3 (Tasks). -->

# Stage Specification — Step 2/3: Design (`DES-*`)

- **Stage ID:** `STAGE-01`
- **SDD Phase:** `design`
- **Requirements Source:** `docs/CURRENT-STAGE.md` *(Step 1 `REQ-*` ratified at Gate V0)*
- **Explore Context Ref:** `external_state:handoffs/explore.json` *(or `greenfield`)*

## 1. Codebase Grounding & Legacy Safety

<!-- For brownfield repos, ratify live conventions from explore_packet before designing new seams.
     Flag any untested legacy flow that requires a characterization test commit before refactoring. -->

- **Live Entrypoints & Conventions:** <Existing modules, error envelopes, test harness conventions reused>
- **Untested Legacy Flows (Characterization Required):** <`path/to/legacy_module` or `none`>
- **Protected Zones Touched (`.1gov/policy.yaml`):** <Matched `risk_tiers.protected_zones` paths or `none`>

### Data Source & Lifecycle Truth (`SSOT`)

<!-- Required at Gate V0 whenever this design reads or writes external state, files, caches, or databases.
     Delete this subsection only if the stage is 100% pure/stateless with zero external storage reads/writes. -->

| Artifact / State Store | Single Writer (SSOT) | Readers | Lifecycle & Tamper / Expiry Invariant |
| --- | --- | --- | --- |
| `<state_dir>/<store.json>` | `<module:writer_fn>` | `<module:reader_fn>` | `<lifecycle states, validation & expiry invariant>` |

## 2. Component & Contract Design (`DES-*`)

<!-- Rules for every DES-*:
     1. Cite exact REQ-* IDs under `Satisfies:` — 100% of Step 1 REQ-* MUST appear here; zero ghost REQ-* IDs.
     2. Define exact component boundaries, canonical data/interface contracts, and failure/rollback flows.
     3. Declare every concrete file or module path in `Impacted Paths` (`impacted_paths`).
     4. Formal Rigor Label: `none` | `model_check_required` (`V3`) | `formal_proof_required` (`V4`).
        Proactively tag `model_check_required` (`V3`) for state machines, workflows, concurrency, or retry/lock lifecycles,
        and `formal_proof_required` (`V4`) for aggregation/accounting math, trace/dependency graphs, RBAC/isolation boundaries,
        or read-only/idempotency invariants — 1GOV ships built-in zero-dependency Python stdlib `V3`/`V4` backends usable on
        Tier `M` and Tier `L` without external provers (`formal/v3_*.py`, `formal/v4_*.py`).
        NOTE: Layer 5 Gate V0 auto-enforces policy V3/V4 globs over `impacted_paths`; agent may upgrade rigor
        above policy, NEVER downgrade a policy-locked path. -->

### DES-001 — <Component / Subsystem Handle>
- **Satisfies:** `REQ-001`
- **Component Boundary:** <Owns X; explicitly does NOT own Y>
- **Interface & Data Contract:**
  - **Public Surface:** <Function/CLI/API/event signature + error envelope>
  - **Canonical Schema & Constrained Fields:** <Exact `Entity.field` types, nullability, min/max, enums — single source of truth cited by `TASK-*`>
- **State & Failure Flow:** <Happy path, validation rejection, retry/idempotency, rollback behavior>
- **Impacted Paths (`impacted_paths`):**
  - `src/<module>/<file>` *(add | modify | delete)*
  - `tests/unit/<test_file>` *(add | modify)*
- **Formal Rigor Label:** `none` *(or `model_check_required` / `formal_proof_required`)*

### DES-002 — <Component / Subsystem Handle>
- **Satisfies:** `REQ-002`
- **Component Boundary:** <Owns X; explicitly does NOT own Y>
- **Interface & Data Contract:**
  - **Public Surface:** <Signature / schema / telemetry hook>
  - **Canonical Schema & Constrained Fields:** <Exact constraints>
- **State & Failure Flow:** <Happy path + failure/fallback path>
- **Impacted Paths (`impacted_paths`):**
  - `src/<module>/<file_2>` *(add | modify)*
  - `tests/unit/<test_file_2>` *(add | modify)*
- **Formal Rigor Label:** `none`

### UX/UI Wireframe & Interaction Contract

<!-- Required at Gate V0 whenever this design or its tasks declare UI surface paths (HTML/CSS/JSX/TSX/Vue/Svelte)
     or visual screenshot verification. Delete only for non-UI stages. May consult optional read_only `ui_design_system`. -->

- **Layout Structure & Regions:** <Spatial regions, hierarchy, viewport bounds, or ASCII wireframe diagram>
- **Interaction Flow & States:** <User actions -> UI transitions, empty/loading/error states, keyboard/focus behavior>
- **Visual `INT-*` Fidelity Mapping:**
  - `INT-001` -> <Exact rendered visual region & interactive modality preserving Owner intent verbatim>

## 3. Impacted Paths & Policy `V3`/`V4` Rigor Manifest (`impacted_paths`)

<!-- Canonical flat inventory scanned deterministically by `sdd-trace-check.py --phase design --policy .1gov/policy.yaml`.
     Paths matching `v3_model_check_paths` or `v4_formal_proof_paths` are auto-locked into `v3_modules` / `v4_modules`. -->

| Path | Action | Owning `DES-*` | Rigor Label | Policy Lock Note |
| --- | --- | --- | --- | --- |
| `src/<module>/<file>` | `add` | `DES-001` | `none` | Verified by V0 against `.1gov/policy.yaml` |
| `src/<module>/<file_2>` | `modify` | `DES-002` | `none` | Verified by V0 against `.1gov/policy.yaml` |

## 4. Architectural Decisions & Trade-off Justification (`AD-*`)

<!-- Fix ONLY non-obvious divergence points where two parallel builders could make incompatible choices.
     Every added layer or non-trivial abstraction MUST justify why a simpler alternative was rejected. -->

| ID | Decision & Rule | Binds / Prevents | Simpler Alternative Rejected Because | Reversibility |
| --- | --- | --- | --- | --- |
| AD-001 | <Concrete technical rule> | Binds: `DES-001`; Prevents: <divergence> | <Why simpler approach fails REQ/INV> | `two_way` \| `one_way` |

<!-- Gate V0 Readiness (enforced mechanically by `1gov gate run --rigor V0 --phase design`):
     - >=1 unique DES-*, zero duplicate DES-* IDs, zero unresolved placeholders.
     - 100% REQ -> DES coverage and zero ghost REQ-* references.
     - SSOT truth table present if external state/storage is read or written; UX/UI Wireframe Contract present if UI surfaces exist.
     - All `impacted_paths` extracted and policy-locked into `v3_modules` / `v4_modules` (including proactive built-in V3/V4 tags). -->
