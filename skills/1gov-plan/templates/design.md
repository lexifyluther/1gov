<!-- Distilled from github/spec-kit (MIT), bmad-code-org/BMAD-METHOD (MIT) & Kiro SDD; see THIRD_PARTY_NOTICES.md -->

# Stage Specification — Step 2/3: Design (`DES-*`)

- **Stage ID:** `STAGE-01`
- **SDD Phase:** `design`
- **Requirements Source:** `docs/CURRENT-STAGE.md` *(Step 1 `REQ-*` ratified at Gate V0)*
- **Explore Context Ref:** `external_state:handoffs/explore.json` *(or `greenfield`)*
- **Prevention Tier (`prevention_tier`, `LAW-09.1`):** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` | `tier4_prose_only` *(mandatory order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`; `tier4_prose_only` forbidden whenever code/spec/verification logic or `v3_modules`/`v4_modules` are affected)*
- **Pure-Doc Deliverable (`pure_doc_deliverable` / `tier4_justification`):** `false` *(set `true` + `<10..160 char non-boilerplate rationale>` ONLY when zero code/spec/verification logic or formal modules are impacted)*

## 1. Codebase Grounding & Legacy Safety

- **Live Entrypoints & Conventions:** <Existing modules, error envelopes, test harness conventions reused>
- **Untested Legacy Flows (Characterization Required):** <`path/to/legacy_module` or `none`>
- **Protected Zones Touched (`.1gov/policy.yaml`):** <Matched `risk_tiers.protected_zones` paths or `none`>

### Data Source & Lifecycle Truth (`SSOT`)

| Artifact / State Store | Single Writer (SSOT) | Readers | Lifecycle & Tamper / Expiry Invariant |
| --- | --- | --- | --- |
| `<state_dir>/<store.json>` | `<module:writer_fn>` | `<module:reader_fn>` | `<lifecycle states, validation & expiry invariant>` |

### 1b. Canonical Data Model (`Entity.field` Constrained Fields)
*Single source of truth for constrained entity attributes (cited directly by non-test implementing `TASK-*` without duplicating constraint prose).*

| `Entity.field` | Type | Constraints (Bounds, Nullability, Enums, Uniqueness) |
| --- | --- | --- |
| `<EntityName.field_name>` | `string` | `required`, `max_len=64`, `nullable=false` |

### 1c. Pre-Design & Post-Design Constitution Check
- **Resolved Constitution Source:** `<explicit | .specify/memory/constitution.md | docs/CONSTITUTION.md | docs/PROJECT-OVERVIEW.md>`
- **Pre-Design Check:** `PASS` *(record advisory `SHOULD` trade-offs in `§4 AD-*`; any `MUST` exception routes strictly to `LAW-05` external exception ledger — zero prose self-waivers)*
- **Post-Design Check:** `PASS` *(re-evaluated after `§1b`–`§3`; attested in `plan_packet.payload.constitution_audit`)*

## 2. Component & Contract Design (`DES-*`)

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
- **Formal Rigor Label:** `none` *(or `model_check_required` / `formal_proof_required` via `formal/v3_*.py` / `formal/v4_*.py`)*
- **Prevention Tier:** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` *(prefer type/schema/lint invariants; `tier4_prose_only` forbidden when code or formal targets are impacted)*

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
- **Prevention Tier:** `tier2_zero_token_lint` | `tier3_automated_test` *(strict order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`)*

### UX/UI Wireframe & Interaction Contract

- **Layout Structure & Regions:** <Spatial regions, hierarchy, viewport bounds, or ASCII wireframe diagram>
- **Interaction Flow & States:** <User actions -> UI transitions, empty/loading/error states, keyboard/focus behavior>
- **Visual `INT-*` Fidelity Mapping:**
  - `INT-001` -> <Exact rendered visual region & interactive modality preserving Owner intent verbatim>

## 3. Impacted Paths & Policy `V3`/`V4` Rigor Manifest (`impacted_paths`)

| Path | Action | Owning `DES-*` | Rigor Label | Policy Lock Note |
| --- | --- | --- | --- | --- |
| `src/<module>/<file>` | `add` | `DES-001` | `none` | Verified by V0 against `.1gov/policy.yaml` |
| `src/<module>/<file_2>` | `modify` | `DES-002` | `none` | Verified by V0 against `.1gov/policy.yaml` |

## 4. Architectural Decisions & Trade-off Justification (`AD-*`)

| ID | Decision & Rule | Binds / Prevents | Simpler Alternative Rejected Because | Reversibility |
| --- | --- | --- | --- | --- |
| AD-001 | <Concrete technical rule> | Binds: `DES-001`; Prevents: <divergence> | <Why simpler approach fails REQ/INV> | `two_way` \| `one_way` |
