<!-- Distilled from github/spec-kit (MIT), bmad-code-org/BMAD-METHOD (MIT) & Kiro SDD; see THIRD_PARTY_NOTICES.md -->

# Stage Specification — Step 3/3: Tasks, Parallel Contracts & Acceptance (`TASK-*` / `ACC-*`)

- **Stage ID:** `STAGE-01`
- **SDD Phase:** `tasks`
- **Design Source:** `docs/CURRENT-STAGE.md` *(Steps 1 & 2 ratified at Gate V0)*
- **Prevention Tier (`prevention_tier`, `LAW-09.1`):** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` | `tier4_prose_only` *(mandatory order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`; `tier4_prose_only` forbidden whenever any non-doc path appears in `write_scope` or `task_write_scopes`)*
- **Pure-Doc Deliverable (`pure_doc_deliverable` / `tier4_justification`):** `false` *(set `true` + `<10..160 char non-boilerplate rationale>` ONLY when every `write_scope` path is pure documentation)*

## 1. Vertical-Slice Task Breakdown (`TASK-*`)

### TASK-001 [P] — <Vertical Slice 1 Deliverable>
- **Implements:** `DES-001`
- **Covers:** `REQ-001`
- **Depends On:** `none`
- **Parallel:** `yes`
- **Write Scope (`write_scope`):** `src/<module>/<file>`, `tests/unit/<test_file>`
- **Contract Citation:** `DES-001` (`<Entity.field>`, `<Public Surface>`)
- **Legacy Characterization:** `none` *(or `required_before_refactor`)*
- **Prevention Tier:** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` *(strict order; `tier4_prose_only` requires pure-doc `write_scope`, `pure_doc_deliverable: true`, and substantive `tier4_justification`)*
- **Done Check:** `<exact runnable test/lint command proving slice works>`

### TASK-002 [P] — <Vertical Slice 2 Deliverable>
- **Implements:** `DES-002`
- **Covers:** `REQ-002`
- **Depends On:** `none`
- **Parallel:** `yes`
- **Write Scope (`write_scope`):** `src/<module>/<file_2>`, `tests/unit/<test_file_2>`
- **Contract Citation:** `DES-002` (`<Public Surface>`)
- **Legacy Characterization:** `none`
- **Prevention Tier:** `tier2_zero_token_lint` | `tier3_automated_test` *(strict order per `LAW-09.1`)*
- **Done Check:** `<exact runnable test/lint command>`

### TASK-003 — <Integration & Wiring Checkpoint>
- **Implements:** `DES-001`, `DES-002`
- **Covers:** `REQ-001`, `REQ-002`
- **Depends On:** `TASK-001`, `TASK-002`
- **Parallel:** `no`
- **Write Scope (`write_scope`):** `src/<module>/index`, `tests/integration/<integration_test>`
- **Contract Citation:** `DES-001`, `DES-002`
- **Legacy Characterization:** `none`
- **Prevention Tier:** `tier3_automated_test` *(or higher enforceable tier per `LAW-09.1`)*
- **Done Check:** `<exact integration verification command>`

## 2. Parallel Contracts & Disjoint Ownership (`write_scope`)

- **Frozen Shared Contracts (Read-Only During Parallel Execution):**
  - `DES-001` public interface & data schema frozen prior to branching `TASK-001` / `TASK-002`.

| Task ID | Parallel (`[P]`) | Depends On | Write Scope (`write_scope`) | Shared Read-Only Contracts |
| --- | --- | --- | --- | --- |
| TASK-001 | `[P]` | `none` | `src/<module>/<file>`, `tests/unit/<test_file>` | `DES-001` |
| TASK-002 | `[P]` | `none` | `src/<module>/<file_2>`, `tests/unit/<test_file_2>` | `DES-002` |
| TASK-003 | `seq` | `TASK-001`, `TASK-002` | `src/<module>/index`, `tests/integration/<integration_test>` | `DES-001`, `DES-002` |

## 3. User-Facing Acceptance Scenarios (`ACC-*`) — Blind Verification

### ACC-001 — <User-Observable Scenario Title>
- **Verifies:** `REQ-001`
- **Evidence Kind:** `cli_output`
- **Given** <real-world starting state visible to the user>
- **When** <user action performed solely through the public interface>
- **Then** <externally observable outcome matching REQ-001 acceptance threshold>
- **Proof Artifact:** <Exact lightweight artifact captured for `verify_phase1_seal`>

### ACC-002 — <User-Observable Scenario Title>
- **Verifies:** `REQ-002`
- **Evidence Kind:** `api_trace`
- **Given** <real-world starting state or error/boundary condition>
- **When** <user or external caller trigger>
- **Then** <externally observable outcome matching REQ-002 threshold>
- **Proof Artifact:** <Exact lightweight artifact captured for `verify_phase1_seal`>
