<!-- Distilled from github/spec-kit (MIT), bmad-code-org/BMAD-METHOD (MIT) & Kiro SDD; see THIRD_PARTY_NOTICES.md -->

# Stage Specification — Step 3/3: Tasks, Parallel Contracts & Acceptance (`TASK-*` / `ACC-*`)

- **Stage ID:** `STAGE-01`
- **SDD Phase:** `tasks`
- **Design Source:** `docs/CURRENT-STAGE.md` *(Steps 1 & 2 ratified at Gate V0)*
- **Prevention Tier (`prevention_tier`, `LAW-09.1`):** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` | `tier4_prose_only` *(mandatory order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`; `tier4_prose_only` forbidden whenever any non-doc path appears in `write_scope` or `task_write_scopes`)*
- **Pure-Doc Deliverable (`pure_doc_deliverable` / `tier4_justification`):** `false` *(set `true` + `<10..160 char non-boilerplate rationale>` ONLY when every `write_scope` path is pure documentation)*

## 1. Phased Vertical-Slice Task Breakdown (`TASK-*`)
*Order slices as: Phase 1 Setup -> Phase 2 Foundational (Blocking) -> Phase 3+ Story Slices (`[US-01]` MVP Checkpoint, `[US-02]`...) -> Polish. Cite every constrained `Entity.field` from `DES-* §1b` in at least one non-test implementing `TASK-*`.*

### TASK-001 [P] [US-01] — <Vertical Slice 1 Deliverable>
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

## 2b. Runnable Quickstart Validation Guide
*Executable setup and end-to-end verification commands (zero implementation code; replaces standalone `quickstart.md` in native 1GOV).*

- **Pre-Check:** `1gov gate run --rigor V0 --repo . --json`
- **Live Verification:** `<exact reproducible command proving MVP US-01 end-to-end>`

## 3. User-Facing Acceptance Scenarios (`ACC-*`) — Blind Verification (`v2.4` Contract)
*Every feature MUST include at least one `negative_error` scenario. UI scenarios (`screenshot_and_log`) MUST declare desktop (`>=1280`) + mobile (`<=430`) viewports (or `desktop_only`), `UI States`, structured runtime error budgets, and `Design Reference`.*

### ACC-001 — <User-Observable Happy-Path Scenario Title>
- **Verifies:** `REQ-001`
- **Scenario Class:** `happy_path`
- **Preconditions:** `<exact seed/auth/startup precondition>`
- **Evidence Kind:** `cli_output`
- **Primary Channel:** `core:shell_capture` *(for UI: `antigravity.browser`)*
- **Fallback Channel:** `core:shell_capture` *(for UI: `core:playwright_headless`)*
- **Expected Exit Code:** `0`
- **Required Artifacts:** `cli_output` *(for UI: `screenshot, console_log, network_log`; add `Viewports`, `UI States`, `Max Console Errors: 0`, `Max Page Errors: 0`, `Reload Persistence`, `Design Reference`, `Isolation Group`)*
- **Given** <real-world starting state visible to the user>
- **When** <user action performed solely through the public interface>
- **Then** <externally observable outcome matching REQ-001 acceptance threshold>
- **Proof Artifact:** <Exact lightweight artifact captured for `verify_phase1_seal`>

### ACC-002 — <User-Observable Negative / Error Scenario Title>
- **Verifies:** `REQ-002`
- **Scenario Class:** `negative_error`
- **Preconditions:** `<exact invalid/unauthorized/failure precondition>`
- **Evidence Kind:** `api_trace`
- **Primary Channel:** `core:shell_capture`
- **Fallback Channel:** `core:shell_capture`
- **Expected Exit Code:** `0`
- **Required Artifacts:** `api_trace`
- **Given** <real-world error or boundary condition>
- **When** <user or external caller trigger>
- **Then** <externally observable rejection/error outcome without partial state corruption>
- **Proof Artifact:** <Exact lightweight artifact captured for `verify_phase1_seal`>
