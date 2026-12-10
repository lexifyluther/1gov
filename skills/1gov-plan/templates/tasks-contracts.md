<!-- Distilled from github/spec-kit (MIT), bmad-code-org/BMAD-METHOD (MIT) & Kiro SDD; see THIRD_PARTY_NOTICES.md -->
<!-- SDD Step 3/3 Template (stage1/plan -> author_tasks_and_contracts -> gate_v0_tasks_and_contracts).
     Enforces:
       1. Vertical-slice TASK-* breakdown (100% REQ->DES->TASK, 0 orphan TASK-*).
       2. Strictly disjoint `write_scope` ownership across all concurrent `[P]` parallel tasks.
       3. User-facing ACC-* acceptance scenarios (100% REQ->ACC, 0 orphan ACC-*, ZERO internal implementation leaks,
          lightweight domain-appropriate `evidence_kind` matching schemas/handoff.schema.json).
     Gate V0 Blocker: run `sdd-trace-check.py --phase tasks --check-parallel-contracts` before Khâu 2. -->

# Stage Specification — Step 3/3: Tasks, Parallel Contracts & Acceptance (`TASK-*` / `ACC-*`)

- **Stage ID:** `STAGE-01`
- **SDD Phase:** `tasks`
- **Design Source:** `docs/CURRENT-STAGE.md` *(Steps 1 & 2 ratified at Gate V0)*

## 1. Vertical-Slice Task Breakdown (`TASK-*`)

<!-- Task slicing rules:
     - Organize by priority-ordered vertical slices (P1 MVP first, then P2/P3); fold local validation,
       error handling, instrumentation, and unit tests into the slice that owns them.
     - Only extract a Foundational task when multiple slices genuinely depend on a shared contract/seam.
     - Mark `[P]` ONLY when the task has disjoint `write_scope` from every other concurrent `[P]` task.
     - Cite canonical schemas/constraints from `DES-*` by reference instead of duplicating prose. -->

### TASK-001 [P] — <Vertical Slice 1 Deliverable>
- **Implements:** `DES-001`
- **Covers:** `REQ-001`
- **Depends On:** `none`
- **Parallel:** `yes`
- **Write Scope (`write_scope`):** `src/<module>/<file>`, `tests/unit/<test_file>`
- **Contract Citation:** `DES-001` (`<Entity.field>`, `<Public Surface>`)
- **Legacy Characterization:** `none` *(or `required_before_refactor`)*
- **Done Check:** `<exact runnable test/lint command proving slice works>`

### TASK-002 [P] — <Vertical Slice 2 Deliverable>
- **Implements:** `DES-002`
- **Covers:** `REQ-002`
- **Depends On:** `none`
- **Parallel:** `yes`
- **Write Scope (`write_scope`):** `src/<module>/<file_2>`, `tests/unit/<test_file_2>`
- **Contract Citation:** `DES-002` (`<Public Surface>`)
- **Legacy Characterization:** `none`
- **Done Check:** `<exact runnable test/lint command>`

### TASK-003 — <Integration & Wiring Checkpoint>
- **Implements:** `DES-001`, `DES-002`
- **Covers:** `REQ-001`, `REQ-002`
- **Depends On:** `TASK-001`, `TASK-002`
- **Parallel:** `no`
- **Write Scope (`write_scope`):** `src/<module>/index`, `tests/integration/<integration_test>`
- **Contract Citation:** `DES-001`, `DES-002`
- **Legacy Characterization:** `none`
- **Done Check:** `<exact integration verification command>`

## 2. Parallel Contracts & Disjoint Ownership (`write_scope`)

<!-- Disjoint Ownership Law (checked mechanically by `sdd-trace-check.py --phase tasks --check-parallel-contracts`):
     - Every `[P]` task MUST declare a non-empty `write_scope`.
     - Any two `[P]` tasks with no transitive `Depends On` path between them MUST have strictly disjoint
       `write_scope` paths and globs (zero shared files, zero overlapping directory/glob patterns).
     - If two tasks must modify the same file, remove `[P]` and serialize via `Depends On`. -->

- **Frozen Shared Contracts (Read-Only During Parallel Execution):**
  - `DES-001` public interface & data schema frozen prior to branching `TASK-001` / `TASK-002`.

| Task ID | Parallel (`[P]`) | Depends On | Write Scope (`write_scope`) | Shared Read-Only Contracts |
| --- | --- | --- | --- | --- |
| TASK-001 | `[P]` | `none` | `src/<module>/<file>`, `tests/unit/<test_file>` | `DES-001` |
| TASK-002 | `[P]` | `none` | `src/<module>/<file_2>`, `tests/unit/<test_file_2>` | `DES-002` |
| TASK-003 | `seq` | `TASK-001`, `TASK-002` | `src/<module>/index`, `tests/integration/<integration_test>` | `DES-001`, `DES-002` |

## 3. User-Facing Acceptance Scenarios (`ACC-*`) — Blind Verification

<!-- STRICT ANTI-LEAK RULE (LAW-14):
     - Write every ACC-* strictly from the end-user or external caller viewpoint so an independent verifier
       can run blind verification without reading implementation internals.
     - FORBIDDEN inside ACC-*: source file paths, internal class/function names, DB table/column names,
       private state variables, or internal refactor hints.
     - Select the lightest domain-appropriate `Evidence Kind` from schemas/handoff.schema.json:
         * UI web/desktop/mobile -> `screenshot_and_log`
         * Backend / API / webhook -> `api_trace`
         * CLI / script / library -> `cli_output`
         * Data / ML / eval pipeline -> `eval_metrics`
         * Infra / IaC / policy -> `infra_plan`
         * Motion / audio / video (ONLY when motion/audio is core under test) -> `media_clip`
         * V3/V4 critical kernel proof -> `formal_proof_log` -->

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

<!-- Gate V0 Readiness (enforced mechanically by `skills/1gov-plan/scripts/sdd-trace-check.py --phase tasks --check-parallel-contracts`):
     - 100% REQ -> DES -> TASK and 100% REQ -> ACC traceability with zero orphan TASK-* or ACC-*.
     - Zero unresolved placeholders or dependency cycles.
     - Zero overlapping `write_scope` files/globs across concurrent `[P]` tasks. -->
