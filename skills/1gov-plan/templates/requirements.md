<!-- Distilled from github/spec-kit (MIT), bmad-code-org/BMAD-METHOD (MIT) & Kiro SDD; see THIRD_PARTY_NOTICES.md -->

# Stage Specification — Step 1/3: Requirements (`REQ-*`)

- **Stage ID:** `STAGE-01`
- **Milestone Ref:** `MS-01` *(single active milestone from `docs/PROJECT-OVERVIEW.md`; multi-milestone BDUF forbidden unless policy `size_caps.allow_multi_milestone_stage_spec` is `true`)*
- **SDD Phase:** `requirements`
- **Preliminary Risk Tier:** `M` | `L`
- **Prevention Tier (`prevention_tier`, `LAW-09.1`):** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` | `tier4_prose_only` *(mandatory order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`; `tier4_prose_only` forbidden whenever code/spec/verification logic is affected)*
- **Pure-Doc Deliverable (`pure_doc_deliverable` / `tier4_justification`):** `false` *(set `true` + `<10..160 char non-boilerplate rationale>` ONLY when this stage is pure documentation with zero code/spec/verification logic)*

## 1. Stage Lineage & Boundaries

- **Moves Success Criteria:** `SC-001` *(target band for this stage)*
- **Inherited Invariants:** `INV-001`
- **Preserves Owner Intent:** `INT-001` *(100% of active-milestone `INT-*` from `docs/PROJECT-OVERVIEW.md` MUST trace into `REQ-*` blocks)*
- **Guarded by Non-Goals:** `NG-001` *(explicitly excluded from this stage)*
- **Stage-Specific Exclusions:** <Adjacent capabilities explicitly deferred out of this stage>

## 1b. Prioritized User Stories (`US-*`) & MVP Cut

### US-01 — <Core Shippable User Story> (Priority: P1 — MVP)
- **Why this priority:** <Concrete user value & minimal shippable rationale>
- **Independent Test:** <Standalone user-visible check proving US-01 works end-to-end without US-02+>
- **Acceptance Scenarios:**
  - **Given** <starting user state>, **When** <public action>, **Then** <measurable outcome>

### US-02 — <Secondary Incremental User Story> (Priority: P2)
- **Why this priority:** <Incremental value beyond MVP>
- **Independent Test:** <Standalone verification proving US-02 without breaking US-01>

## 2. Requirements (`REQ-*`)

### REQ-001 — <Short Verifiable Handle>
- **Priority:** `P1`
- **User Story:** `US-01`
- **Traces To:** `SC-001` (`Kind: buildable`), `INT-001`
- **Source Clauses:** `<CL-01>` *(optional — omit if overview has no Source-Clause Ledger; keep `<= 4` active clauses per `REQ-*`)*
- **Bounded By:** `NG-001`
- **Primary Prevention Tier:** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` *(highest enforceable tier; `tier4_prose_only` requires `pure_doc_deliverable: true` + substantive `tier4_justification`)*
- **Statement:** <Actor> MUST <observable capability> <under explicit condition>.
- **Verification Criteria (Given / When / Then):**
  - **Given** <observable precondition>
  - **When** <user or external system action>
  - **Then** <verifiable outcome with objective metric or state change>

### REQ-002 — <Short Verifiable Handle>
- **Priority:** `P1`
- **Traces To:** `SC-001`, `INV-001`
- **Source Clauses:** `<CL-02>` *(optional — omit if overview has no Source-Clause Ledger)*
- **Bounded By:** `NG-001`
- **Primary Prevention Tier:** `tier2_zero_token_lint` | `tier3_automated_test` *(strict order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`)*
- **Statement:** <Actor> MUST <observable capability or measurable non-functional / instrumentation requirement>.
- **Verification Criteria (Given / When / Then):**
  - **Given** <observable precondition>
  - **When** <trigger or measurement condition>
  - **Then** <objective threshold or observable behavior>

## 2b. Source-Clause Coverage Matrix *(required when active source clauses `>= 4` in `docs/PROJECT-OVERVIEW.md`; omit otherwise)*

| Source Clause | Mapped `REQ-*` | Mapped `INT-*` | Primary Prevention Tier | Atomic Coverage Verification |
| --- | --- | --- | --- | --- |
| `<CL-01>` | `REQ-001` | `INT-001` | `tier2_zero_token_lint` | <Atomic verification criterion without range shorthand> |

## 3. Domain Entities (Conceptual Only)

| Entity | Conceptual Attributes & Constraints | Lifecycle States | Related `REQ-*` |
| --- | --- | --- | --- |
| `<EntityName>` | <Key attributes, uniqueness, value bounds> | `<state1 -> state2>` | `REQ-001` |

## 4. Edge Cases & Failure Modes

| Case | Trigger / Boundary Condition | Required Observable Behavior | Governing `REQ-*` |
| --- | --- | --- | --- |
| Empty / Invalid Input | <Missing or malformed user input> | <Clear rejection without partial state mutation> | `REQ-001` |
| Concurrent Action / Dependency Failure | <Two actors collide or upstream unavailable> | <Deterministic conflict/fallback outcome> | `REQ-002` |

## 5. Spec-Quality Self-Validation (`max 3 passes`) & Clarifications

- **Self-Validation (`plan_packet.payload.spec_quality_audit`):** Run up to 3 internal critique-and-rewrite passes verifying technology-agnostic `REQ-*`/`SC-*`, zero unresolved placeholders, and unconditionally observable `Then` predicates (escalate to Owner if still failing after pass 3).
- **Assumptions (`[ASSUMPTION]`):** <Reversible defaults adopted without asking; delete if none.>
- **Clarifications (`### Session YYYY-MM-DD`):** `- Q: <question> -> A: <ratified answer>` (delete superseded contradictory prose atomically; record counts in `clarification_audit`).
