<!-- Distilled from bmad-code-org/BMAD-METHOD (MIT); see THIRD_PARTY_NOTICES.md -->

# Project Overview & Roadmap: <Project / Initiative Name>

- **Status:** `draft` | `ratified`
- **Project Mode:** `greenfield` | `brownfield`
- **Stakes:** `personal` | `internal` | `public_launch` | `regulated`
- **Autonomy Mode (`.1gov/policy.yaml`):** `A1` | `A2` | `A3` | `A4`
- **Prevention Tier (`prevention_tier`, `LAW-09.1`):** `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` | `tier4_prose_only` *(mandatory order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`; `tier4_prose_only` forbidden whenever code/spec/verification logic is affected)*
- **Pure-Doc Deliverable (`pure_doc_deliverable` / `tier4_justification`):** `false` *(set `true` + `<10..160 char non-boilerplate rationale>` ONLY for pure-doc deliverables with zero code/spec/verification logic)*

## 1. Problem, Users & Vision

- **Core Problem:** <Who feels the pain, how they cope today, and what the status quo costs them — 1–2 crisp sentences.>
- **Primary Users:** <Concrete product end-user actors with distinct goals — strictly distinct from the Owner's communication profile; never collapse user/buyer/admin or write "everyone".>
- **Outcome Thesis:** <What measurably changes for the user when this succeeds — experience and outcome, not tech stack.>
- **Brownfield Must-Not-Change** *(delete if greenfield)*: <Existing behaviors/contracts current users rely on that must remain intact.>

## 2. Measurable Success Criteria (`SC-*`) & Counter-Metrics

| ID | Measurable Outcome | Baseline | Passable Floor | Target | Verification Signal | Counter-Metric |
| --- | --- | --- | --- | --- | --- | --- |
| SC-001 | <Observable user or system outcome with numeric bound> | <Current or N/A> | <Minimum to ship> | <Goal> | <How & where measured> | <Guardrail metric> |

## 2b. Owner Must-Have Intent (`INT-*`)

| ID | Owner Verbatim Intent | Target Milestone | Required Modality / Form | Non-Negotiable? |
| --- | --- | --- | --- | --- |
| INT-001 | <Exact Owner-stated must-have behavior, workflow, or visual interaction form> | MS-01 | <e.g., interactive visual canvas / CLI flag / API webhook> | `yes` |

## 2c. Source-Clause Coverage Ledger *(optional — include when decomposing an audit, defect log, or multi-clause spec)*

| Source Clause | Status / Kind | Mapped Intent | Target Milestone | Primary Prevention Tier | Closure Criterion |
| --- | --- | --- | --- | --- | --- |
| `<CL-01>` | `OPEN` | `INT-001` | `MS-01` | `tier2_zero_token_lint` | <Atomic verifiable closure condition; omit table for simple `INT-*`-only projects> |

## 3. Non-Negotiable Invariants (`INV-*`)

- **INV-001 — <Short Handle>:** <Exact always-true or never-violated rule.>

## 4. Scope Boundaries & Non-Goals (`NG-*`)

- **In Scope Now:** <Tight minimum boundary for initial delivery.>
- **Deferred (Later + Trigger):** <Capability parked for later — explicit condition that brings it in.>
- **Non-Goals (Explicitly Never / Out of Scope):**
  - **NG-001 — <Short Handle>:** <What this project is NOT and will not build, preventing silent scope creep.>
- **Rejected Alternatives** *(prevents downstream agents from resurrecting killed ideas)*:
  - <Alternative rejected> — <1-line reason>.

## 5. Assumptions & High-Uncertainty Unknowns (`UNK-*`)

| ID | Assumption or Unknown | Tag | Blocks Milestone | Time-Boxed Spike / Resolution Criterion |
| --- | --- | --- | --- | --- |
| UNK-001 | <Concrete unverified claim or technical unknown> | `[ASSUMPTION]` \| `[SPIKE-REQUIRED]` | MS-01 | <Pass/fail question answered before Stage 1.3 design lock> |

## 6. High-Level Milestone Roadmap (`MS-*`) — Anti-BDUF

| Milestone | Cohesive Vertical Capability (1 Outcome) | Moves `SC-*` | Depends On | End-of-Milestone Verification Signal |
| --- | --- | --- | --- | --- |
| MS-01 | <Smallest independently demonstrable user capability> | SC-001 | none | <What a human can observe working end-to-end> |
| MS-02 | <Next independent vertical capability> | SC-001 | MS-01 | <Observable end-to-end check> |

- **First Milestone Selected:** `MS-01` — <1-line sequencing rationale>.
- **Saved Stage Notes** *(park single-milestone details verbatim here without expanding prematurely)*:
  - `MS-01`: <Detail saved for Stage 1.3 planning>
