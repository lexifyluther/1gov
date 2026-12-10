<!-- Distilled from bmad-code-org/BMAD-METHOD (MIT); see THIRD_PARTY_NOTICES.md -->
<!-- Anti-BDUF Vision & Milestone Roadmap template for docs/PROJECT-OVERVIEW.md (stage1/discover).
     Altitude rule: Capture ONLY cross-milestone outcomes, invariants, Non-Goals, high-uncertainty unknowns,
     and vertical milestones (MS-*). Do NOT author REQ-*, DES-*, TASK-*, schemas, or file lists here. -->

# Project Overview & Roadmap: <Project / Initiative Name>

- **Status:** `draft` | `ratified`
- **Project Mode:** `greenfield` | `brownfield`
- **Stakes:** `personal` | `internal` | `public_launch` | `regulated`
- **Autonomy Mode (`.1gov/policy.yaml`):** `A1` | `A2` | `A3` | `A4`

## 1. Problem, Users & Vision

- **Core Problem:** <Who feels the pain, how they cope today, and what the status quo costs them — 1–2 crisp sentences.>
- **Primary Users:** <Concrete product end-user actors with distinct goals — strictly distinct from the Owner's communication profile; never collapse user/buyer/admin or write "everyone".>
- **Outcome Thesis:** <What measurably changes for the user when this succeeds — experience and outcome, not tech stack.>
- **Brownfield Must-Not-Change** *(delete if greenfield)*: <Existing behaviors/contracts current users rely on that must remain intact.>

## 2. Measurable Success Criteria (`SC-*`) & Counter-Metrics

<!-- Every SC-* MUST be technology-agnostic and objectively measurable. Pair each with a Counter-Metric
     that prevents gaming the primary metric (e.g., speed gained by dropping accuracy or skipping safety). -->

| ID | Measurable Outcome | Baseline | Passable Floor | Target | Verification Signal | Counter-Metric |
| --- | --- | --- | --- | --- | --- | --- |
| SC-001 | <Observable user or system outcome with numeric bound> | <Current or N/A> | <Minimum to ship> | <Goal> | <How & where measured> | <Guardrail metric> |

## 2b. Owner Must-Have Intent (`INT-*`)

<!-- Capture every explicit Owner requirement, workflow, or visual modality VERBATIM so downstream SDD specs
     and builds cannot silently drop or downgrade it (enforced by Gate V0 and convergence intent audit). -->

| ID | Owner Verbatim Intent | Target Milestone | Required Modality / Form | Non-Negotiable? |
| --- | --- | --- | --- | --- |
| INT-001 | <Exact Owner-stated must-have behavior, workflow, or visual interaction form> | MS-01 | <e.g., interactive visual canvas / CLI flag / API webhook> | `yes` |

## 3. Non-Negotiable Invariants (`INV-*`)

<!-- Binary pass/fail rules inherited by EVERY milestone (auth/isolation, data integrity, legal, safety).
     Omit generic boilerplate NFRs. A graded quality belongs in SC-*, not INV-*. -->

- **INV-001 — <Short Handle>:** <Exact always-true or never-violated rule.>

## 4. Scope Boundaries & Non-Goals (`NG-*`)

- **In Scope Now:** <Tight minimum boundary for initial delivery.>
- **Deferred (Later + Trigger):** <Capability parked for later — explicit condition that brings it in.>
- **Non-Goals (Explicitly Never / Out of Scope):**
  - **NG-001 — <Short Handle>:** <What this project is NOT and will not build, preventing silent scope creep.>
- **Rejected Alternatives** *(prevents downstream agents from resurrecting killed ideas)*:
  - <Alternative rejected> — <1-line reason>.

## 5. Assumptions & High-Uncertainty Unknowns (`UNK-*`)

<!-- Unconfirmed reversible defaults carry [ASSUMPTION]. High-uncertainty technical/domain unknowns
     carry [SPIKE-REQUIRED] and route to a time-boxed throwaway Spike in stage1/explore before design lock. -->

| ID | Assumption or Unknown | Tag | Blocks Milestone | Time-Boxed Spike / Resolution Criterion |
| --- | --- | --- | --- | --- |
| UNK-001 | <Concrete unverified claim or technical unknown> | `[ASSUMPTION]` \| `[SPIKE-REQUIRED]` | MS-01 | <Pass/fail question answered before Stage 1.3 design lock> |

## 6. High-Level Milestone Roadmap (`MS-*`) — Anti-BDUF

<!-- Rolling-wave discipline: Each MS-* is ONE cohesive vertical capability verifiable on its own.
     If describing a milestone needs "and" joining two independent capabilities, split it.
     Never create standalone setup, migration, or rollout milestones — fold them into the first MS-* needing them.
     Only the active milestone is expanded into REQ/DES/TASK in stage1/plan. -->

| Milestone | Cohesive Vertical Capability (1 Outcome) | Moves `SC-*` | Depends On | End-of-Milestone Verification Signal |
| --- | --- | --- | --- | --- |
| MS-01 | <Smallest independently demonstrable user capability> | SC-001 | none | <What a human can observe working end-to-end> |
| MS-02 | <Next independent vertical capability> | SC-001 | MS-01 | <Observable end-to-end check> |

- **First Milestone Selected:** `MS-01` — <1-line sequencing rationale>.
- **Saved Stage Notes** *(park single-milestone details verbatim here without expanding prematurely)*:
  - `MS-01`: <Detail saved for Stage 1.3 planning>

<!-- Discovery Done-When Check (verify via `1gov gate run --rigor V0 --phase discover` before sealing discover_packet):
     1. >=1 measurable SC-* (with Baseline, Passable Floor, Target, Verification Signal & Counter-Metric), >=1 INV-*, >=1 NG-*, >=1 MS-*.
     2. >=1 verbatim INT-* entry in the Owner Must-Have Intent table locking required visual/interaction modality.
     3. Every high-uncertainty technical unknown flagged [SPIKE-REQUIRED] before architecture lock.
     4. Milestone roadmap stays strictly high-level (zero REQ-*, DES-*, TASK-*, schemas, or file trees).
     5. All Red-Line / regulated calls explicitly ratified (never silently guessed). -->
