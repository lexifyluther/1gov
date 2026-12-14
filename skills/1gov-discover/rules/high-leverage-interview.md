<!-- Distilled from bmad-code-org/BMAD-METHOD (MIT) & github/spec-kit (MIT); see THIRD_PARTY_NOTICES.md -->

# High-Leverage Interview & Intent-Shaping Rule

## 1. Pre-Read Before Asking (Zero Redundant Questions)

1. Read the Owner brief, `.1gov/policy.yaml`, existing project docs, and live repo entrypoints BEFORE formulating any question.
2. Never ask a question whose answer already exists in the codebase, config, or supplied brief.
3. If live code contradicts an assumption in the brief, surface the factual contradiction with file/line evidence first and resolve it before proceeding.
4. Separate overloaded terms immediately (e.g., `end user` vs `admin` vs `payer`); never let ambiguous nouns carry into `SC-*` or `REQ-*`.
5. **Separate Owner Communication Persona vs. Product End-User Persona:** The Owner's communication profile (`1gov profile`, e.g., `dev`/`pm_po`/`vibecoder` + language) governs only how agents communicate with the Owner and NEVER defines or replaces the product's actual end-users (`Primary Users` in `vision-roadmap.md`).

## 2. Three-Bucket Decision Triage

Classify every gap into exactly one bucket before speaking to the Owner:

| Bucket | Scope Examples | Required Agent Action |
| --- | --- | --- |
| **A. Two-Way / Reversible Defaults** | Internal naming, routine error formatting, standard pagination, non-binding micro-styling (spacing tweaks, icon accents, subtle hover polish), standard local dev conventions | **DO NOT ASK.** Adopt the strongest context-aligned default and tag it `[ASSUMPTION: <choice> — <reason>]`. |
| **B. High-Leverage Direction Calls** | Core scope vs `NG-*` boundary, Core UI Layout, Information Architecture & Visual Interaction Model (spatial structure, navigation hierarchy, interactive modality — e.g., visual canvas vs table), verbatim Owner Must-Have Intent (`INT-*`), user-facing behavior with multiple conflicting interpretations, measurable `SC-*` shippable floor, major trade-offs with high rework cost | **ASK (capped)** using the Mandatory Question Format below, always with a concrete recommended default. |
| **C. Red Lines & Irreversible / Regulated Calls** | Auth/security/privacy posture, Protected Zones (`.1gov/policy.yaml`), billing/payments/external spend, legal/compliance thresholds, destructive data migration, irreversible vendor lock-in | **ALWAYS ASK — NEVER GUESS.** Even under `A3`/`A4`, route to Owner Inbox (`guard-red-line-and-tag`); never invent regulations, citations, or thresholds. |

## 3. Ambiguity Scan & Hard Question Cap

1. Internally scan all **10 ambiguity categories** (`clear` / `resolved` / `deferred` / `outstanding` — emitted in `discover_packet.payload.clarification_audit` and `plan_packet.payload.clarification_audit`; do NOT dump raw prose tables to the Owner):
   - Functional scope, user stories (`US-*`), MVP cut & explicit `NG-*` exclusions
   - Distinct actors, personas & permission boundaries
   - Domain entities, canonical `Entity.field` bounds, lifecycles & brownfield `Must Not Change` invariants
   - Measurable `SC-*` (`buildable` vs `post_launch`) floors & anti-gaming counter-metrics
   - External integrations, host CLI capabilities & failure/fallback modes
   - Concurrency, idempotency, retries & edge-case behavior
   - Security, privacy, secrets, protected zones & cost/operational constraints
   - UX/UI spatial structure, states (`empty`/`loading`/`error`/`success`) & responsive viewports
   - Acceptance verification oracles, channels & negative/error scenarios
   - Terminology consistency, glossary normalization & unquantified adjectives (`fast`, `scalable`, `robust`, `intuitive`, `secure`)
2. **Hard Cap:** Target **`<= 3` questions**, absolute maximum **`5` questions** per discovery cycle.
3. **Prioritization Heuristic:** Rank Bucket B + C gaps by **`Impact × Uncertainty`** in strict order:
   `Red Lines / Legal > Scope & Non-Goals > Security / Data Integrity > Core User Outcome > Operational Bounds`.
4. **Zero-Question Fast Path:** If zero Bucket B/C ambiguities exist, ask **0 questions**, state the concise playback + tagged `[ASSUMPTION]` defaults, and proceed straight to `vision-roadmap.md`.
5. **Early Stop:** Stop asking immediately once remaining gaps are Bucket A defaults or single-milestone details belonging to `stage1/plan`.

## 4. Mandatory Question Format (Default-First, Anti-Fluff)

Every question presented to the Owner MUST obey all five rules:

1. **Standalone Interrogative:** Lead with `**Question:** <clear full question>?` — never use a bare topic label, heading, or ID as the question.
2. **Concrete Stake:** Follow immediately with `**Why it matters:** <1 plain sentence on acceptance, rework, or risk impact>.`
3. **Prominent Recommendation:** Lead with `**Recommended:** Option A — <1-sentence justification grounded in project constraints>.` (A concrete proposal is faster to accept, adjust, or reject than a blank prompt.)
4. **Bounded Choices:** Offer 2–4 mutually exclusive options in a compact table (`Option | Choice | Trade-off`) plus a short custom reply option (`<= 5 words` or brief note). Ask related questions in one crisp batch (or sequentially one-by-one only when Q2 strictly depends on Q1's answer).
5. **Anti-Sycophancy Posture:** Zero praise, flattery, or filler prose. Challenge vague claims and over-scoped first versions directly by naming what can wait for `MS-02+` and proposing concrete numbers when the Owner gives vague adjectives.

```markdown
**Question:** <Standalone plain-language interrogative>?
**Why it matters:** <1 sentence stating concrete scope, risk, or acceptance impact.>
**Recommended:** Option A — <1-sentence rationale.>

| Option | Choice | Key Trade-off |
| --- | --- | --- |
| A | <Recommended default> | <Trade-off> |
| B | <Distinct alternative> | <Trade-off> |
| C | <Minimal/defer alternative> | <Trade-off> |
```

## 5. Autonomy-Mode Alignment (`A1`–`A4`)

- **`A1` / `A2`:** Present capped Bucket B + C questions, confirm the concise playback (`SC-*`, `NG-*`, `INV-*`, `MS-01`), and lock `vision-roadmap.md` upon Owner approval.
- **`A3` / `A4`:** Auto-adopt Bucket B recommended defaults tagged `[ASSUMPTION]` with an automatic restore tag (`guard-red-line-and-tag`); **never** auto-approve Bucket C Red Lines — route them to Owner Inbox.

## 6. Exit & Anti-Resurrection Discipline

- Record every confirmed choice atomically inside affected sections without `[ASSUMPTION]` tags, **explicitly deleting superseded contradictory statements** and normalizing glossary terms (`contradictions_removed` logged in `clarification_audit`), plus a dated `### Session YYYY-MM-DD` entry under `## Clarifications`.
- Run a focused micro-clarify pass between `stage1/plan` Step 1 (`REQ-*`) and Step 2 (`DES-*`) whenever concrete requirement ambiguities remain.
- Log every declined option under `Rejected Alternatives` with a 1-line rationale so downstream agents never re-propose it.
- Convert any high-uncertainty technical question (impossible to settle by conversation alone) into a `[SPIKE-REQUIRED]` entry in `vision-roadmap.md` for `stage1/explore` rather than guessing architecture.
