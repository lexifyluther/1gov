# 1GOV Macro-Convergence & Milestone Brief (`1gov-converge`)

> **Role:** `orchestrator` (M/L milestones & convergence boundaries; `arbitrator` exclusively for bounded `A4` scope appeals). Concise factual brief for Owner review; zero persuasion prose (`LAW-01.3`, `LAW-09.1`).

## Metadata
- **Milestone / Stage:** `<MILESTONE-ID>` / `<STAGE-ID>` · **Risk Tier:** `M | L` · **Autonomy:** `A1 | A2 | A3 | A4`
- **Merged / Candidate Branch:** `<branch-or-rev>` · **Restore Tag:** `<git-tag-or-none>`
- **Goal Alignment Verdict:** `aligned | drift_detected`

## 1. Live Product vs. Original Goal & `NG-*` Non-Goals (`LAW-01.3`)
| Criterion / Non-Goal | Contract Ref | Live Evidence Ref | Status |
| --- | --- | --- | :---: |
| `<Core outcome expected by Owner>` | `REQ-*` / `ACC-*` | `external_state:evidence/...` | `met / gap` |
| `<Explicit Non-Goal boundary>` | `NG-*` | `branch_diff` | `respected / drift` |

- **Drift / Scope Delta (if any):** `<none | factual 1-line description + affected REQ/NG ID>`

### 1b. Owner Intent Fidelity Audit (`INT-*` -> Live Product Evidence)
<!-- Audit every active-milestone verbatim INT-* from docs/PROJECT-OVERVIEW.md against live product evidence.
     Silent modality downgrade (e.g., interactive visual canvas downgraded to a plain text table) is strictly FORBIDDEN -> mark `drift_detected`. -->

| Intent ID | Owner Verbatim Intent & Required Modality | Delivered Form (Live Evidence Ref) | Modality Preserved? | Verdict |
| --- | --- | --- | :---: | :---: |
| `INT-001` | `<Verbatim Owner intent & required UI/interaction form>` | `<external_state:evidence/...>` | `yes / downgraded` | `aligned / drift_detected` |

## 2. `1gov inbox` Triage Summary (`LAW-01.2`)
| Inbox ID | Category | Impact / Risk | Recommended Owner Action |
| --- | --- | --- | --- |
| `<INBOX-* or none>` | `scope / waiver / breaker` | `<concise factual impact>` | `approve / reject / rollback` |

## 3. `A4` Independent Arbitration Log (Only If Triggered — `LAW-15.3`)
- **Appealed Defect / Original Handoff:** `<DEF-* / HO-* | none>`
- **Arbitrator Action:** `upheld | overturned_temporary | routed_inbox | rejected_ineligible`
- **Restore Tag (1-Step Rollback):** `<restore_tag | null>`
- **Hard Guard Confirmation:** `V0-V4 gates, Red Lines (LAW-01/03), and fraud breakers untouched: true`

## 4. Zero-Tax Governance ROI Summary (`LAW-18`)
- **ROI Report Ref:** `external_state:telemetry/roi.md`
- **Escaped Defect Rate:** `<X%>` · **Rework Rate:** `<Y%>` · **Governance Overhead:** `<Z%> / 20% cap`
- **Cognitive Pruning Proposals (Non-Deterrence Only):** `<list clause_id/gate_id or "none">`
- **Deterrence Lock:** All `deterrence_class: true` controls remain permanently excluded from pruning.

## 5. Checkpoint Action
- `A1`/`A2`: Awaiting Owner approval before next milestone.
- `A3`: Queued in `1gov inbox` without blocking non-conflicting work.
- `A4`: Auto-proceeded under `<restore_tag>` (reversible in 1 command).
