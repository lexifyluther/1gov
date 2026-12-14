---
name: 1gov-review
description: Stage 2.3 independent adversarial diff review on author-stripped capsules hunting hidden bugs, dead wiring, mock/stub cheats, and Tier M ACC gaps. Auto-invoked inside /1gov or runnable standalone on any PR.
---

# `/1gov-review` — Independent Adversarial Diff Review

- **Role:** `1gov-reviewer` *(strictly read-only; must use a distinct session from `1gov-builder`)*.
- **Local Skill Assets:** `rules/adversarial-checklist.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Build Clean Narrative-Stripped Capsule (0 tokens):**
   `1gov capsule build --repo . --role reviewer --base <base-ref> --builder-session <b-id> --reviewer-session <r-id> --task-id <TASK-ID> --strip-narrative --verify-maker-checker --json`
2. **Audit Independently:** Delegate to **`1gov-reviewer`** with ONLY the stripped capsule and `rules/adversarial-checklist.md`. For Stage 1 `sdd_spec`, emit Layer B 6-pass `spec_analysis` + `domain_quality_checks[]` (`CHK###`); for Stage 2 `code`, check dead wiring, edge cases, Tier `M` `ACC-*` coverage, locked tests, and `confirmed_fraud` signals; emit `review_packet`.
3. **Dispatch Verdict (0 tokens):**
   `1gov review dispatch --repo . --handoff <review_packet.json> --verify-mandatory-skills --enforce-fraud-breaker --json`
   - `approved`: continue to `1gov-verify` (`L`) or `1gov-converge` (`M`).
   - `rejected_technical`: route to `1gov-debug`.
   - `confirmed_fraud` (exit `2`): quarantine immediately; stop.
   - `builder_disputes_scope`: allow at most 1 bounded `appeal_packet` (`1gov-builder`).
