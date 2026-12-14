---
name: 1gov-discover
description: Stage 1.1 intent shaping, testable criteria, Non-Goals, Roadmap, and independent PRD critique. Auto-invoked inside /1gov or runnable standalone.
---

# `/1gov-discover` — Intent Shaping & PRD Critique

- **Roles:** `1gov-architect` *(author)* → `1gov-reviewer` *(independent read-only critic)*.
- **Local Skill Assets:** `rules/high-leverage-interview.md`, `templates/vision-roadmap.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. Run `1gov preflight --repo . --stage discover --json`.
2. Delegate to **`1gov-architect`**: apply `rules/high-leverage-interview.md` (10-category ambiguity scan, `<= 5` questions, atomic contradiction deletion, separating Owner persona from product end-users) and draft `docs/PROJECT-OVERVIEW.md` using `templates/vision-roadmap.md` with verbatim `INT-*` and `buildable`/`post_launch` `SC-*`, recording `clarification_audit` in `discover_packet`.
3. Run Discover `V0` quality gate: `1gov gate run --repo . --rigor V0 --phase discover --overview <overview.md> --json`.
4. Seal the discovery handoff: `1gov handoff seal --repo . --type discover_packet --input <packet.json> --verify-mandatory-skills --build-index --json`.
5. Build an author-stripped capsule for independent critique: `1gov capsule build --repo . --role reviewer --subject vision_prd --author-session <s1> --reviewer-session <s2> --strip-narrative --verify-maker-checker --json`.
6. Delegate to **`1gov-reviewer`** (using `1gov-review`'s `rules/adversarial-checklist.md`) to challenge root assumptions via structured 5-Whys (`root_cause_audit`) and intent alignment, then dispatch with `1gov review dispatch --repo . --workflow stage1-discover.yaml --handoff <review.json> --verify-mandatory-skills --enforce-fraud-breaker --require-five-whys --json`.
7. Apply the `A1`–`A4` Owner checkpoint before moving to `1gov-explore`.
