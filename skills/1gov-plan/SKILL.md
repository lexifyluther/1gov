---
name: 1gov-plan
description: Stage 1.3 3-step V0-gated SDD specification (REQ -> DES -> TASK/ACC) plus independent Spec review. Auto-invoked inside /1gov or runnable standalone.
---

# `/1gov-plan` — 3-Step SDD Planning & Spec Review

- **Roles:** `1gov-architect` *(author)* → `1gov-reviewer` *(independent read-only critic)*.
- **Local Skill Assets:** `templates/requirements.md`, `templates/design.md`, `templates/tasks-contracts.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Requirements (`US-*` / `REQ-*`):** Delegate to **`1gov-architect`** using `templates/requirements.md` (prioritized `US-*` MVP cut, tech-agnostic `REQ-*`, bounded 3-pass `spec_quality_audit` + micro-clarify pass), then run:
   `1gov gate run --repo . --rigor V0 --phase requirements --req <req.md> --overview <overview.md> --strict-quality --json`
2. **Design (`DES-*`):** Delegate to **`1gov-architect`** using `templates/design.md` (`SSOT`, `§1b Entity.field` constrained fields, Pre/Post Constitution check with zero `MUST` prose self-waivers, UX/UI Wireframe, `V3`/`V4` labels), then run:
   `1gov gate run --repo . --rigor V0 --phase design --req <req.md> --des <des.md> --resolve-formal-labels --classify-risk --strict-quality --json`
3. **Tasks & Contracts (`TASK-*` / `ACC-*`):** Delegate to **`1gov-architect`** using `templates/tasks-contracts.md` (phased `TASK-*` citing `Entity.field`, `§2b Quickstart`, v2.4 `ACC-*` with `Preconditions` & `>=1` `negative_error`), then run:
   `1gov gate run --repo . --rigor V0 --phase tasks --req <req.md> --des <des.md> --tasks <tasks.md> --check-traceability --check-parallel-contracts --build-index --strict-quality --json`
4. If policy or design tags any modules for `V3`/`V4`, run `1gov gate run --repo . --rigor V3,V4 --spec-phase --json`.
5. Build a stripped multi-file spec capsule (`1gov capsule build --repo . --role reviewer --subject sdd_spec --contract <req.md>,<des.md>,<tasks.md> --author-session <s1> --reviewer-session <s2> --strip-narrative --verify-maker-checker --json`), have read-only **`1gov-reviewer`** emit 5-Whys `root_cause_audit` + Layer B 6-pass `spec_analysis` + `domain_quality_checks[]` (`CHK###`), and dispatch with:
   `1gov review dispatch --repo . --workflow stage1-plan.yaml --handoff <review.json> --verify-mandatory-skills --enforce-fraud-breaker --require-five-whys --json`
6. Pause at the Stage 1 -> Stage 2 Owner gate (`A1`/`A2` requires explicit Owner approval after independent spec review before Stage 2 builds).
