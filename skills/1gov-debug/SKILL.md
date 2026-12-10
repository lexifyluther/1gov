---
name: 1gov-debug
description: Stage 2.2 3-class breaker triage, escalated read-only root-cause diagnosis, builder Ratchet fail-before/pass-after regression lock, and forensic fraud quarantine. Auto-invoked on any Stage 2 failure or runnable standalone.
---

# `/1gov-debug` — Error Triage, Root-Cause Diagnosis & Ratchet Lock

- **Roles:** `1gov-debugger` *(read-only root cause)* → `1gov-builder` *(scoped regression test + fix)*.
- **Local Skill Assets:** `templates/repro-spec.md` *(located beside this `SKILL.md`)*.

## Execution Steps
1. **Classify & Check Breaker (0 tokens):**
   `1gov breaker evaluate --repo . --task-id <TASK-ID> --error-class <infra_transient|honest_technical|confirmed_fraud|budget_exceeded> --classify-error --quarantine-on-fraud --json`
   - Exit `2` (`confirmed_fraud`): stop immediately; only the Owner can unlock.
   - `budget_exceeded` / `pause_checkpoint`: pause and notify Owner.
2. **Diagnose (`honest_technical`):** Delegate to **`1gov-debugger`** (read-only) to identify root cause and fill `templates/repro-spec.md`.
3. **Fix with Ratchet Lock:** Delegate to **`1gov-builder`** to add a failing regression test/rule and implement the fix within `write_scope`.
4. **Verify Fail-Before / Pass-After (0 tokens):**
   `1gov ratchet verify --repo . --defect-id <DEF-ID> --artifact <test_path> --pre-fix-ref <sha> --test-cmd "<runner cmd>" --require-fail-before-pass --verify-write-scope --verify-mandatory-skills --rerun-gates --json`
5. Seal `debug_packet` via `1gov handoff seal --repo . --type debug_packet --input <packet.json> --verify-mandatory-skills --json`.
