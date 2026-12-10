# On-Demand Runbook — Technical Root-Cause Isolation (`tech-root-cause`)
<!-- Injected automatically by Layer 5 ONLY on honest_technical failure during stage2/debug (LAW-15.2 & LAW-09.3). Zero base-turn token cost. -->

1. **`debugger` (Read-Only, `models.escalate_tier_on_debug`):** Reproduce the failure deterministically from the raw gate log or `ACC-*` evidence, trace backward across real live call paths to root cause, and emit `repro_spec_ref` + `root_cause_location` (`fix_delegated_to_builder: true`).
2. **`builder` (Write-Scoped `standard` tier):** Author a minimal regression test or automated rule matching `repro_spec_ref` that demonstrably **fails** on the unpatched commit (`failed_before_exit_code != 0`).
3. **`builder`:** Apply the smallest clean root-cause fix inside effective `write_scope`, verify the regression test/rule now **passes** (`passed_after_exit_code == 0`), and populate `ratchet_proofs[]`.
4. If consecutive honest technical rejections reach `budgets.max_tech_retries`, halt cleanly so Layer 5 trips the circuit breaker for escalation.
