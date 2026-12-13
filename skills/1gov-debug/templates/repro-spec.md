# 1GOV Root-Cause & Minimal Repro Spec (`repro-spec`)

> **Handoff Contract (`LAW-09.3`, `LAW-15.2`):** Authored strictly by `debugger` (`read_only`, `models.escalate_tier_on_debug`) and executed by `builder` (write-scoped). Zero narrative fluff; every field must be verifiable.

## Metadata
- `defect_id`: `DEF-<ID>`
- `task_id`: `TASK-<ID>` | `STAGE-<ID>`
- `error_class`: `honest_technical` *(never use this template for `confirmed_fraud` — quarantine immediately)*
- `contract_ref`: `<REQ-* | DES-* | ACC-* | gate_id>`
- `proof_kind`: `regression_test` | `automated_rule`
- `prevention_tier`: `tier1_api_type` | `tier2_zero_token_lint` | `tier3_automated_test` | `tier4_prose_only` *(strict order: `tier1_api_type > tier2_zero_token_lint > tier3_automated_test > tier4_prose_only`; `tier4_prose_only` forbidden on code targets and requires substantive `tier4_justification` 10..160 chars plus `pure_doc_deliverable: true` on pure-doc Stage 1 packets)*

## Root-Cause Contract (Mandatory Fields)
- `root_cause_location`: `<relative/path/to/file.ext>:<line_start>-<line_end> :: <symbol_or_invariant>`
- `minimal_repro_cmd`: `<single deterministic command that reproduces the failure locally>`
- `expected_fail_before`: `<exact non-zero exit code + concise failure signature before fix>`
- `expected_pass_after`: `<exit code 0 + exact assertion/output proving root cause is resolved>`
- `proposed_write_scope`:
  - `<path/to/source_file_to_fix>`
  - `<path/to/new_or_updated_ratchet_test_or_rule>`
- `subsystem_trap_note`: `<1-line factual trap warning for docs/DECISIONS-AND-TRAPS.md, or "none">`

## Evidence Pointers (Facts Only)
- **Failing Gate / Trace Ref:** `<external_state:logs/... or gate_id + exit_code>`
- **Observed Invariant Break:** `<actual value/state vs. contract value/state in <= 160 chars>`
- **Blast Radius Check:** `<callers/entrypoints affected; confirm no existing tests weakened>`

## Execution Rules for Handoff
1. **`debugger` (`read_only`):** Diagnose root cause from raw logs + source; NEVER edit workspace files or weaken existing assertions.
2. **`builder` (write-scoped):** Edit ONLY paths within `proposed_write_scope` (intersected with Role 3B & ticket `write_scope`).
3. **Ratchet Lock (`LAW-09.3`, `LAW-09.1`):** Prefer `tier1_api_type` or `tier2_zero_token_lint` when a type/lint invariant eliminates the defect class outright; for `tier3_automated_test`, implement the `regression_test` or `automated_rule` FIRST, verify `ratchet-verify.py` confirms `failed_before_exit_code != 0` on buggy state and `passed_after_exit_code == 0` after fix, then emit `debug_packet` with `prevention_tier` and non-empty `ratchet_proofs[]`.
