# On-Demand Runbook — Transient Infrastructure Failure (`infra-retry`)

1. Verify the failure is truly external/transient (network timeout, API rate limit, cold start, temporary registry outage) rather than a deterministic code or config defect.
2. Do NOT alter product logic, disable tests, or hack timeouts in product code to hide infrastructure flakiness.
3. Let Layer 5 handle exponential backoff up to `budgets.max_infra_retries` (these retries do NOT consume `max_tech_retries`).
4. If retries exceed `max_infra_retries`, halt cleanly so Layer 5 persists the external checkpoint and notifies the Owner without draining session budget.
