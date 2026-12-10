# On-Demand Runbook — Brownfield Legacy Characterization (`brownfield-characterization`)
<!-- Loaded ONLY when modifying untested legacy flows under LAW-11.3. Zero base-turn token cost. -->

1. Before altering any legacy behavior that lacks automated test coverage, observe and document its current live inputs and outputs.
2. Write a **characterization test** locking current observable behavior and run it green on the untouched legacy code as a **separate prior commit/step**.
3. Respect the captured Brownfield baseline: do NOT refactor unrelated legacy files outside your `write_scope`, and do NOT increase net complexity or lint debt.
4. Only after the characterization step is committed green, apply the requested new change and update tests only where `REQ-*` explicitly changes behavior.
