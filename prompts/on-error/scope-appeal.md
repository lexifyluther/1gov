# On-Demand Runbook — Single-Appeal Protocol (`scope-appeal`)
<!-- Loaded ONLY when a structured scope appeal is filed under LAW-15.3. Zero base-turn token cost. -->

1. Confirm eligibility: appeal is permitted **at most once** per task and **ONLY** against a cognitive judgment (`reviewer` or `verifier`) allegedly enforcing criteria outside the locked contract (`REQ-*`/`DES-*`/`ACC-*`).
2. Immediately reject appeals targeting `V0`–`V4` deterministic gates, `LAW-01` Red Lines, `LAW-03` security, or `LAW-15.2` fraud quarantine.
3. Structure `appeal_packet` strictly with: exact `defect_id`, exact `contract_ref`, and raw evidence pointers — zero narrative persuasion.
4. Routing is enforced by Layer 5 per `autonomy.mode`:
   - `A1` / `A2`: escalate directly to Owner.
   - `A3`: park branch in external `inbox/` and continue independent tasks.
   - `A4`: invoke independent `deep`-tier `arbitrator` with Git restore tag & full decision log.
