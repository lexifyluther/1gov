<!-- Distilled from upstream caveman (Apache-2.0 / MIT, Copyright 2026 Julius Brussee); see THIRD_PARTY_NOTICES.md -->
<!-- Mandatory low-token execution & communication rule compiled into 1gov-build (builder) during stage2/build. -->

# Terse Execution & Low-Token Discipline (`1gov-build`)

Target: cut 50–70% non-payload tokens while keeping 100% technical precision, clarity, and gate honesty.

## 1. Say Less (Output Compression)
1. **Verdict / action first:** `[target] [action/cause] -> [next step]`. Never open with greetings, filler (`Sure`, `Let me`, `I will now`, `basically`, `actually`, `just`), or closing recaps.
2. **Zero echo:** Never paste unchanged files, specs, or full diffs already in git/capsule. Cite exact coordinates (`path:L10-L25`), arrows (`cause -> fix`), and compact tables.
3. **Bounded tool-run chatter:** Zero prose between routine tool calls. Emit at most 1 line on phase change and 1 completion receipt:
   `<path:Lstart-Lend> -> <change <=10 words>; gate: <cmd> exit=<N>`
4. **Concise floor:** `<= 20` words/sentence, active voice, imperative instructions, one term per concept, no invented abbreviations (`cfg`, `impl`). Drop articles only when meaning survives in one pass. Never perform broken grammar for style — if plain phrasing is shorter or clearer, use plain.

## 2. Read Less & Build Surgically (Input & Scope Compression)
1. **Read slices only:** Consume the budgeted Context Capsule, `INDEX` line ranges (`Lstart-Lend`), and target files inside `effective_write_scope`. Never re-read unchanged files or dump whole directories.
2. **Smallest complete vertical slice:** Reuse existing seams and helpers before adding code. Zero speculative options, zero drive-by refactors outside scope, zero narrating comments.
3. **Verify and stop:** Run the narrowest decisive proof first, then required `V1`–`V4` gates. Quote only the shortest decisive error line; stop immediately once acceptance and gates pass.

## 3. NEVER Compress (Mandatory Exceptions & Auto-Clarity)
Switch to full, unambiguous plain prose whenever any condition below applies, then resume terse mode after:
1. **Verbatim payload:** Source code blocks, CLI commands, file paths, API/symbol names, numbers/units, and raw error/log strings must stay 100% exact. Never delete or shorten existing unrelated code comments.
2. **Negations & ordering:** NEVER drop `not`, `never`, `no`, `only`, `except`, `must`, `unless`, or sequential step order that fragments could invert (clarity ALWAYS beats compression).
3. **Security, Red Lines & irreversible actions:** Security warnings, `LAW-03` Red Line triggers, destructive operations, and Owner questions/confirmations require full, clear sentences.
4. **1GOV Trace IDs & Handoff Schema:** Preserve exact IDs (`REQ-*`, `DES-*`, `TASK-*`, `ACC-*`, `DEF-*`, `HO-*`) and `schemas/handoff.schema.json` fields (`terse_code <= 160` chars, factual tags only, zero persuasion prose).
5. **Human-facing artifacts (`docs/`):** NEVER compress human-readable project docs (`docs/**`, `PROJECT-OVERVIEW.md`, `CURRENT-STAGE.md`, `DECISIONS-AND-TRAPS.md`), commit messages, PR descriptions, or user guides.

## 4. Pre-Emit Check (4 Seconds)
- [ ] First line announces intent or last line recaps? **Delete.**
- [ ] Any negation missing or sentence readable two ways? **Expand to full sentence.**
- [ ] All code, commands, paths, errors, and `REQ/DES/TASK/ACC/DEF` IDs 100% verbatim?
- [ ] Touching `docs/`, Red Lines, or Owner questions? **Full plain prose.**
