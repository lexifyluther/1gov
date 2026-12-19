# Contributing to 1GOV

Thank you for contributing to **1GOV** (`v2.4.2`). This guide covers local development, architecture guardrails, and verification commands for contributors modifying the `1gov` repository itself *(end users installing the plugin do **not** need to run these commands)*.

## Local Verification Checks

Run all six checks before opening a pull request — 7-axis `V0` governance & role sync, full-repo 0-token architecture & comment lint, code honesty gate (`0` violations), bundled skill & script smoke check, Role / Book 05 sync check, and built-in `V3`/`V4` formal proofs (`8` V3 models & `30` V4 proofs):

```bash
./bin/1gov gate run --rigor V0 --use-default-policy --json
./bin/1gov lint check --repo . --full-repo --use-default-policy --json
python3 skills/1gov-build/scripts/honesty-gate.py --repo . --json
./bin/1gov skill-smoke all --json
./bin/1gov roles sync-doc --check --json
./bin/1gov gate run --rigor V3,V4 --impl-phase --use-default-policy --modules engine/onegov/router.py,engine/onegov/review_dispatch.py,engine/onegov/handoff.py,engine/onegov/lint_rules.py,engine/onegov/roles_data.py,engine/onegov/public_hygiene.py,engine/onegov/public_hygiene_git.py,engine/onegov/guard_cli_native.py,engine/onegov/verify_evidence.py --json
```

## Architecture Guardrails

- **Pure Python 3.9+ stdlib only** — zero third-party `pip` dependencies.
- **File & function size caps:** keep core engine modules concise (`<= 380` lines), functions compact (`<= 75` lines), and avoid inline Python semicolons (`;`, enforced at Tier 2 by `lint.block_inline_semicolons`).
- **Acyclic 6-layer engine graph (`85` modules):** zero circular imports or upward layer edges across `engine/onegov/` (`ENGINE_LAYER_MAP` `L0`–`L5`).
- **Self-contained PEP 420 shared closure:** `_SHARED_ENGINE_FILES` in `engine/onegov/binder.py` stays strictly `30` self-contained `L0`–`L2` modules so bundled skill scripts run standalone across macOS, Linux, and Windows.
- **Declarative CLI-native slots:** built-in 6-CLI open slot defaults live in `config/native-slots.yaml` (validated against `schemas/ecosystem-slot.schema.json`) with zero hardcoded vendor model tokens in Books, roles, workflows, prompts, or skills.
- **Atomic writes & redaction funnel:** use `onegov.common.atomic_write_text` / `atomic_write_json` instead of raw `write_text` / `open(..., "w")`.
- **No `shell=True`:** never invoke subprocesses with `shell=True`.
- **No hardcoded vendor model names (`LAW-02.3`):** keep roles, prompts, docs, and code vendor-neutral.
- **Role / Book 05 sync:** after updating any `roles/*.yaml`, run `./bin/1gov roles sync-doc --json` and verify `./bin/1gov roles sync-doc --check --json` passes.
