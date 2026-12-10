# Contributing to 1GOV

Thank you for contributing to **1GOV**. This guide covers local development, architecture guardrails, and verification commands for contributors modifying the `1gov` repository itself *(end users installing the plugin do **not** need to run these commands)*.

## Local Verification Checks

Run all checks before opening a pull request:

```bash
# 1. 6-axis governance & role synchronization gate (V0)
./bin/1gov gate run --rigor V0 --json

# 2. Code honesty gate (must report 0 violations)
python3 skills/1gov-build/scripts/honesty-gate.py --repo . --json

# 3. Bundled skill & script smoke check
./bin/1gov skill-smoke all --json

# 4. Role / Book 05 sync check
./bin/1gov roles sync-doc --check --json
```

## Architecture Guardrails

- **Pure Python 3.9+ stdlib only** — zero third-party `pip` dependencies.
- **File & function size caps:** keep core engine modules concise (`<= 380` lines), functions compact (`<= 75` lines), and avoid inline semicolons (`;`).
- **Acyclic module graph:** zero circular imports under `engine/onegov/`.
- **Self-contained PEP 420 shared closure:** `_SHARED_ENGINE_FILES` in `engine/onegov/binder.py` stays strictly 9 self-contained modules so bundled skill scripts run standalone.
- **Atomic writes & redaction funnel:** use `onegov.common.atomic_write_text` / `atomic_write_json` instead of raw `write_text` / `open(..., "w")`.
- **No `shell=True`:** never invoke subprocesses with `shell=True`.
- **No hardcoded vendor model names (`LAW-02.3`):** keep roles, prompts, docs, and code vendor-neutral.
- **Role / Book 05 sync:** after updating any `roles/*.yaml`, run `./bin/1gov roles sync-doc --json` and verify `./bin/1gov roles sync-doc --check --json` passes.
