**English** | [Tiếng Việt](README.vi.md)

# 1GOV

**Autonomous software engineering governance for AI coding agents — ship working software that matches your exact intent, end to end.**

`v2.4.2` · `MIT License` · `Python 3.9+ stdlib (0 dependencies)` · `6 Code CLIs` · `macOS, Linux & Windows`

---

**1GOV** is a global, multi-CLI governance plugin for AI coding agents. Describe your goal, direction, and constraints once with **`/1gov`**, and 1GOV orchestrates a role-separated team of agents from intent discovery and specification to isolated implementation, adversarial review, independent live verification, and merge convergence — backed by deterministic, **0-token** checks and hard safety boundaries.

Install it **once** on your machine, open **any** repository, and run `/1gov`.

---

## Why 1GOV?

AI coding agents excel at local edits, yet multi-step autonomous delivery breaks down in repeatable ways:

- **Silent spec drift:** Small ambiguities at step 1 compound into architectural rework by step 10.
- **Self-grading bias:** When the same session writes code, runs tests, and declares success, stubs, dead wiring, and weakened assertions slip past.
- **Prompt decay:** Long prose rules buried in system prompts burn tokens every turn and erode as context fills up.
- **All-or-nothing autonomy:** Agents either interrupt you on every minor choice or blow past budgets and safety boundaries unattended.

1GOV addresses these structurally rather than adding longer prompts:

- **Deterministic enforcement at 0 tokens:** Routing, Git worktree isolation, write-scope clamping, secret scanning, code honesty & 0-token architecture/comment/semicolon linting, 4-tier defect prevention, Two-Layer SpecKit SDD auditing (`spec_audit.py`), built-in `V3`/`V4` formal verification (including `v3_cli_native_guard` and `v4_per_acc_evidence`), 1:1 per-`ACC-*` visual audits, and anti-bypass guards run in pure Python — consuming zero model tokens.
- **Hardened Stage-1 Two-Layer SpecKit SDD funnel:** Non-trivial work locks unified Project Constitutions, `US-*` MVP slices, verifiable Owner intent (`INT-*`), canonical `Entity.field` citations, SSOT truth tables, read-only `domain_quality_checks[]` ("Unit Tests for English"), 6-pass spec analysis, `.specify/` read-only interop, and prefix-hash-locked Stage 2.5 convergence (`1gov converge assess`) **without** `STAGE1_SPEC_HASH_DRIFT`.
- **Strict maker-checker separation, honest `EP-1/2/3` provenance & open 6-CLI native bridge:** Builders never approve their own diffs or acceptance tests; reviewers audit narrative-stripped capsules; verifiers test the live built product blind using **Antigravity `/browser` Tier-1 priority** (batched multi-viewport Mode A/B/C ladder via `1gov ecosystem discover`, `register-brief`, `ingest-evidence --batch-manifest -`, `record-visual-audit`), honest `EP-1`/`EP-2`/`EP-3` provenance, and acyclic external HMAC `acceptance-dossier.{json,md}` before reading builder logs.
- **Adaptive ceremony, persona-aware UX & hard guardrails:** Small fixes take a fast path, complex work scales up automatically, `1gov profile` & `1gov status` adapt explanations and roadmap visibility to your role (`dev`, `pm_po`, `vibecoder`), and four autonomy modes (`A1`–`A4`) let you tune supervision while keeping physical red lines permanently locked.

---

## Quick Start (2 Minutes)

**Requirements:** Python 3.9+ (standard library only — zero `pip` dependencies), Git, macOS, Linux, or Windows, and at least one supported Code CLI.

### 1. Install once globally

```bash
# macOS / Linux
git clone https://github.com/lexifyluther/1gov.git ~/.local/share/1gov
cd ~/.local/share/1gov && ./install.sh
```

```powershell
# Windows (PowerShell)
git clone https://github.com/lexifyluther/1gov.git "$env:LOCALAPPDATA\1gov"
cd "$env:LOCALAPPDATA\1gov"; .\install.ps1
```

This single command binds 1GOV globally for all 6 supported Code CLIs (`antigravity`, `claude-code`, `gemini-cli`, `cursor`, `codex`, `opencode`) and installs the `1gov` runtime into `~/.local/bin/1gov` (or `%USERPROFILE%\.local\bin\1gov.cmd` on Windows) *(make sure it is in your `PATH`)*.

- Target a single CLI: `./install.sh --cli claude-code` *(or `.\install.ps1 -Cli claude-code`)*
- Preview changes without writing files: `./install.sh --dry-run` *(or `.\install.ps1 -DryRun`)*
- **Silent when unused:** Global hooks automatically pass through on any project where you have not invoked `/1gov` and have no `.1gov/policy.yaml`.

### 2. Open any project and run `/1gov`

Open your Code CLI in **any** repository and give your goal directly:

```text
/1gov Build a webhook delivery service with exponential backoff, dead-letter retries, and an inspection CLI
```

```text
/1gov Refactor the checkout webhook handler to be idempotent without breaking existing API clients
```

1GOV runs immediately with sensible built-in defaults (`A2` milestone autonomy, automatic `S`/`M`/`L` risk routing, budget ceilings, and hardware headroom throttling). No per-project installation is required.

Need only a single step? Every bundled stage skill also runs standalone: `/1gov-discover`, `/1gov-explore`, `/1gov-plan`, `/1gov-build`, `/1gov-debug`, `/1gov-review`, `/1gov-verify`, and `/1gov-converge`.

### 3. Everyday visibility & optional customization

Check live progress (`1gov status --markdown`), tailor explanations to your background (`dev` | `pm_po` | `vibecoder` via `1gov profile set`), create `.1gov/policy.yaml` for per-project customization (`1gov init`), wire unified `pre-commit` (`V1 --staged`) + `pre-push` (`V1 --public-release-check`) Git hooks while preserving existing `.husky`/`.githooks` (`1gov init --with-git-hook`), run 0-token architecture & comment linting (`1gov lint check --full-repo`), or cleanly uninstall and restore modified CLI settings and hooks (`install.sh --uninstall`):

```bash
1gov status --markdown
1gov profile set --persona pm_po --language en
1gov init
1gov init --with-git-hook
1gov lint check --full-repo
~/.local/share/1gov/install.sh --uninstall
```

See [config/policy.default.yaml](config/policy.default.yaml) for all configurable policy keys.

---

## How 1GOV Works

### Two-Stage Lifecycle

```text
                 Owner Goal, Direction & Constraints (/1gov)
                                      │
                                      ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  STAGE 1 — HARDENED SHAPING & SPECIFICATION FUNNEL (SDD + V0 + V3/V4)        │
│  /1gov-discover ─[V0]─▶ /1gov-explore ─[V0]─▶ /1gov-plan ─[V0 + V3/V4]─▶     │
│  Profile, INT-* lock,   Live codemap, dep      REQ → DES (SSOT & UX/UI       │
│  Non-Goals, 5-Why PRD   graph & Spike probe    wireframe) → TASK & ACC       │
│  + independent audit                           + independent spec review     │
├──────────────────────────────────────────────────────────────────────────────┤
│  ═════════ MANDATORY STAGE GATE: V0 + V3/V4 (--spec-phase) & Approval ═════  │
├──────────────────────────────────────────────────────────────────────────────┤
│  STAGE 2 — ISOLATED VERTICAL-SLICE EXECUTION                                 │
│  /1gov-build ─[V1–V4]─▶ /1gov-review ─▶ /1gov-verify ────▶ /1gov-converge    │
│  Worktree &      ▲      Stripped diff   2-phase blind live  Merge gates,     │
│  scoped write    │      audit (M/L)     + UI screenshots    macro alignment  │
│                  └─── /1gov-debug (escalated diagnosis & Ratchet) ◀── Fail   │
├──────────────────────────────────────────────────────────────────────────────┤
│  0-TOKEN DETERMINISTIC ENGINE (Python stdlib · Zero Daemons)                 │
│  Role boundaries · Built-in V3/V4 Prover · Visual Audit · Anti-Bypass Guard  │
│  Worktrees · Out-of-Repo State (~/.local/state/1gov/) · Open Ecosystem Slots │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Adaptive Risk Tiers (`S` / `M` / `L`)

Small edits do not pay large-project ceremony. 1GOV measures cumulative branch diff size and Protected Zones objectively to pick the right path:

| Tier | Default Objective Criteria | Pipeline Invoked by `/1gov` |
| --- | --- | --- |
| **`S` (Fast Path)** | `<= 3` files, `<= 80` lines churn, no Protected Zones, no public contract changes | `build` (clamped scope + `V1`) → `converge`. Anti-salami tracking triggers a cumulative `M` review after `4` consecutive `S` merges or `>= 240` lines. |
| **`M` (Standard)** | `<= 15` files, `<= 500` lines churn, no major directional shifts | `discover` (`V0`) → `explore` → `plan` (3-step `V0` + independent spec audit) → `build` (isolated worktree + `V1`–`V2`, plus `V3`/`V4` on tagged modules) → `review` (independent diff audit) → `verify` *(mandatory visual screenshot audit if UI is touched)* → `converge`. |
| **`L` (Full Rigor)** | Larger than `M`, multi-subsystem, touches Protected Zones (`auth/`, `billing/`, `migrations/`, `infra/`, etc.), or major directional decisions | Full `M` pipeline **plus** full `verify` (2-phase blind acceptance & UI visual audit on the real running product) and `V3`/`V4` formal checks across both `--spec-phase` and `--impl-phase`. |

Any gate, review, or verification failure in Stage 2 routes automatically to **`1gov-debug`**: errors are triaged into transient infrastructure issues, honest technical defects, budget pauses, or forensic fraud quarantine. Technical defects receive escalated read-only root-cause diagnosis before `builder` locks a fail-before/pass-after **Ratchet** regression test and applies the fix.

### Autonomy Modes (`A1`–`A4`) & Physical Red Lines

1GOV separates reversible local choices *(always autonomous)*, major product/architectural direction changes *(governed by `A1`–`A4`)*, and **Physical Red Lines** *(hard-locked in every mode)*.

| Mode | Behavior |
| --- | --- |
| **`A1` — Co-Pilot** | Pauses for Owner sign-off after Stage 1 specification, after each stage, and on major directional choices. |
| **`A2` — Milestone Autonomy *(default)*** | Runs smoothly across stages within a milestone; pauses at milestone close or for out-of-bounds directional choices. |
| **`A3` — Overnight Autonomy** | Runs continuously within budget and time corridors. When facing an unapproved directional call, takes a conservative choice with a clean Git restore tag — or parks the blocked branch in the out-of-repo Owner inbox and continues independent work. |
| **`A4` — Sandbox Autopilot** | End-to-end execution inside isolated branches/sandboxes, delivering the verified result with a complete decision log and clean Git restore tags. |

> **Physical Red Lines (Always Locked in `A1`–`A4`):** Production deployments, destructive deletion of real data, external publishing or messaging, budget ceiling breaches, secrets exposure, and changes creating legal or compliance risk are blocked unconditionally and always require direct Owner approval.

### Verification Ladder (`V0`–`V4`)

Every objective check lives in 0-token code and scales with module risk:

| Level | Scope | What It Verifies |
| --- | --- | --- |
| **`V0`** | Stage-1 Funnel & Sync | Schema validity, Discover Vision (`INT-*` Owner intent lock, `SC-*`, `INV-*`, `NG-*`, non-draft `PROJECT-OVERVIEW.md`), SSOT truth tables, mandatory UX/UI Wireframe contracts for UI work, structured 5-Why, 4-tier defect prevention (`tier1_api_type` > `tier2_zero_token_lint` > `tier3_automated_test` > `tier4_prose_only`), 100% `REQ → DES → TASK → ACC` traceability, parallel file-ownership contracts, and governance sync. |
| **`V1`** | Static, Scope & Lint | Clamped write-scope compliance, 0-token architecture/layer-boundary/banned-API/semicolon/comment lint (`v1-arch-and-comment-lint`), typecheck/contracts, Git blob secret & SPDX scanning, public-release hygiene (`v1-public-hygiene`), code honesty (no stubs/syntax hacks), test-integrity lock, and interactive Git anti-bypass checks. |
| **`V2`** | Behavior, Visual & Ratchet | Real unit, integration, and acceptance (`ACC-*`) test execution (`> 0` executed tests) with safe repo-relative `--pythonpath` (auto-detecting `src/`), property/fuzz & counter-metric checks, fail-before/pass-after Ratchet regression proofs, and mandatory UI screenshot visual audit. |
| **`V3`** | Built-in Model Checking *(0-dep)* | **Built-in pure-Python BFS bounded model checker** (6-layer anti-forgery sandbox: AST allowlist, `python3 -I` isolation, repo snapshot SHA, secret nonce, PEP 669 `sys.monitoring` / `sys.settrace` target coverage) for state machines, workflows, and concurrency — runs on both `--spec-phase` (Stage 1) and `--impl-phase` (Stage 2) for Tier `M`/`L` tagged modules, automatically preferring external `TLA+`/`Quint`/`Z3` if installed. |
| **`V4`** | Built-in Exhaustive Prover *(0-dep)* | **Built-in pure-Python finite-domain exhaustive & algebraic prover** (same 6-layer anti-forgery sandbox, requiring negative witnesses & non-constant image) for invariants, security guards, and math/financial kernels — runs on both `--spec-phase` and `--impl-phase`, automatically preferring external `Lean 4`/`Kani` if installed. |

---

## Workforce & Maker-Checker Separation

1GOV separates **process workflows** from **workforce authority**, compiling each role into a lean (`<= 120`-line) CLI-bound agent profile backed by 0-token runtime boundary checks. Capability tiers (`fast`, `standard`, `deep`) are completely vendor-neutral and map to whatever models your CLI or `.1gov/policy.yaml` configures.

| Team | Role | Tier | Authority & Independence |
| --- | --- | --- | --- |
| **Governance & Arbitration** | **`orchestrator`** | `deep` | Control plane only: routes stages, delegates subagents, approves verified budget extensions, and runs Macro Convergence. Never edits product code. |
| **Governance & Arbitration** | **`arbitrator`** | `deep` | Dormant at 0 tokens in `A1`–`A3`. Wakes only in `A4` to adjudicate a single bounded scope appeal from four locked sources; cannot override `V0`–`V4`, Red Lines, or fraud locks. |
| **Build & Discovery** | **`architect`** | `deep` | Shapes Vision/PRD, 3-step SDD specs, and time-boxed throwaway Spikes inside isolated scratchpads. Never edits live product code. |
| **Build & Discovery** | **`scout`** | `fast` | Strictly read-only, shell disabled. Maps live entrypoints, dependency graphs, and legacy Brownfield risks from pre-packed codemaps. |
| **Build & Discovery** | **`builder`** | `standard` | **The only role permitted to edit product code and tests** — clamped to the intersection of role and task write-scopes inside an isolated Git worktree. |
| **Build & Discovery** | **`debugger`** | `deep` | Strictly read-only root-cause diagnostician. Isolates minimal failing reproductions and delegates the Ratchet regression test and fix back to `builder`. |
| **Independent Assurance** | **`reviewer`** | `standard` | Read-only, shell disabled, distinct session from `architect`/`builder`. Audits narrative-stripped Vision/PRD, SDD specs, and code diffs for logic defects and gate gaming. |
| **Independent Assurance** | **`verifier`** | `standard` | No source writes, distinct session from `builder`. Runs Phase 1 live acceptance blind to builder logs, seals evidence with SHA-256, then cross-checks internal logs in Phase 2 (`L`). |

### Bundled Skills & Open Ecosystem Slots

- **9 Bundled Core Skills:** `/1gov` orchestrates 8 internal stage skills (`1gov-discover`, `1gov-explore`, `1gov-plan`, `1gov-build`, `1gov-debug`, `1gov-review`, `1gov-verify`, `1gov-converge`) automatically — and every stage skill also works standalone whenever you want a focused task (such as reviewing a PR with `/1gov-review` or mapping an unfamiliar codebase with `/1gov-explore`).
- **Open Ecosystem Slots:** Any external Skill or MCP server already installed on your machine (including a dedicated `ui_design_system` design skill slot in Stage 1 Plan, plus browser automation, databases, reverse engineering, web research, or external formal provers) plugs into workflow steps without being required by core 1GOV. Every external slot passes through side-effect classification (`read_only` / `workspace_write` / `external_side_effect`), untrusted-output fencing, and secret redaction.
- **Out-of-Repo Durable State:** Checkpoints, the Owner inbox, waivers, circuit-breaker records, and SHA-256-sealed evidence live outside your Git repository under `~/.local/state/1gov/`, keeping your working tree clean.

---

## Supported Code CLIs

Different Code CLIs expose different native hook capabilities. 1GOV binds cleanly to all 6 CLIs and stays transparent about what is enforced at pre-tool time versus fail-closed fallbacks:

| Code CLI (`--cli`) | Global Install Location | Native Pre-Tool Hook Enforcement | Consistent Cross-CLI Safeguards |
| --- | --- | --- | --- |
| **`antigravity`** | `~/.gemini/config/plugins/1gov/` | **Full native plugin** (`plugin.json` + `hooks.json`): `PreToolUse` (`*`, JSON allow/deny) across shell, file, delegation, and MCP calls. | `1gov` engine boundary checks, isolated Git worktrees, out-of-repo state, runtime integrity verification, optional unified `pre-commit` + `pre-push` Git hooks (`--with-git-hook`), and full pre-merge gate re-checks. |
| **`claude-code`** | `~/.claude/` | **Full native hook:** `PreToolUse` across shell, file edit/read/search, subagents, and MCP (`exit 2`), plus native `Bash(1gov:*)` scoping. | Same cross-CLI safeguards above. |
| **`gemini-cli`** | `~/.gemini/` | **Full native hook:** `BeforeTool` (`.*`) across tool invocations (`exit 2`). | Same cross-CLI safeguards above. |
| **`cursor`** | `~/.cursor/` | **Shell & MCP hooks:** `beforeShellExecution` and `beforeMCPExecution` (`failClosed`); internal read/search covered by stripped capsules and post-checks. | Same cross-CLI safeguards above. |
| **`codex`** | `~/.codex/` | **Native `PreToolUse` hook (`hooks.json`, `matcher: ".*"`, `exit 2`)** calling `1gov-pre-tool-guard.py`, paired with fail-closed disabled shell (`[]`) for `gov_cli_only` roles. | Same cross-CLI safeguards above. |
| **`opencode`** | `~/.config/opencode/` | **No native pre-tool hook yet:** fails closed by disabling shell (`[]`) for governance-only roles, enforcing boundaries inside `1gov` commands, and isolating worktrees. | Same cross-CLI safeguards above. |

*Security boundary note:* On a standard local machine without OS sandboxing, hooks, worktrees, out-of-repo state, and pre-merge gate re-checks guard against accidental drift and CLI-level policy violations. For unattended `A3` or `A4` runs, pair 1GOV with an OS sandbox or container and an external waiver signing key for OS-level isolation.

---

## Project Status & Roadmap

**Current status: `v2.4.2`**
The core 5-layer architecture, 0-token pure-Python runtime engine (`85` modules, `30` shared `L0`–`L2` modules, `31` top-level CLI groups, `109` policy leaf keys, `42` registry gates with `0` ghost gates), cross-platform macOS/Linux/Windows support (`platform_compat.py`, `bin/1gov.cmd`, `install.ps1`), built-in `V3`/`V4` formal verification engine (`8` V3 models & `30` V4 proofs across `I1`–`I18`), SpecKit Two-Layer SDD audit engine (`spec_audit.py` + read-only `.specify/` interop), evidence-grade acceptance verification (`verify_dossier.py` + `verify_evidence.py` + `verify_ratchet.py` with 1:1 per-`ACC-*` coverage, DPR/entropy visual audit, `EP-1`/`EP-2`/`EP-3` provenance, and HMAC acceptance dossiers), open 6-CLI native capability bridge (`11` declarative slots prioritizing Antigravity `/browser` Tier-1), 0-token polyglot architecture & comment linter, 4-tier defect prevention gate, 8 role profiles, 9 bundled skills, and 6-CLI installer/uninstaller are implemented and ready for use.

- **Included in `v2.4.2`:** Full Windows native compatibility (`platform_compat.py`, `msvcrt.locking`, `GlobalMemoryStatusEx`, `shell=False` display isolation, `bin/1gov.cmd`, `install.ps1`), Zero-Tax runtime, formal, guard, capsule, and codemap optimizations (PEP 669 `sys.monitoring` target tracing & parallel `V3 || V4` verification across `8` V3 models & `30` V4 proofs, `-I`-isolated single-process pre-tool guard dispatch + lazy CLI loading & stat-keyed `.git`/`hooksPath` memoization, pre-filtered `I9`-equivalent secret redaction & linear `O(N)` `I16` context capsule assembly, 3-tier hub-prioritized `16K` codemap packing with incremental stat cache & prompt-cached static-first review capsules), hardened security & trust boundaries (HMAC verification on `stage1_spec_approval.json` & `merge_clearances.json`, fail-closed `MC-1`→`MC-3` anti-downgrade, `cmd`/`powershell` & SSRF/private-IP guards, exact `I15.1` trailing-slash `glob_algebra` parity), and expanded 7-axis `V0` governance/version drift locks (`6` governance books `v2.4`, `0` ghost gates).
- **Next:** Publish English editions of the full governance specifications in `docs/`, expand curated Open Ecosystem Slot templates, and refine parallel multi-branch merge ergonomics.
- **Future (`v2.5+`):** Native pre-tool hooks for additional CLIs (such as `opencode`) as platform APIs land.

---

## Documentation

The runtime engine, CLI, schemas, role specs, and bound agent prompts are in English. The long-form human governance books under `docs/` are currently authored in Vietnamese for continuous end-to-end reading:

| Document | Purpose |
| --- | --- |
| [docs/01-CONSTITUTION.md](docs/01-CONSTITUTION.md) | Philosophy, five empirical success criteria, 5-layer architecture, and 8 core principles |
| [docs/02-LAWS.md](docs/02-LAWS.md) | 18 operational & security laws mapped 1:1 to `registry/laws.registry.json` |
| [docs/03-PLAYBOOK-OVERVIEW.md](docs/03-PLAYBOOK-OVERVIEW.md) | End-to-end 8-workflow operating playbook, handoff schemas, and risk tiers |
| [docs/04-RUNTIME-INFRASTRUCTURE.md](docs/04-RUNTIME-INFRASTRUCTURE.md) | Layer 5 deterministic 0-token runtime, multi-CLI binder, and out-of-repo state design |
| [docs/04-FORMAL-INVARIANTS.md](docs/04-FORMAL-INVARIANTS.md) | Formal specification and proofs of core governance invariants (`I1`–`I18`, `8` V3 models & `30` V4 proofs) |
| [docs/05-WORKFORCE-AND-ROLES.md](docs/05-WORKFORCE-AND-ROLES.md) | Organization design, 8 immutable role profiles, 3D budgets, and 6-CLI guarantee matrix |

---

## Contributing

Contributions and issue reports are welcome. For local development setup, architecture guardrails, and contributor verification commands, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Acknowledgements

1GOV distills and bundles proven techniques from outstanding open-source projects directly inside its core skills so a single install works out of the box — with full attribution and verbatim upstream licenses preserved in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md):

- **Discovery & SDD discipline:** adapted techniques from `BMAD-METHOD`, `spec-kit`, and the `Kiro SDD` methodology
- **Incremental codemaps & dependency graphs:** adapted techniques from `repomix` and `graphify`
- **Worktree isolation & terse execution:** adapted techniques from `pstack` and `caveman`
- **Formal verification (`V3`/`V4`):** built-in 0-dependency Python BFS model checker & exhaustive prover, plus optional hooks for user-installed `TLA+`, `Quint`, `Z3`, `Lean 4`, and `Kani` (not bundled)

## License

1GOV is released under the [MIT License](LICENSE).
