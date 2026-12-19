from __future__ import annotations

import argparse
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov import VERSION


class _CliParser(argparse.ArgumentParser):
    def parse_known_args(self, args: Optional[Sequence[str]] = None, namespace: Optional[argparse.Namespace] = None) -> Tuple[argparse.Namespace, List[str]]:
        if args is not None:
            raw, fixed, i = list(args), [], 0
            while i < len(raw):
                if raw[i] == "--rev-range" and i + 1 < len(raw) and raw[i + 1].startswith("-") and raw[i + 1] not in ("--json", "--help", "-h"):
                    fixed.append(f"--rev-range={raw[i + 1]}")
                    i += 2
                else:
                    fixed.append(raw[i])
                    i += 1
            args = fixed
        return super().parse_known_args(args, namespace)


class _ExplicitFloat(argparse.Action):
    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: Optional[str] = None) -> None:
        setattr(namespace, self.dest, values)
        setattr(namespace, f"{self.dest}_explicit", True)


def _b(*fls: str) -> Tuple[Tuple[str, Dict[str, Any]], ...]:
    return tuple((f, {"action": "store_true"}) for f in fls)


def _o(*fls: str) -> Tuple[Tuple[str, Dict[str, Any]], ...]:
    return tuple((f, {"default": None}) for f in fls)


def _s(fl: str, default: Any = "", **kw: Any) -> Tuple[str, Dict[str, Any]]:
    return (fl, {"default": default, **kw})


_JF: Tuple[str, Dict[str, Any]] = ("--json", {"action": "store_true", "dest": "as_json", "default": argparse.SUPPRESS})
_CM: Tuple[Tuple[str, Dict[str, Any]], ...] = (_s("--repo", "."), _s("--state-dir", None), _JF)


def _act(*cs: str) -> Tuple[str, Dict[str, Any]]:
    return ("action", {"choices": list(cs)})


_SPECS: Dict[str, Tuple[Tuple[str, Dict[str, Any]], ...]] = {
    "preflight": (*_CM, _s("--stage", "discover"), _s("--workers", 1, type=int)),
    "init": (*_CM, *_b("--force", "--with-git-hook")),
    "install": (_s("--cli", "all"), _s("--scope", None, choices=["global", "project"]), _s("--target", None), *_o("--install-bin", "--state-dir"), *_b("--dry-run", "--force", "--with-git-hook"), _JF),
    "uninstall": (_s("--cli", "all"), _s("--scope", None, choices=["global", "project"]), _s("--target", None), *_o("--install-bin", "--state-dir"), *_b("--dry-run", "--purge-state", "--remove-bin"), _JF),
    "bind": (_s("--cli", "all"), _s("--scope", None, choices=["global", "project"]), _s("--target", None), *_o("--state-dir"), *_b("--dry-run", "--force", "--with-git-hook"), _JF),
    "skill-smoke": (("target", {"nargs": "?", "default": "all"}), *_o("--repo", "--state-dir"), _JF),
    "profile": (_act("get", "set"), *_CM, _s("--persona", None, choices=["dev", "pm_po", "vibecoder"]), _s("--language", None, choices=["en", "vi", "auto"]), _s("--explain-terms", None, choices=("true", "false")), _s("--scope", "global", choices=["global", "repo"])),
    "status": (*_CM, *_b("--markdown")),
    "index": (_act("build"), *_CM, ("--file", {"required": True}), *_o("--out"), _s("--min-lines", 0, type=int)),
    "codemap": (_act("refresh"), *_CM, *_o("--out", "--entrypoints", "--task-id", "--stage-id"), _s("--mode", "skeleton", choices=["skeleton", "full"]), _s("--max-tokens", None, type=int), *_b("--incremental", "--snapshot-baseline")),
    "spike": (_act("prepare", "check"), *_CM, _s("--task-id", "SPIKE-1"), _s("--timeout-min", 30, type=int), *_b("--isolated-scratch", "--enforce-timeout")),
    "gate": (_act("run"), *_CM, ("--rigor", {"required": True}), *_o("--base", "--baseline", "--phase", "--spec", "--req", "--des", "--tasks", "--overview", "--constitution", "--data-model", "--feature-dir", "--pythonpath", "--formal-spec", "--handoff", "--workflow", "--context-json", "--test-cmd", "--counter-metric-cmd", "--modules", "--formal-cmd", "--task-id", "--stage-id", "--effective-scope", "--rev-range"), _s("--forbidden", ""), *_b("--staged", "--public-release-check", "--check-counter-metrics", "--verify-write-scope", "--classify-risk", "--verify-mandatory-skills", "--check-traceability", "--check-parallel-contracts", "--resolve-formal-labels", "--build-index", "--reap-children", "--spec-phase", "--impl-phase", "--strict-quality", "--no-strict-quality", "--use-default-policy", "--stdin")),
    "lint": (_act("check"), *_CM, *_o("--base"), *_b("--staged", "--full-repo", "--use-default-policy"), ("--files", {"nargs": "*", "default": None})),
    "worktree": (_act("prepare", "verify-scope", "status", "teardown", "rebase", "integrate"), *_CM, _s("--role", "builder"), _s("--tier", "M", choices=["S", "M", "L"]), *_o("--task-id", "--base", "--onto", "--role-scope", "--task-scope", "--effective-scope", "--contract", "--tasks", "--source-tasks", "--target-branch", "--stage-id", "--worktree-root"), _s("--forbidden", ""), _s("--worktree", ""), _s("--subsystem", ""), *_b("--parallel", "--force-clean", "--allow-default-branch", "--build-capsule", "--inject-traps", "--check-parallel-contracts", "--verify-scopes", "--dry-run")),
    "capsule": (_act("build"), *_CM, _s("--role", "builder"), _s("--base", "HEAD"), _s("--subject", "code", choices=["code", "vision_prd", "sdd_spec"]), *_o("--task-id", "--stage-id", "--builder-session", "--author-session", "--reviewer-session", "--contract", "--logs-dir", "--out"), _s("--subsystem", ""), _s("--max-tokens", None, type=int), *_b("--strip-narrative", "--verify-maker-checker")),
    "handoff": (_act("seal"), *_CM, _s("--type", ""), *_o("--input", "--workflow", "--task-id", "--context-json"), *_b("--verify-mandatory-skills", "--build-index", "--cleanup-spike-scratch", "--stdin")),
    "breaker": (_act("evaluate", "unlock-fraud", "set-owner-unlock-token", "reset", "reset-tech", "list", "resume"), *_CM, *_o("--task-id", "--branch"), _s("--error-class", "honest_technical"), _s("--owner-token", ""), _s("--reason", ""), _s("--handoff-id", ""), *_b("--classify-error", "--quarantine-on-fraud", "--clear-infra", "--mark-resolved")),
    "ratchet": (_act("verify"), *_CM, ("--defect-id", {"required": True}), _s("--proof-kind", "regression_test"), ("--artifact", {"required": True}), _s("--before-cmd", ""), _s("--after-cmd", ""), _s("--pre-fix-ref", ""), _s("--test-cmd", ""), *_o("--cwd", "--task-id", "--stage-id", "--effective-scope", "--handoff", "--context-json"), _s("--timeout", 120, type=int), _s("--base", "HEAD"), *_b("--require-fail-before-pass", "--verify-write-scope", "--verify-mandatory-skills", "--rerun-gates")),
    "review": (_act("dispatch"), *_CM, *_o("--handoff", "--workflow", "--context-json", "--reviewer-session"), *_b("--verify-mandatory-skills", "--enforce-fraud-breaker", "--require-five-whys", "--stdin")),
    "verify": (_act("prepare-phase1", "seal-phase1", "verify-seal", "finalize", "capture", "ingest-evidence", "register-brief", "record-visual-audit"), *_CM, ("--stage-id", {"required": True}), *_o("--task-id", "--builder-session", "--verifier-session", "--handoff", "--context-json", "--artifact-role", "--channel", "--source", "--viewport", "--batch-manifest", "--target-url", "--acc-ids", "--input"), _s("--ui-state", "default"), _s("--acc-file", ""), _s("--target-ref", "HEAD"), _s("--verdict", "pass", choices=["pass", "fail", "quarantined_fraud"]), _s("--round", 0, type=int), _s("--evidence-dir", ""), _s("--tested-acc", ""), _s("--acc-id", ""), _s("--out-name", ""), _s("--cmd", "", dest="probe_cmd"), *_b("--blind-to-builder-logs", "--verify-maker-checker", "--scan-secrets", "--hash-evidence", "--verify-mandatory-skills", "--reap-children")),
    "merge": (_act("precheck", "complete"), *_CM, *_o("--base", "--baseline", "--task-id", "--effective-scope", "--handoff", "--review-handoff", "--verify-stage", "--context-json"), _s("--milestone", 0, type=int), *_b("--verify-waivers", "--verify-all-gates", "--check-anti-salami", "--verify-mandatory-skills", "--record-s-merge", "--confirm-unsigned-waivers")),
    "converge": (_act("finalize", "assess"), *_CM, *_o("--task-id", "--stage-id", "--doc", "--status-json", "--telemetry", "--out", "--findings-json"), _s("--format", "1gov", choices=["1gov", "speckit"]), _s("--active-ids", ""), *_b("--dry-run", "--sync-progress", "--emit-roi", "--safe-gc", "--apply-append")),
    "inbox": (_act("list", "add", "resolve"), *_CM, _s("--id", ""), _s("--kind", "decision"), _s("--summary", ""), _s("--branch", "HEAD"), _s("--options", ""), _s("--recommended", ""), _s("--decision", ""), _s("--note", ""), *_o("--status")),
    "waiver": (_act("add", "list", "verify", "archive-revoked"), *_CM, _s("--clause-id", ""), _s("--reason", ""), _s("--compensating-control", ""), *_o("--expires-at"), _s("--expires-milestone", None, type=int), _s("--owner-approved-by", "owner"), _s("--milestone", 0, type=int)),
    "ecosystem": (_act("check", "discover"), *_CM, _s("--slot", ""), _s("--cli", ""), _s("--role", ""), _s("--stage-id", ""), *_b("--owner-approved", "--probe")),
    "budget": (_act("record", "check", "extend", "pause", "resume", "reconcile"), *_CM, _s("--task-id", "TASK-1"), _s("--tokens", 0, type=int), _s("--cost-usd", 0.0, type=float), _s("--tool-steps", 0, type=int), _s("--elapsed-minutes", None, type=float), _s("--extra-minutes", 0.0, type=float), *_o("--role", "--tier", "--mode"), _s("--session-kind", "stage", choices=["stage", "discover"]), _s("--completed-checkers", ""), _s("--progress-digest", ""), _s("--reason", ""), _s("--ref-id", ""), ("--stale-hours", {"default": None, "type": float, "action": _ExplicitFloat}), _s("--active-task-ids", "")),
    "roles": (_act("sync-doc", "check", "trust"), *_CM, *_o("--role-file"), *_b("--check")),
    "session": (_act("bind-role"), *_CM, ("--role", {"required": True}), _s("--session-id", ""), _s("--conversation-id", ""), _s("--parent-session", ""), _s("--task-id", ""), _s("--stage-id", ""), _s("--ttl-min", 60, type=int)),
    "workflow": (_act("next", "state"), *_CM, _s("--workflow", ""), *_o("--step-id", "--receipt-ref", "--task-id", "--stage-id"), _s("--outcome", "pass")),
    "guard-cmd": (*_CM, ("--cmd", {"required": True, "dest": "cmd_text"}), *_o("--role", "--task-scope", "--task-id"), _s("--stage-id", "")),
    "guard-tool": (*_CM, _s("--cmd", "", dest="cmd_text"), _s("--slot", ""), _s("--file", ""), _s("--tool", ""), _s("--role", ""), _s("--task-scope", ""), _s("--task-id", ""), _s("--stage-id", ""), *_b("--interactive-owner")),
}


def build_parser(only_cmd: Optional[str] = None) -> argparse.ArgumentParser:
    root = _CliParser(prog="1gov", description=f"1GOV Layer 5 Deterministic Runtime CLI (v{VERSION})", allow_abbrev=False)
    root.add_argument("--json", action="store_true", dest="as_json")
    root.add_argument("--version", action="version", version=f"1gov {VERSION}")
    sub = root.add_subparsers(dest="cmd", required=True)
    names = (only_cmd,) if (isinstance(only_cmd, str) and only_cmd in _SPECS) else tuple(_SPECS)
    for name in names:
        sp = sub.add_parser(name, allow_abbrev=False)
        for fl, kw in _SPECS[name]:
            sp.add_argument(fl, **kw)
    return root
