from __future__ import annotations

from typing import Any, Dict, List, Tuple

from onegov.platform_compat import ro_state_path
from onegov.spec_audit import parse_acceptance_contract
from onegov.verify_dossier import validate_per_acc_evidence_coverage, verify_acceptance_dossier
from onegov.verify_evidence import resolve_provenance

_RO_EV = ro_state_path("1gov-v4-per-acc-ro")
_RO_SHOT = ro_state_path("1gov-v4-per-acc-ro-shot.png")
_SHA_A, _SHA_B = "a" * 64, "b" * 64


def _cov_eval(covered_mask: int, exit_code: int, verdict: str, omitted_attempt: bool) -> Tuple[bool, int]:
    locked = ("ACC-001", "ACC-002")
    ev_files: List[Dict[str, Any]] = []
    manifest_arts: Dict[str, Any] = {}
    if covered_mask & 1:
        ev_files.append({"rel_path": "acc-001.out", "sha256": _SHA_A, "kind": "cli_output", "size_bytes": 64})
        manifest_arts["acc-001.out"] = {"acc_id": "ACC-001", "exit_code": exit_code, "provenance_tier": "EP-1", "host_facts_verified": True}
    if covered_mask & 2:
        ev_files.append({"rel_path": "acc-002.out", "sha256": _SHA_B, "kind": "cli_output", "size_bytes": 64})
        manifest_arts["acc-002.out"] = {"acc_id": "ACC-002", "exit_code": 0, "provenance_tier": "EP-2", "host_facts_verified": False}
    attempts = [{"attempt_id": "ATT-001", "ingested": not omitted_attempt}]
    res = validate_per_acc_evidence_coverage(locked, _RO_EV, ev_files, manifest={"artifacts": manifest_arts}, verdict=verdict, capture_attempts=attempts)
    return bool(res["passed"]), len(res["evidence_refs"])


def _cov_soundness(covered_mask: int, exit_code: int, verdict: str, omitted_attempt: bool) -> bool:
    if covered_mask not in (0, 1, 2, 3) or exit_code not in (0, 1) or verdict not in ("pass", "fail") or not isinstance(omitted_attempt, bool):
        return False
    passed, ref_count = _cov_eval(covered_mask, exit_code, verdict, omitted_attempt)
    expected_refs = (1 if (covered_mask & 1) else 0) + (1 if (covered_mask & 2) else 0)
    if ref_count != expected_refs:
        return False
    if verdict == "fail":
        return passed is True
    return passed is (covered_mask == 3 and exit_code == 0 and not omitted_attempt)


def _no_round_robin_leak(covered_mask: int, exit_code: int, verdict: str, omitted_attempt: bool) -> bool:
    if covered_mask not in (0, 1, 2, 3) or verdict not in ("pass", "fail"):
        return False
    locked = ("ACC-001", "ACC-002", "ACC-003")
    ev_files = [{"rel_path": "acc-001.out", "sha256": _SHA_A, "kind": "cli_output", "size_bytes": 32}]
    res = validate_per_acc_evidence_coverage(locked, _RO_EV, ev_files, manifest={"artifacts": {"acc-001.out": {"acc_id": "ACC-001", "exit_code": 0}}}, verdict="pass")
    return res["passed"] is False and len(res["by_acc"]["ACC-002"]) == 0 and len(res["by_acc"]["ACC-003"]) == 0


_PROV_CHANNELS = ("core_headless", "shell_capture", "cli_native_browser", "cli_native_proxy")
_PROV_CLIS = ("antigravity", "claude-code", "codex", "opencode")


def _prov_eval(channel: str, host_cli: str) -> Tuple[str, bool, bool]:
    tier, hf_ver, err = resolve_provenance(
        _RO_EV, _RO_EV, _RO_SHOT, channel=channel, prepared_ns=10_000_000_000,
        source_mtime_ns=12_000_000_000, policy={}, caller_conv_id="", brain_dir=_RO_EV, host_cli=host_cli,
    )
    return tier, hf_ver, bool(err)


def _prov_honesty(channel: str, host_cli: str) -> bool:
    if channel not in _PROV_CHANNELS or host_cli not in _PROV_CLIS:
        return False
    tier, hf_ver, has_err = _prov_eval(channel, host_cli)
    if channel in ("core_headless", "shell_capture"):
        return tier == "EP-1" and hf_ver is True and has_err is False
    if host_cli in ("antigravity", "claude-code"):
        return tier == "EP-3" and hf_ver is False and has_err is True
    return tier == "EP-3" and hf_ver is False and has_err is False


def _contract_eval(kind: str, expected_exit: int) -> Tuple[str, int]:
    body = f"Evidence Kind: {kind}\nExpected Exit Code: {expected_exit}\nScenario Class: negative_error\n"
    parsed = parse_acceptance_contract("ACC-009", body)
    return str(parsed["evidence_kind"]), int(parsed["expected_exit_code"])


def _contract_sound(kind: str, expected_exit: int) -> bool:
    if kind not in ("cli_output", "screenshot_and_log", "api_trace") or expected_exit not in (0, 1, 2):
        return False
    ek, ec = _contract_eval(kind, expected_exit)
    missing_dos = verify_acceptance_dossier(_RO_EV, "MS-01", 1, expected_seal_hash=_SHA_A)
    return ek == kind and ec == expected_exit and missing_dos["passed"] is False


V4_PROOFS: List[Dict[str, Any]] = [
    {
        "name": "per_acc_1to1_coverage_and_zero_round_robin", "kind": "exhaustive",
        "domain": {"covered_mask": (0, 1, 2, 3), "exit_code": (0, 1), "verdict": ("pass", "fail"), "omitted_attempt": (False, True)},
        "fn": _cov_eval,
        "axioms": {"strict_1to1_exit_and_attempts": _cov_soundness, "no_round_robin_assignment": _no_round_robin_leak},
        "falsifying_inputs": [{"covered_mask": 9, "exit_code": 0, "verdict": "pass", "omitted_attempt": False}],
    },
    {
        "name": "provenance_tier_honesty_ep1_ep2_ep3", "kind": "exhaustive",
        "domain": {"channel": _PROV_CHANNELS, "host_cli": _PROV_CLIS},
        "fn": _prov_eval,
        "axioms": {"live_resolve_provenance_fail_closed_and_ep1_only_hf": _prov_honesty},
        "falsifying_inputs": [{"channel": "bogus_channel", "host_cli": "antigravity"}],
    },
    {
        "name": "acceptance_contract_and_dossier_fail_closed", "kind": "exhaustive",
        "domain": {"kind": ("cli_output", "screenshot_and_log", "api_trace"), "expected_exit": (0, 1, 2)},
        "fn": _contract_eval,
        "axioms": {"contract_exit_code_and_missing_dossier_fail_closed": _contract_sound},
        "falsifying_inputs": [{"kind": "bogus", "expected_exit": 99}],
    },
]
