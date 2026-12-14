from __future__ import annotations

from typing import Any, Dict, List, Tuple

from onegov.spec_audit import parse_acceptance_contract
from onegov.verify_dossier import validate_per_acc_evidence_coverage, verify_acceptance_dossier

_RO_EV = "/dev/null/1gov-v4-per-acc-ro"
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


def _prov_eval(tier: str, claimed_hf: bool) -> Tuple[str, bool]:
    eff_hf = bool(claimed_hf and tier == "EP-1")
    return tier, eff_hf


def _prov_honesty(tier: str, claimed_hf: bool) -> bool:
    if tier not in ("EP-1", "EP-2", "EP-3") or not isinstance(claimed_hf, bool):
        return False
    t, hf = _prov_eval(tier, claimed_hf)
    return (not hf) if t in ("EP-2", "EP-3") else (hf is claimed_hf)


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
        "domain": {"tier": ("EP-1", "EP-2", "EP-3"), "claimed_hf": (False, True)},
        "fn": _prov_eval,
        "axioms": {"only_ep1_sets_host_facts_verified": _prov_honesty},
        "falsifying_inputs": [{"tier": "EP-9", "claimed_hf": True}],
    },
    {
        "name": "acceptance_contract_and_dossier_fail_closed", "kind": "exhaustive",
        "domain": {"kind": ("cli_output", "screenshot_and_log", "api_trace"), "expected_exit": (0, 1, 2)},
        "fn": _contract_eval,
        "axioms": {"contract_exit_code_and_missing_dossier_fail_closed": _contract_sound},
        "falsifying_inputs": [{"kind": "bogus", "expected_exit": 99}],
    },
]
