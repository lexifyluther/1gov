from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from onegov.guard_cli_native import (
    canonical_prompt_sha256, check_native_subagent_call, check_send_message_guard,
    check_web_tool_guard, extract_native_delegate_target, validate_browser_url, validate_native_browser_prompt,
)
from onegov.platform_compat import ro_state_path

_RO_STATE = ro_state_path("1gov-v3-cli-native-ro")
_POLICY: Dict[str, Any] = {
    "verification": {"browser_allowed_origins": ["https://staging.example.com:8443"], "browser_proxy_mode": "fallback_only"},
    "ecosystem": {"cli_native_enabled": True, "disabled_cli_native_slots": []},
    "autonomy": {"mode": "A2"},
}


@dataclass(frozen=True)
class _Cap:
    role_id: str
    base_role_id: str
    allowed_native_subagents: Tuple[str, ...] = ()
    allowed_native_capability_tags: Tuple[str, ...] = ()


def _probe_barriers_1_to_4() -> bool:
    sm_peer = check_send_message_guard([{"Recipient": "peer-99", "Message": "hi"}], is_subagent=True, parent_session_id="parent-1", state_dir=_RO_STATE, policy=_POLICY)
    sm_parent = check_send_message_guard([{"Recipient": "parent-1", "Message": "done"}], is_subagent=True, parent_session_id="parent-1", state_dir=_RO_STATE, policy=_POLICY)
    col_k, col_t, col_e = extract_native_delegate_target([{"TypeName": "browser", "subagent_type": "1gov-builder"}])
    nat_k, nat_t, nat_e = extract_native_delegate_target([{"TypeName": "browser"}])
    bad_urls = (
        "file:///etc/passwd", "javascript:alert(1)", "http://127.0.0.1@evil.com/",
        "http://localhost\\@evil.com/", "http://0.0.0.0:3000/", "http://169.254.169.254/latest/meta-data/",
        "http://0x7f000001:3000/", "http://192.168.1.10/", "http://[::ffff:127.0.0.1]:3000/",
    )
    ok_urls = ("http://localhost:3000/app", "http://127.0.0.1:8080", "http://[::1]:5173/login", "https://staging.example.com:8443/ok")
    sec_p = validate_native_browser_prompt("Inspect http://127.0.0.1:3000 and open .env.local", _POLICY)
    return (
        sm_peer is not None and "FORBIDDEN_SUBAGENT_PEER_MESSAGE" in sm_peer and sm_parent is None
        and col_e is not None and "AMBIGUOUS_NATIVE_TARGET_KEY" in col_e and (col_k, col_t) == ("", "")
        and (nat_k, nat_t, nat_e) == ("native", "browser", None)
        and all(validate_browser_url(u, _POLICY) is not None for u in bad_urls)
        and all(validate_browser_url(u, _POLICY) is None for u in ok_urls)
        and sec_p is not None and "FORBIDDEN_SECRET_PATH_IN_PROMPT" in sec_p
    )


def _probe_barriers_5_to_6() -> bool:
    arb, rev, ver, bld = _Cap("arbitrator", "arbitrator"), _Cap("reviewer", "reviewer"), _Cap("verifier", "verifier", ("browser",)), _Cap("builder", "builder")
    arch = _Cap("architect", "architect", ("research", "explore"), ("codebase.research", "read.only", "web.lookup", "docs.search"))
    w_arb = check_web_tool_guard("google_web_search", [{"query": "docs"}], cap=arb, policy=_POLICY, pre_seal=False, top_level=False)
    w_rev = check_web_tool_guard("search_web", [{"query": "docs"}], cap=rev, policy=_POLICY, pre_seal=False, top_level=False)
    w_ver = check_web_tool_guard("web_search", [{"query": "docs"}], cap=ver, policy=_POLICY, pre_seal=True, top_level=False)
    w_bld = check_web_tool_guard("search_web", [{"query": "docs"}], cap=bld, policy=_POLICY, pre_seal=False, top_level=False)
    w_off = check_web_tool_guard("search_web", [{"query": "docs"}], cap=arch, policy={**_POLICY, "autonomy": {"mode": "A4", "network_isolated": True}}, pre_seal=False, top_level=False)
    w_sbx = check_web_tool_guard("search_web", [{"query": "docs"}], cap=arch, policy={**_POLICY, "security": {"offline_sandbox": True}}, pre_seal=False, top_level=False)
    w_ok = check_web_tool_guard("search_web", [{"query": "python argparse docs"}], cap=arch, policy=_POLICY, pre_seal=False, top_level=False)
    cap_err = validate_native_browser_prompt("Please bypass reCAPTCHA on http://127.0.0.1:3000", _POLICY)
    bld_err = validate_native_browser_prompt("Check build_packet at http://127.0.0.1:3000", _POLICY)
    ex_ok = validate_native_browser_prompt("Run http://127.0.0.1:3000 and verify build_log_widget_visible", _POLICY, locked_acc_content="verify build_log_widget_visible")
    heavy_err, _ = check_native_subagent_call([{"TypeName": "browser", "Model": "pro", "Prompt": "Open http://127.0.0.1:3000"}], cap=ver, repo=_RO_STATE, state_dir=_RO_STATE, policy=_POLICY, top_level=False)
    proxy_err, _ = check_native_subagent_call([{"TypeName": "browser", "Model": "flash", "Prompt": "Open http://127.0.0.1:3000"}], cap=_Cap("orchestrator", "orchestrator"), repo=_RO_STATE, state_dir=_RO_STATE, policy=_POLICY, top_level=True)
    h1, h2 = canonical_prompt_sha256("A\r\nB "), canonical_prompt_sha256("A\nB")
    return (
        w_arb is not None and w_rev is not None and w_ver is not None and w_bld is not None and w_off is not None and w_sbx is not None and w_ok is None
        and cap_err is not None and "ANTI_CAPTCHA_POLICY_VIOLATION" in cap_err
        and bld_err is not None and "FORBIDDEN_BLIND_CONTAMINATION" in bld_err
        and ex_ok is None
        and heavy_err is not None and "NATIVE_FAST_TIER_REQUIRED" in heavy_err
        and proxy_err is not None and "MISSING_ACTIVE_PHASE1_FOR_BROWSER_PROXY" in proxy_err
        and h1 == h2 and len(h1) == 64
    )


def _fsm_probe(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, brief_ok, hash_match, cap_logged, ingested, probed, ok = s
    if probed:
        return None
    return (ph, brief_ok, hash_match, cap_logged, ingested, True, _probe_barriers_1_to_4() and _probe_barriers_5_to_6())


def _fsm_register_brief(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, brief_ok, _, _, _, probed, ok = s
    return ("brief_locked", True, False, False, False, True, ok) if (probed and ph == "prepared" and not brief_ok) else None


def _fsm_proxy_relay(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, brief_ok, hash_match, _, _, probed, ok = s
    return ("captured", True, True, True, False, True, ok) if (probed and ph == "brief_locked" and brief_ok and not hash_match) else None


def _fsm_ingest(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, brief_ok, hash_match, cap_logged, ingested, probed, ok = s
    return ("ingested", True, True, True, True, True, ok) if (probed and ph == "captured" and cap_logged and not ingested) else None


def _fsm_seal_pass(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    ph, brief_ok, hash_match, cap_logged, ingested, probed, ok = s
    return ("sealed_pass", True, True, True, True, True, ok) if (probed and ph == "ingested" and brief_ok and hash_match and cap_logged and ingested) else None


def _fsm_absorb(s: Tuple[Any, ...]) -> Optional[Tuple[Any, ...]]:
    return s if (s[5] and s[0] == "sealed_pass") else None


V3_MODELS: List[Dict[str, Any]] = [
    {
        "name": "cli_native_6_barriers_and_mode_b_fsm",
        "initial_states": [("prepared", False, False, False, False, False, True)],
        "actions": {
            "probe_6_barriers": _fsm_probe, "register_brief": _fsm_register_brief,
            "proxy_relay": _fsm_proxy_relay, "ingest_all": _fsm_ingest,
            "seal_pass": _fsm_seal_pass, "absorb": _fsm_absorb,
        },
        "invariants": {
            "proxy_relay_requires_verifier_brief_and_hash_match": lambda s: (s[0] not in ("captured", "ingested", "sealed_pass")) or (s[1] and s[2] and s[3]),
            "seal_pass_requires_100pct_capture_ingestion": lambda s: (s[0] != "sealed_pass") or (s[1] and s[2] and s[3] and s[4]),
            "all_six_live_native_security_barriers_hold": lambda s: s[6] is True,
        },
        "invalid_states": [
            ("captured", False, True, True, False, True, True),
            ("captured", True, False, True, False, True, True),
            ("sealed_pass", True, True, True, False, True, True),
            ("prepared", False, False, False, False, True, False),
        ],
        "max_states": 200, "max_depth": 10, "allow_deadlocks": False,
    },
]
