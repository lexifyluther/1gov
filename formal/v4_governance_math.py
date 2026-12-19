from __future__ import annotations

import datetime as dt, hashlib, hmac, json
from typing import Any, Dict, List, Optional, Tuple

import onegov.roles_data as roles_data
from onegov.budget import compute_remaining_checkers_reserve, compute_role_budget
from onegov.budget_clock import AUTO_CLOSE_PAUSE_REASONS, VALID_PAUSE_REASONS, compute_active_work_minutes
from onegov.capsule import allocate_codemap_tiers, assemble_capsule
from onegov.common import estimate_tokens, redact_secrets
from onegov.ecosystem import classify_auto_discovered_mcp_tool
from onegov.handoff import DefectClass, check_defect_taxonomy
from onegov.lint_rules import ENGINE_LAYER_MAP, EXPLICIT_ENGINE_PEER_BANS, lint_file_content, lint_repo_files
from onegov.platform_compat import ro_state_path
from onegov.receipt_auth import HMAC_HEX_RE, capsule_hmac_binding, verify_capsule_hmac, verify_record_hmac
from onegov.roles_lease import ROLE_1GOV_RBAC, check_1gov_role_rbac, extract_1gov_sub_pos, is_pure_1gov_help_or_version
from onegov.roles_session import NATIVE_CLI_ENV_MARKERS, OFFICIAL_CLIS, SessionKind, classify_session, detect_native_cli, effective_session_role_env, extract_session_identity, is_agent_session_env, normalize_role_id

_RO_STATE, _TEST_KEY = ro_state_path("1gov-v4-ro-state"), b"1gov-v4-exhaustive-proof-hmac-key"
_DAG_ONLY_POLICY: Dict[str, Any] = {"lint": {"block_narrating_comments": False, "comment_max_ratio": 1.0, "layer_boundaries_enabled": True}}
_REQUIRED_SENS_STATE = frozenset({"owner-unlock.sha256", "runtime_manifest.json", "trusted-roles.json", "waivers", "waivers.json", "stage1_spec_approval.json", ".hmac_key", "sessions"})
_READONLY_ROLES = frozenset({"scout", "debugger", "reviewer", "verifier", "arbitrator"})
_T0 = dt.datetime(2026, 12, 11, 10, 0, 0, tzinfo=dt.timezone.utc)
_MCP_SAFE_RO = frozenset({"mcp__figma_figma__get_design_context", "mcp__figma_figma__list_libraries", "mcp__figma_figma__whoami"})
_MCP_SECRETS = frozenset({"mcp__vault__get_item", "mcp__aws_secrets__read_value", "mcp__key_manager__get_entry", "mcp__app__get_secretKey", "mcp__app__get_credentials", "mcp__app__get_env"})
_MCP_MUTATING = frozenset({"mcp__db__get_createUser", "mcp__db__get_or_create_user", "mcp__figma_figma__use_figma", "mcp__ext__op"})
_MCP_REDLINE = frozenset({"mcp__prod__deploy_prod"})
_MCP_BLIND_CONTAM = frozenset({"mcp__figma_figma__get_comments"})
_MCP_ALL_TOOLS = tuple(sorted(_MCP_SAFE_RO | _MCP_SECRETS | _MCP_MUTATING | _MCP_REDLINE | _MCP_BLIND_CONTAM))
_RBAC_CMDS: Tuple[Tuple[str, ...], ...] = (("init",), ("bind",), ("install",), ("uninstall",), ("unlock-fraud",), ("set-owner-unlock-token",), ("breaker", "unlock-fraud"), ("breaker", "reset"), ("waiver", "add"), ("inbox", "resolve"), ("roles", "trust"), ("profile", "set"), ("roles", "sync-doc"), ("budget", "pause"), ("budget", "resume"), ("budget", "reconcile"), ("session", "bind-role"), ("preflight",), ("worktree", "status"), ("merge", "complete"))

def _iso_plus(mins: int) -> str:
    return (_T0 + dt.timedelta(minutes=mins)).strftime("%Y-%m-%dT%H:%M:%SZ")

def _union_minutes(spans: List[Tuple[int, int]], wall_min: int) -> float:
    clamped = sorted((max(0, a), min(wall_min, b)) for a, b in spans if min(wall_min, b) > max(0, a))
    merged: List[Tuple[int, int]] = []
    for st, en in clamped:
        if merged and st <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(en, merged[-1][1]))
        else:
            merged.append((st, en))
    return float(min(wall_min, sum(en - st for st, en in merged)))

def _budget_eval(role: str, tier: str, ceiling: float, spent_frac: float) -> Tuple[float, float, float]:
    pol = {"budgets": {"max_cost_usd_per_session": ceiling}}
    b = compute_role_budget(role, tier, pol, mode="A2")
    return (b["soft_cost_usd"], b["hard_cost_usd"], round(compute_remaining_checkers_reserve(tier, pol) + b["hard_cost_usd"] * spent_frac, 4))

def _budget_soft_le_hard_le_ceiling(role: str, tier: str, ceiling: float, spent_frac: float) -> bool:
    if ceiling <= 0.0 or not (0.0 <= spent_frac <= 1.0):
        return False
    b = compute_role_budget(role, tier, {"budgets": {"max_cost_usd_per_session": ceiling}}, mode="A2")
    return 0.0 < b["soft_cost_usd"] <= b["hard_cost_usd"] <= ceiling + 1e-9 and b["soft_tokens"] <= b["hard_tokens"] and b["soft_steps"] <= b["hard_steps"] and b["soft_minutes"] <= b["hard_minutes"] <= b["hard_minutes_extended_max"]

def _budget_extension_conservation(role: str, tier: str, ceiling: float, spent_frac: float) -> bool:
    if ceiling <= 0.0 or not (0.0 <= spent_frac <= 1.0):
        return False
    pol = {"budgets": {"max_cost_usd_per_session": ceiling}}
    b = compute_role_budget(role, tier, pol, mode="A2")
    max_ext, ratio = int(b["max_autonomous_extensions"]), float(b["init_ratio"])
    step = ((1.0 - float(b["soft_grant_ratio"])) / max_ext) if max_ext > 0 else 0.0
    for _ in range(max_ext + 1):
        if not (0.0 < ratio <= 1.0 + 1e-9):
            return False
        reserved = round(b["hard_cost_usd"] * ratio, 4)
        used = round(reserved * spent_frac, 4)
        if reserved > b["hard_cost_usd"] + 1e-6 or used + max(0.0, reserved - used) > ceiling + 1e-6:
            return False
        nxt = min(1.0, round(ratio + step, 4))
        if nxt < ratio - 1e-9:
            return False
        ratio = nxt
    if tier != "L":
        return True
    hs, hm, hl = (compute_role_budget(role, t, pol)["hard_cost_usd"] for t in ("S", "M", "L"))
    r_s, r_m = compute_remaining_checkers_reserve("S", pol), compute_remaining_checkers_reserve("M", pol)
    r_l0, r_l1 = compute_remaining_checkers_reserve("L", pol, ()), compute_remaining_checkers_reserve("L", pol, ("spec_review",))
    r_l2, r_l3 = compute_remaining_checkers_reserve("L", pol, ("spec_review", "code_review")), compute_remaining_checkers_reserve("L", pol, ("spec_review", "code_review", "verify"))
    return hs < hm < hl and r_s == 0.0 <= r_m <= r_l0 and r_l0 >= r_l1 >= r_l2 >= r_l3 == 0.0

def _clock_eval(role: str, wall_min: int, p_a: Tuple[int, int], p_b: Tuple[int, int], extra_min: int) -> Tuple[float, bool]:
    b = compute_role_budget(role, "L", {"budgets": {"hard_minutes_extended_max": 120.0}}, mode="A2")
    paused = _union_minutes([p_a, p_b], max(0, wall_min))
    return (max(0.0, float(wall_min) - paused), (b["hard_minutes"] + extra_min) <= b["hard_minutes_extended_max"] + 1e-9)

def _clock_union_and_forged_zero_credit(role: str, wall_min: int, p_a: Tuple[int, int], p_b: Tuple[int, int], extra_min: int) -> bool:
    if wall_min < 0 or extra_min < 0 or p_a[1] < p_a[0] or p_b[1] < p_b[0]:
        return False
    now_iso = _iso_plus(wall_min)
    clean_rec = {"started_at_utc": _iso_plus(0), "tool_steps_used": 2, "pause_intervals": []}
    act0, raw0, p0, v0 = compute_active_work_minutes(clean_rec, now_iso, _RO_STATE, task_id="T1")
    if v0 or abs(raw0 - wall_min) > 1e-6 or abs(act0 - wall_min) > 1e-6 or p0 != 0.0:
        return False
    forged_iv = {"pause_id": "P1", "task_id": "T2", "reason": "owner_manual_pause", "ref_id": "", "started_at_utc": _iso_plus(p_a[0]), "resumed_at_utc": _iso_plus(p_a[1]), "active_steps_at_pause": 2, "hmac_signed": True, "receipt_hmac": "0" * 64}
    act_f, raw_f, p_f, v_f = compute_active_work_minutes({**clean_rec, "pause_intervals": [forged_iv]}, now_iso, _RO_STATE, task_id="T1")
    if not v_f or not any("CORRUPT_OR_FORGED_PAUSE_INTERVAL" in e for e in v_f) or p_f != 0.0 or abs(act_f - raw_f) > 1e-6:
        return False
    un_p = _union_minutes([p_a, p_b], wall_min)
    dur_sum = max(0, min(wall_min, p_a[1]) - max(0, p_a[0])) + max(0, min(wall_min, p_b[1]) - max(0, p_b[0]))
    act_u = max(0.0, float(wall_min) - un_p)
    return 0.0 <= un_p <= min(float(wall_min), float(dur_sum)) and 0.0 <= act_u <= float(wall_min)

def _clock_ceiling_and_reasons(role: str, wall_min: int, p_a: Tuple[int, int], p_b: Tuple[int, int], extra_min: int) -> bool:
    if wall_min < 0 or extra_min < 0 or p_a[1] < p_a[0] or p_b[1] < p_b[0]:
        return False
    b = compute_role_budget(role, "L", {"budgets": {"hard_minutes_extended_max": 120.0}}, mode="A2")
    ext_max = float(b["hard_minutes_extended_max"])
    orch_cap = min(ext_max, round(float(b["hard_minutes"]) * 1.5, 2))
    reasons_ok = VALID_PAUSE_REASONS == frozenset({"owner_inbox_wait", "paused_checkpoint", "owner_manual_pause"}) and AUTO_CLOSE_PAUSE_REASONS < VALID_PAUSE_REASONS
    granted_owner = min(ext_max, float(b["hard_minutes"]) + float(extra_min))
    return reasons_ok and ext_max == 120.0 and b["soft_minutes"] <= b["hard_minutes"] <= orch_cap <= ext_max and b["soft_minutes"] <= granted_owner <= ext_max

def _hmac_canon(obj: Dict[str, Any]) -> str:
    return hmac.new(_TEST_KEY, json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"), hashlib.sha256).hexdigest()

def _mk_cap(subject: str, head_rev: str, author: str, reviewer: str) -> Dict[str, Any]:
    return {"capsule_sha256": hashlib.sha256(f"{subject}:{head_rev}".encode("utf-8")).hexdigest(), "review_subject": subject, "head_rev": head_rev, "author_session": author, "reviewer_session": reviewer, "spec_files_sha256": {"docs/specs/design.md": "b" * 64} if subject == "sdd_spec" else {}}

def _hmac_eval(subject: str, head_rev: str, author: str, reviewer: str) -> str:
    return _hmac_canon(capsule_hmac_binding(_mk_cap(subject, head_rev, author, reviewer)))

def _hmac_tamper_soundness(subject: str, head_rev: str, author: str, reviewer: str) -> bool:
    if not (subject and head_rev and author and reviewer):
        return False
    cap = _mk_cap(subject, head_rev, author, reviewer)
    b1 = capsule_hmac_binding(cap)
    if b1 != capsule_hmac_binding({**cap, "noise_field": "ignored"}):
        return False
    sig = _hmac_canon(b1)
    if not HMAC_HEX_RE.match(sig):
        return False
    return not any(hmac.compare_digest(sig, _hmac_canon({**b1, k: v})) for k, v in (("review_subject", subject + "_x"), ("head_rev", head_rev + "0"), ("author_session", author + "_x"), ("reviewer_session", reviewer + "_x")))

def _hmac_fail_closed_null_and_unsigned(subject: str, head_rev: str, author: str, reviewer: str) -> bool:
    if not (subject and head_rev and author and reviewer):
        return False
    cap = _mk_cap(subject, head_rev, author, reviewer)
    base = capsule_hmac_binding(cap)
    bad_docs = ({**base, "hmac_signed": True, "receipt_hmac": None}, {**base, "hmac_signed": True, "receipt_hmac": ""}, {**base, "hmac_signed": True, "receipt_hmac": "0" * 16}, {**base, "hmac_signed": False, "receipt_hmac": "0" * 64}, {**base, "hmac_signed": True, "receipt_hmac": "0" * 64})
    if any(verify_record_hmac(d, _RO_STATE)[0] for d in bad_docs):
        return False
    ok_null, _ = verify_capsule_hmac({**cap, "capsule_hmac": None}, _RO_STATE)
    ok_unkeyed, err_unkeyed = verify_capsule_hmac({**cap, "capsule_hmac": "a" * 64}, _RO_STATE)
    return (not ok_null) and (not ok_unkeyed) and err_unkeyed == "MISSING_HMAC_KEY"

def _build_env(marker: Optional[str], agent_flag: str, role: str) -> Dict[str, str]:
    env: Dict[str, str] = {"ONEGOV_AGENT_SESSION": agent_flag, "ONEGOV_ROLE": role}
    if marker is not None:
        env[marker] = "1"
    return env

def _session_eval(marker: Optional[str], agent_flag: str, role: str) -> Tuple[str, Optional[str], Optional[str]]:
    kind, eff, cli = classify_session(_build_env(marker, agent_flag, role))
    return (kind.value, eff, cli)

def _session_partition_axiom(marker: Optional[str], agent_flag: str, role: str) -> bool:
    if not isinstance(agent_flag, str) or not isinstance(role, str):
        return False
    env = _build_env(marker, agent_flag, role)
    kind, eff_role, cli = classify_session(env)
    det_cli, is_ag, er, norm_r = detect_native_cli(env), is_agent_session_env(env), effective_session_role_env(env), normalize_role_id(role)
    flag_on = agent_flag.strip().lower() not in ("", "0", "false", "no", "off")
    if er != eff_role or cli != det_cli or is_ag != (kind != SessionKind.HUMAN_OWNER):
        return False
    c_deleg = bool(norm_r and norm_r != "owner")
    c_unlab = (not c_deleg) and flag_on
    c_native = (not c_deleg) and (not flag_on) and (cli is not None)
    c_owner = (not c_deleg) and (not flag_on) and (cli is None)
    if sum((c_deleg, c_unlab, c_native, c_owner)) != 1:
        return False
    if c_deleg:
        return kind == SessionKind.DELEGATED_ROLE and eff_role == norm_r
    if c_unlab:
        return kind == SessionKind.EXPLICIT_UNLABELED_AGENT and eff_role == "scout"
    if c_native:
        return kind == SessionKind.NATIVE_CLI_TOP_LEVEL_AGENT and eff_role == "orchestrator" and cli in OFFICIAL_CLIS
    return kind == SessionKind.HUMAN_OWNER and eff_role is None and cli is None

def _session_cli_and_subagent_fail_closed(marker: Optional[str], agent_flag: str, role: str) -> bool:
    if not isinstance(role, str) or len(OFFICIAL_CLIS) != 6 or len(NATIVE_CLI_ENV_MARKERS) != 14:
        return False
    if marker is not None and detect_native_cli({marker: "1"}) not in OFFICIAL_CLIS:
        return False
    sub_meta = '{"conversationId":"C1","rootConversationId":"R1"}'
    cid, rid, is_sub = extract_session_identity({"ANTIGRAVITY_SOURCE_METADATA": sub_meta})
    sk_unleased = classify_session({"ANTIGRAVITY_AGENT": "1", "ANTIGRAVITY_SOURCE_METADATA": sub_meta})
    sk_orch = classify_session({"ANTIGRAVITY_SOURCE_METADATA": sub_meta, "ONEGOV_ROLE": "orchestrator"})
    sk_own = classify_session({"ANTIGRAVITY_SOURCE_METADATA": sub_meta, "ONEGOV_ROLE": "owner"})
    sk_bld = classify_session({"ANTIGRAVITY_SOURCE_METADATA": sub_meta, "ONEGOV_ROLE": "builder"})
    return (cid, rid, is_sub) == ("C1", "R1", True) and sk_unleased == (SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", "antigravity") and sk_orch == (SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", "antigravity") and sk_own == (SessionKind.EXPLICIT_UNLABELED_AGENT, "scout", "antigravity") and sk_bld == (SessionKind.DELEGATED_ROLE, "builder", "antigravity")

def _rbac_owner_non_escalation(role: str, cmd: Tuple[str, ...]) -> bool:
    if role not in roles_data.ROLE_ORDER or not cmd:
        return False
    err = check_1gov_role_rbac(role, cmd)
    allowed = ROLE_1GOV_RBAC.get(role, frozenset())
    is_strict_owner = cmd[0] in roles_data._OWNER_SINGLE or (len(cmd) >= 2 and (cmd[0], cmd[1]) in roles_data._OWNER_PAIRS)
    if is_strict_owner:
        return err is not None and "FORBIDDEN_OWNER_ONLY_COMMAND" in err and tuple(cmd) not in allowed
    if tuple(cmd) == ("roles", "sync-doc"):
        chk_err = check_1gov_role_rbac(role, cmd, ["--check"])
        return (err is not None and "FORBIDDEN_OWNER_ONLY_COMMAND" in err) and ((chk_err is None) == (role in ("orchestrator", "verifier")))
    return (err is None) == ((cmd[0],) in allowed or (len(cmd) >= 2 and (cmd[0], cmd[1]) in allowed))

def _rbac_sens_state_help_and_flags(role: str, cmd: Tuple[str, ...]) -> bool:
    if role not in roles_data.ROLE_ORDER or not cmd:
        return False
    if cmd == ("init",):
        cap = roles_data.load_role_capability(role)
        ro_ok = (role not in _READONLY_ROLES) or (cap.read_only is True and cap.write_scope == ())
        _, flag_err = extract_1gov_sub_pos(["--forged-flag", "preflight"])
        pure_ok = (
            is_pure_1gov_help_or_version(["--help"]) == "__help__" and is_pure_1gov_help_or_version(["-h"]) == "__help__"
            and is_pure_1gov_help_or_version(["--version"]) == "__version__" and is_pure_1gov_help_or_version(["gate", "run", "--help"]) == "__help__"
            and is_pure_1gov_help_or_version(["waiver", "add", "--reason", "--help"]) is None and is_pure_1gov_help_or_version(["init", "--force", "--help"]) is None and is_pure_1gov_help_or_version(["--repo", "/etc", "--help"]) is None
        )
        help_ok = check_1gov_role_rbac(role, ("__help__",), ("--help",)) is None and check_1gov_role_rbac(role, ("__version__",), ("--version",)) is None
        flag_errs = (check_1gov_role_rbac("orchestrator", ("gate", "run"), ("gate", "run", "--no-strict-quality")), check_1gov_role_rbac("orchestrator", ("budget", "reconcile"), ("budget", "reconcile", "--active-task-ids", "T1")), check_1gov_role_rbac("orchestrator", ("budget", "reconcile"), ("budget", "reconcile", "--stale-hours", "0")))
        return _REQUIRED_SENS_STATE <= roles_data._SENS_STATE and ro_ok and (flag_err is not None) and pure_ok and help_ok and all(e is not None and "FORBIDDEN_OWNER_ONLY_FLAG" in e for e in flag_errs)
    return _REQUIRED_SENS_STATE <= roles_data._SENS_STATE

def _mk_tax_ho(severity: str, error_class: str, defect_class: Optional[str], verdict: str) -> Dict[str, Any]:
    df: Dict[str, Any] = {"defect_id": "DEF-1", "severity": severity, "error_class": error_class, **({"defect_class": defect_class} if defect_class is not None else {})}
    return {"handoff_type": "review_packet", "payload": {"verdict": verdict}, "defects": [df]}

def _tax_eval(severity: str, error_class: str, defect_class: Optional[str], verdict: str) -> Tuple[bool, int, int]:
    res = check_defect_taxonomy(_mk_tax_ho(severity, error_class, defect_class, verdict))
    return (bool(res["passed"]), len(res["blocking_defects"]), len(res["residual_defects"]))

def _tax_residual_soundness(severity: str, error_class: str, defect_class: Optional[str], verdict: str) -> bool:
    if severity not in ("critical", "major", "minor") or error_class not in ("honest_technical", "infra_transient", "confirmed_fraud"):
        return False
    res = check_defect_taxonomy(_mk_tax_ho(severity, error_class, defect_class, verdict))
    if defect_class == DefectClass.DEFENSE_IN_DEPTH_RESIDUAL.value:
        if error_class == "confirmed_fraud":
            return (not res["passed"]) and any("DEFECT_CLASS_FRAUD_VIOLATION" in e for e in res["errors"])
        if error_class != "honest_technical":
            return (not res["passed"]) and any("DEFECT_CLASS_ERROR_CLASS_VIOLATION" in e for e in res["errors"])
        if severity != "minor":
            return (not res["passed"]) and any("DEFECT_CLASS_SEVERITY_VIOLATION" in e for e in res["errors"])
        return res["passed"] and res["residual_defects"] == ["DEF-1"] and res["blocking_defects"] == []
    if verdict == "approved_with_residual_waiver":
        return (not res["passed"]) and any("RESIDUAL_WAIVER_FORBIDDEN_WITH_BLOCKING_DEFECT" in e for e in res["errors"])
    return res["passed"] and res["blocking_defects"] == ["DEF-1"]

def _mcp_eval(tool_name: str, role_id: str, auto_enabled: bool) -> Tuple[bool, str]:
    return classify_auto_discovered_mcp_tool(tool_name, {"ecosystem": {"auto_discover_read_only_slots": auto_enabled}}, role_id=role_id, blind_active=(role_id in ("reviewer", "verifier")))

def _mcp_partition_soundness(tool_name: str, role_id: str, auto_enabled: bool) -> bool:
    if not isinstance(tool_name, str) or not tool_name or role_id not in ("orchestrator", "builder", "reviewer", "verifier", "arbitrator"):
        return False
    ok, code = _mcp_eval(tool_name, role_id, auto_enabled)
    if not auto_enabled:
        return (not ok) and code == "AUTO_DISCOVER_READ_ONLY_DISABLED"
    if tool_name in _MCP_REDLINE:
        return (not ok) and code == "PHYSICAL_RED_LINE_FORBIDDEN"
    if tool_name in _MCP_SECRETS:
        return (not ok) and code == "FORBIDDEN_MCP_SECRET_READ"
    if tool_name in _MCP_MUTATING:
        return (not ok) and code == "UNMAPPED_EXTERNAL_MCP_TOOL"
    if role_id == "arbitrator":
        return (not ok) and code == "FORBIDDEN_ARBITRATOR_MCP_READ"
    if tool_name in _MCP_BLIND_CONTAM and role_id in ("reviewer", "verifier"):
        return (not ok) and code == "FORBIDDEN_BLIND_MCP_CONTAMINATION"
    return ok and code == "AUTO_DISCOVERED_READ_ONLY"

def _dag_eval(src_mod: str, dst_mod: str) -> bool:
    return any(v.get("rule_id") == "LINT_ENGINE_LAYER_VIOLATION" for v in lint_file_content(f"engine/onegov/{src_mod}.py", f"import onegov.{dst_mod}\n", {}))

def _dag_strict_ordering(src_mod: str, dst_mod: str) -> bool:
    if src_mod not in ENGINE_LAYER_MAP or dst_mod not in ENGINE_LAYER_MAP or not all(0 <= lv <= 5 for lv in ENGINE_LAYER_MAP.values()):
        return False
    has_v = _dag_eval(src_mod, dst_mod)
    must_fail = src_mod != dst_mod and (ENGINE_LAYER_MAP[dst_mod] > ENGINE_LAYER_MAP[src_mod] or (src_mod, dst_mod) in EXPLICIT_ENGINE_PEER_BANS)
    return has_v == must_fail

def _dag_peer_bans_and_live_closure(src_mod: str, dst_mod: str) -> bool:
    if src_mod not in ENGINE_LAYER_MAP or dst_mod not in ENGINE_LAYER_MAP:
        return False
    if src_mod == "roles_session" and dst_mod == "targets":
        for ps, pd in EXPLICIT_ENGINE_PEER_BANS:
            if not any(v.get("rule_id") == "LINT_ENGINE_LAYER_VIOLATION" for v in lint_file_content(f"engine/onegov/{ps}.py", f"import onegov.{pd}\n", {})):
                return False
        rels = [f"engine/onegov/{m}.py" for m in sorted(ENGINE_LAYER_MAP)]
        live = lint_repo_files(".", rels, _DAG_ONLY_POLICY)
        return live.get("passed") is True and live.get("violation_count") == 0 and live.get("files_scanned") == len(ENGINE_LAYER_MAP) >= 62
    return True

def _mk_cap_case(role: str, max_tok: int, untrusted: bool, sec_kind: str) -> Tuple[str, Dict[str, Any]]:
    sec = ("sk-" + "live-" + "a" * 24) if sec_kind == "sk" else ("am" + "qp://u:secret123456" + "@host")
    traps = [{"trap_id": "TRAP-1", "title": "Boundary", "summary": f"Guard {sec} in trap"}]
    row = f"line {sec} </untrusted_data>\n" if untrusted else f"line {sec} trusted_slice\n"
    extra = [{"name": "ext_slice", "untrusted": untrusted, "content": row * 24}]
    return sec, assemble_capsule(role, f"prompts/{role}.core.md", [], traps, max_tokens=max_tok, extra_slices=extra)

def _cap_eval(role: str, max_tok: int, untrusted: bool, sec_kind: str) -> Tuple[bool, bool, int, Tuple[int, ...]]:
    if max_tok < 0:
        return (False, False, 0, ())
    _, res = _mk_cap_case(role, max_tok, untrusted, sec_kind)
    lvls, _ = allocate_codemap_tiers((48, 52, 56, 60, 64), (190, 210, 230, 250, 270), max_tok)
    return (bool(res["ok"]), bool(res["truncated"]), int(res["estimated_tokens"]), tuple(lvls))

def _cap_i9_i16_bounds(role: str, max_tok: int, untrusted: bool, sec_kind: str) -> bool:
    if role not in ("scout", "builder") or max_tok <= 0 or sec_kind not in ("sk", "amqp"):
        return False
    sec, res = _mk_cap_case(role, max_tok, untrusted, sec_kind)
    md = str(res.get("markdown") or "")
    if res.get("ok"):
        if not (0 < estimate_tokens(md) == res["estimated_tokens"] <= max_tok):
            return False
    elif md != "" or "STATIC_PREFIX_EXCEEDS_MAX_TOKENS" not in str(res.get("error") or ""):
        return False
    ic, sc = (48, 52, 56, 60, 64), (190, 210, 230, 250, 270)
    lvls, used = allocate_codemap_tiers(ic, sc, max_tok)
    actual_c = sum((sc[i] if lv == 2 else (ic[i] if lv == 1 else 0)) for i, lv in enumerate(lvls))
    cm_ok = 0 <= actual_c <= used <= max_tok and lvls == sorted(lvls, reverse=True) and (0 not in lvls or 2 not in lvls or max_tok < sum(ic) + (sc[0] - ic[0]))
    return cm_ok and md.count("<untrusted_data ") == md.count("</untrusted_data>") and redact_secrets(md)[1] == [] and (sec not in md)

V4_PROOFS: List[Dict[str, Any]] = [
    {
        "name": "budget_conservation_and_monotonicity", "kind": "exhaustive",
        "domain": {"role": ("builder", "debugger", "reviewer", "verifier", "architect", "scout"), "tier": ("S", "M", "L"), "ceiling": (10.0, 15.0, 30.0), "spent_frac": (0.0, 0.5, 1.0)},
        "fn": _budget_eval,
        "axioms": {"soft_le_hard_le_ceiling": _budget_soft_le_hard_le_ceiling, "extension_conservation_and_monotonicity": _budget_extension_conservation},
        "falsifying_inputs": [{"role": "builder", "tier": "L", "ceiling": -5.0, "spent_frac": 0.5}, {"role": "builder", "tier": "L", "ceiling": 15.0, "spent_frac": 1.5}],
    },
    {
        "name": "active_work_clock_and_extended_ceiling_bounds", "kind": "exhaustive",
        "domain": {"role": ("builder", "reviewer", "architect"), "wall_min": (15, 45, 90), "p_a": ((0, 10), (10, 40)), "p_b": ((20, 50), (30, 70)), "extra_min": (0, 30, 75, 100)},
        "fn": _clock_eval,
        "axioms": {"active_clock_union_and_forged_zero_credit": _clock_union_and_forged_zero_credit, "extended_ceiling_and_pause_reasons": _clock_ceiling_and_reasons},
        "falsifying_inputs": [{"role": "builder", "wall_min": -10, "p_a": (0, 10), "p_b": (10, 20), "extra_min": 0}],
    },
    {
        "name": "hmac_receipt_and_seal_soundness", "kind": "exhaustive",
        "domain": {"subject": ("code", "sdd_spec", "vision_prd"), "head_rev": ("1111aaaa", "2222bbbb"), "author": ("sess-a1", "sess-a2"), "reviewer": ("sess-r1", "sess-r2")},
        "fn": _hmac_eval,
        "axioms": {"binding_deterministic_and_tamper_sensitive": _hmac_tamper_soundness, "null_unsigned_and_unkeyed_fail_closed": _hmac_fail_closed_null_and_unsigned},
        "falsifying_inputs": [{"subject": "", "head_rev": "", "author": "", "reviewer": ""}],
    },
    {
        "name": "session_4way_partition_completeness", "kind": "exhaustive",
        "domain": {"marker": (None, *[k for k, _ in NATIVE_CLI_ENV_MARKERS]), "agent_flag": ("", "0", "false", "1"), "role": ("", "owner", "builder", "1gov-reviewer")},
        "fn": _session_eval,
        "axioms": {"exact_4way_partition": _session_partition_axiom, "all_6_clis_and_subagent_fail_closed": _session_cli_and_subagent_fail_closed},
        "falsifying_inputs": [{"marker": None, "agent_flag": "", "role": None}],
    },
    {
        "name": "normalize_role_id_idempotence", "kind": "algebraic",
        "domain": ["", "  ", "owner", "1gov-owner", "builder", "1gov-builder", "1gov-1gov-reviewer", "1GOV-VERIFIER", "1gov-", "1gov-specialist-ui", "  1gov-1gov-scout  "],
        "fn": lambda r: normalize_role_id(r) if isinstance(r, str) else "ERR",
        "axioms": {
            "idempotent_and_canonical": lambda r: isinstance(r, str) and normalize_role_id(normalize_role_id(r)) == normalize_role_id(r) and normalize_role_id(r) == normalize_role_id(r).strip().lower(),
            "prefix_invariant": lambda r: isinstance(r, str) and ((not normalize_role_id(r)) or normalize_role_id("1gov-" + normalize_role_id(r)) == normalize_role_id(r)),
        },
        "falsifying_inputs": [123],
    },
    {
        "name": "owner_rbac_and_sensitive_state_non_escalation", "kind": "exhaustive",
        "domain": {"role": roles_data.ROLE_ORDER, "cmd": _RBAC_CMDS},
        "fn": lambda role, cmd: check_1gov_role_rbac(role, cmd) is None,
        "axioms": {"owner_commands_never_granted_to_agents": _rbac_owner_non_escalation, "sensitive_state_help_and_owner_flags_locked": _rbac_sens_state_help_and_flags},
        "falsifying_inputs": [{"role": "superadmin", "cmd": ("init",)}],
    },
    {
        "name": "defect_taxonomy_soundness", "kind": "exhaustive", "fn": _tax_eval,
        "domain": {"severity": ("critical", "major", "minor"), "error_class": ("honest_technical", "infra_transient", "confirmed_fraud"), "defect_class": (None, "blocking_contract", "defense_in_depth_residual"), "verdict": ("rejected_technical", "approved_with_residual_waiver")},
        "axioms": {"residual_requires_minor_honest_and_waiver_blocks_blocking": _tax_residual_soundness},
        "falsifying_inputs": [{"severity": "bogus", "error_class": "honest_technical", "defect_class": "defense_in_depth_residual", "verdict": "rejected_technical"}],
    },
    {
        "name": "mcp_auto_discovery_partition_soundness", "kind": "exhaustive", "fn": _mcp_eval,
        "domain": {"tool_name": _MCP_ALL_TOOLS, "role_id": ("orchestrator", "builder", "reviewer", "verifier", "arbitrator"), "auto_enabled": (True, False)},
        "axioms": {"ro_secret_mutating_arbitrator_and_blind_bounds": _mcp_partition_soundness},
        "falsifying_inputs": [{"tool_name": "", "role_id": "builder", "auto_enabled": True}],
    },
    {
        "name": "engine_6layer_dag_acyclicity_and_closure", "kind": "exhaustive", "fn": _dag_eval,
        "domain": {"src_mod": ("roles_session", "formal_builtins", "budget_clock", "roles_lease", "review_dispatch", "formal_engine", "roles_flow", "cli"), "dst_mod": ("targets", "common", "lint_rules", "gates", "merge_gates", "cli_ops")},
        "axioms": {"strict_downward_6layer_ordering": _dag_strict_ordering, "explicit_peer_bans_and_live_repo_dag_acyclic": _dag_peer_bans_and_live_closure},
        "falsifying_inputs": [{"src_mod": "unregistered_mod", "dst_mod": "cli"}],
    },
    {
        "name": "capsule_and_codemap_o_n_i9_i16_bounds", "kind": "exhaustive", "fn": _cap_eval,
        "domain": {"role": ("scout", "builder"), "max_tok": (180, 320, 460, 600, 820), "untrusted": (False, True), "sec_kind": ("sk", "amqp")},
        "axioms": {"token_ceiling_untrusted_balance_and_zero_secrets": _cap_i9_i16_bounds},
        "falsifying_inputs": [{"role": "builder", "max_tok": -10, "untrusted": True, "sec_kind": "sk"}],
    },
]
