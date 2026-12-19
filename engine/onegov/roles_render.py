from __future__ import annotations

import json, re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Sequence, Tuple

from onegov.common import atomic_write_text, normalize_role_id
from onegov.roles_data import ROLE_ORDER

SUPPORTED_CLIS: Tuple[str, ...] = ("claude-code", "codex", "cursor", "gemini-cli", "antigravity", "opencode")
HOOK_FILTERED_CLIS: FrozenSet[str] = frozenset({"claude-code", "cursor", "gemini-cli", "antigravity"})
WRITE_HOOK_CLIS: FrozenSet[str] = frozenset({"claude-code", "antigravity", "gemini-cli"})
FORBIDDEN_MODEL_RE = re.compile(
    r"\b(?:claude-(?:\d|sonnet|opus|haiku)[a-z0-9._-]*|(?:opus|sonnet|haiku)(?:-\d[a-z0-9._-]*)?|"
    r"gpt-[3-9][a-z0-9._-]*|o[134](?:-(?:mini|pro|preview))?|gemini-(?:[123]|pro|flash|ultra)[a-z0-9._-]*|"
    r"deepseek-[rv][a-z0-9._-]*|llama-?\d[a-z0-9._-]*|mistral-[a-z0-9._-]+|qwen-?\d[a-z0-9._-]*)\b",
    re.IGNORECASE,
)
_FORBIDDEN_MODEL_RE = FORBIDDEN_MODEL_RE
MANAGED_BLOCK_IDS: Tuple[str, ...] = ("ROLES-MATRIX", "BUDGET-EXAMPLES", *(f"ROLE-FACTS:{r}" for r in ROLE_ORDER))

ROLE_VI_TITLES: Dict[str, str] = {
    "orchestrator": "Điều phối trưởng", "architect": "Định hình & Kiến trúc", "scout": "Khảo sát mã nguồn",
    "builder": "Thợ thi công", "debugger": "Chẩn đoán gốc rễ", "reviewer": "Rà soát độc lập",
    "verifier": "Nghiệm thu thực tế", "arbitrator": "Trọng tài kháng cáo A4",
}

BIJECTIVE_VI_GLOSSARY: Dict[str, Dict[str, str]] = {
    "functional_team": {
        "build_and_discovery": "Đội Khởi tạo & Xây dựng", "independent_assurance": "Đội Kiểm chứng Độc lập",
        "governance_and_arbitration": "Đội Điều tuyến & Phân xử Ngoại lệ",
    },
    "role_class": {
        "governance": "Tầng điều phối & trọng tài (cấm kế thừa)", "write": "Nhóm ghi mã (được thu hẹp phạm vi ghi)",
        "scout": "Nhóm trinh sát chỉ-đọc (được gắn tiêu điểm)", "gatekeeper_diag": "Nhóm gác cổng & chẩn đoán (cấm làm yếu)",
    },
    "maker_checker_class": {
        "coordinator": "Người điều phối dây chuyền", "planner": "Người định hình & lập đặc tả",
        "scout": "Người trinh sát mã nguồn", "maker": "Người thi công sản phẩm",
        "diagnostician": "Người chẩn đoán gốc rễ chỉ-đọc", "checker": "Người kiểm chứng độc lập",
        "arbitrator": "Trọng tài phân xử ngoại lệ",
    },
    "model_tier": {
        "fast": "Bậc Nhanh & tiết kiệm", "standard": "Bậc Tiêu chuẩn cân bằng", "deep": "Bậc Suy luận chuyên sâu",
    },
    "allowed_tools": {
        "read": "Đọc tệp tin", "search": "Tìm kiếm mã nguồn", "write": "Chỉnh sửa và tạo tệp",
        "shell": "Thực thi dòng lệnh", "delegate": "Giao việc cho phiên phụ",
    },
    "shell_policy": {
        "none": "Tắt hoàn toàn dòng lệnh", "gov_cli_only": "Chỉ mở lệnh nội bộ 1gov",
        "runtime_probe": "Chạy thăm dò & kiểm thử chỉ-đọc", "workspace_exec": "Chạy biên dịch & kiểm thử trong hộp cát",
    },
    "read_scope": {
        "product_code": "Mã sản phẩm và bộ kiểm thử", "sdd_docs": "Tài liệu đặc tả SDD của dự án",
        "governance_ro": "Cấu hình quản trị (chỉ-đọc)", "handoffs_and_gates": "Gói bàn giao và kết quả cổng kiểm",
        "runtime_logs": "Nhật ký chạy thử và kiểm thử", "appeal_four_sources_only": "Đúng bốn nguồn kháng cáo đã khóa",
    },
    "write_scope": {
        "product_code": "Mã sản phẩm trong phạm vi phiếu việc", "sdd_docs": "Tài liệu đặc tả dự án theo giai đoạn",
        "ephem_code": "Mã nháp thử nghiệm dùng một lần",
    },
    "mounts": {
        "main_repo": "Kho mã chính của dự án", "build_worktree": "Nhánh thi công cô lập",
        "ephem_wt": "Nhánh nháp tạm thời có hạn giờ", "staging_evidence": "Vùng đệm bằng chứng nghiệm thu",
        "durable_state_ro": "Kho trạng thái ngoài Git (chỉ-đọc)", "plugin_core_ro": "Tài nguyên lõi của plugin (chỉ-đọc)",
    },
    "max_side_effect_class": {
        "read_only": "Chỉ-đọc không gây tác dụng phụ", "workspace_write": "Ghi sửa trong phạm vi làm việc cô lập",
    },
    "authorized_actions": {
        "delegate_subagent": "Ủy quyền gọi phiên Agent phụ", "approve_autonomous_budget_extension": "Duyệt cấp thêm hạn mức khi có tiến triển thật",
        "propose_ratchet_exemption": "Đề xuất miễn chốt hồi quy có lý do rõ ràng", "flag_confirmed_fraud": "Gắn cờ gian lận đã xác nhận để khóa cầu dao",
        "audit_upstream_vision_and_spec": "Kiểm toán độc lập Tầm nhìn/PRD và Đặc tả đầu nguồn",
        "capture_live_evidence": "Thu thập bằng chứng chạy sản phẩm thật vào vùng đệm",
        "issue_a4_scope_ruling": "Ra phán quyết phạm vi tạm thời cho kháng cáo A4",
    },
    "forbidden_actions": {
        "edit_governance_config": "Cấm sửa cấu hình và tài liệu quản trị", "edit_product_code": "Cấm sửa trực tiếp mã sản phẩm",
        "edit_sdd_contracts": "Cấm tự sửa tài liệu đặc tả đã khóa", "write_any_repo_file": "Cấm ghi hoặc sửa bất kỳ tệp nào trong kho mã",
        "weaken_or_skip_locked_tests": "Cấm bỏ qua hoặc làm yếu kiểm thử đã khóa", "self_approve_waiver_or_merge": "Cấm tự duyệt miễn trừ hoặc tự hợp nhất nhánh",
        "self_exempt_ratchet": "Cấm tự miễn chốt chặn hồi quy", "touch_secrets_or_durable_state": "Cấm đụng vào bí mật hoặc kho trạng thái bền vững",
        "unlock_fraud_breaker": "Cấm tự mở khóa cầu dao chống gian lận", "invoke_mutating_external_tool": "Cấm gọi công cụ ngoài có tác dụng phụ ghi sửa",
        "read_builder_persuasion_prose": "Cấm đọc văn xuôi giải trình của bên thi công", "read_author_persuasion_prose": "Cấm đọc văn xuôi giải trình của tác giả đặc tả",
        "read_builder_logs_pre_seal": "Cấm đọc nhật ký kiểm thử trước khi niêm phong Pha 1", "override_v0_v4_or_red_lines": "Cấm vượt cổng kiểm chứng V0-V4 hoặc Ranh Giới Đỏ",
    },
    "blind_to_inputs": {
        "builder_persuasion_prose": "Văn xuôi giải trình của Thợ thi công", "author_persuasion_prose": "Văn xuôi giải trình của tác giả đặc tả",
        "builder_test_logs_pre_seal": "Nhật ký kiểm thử nội bộ trước khi niêm phong Pha 1", "broad_repo_history": "Lịch sử kho mã rộng ngoài bốn nguồn kháng cáo",
    },
    "handoff_outputs": {
        "discover_packet": "Gói bàn giao khám phá ý đồ và lộ trình", "explore_packet": "Gói bàn giao trinh sát mã nguồn và Spike",
        "plan_packet": "Gói bàn giao đặc tả và kế hoạch chặng", "build_packet": "Gói bàn giao thi công lát cắt dọc",
        "debug_packet": "Gói bàn giao chẩn đoán gốc rễ và khóa hồi quy", "review_packet": "Gói bàn giao rà soát độc lập",
        "verify_phase1_seal": "Biên bản niêm phong nghiệm thu Pha 1", "verify_phase2_report": "Báo cáo đối chiếu nghiệm thu Pha 2",
        "appeal_packet": "Hồ sơ khiếu nại và phán quyết phạm vi A4", "converge_packet": "Gói bàn giao hội tụ và tổng kết chặng",
    },
}

def find_forbidden_model_names(text: str) -> List[str]:
    return sorted(set(FORBIDDEN_MODEL_RE.findall(text or "")))

def has_forbidden_model_name(text: str) -> bool:
    return bool(FORBIDDEN_MODEL_RE.search(text or ""))

_CLI_TOOL_MAPS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "claude-code": {
        "read": ("Read",), "search": ("Grep", "Glob"),
        "write": ("Edit", "Write", "MultiEdit"), "shell": ("Bash",), "delegate": ("Agent",),
    },
    "antigravity": {
        "read": ("read_file",),
        "search": ("grep_search", "find_by_name", "list_dir"),
        "write": ("write_file", "edit_file"),
        "shell": ("run_command",),
        "delegate": ("invoke_subagent",),
        "coord": ("send_message", "manage_task", "ask_question", "update_focus", "update_steps"),
    },
    "gemini-cli": {
        "read": ("read_file",), "search": ("search_file_content", "glob"),
        "write": ("write_file", "replace"), "shell": ("run_shell_command",), "delegate": ("Agent",),
    },
    "cursor": {
        "read": ("Read",), "search": ("Grep", "Glob"),
        "write": ("Edit", "Write"), "shell": ("Bash",), "delegate": ("Agent",),
    },
    "codex": {
        "read": ("Read",), "search": ("Grep", "Glob"),
        "write": ("Edit", "Write"), "shell": ("Bash",), "delegate": ("Agent",),
    },
    "opencode": {
        "read": ("Read",), "search": ("Grep", "Glob"),
        "write": ("Edit", "Write"), "shell": ("Bash",), "delegate": ("Agent",),
    },
}


def map_cli_tools(role: Dict[str, Any], cli_name: str) -> List[str]:
    if cli_name not in SUPPORTED_CLIS:
        raise ValueError(f"UNSUPPORTED_CLI: '{cli_name}' (expected one of {', '.join(SUPPORTED_CLIS)})")
    tmap = _CLI_TOOL_MAPS[cli_name]
    out: List[str] = []
    rid, sp = normalize_role_id(str(role.get("role_id") or "")), str(role.get("shell_policy") or "none").strip()
    for t in (str(x).strip() for x in (role.get("allowed_tools") or [])):
        if t in ("read", "search", "write"):
            out.extend(tmap[t])
        elif t == "shell":
            if sp == "gov_cli_only":
                if cli_name == "claude-code":
                    out.append("Bash(1gov:*)")
                elif cli_name in HOOK_FILTERED_CLIS:
                    out.extend(tmap["shell"])
            elif sp in ("runtime_probe", "workspace_exec"):
                out.extend(tmap["shell"])
        elif t == "delegate" and rid == "orchestrator":
            out.extend(tmap["delegate"])
    if rid not in ("orchestrator", "arbitrator") and cli_name in HOOK_FILTERED_CLIS and [s for s in (role.get("allowed_native_subagents") or []) if str(s).strip()]:
        out.extend(tmap["delegate"])
    if out and "coord" in tmap:
        out.extend(tmap["coord"])
    return list(dict.fromkeys(out))

def _flat(val: Any) -> str:
    return " ".join(str(val or "").split())

def render_bound_agent(role_id: str, role_profile: Dict[str, Any], prompt_core_text: str, cli_name: str, max_lines: int = 120) -> Tuple[str, int]:
    rid = normalize_role_id(role_id)
    tools_s = ", ".join(json.dumps(t) for t in map_cli_tools(role_profile, cli_name))
    desc, acct = _flat(role_profile.get("description") or f"1GOV {rid} agent"), _flat(role_profile.get("accountability") or "")
    tier, sec = str(role_profile.get("model_tier") or "standard").strip(), str(role_profile.get("max_side_effect_class") or "read_only").strip()
    sp = str(role_profile.get("shell_policy") or "none").strip()
    rs = ",".join(str(p) for p in (role_profile.get("read_scope") or [])) or "none"
    ws = ",".join(str(p) for p in (role_profile.get("write_scope") or [])) or "none"
    skills = ",".join(str(s) for s in (role_profile.get("allowed_skills") or [])) or "none"
    forb = ",".join(str(a) for a in (role_profile.get("forbidden_actions") or [])) or "none"
    kpis = ",".join(_flat(o.get("id")) for o in (role_profile.get("objectives") or []) if isinstance(o, dict) and o.get("id"))
    mandate = f"{acct} (`{kpis}`)" if (acct and kpis) else (acct or (f"`{kpis}`" if kpis else f"`{rid}` (`{sec}`)"))
    lines = [
        "---", f"name: 1gov-{rid}", f"description: {json.dumps(desc, ensure_ascii=False)}", f"tools: [{tools_s}]",
        f"model_tier: {tier}", f"max_side_effect_class: {sec}", f"target_cli: {cli_name}", "---", "",
        f"## Layer 3B Mandate Summary (`{rid}`)",
        f"- **Mandate & KPIs:** {mandate}",
        f"- **Scopes & Shell:** read=`{rs}` | write=`{ws}` | shell=`{sp}`",
        f"- **Skills (`LAW-17.2`):** `{skills}` | **Forbidden:** `{forb}`", "", prompt_core_text.strip(),
    ]
    text = "\n".join(lines) + "\n"
    check_body = "\n".join(ln for ln in text.splitlines() if not ln.startswith("target_cli:"))
    if has_forbidden_model_name(check_body):
        raise ValueError(f"HARDCODED_MODEL_NAME: 1gov-{role_id} ({cli_name}) contains {', '.join(find_forbidden_model_names(check_body))}")
    n_lines = len(text.splitlines())
    if n_lines > max_lines:
        raise ValueError(f"BOUND_AGENT_OVER_CAP: 1gov-{role_id} ({cli_name}) has {n_lines} lines > cap {max_lines} (LAW-02.2)")
    return text, n_lines

def _vi(cat: str, key: str) -> str:
    return BIJECTIVE_VI_GLOSSARY[cat][key]

def _vi_list(cat: str, vals: Sequence[str], empty_label: str = "Không có") -> str:
    items = [_vi(cat, str(v)) for v in (vals or [])]
    return ", ".join(items) if items else empty_label

def _render_roles_matrix(roles: Dict[str, Dict[str, Any]]) -> str:
    rows = [
        "| Đội chức năng | Vị trí (`role_id`) | Nhóm kế thừa Lớp 5 | Bậc mô hình | Chính sách dòng lệnh | Trần tác dụng phụ | Tỷ trọng |",
        "| --- | --- | --- | --- | --- | --- | ---: |",
    ]
    for rid in ROLE_ORDER:
        rp = roles[rid]
        w_pct = int(round(float((rp.get("budgets") or {}).get("weight", 1.0)) * 100))
        rows.append(
            f"| {_vi('functional_team', rp['functional_team'])} | **{ROLE_VI_TITLES[rid]}** (`{rid}`) "
            f"| {_vi('role_class', rp['role_class'])} | {_vi('model_tier', rp['model_tier'])} "
            f"| {_vi('shell_policy', rp['shell_policy'])} | {_vi('max_side_effect_class', rp['max_side_effect_class'])} | **{w_pct}%** |"
        )
    return "\n".join(rows)

def _render_budget_examples(roles: Dict[str, Dict[str, Any]], policy: Dict[str, Any]) -> str:
    b_cfg, caps = (policy.get("budgets") or {}), (policy.get("size_caps") or {})
    b_sess, share = float(b_cfg.get("max_cost_usd_per_session", 15.0)), float(b_cfg.get("task_cost_share", 0.29))
    max_tok, max_st = int(b_cfg.get("max_tokens_per_task", 120000)), int(b_cfg.get("max_tool_steps_per_task", 80))
    tm = b_cfg.get("tier_multipliers") or {"S": 0.35, "M": 0.70, "L": 1.00}
    ts, tm_v, tl = float(tm.get("S", 0.35)), float(tm.get("M", 0.70)), float(tm.get("L", 1.00))
    cap_tok = int(caps.get("context_capsule_max_tokens", 16000))
    floor_tok = min(max_tok, cap_tok + 4000)
    w = {r: float((roles[r].get("budgets") or {}).get("weight", 1.0)) for r in ROLE_ORDER}
    disc_pct = (w["architect"] + w["reviewer"] + w["orchestrator"]) * share * tl * 100.0
    stg_pct = (w["architect"] + w["scout"] + 2.0 * w["reviewer"] + w["builder"] + w["verifier"] + w["orchestrator"]) * share * tl * 100.0
    dbg_pct, orch4_pct = stg_pct + w["debugger"] * share * tl * 100.0, 4.0 * w["orchestrator"] * share * tl * 100.0
    lines = [
        f"- **Tham số phiên mặc định (`.1gov/policy.yaml`):** Trần phiên **{b_sess:.2f} USD** · Tỷ lệ tác vụ cơ sở **{share * 100:.0f}%** · Hệ số cỡ việc **S = {ts * 100:.0f}%**, **M = {tm_v * 100:.0f}%**, **L = {tl * 100:.0f}%** · Sàn token khả dụng **{floor_tok:,} token** (tối thiểu từ trần tác vụ và Gói ngữ cảnh {cap_tok:,} + 4,000) · Sàn bước công cụ **5 bước**.",
        f"- **Kiểm chứng tổng ngân sách theo loại phiên:** Phiên Khám phá cỡ `L` = **{disc_pct:.1f}%** (trần <= 30.0%) · Phiên Thực thi Chặng cỡ `L` = **{stg_pct:.1f}%** · Cộng 1 lượt Chẩn đoán gốc rễ = **{dbg_pct:.1f}%** (trần <= 100.0%) · 4 chu kỳ Điều phối = **{orch4_pct:.1f}%** (trần <= 20.0%).",
        "",
        "| Vị trí (`role_id`) | Tỷ trọng | Cấp trước | Gia hạn tối đa | Cỡ `S` (USD / token khởi đầu) | Cỡ `M` (USD / token khởi đầu) | Cỡ `L` (USD / token khởi đầu) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for rid in ROLE_ORDER:
        rb = roles[rid].get("budgets") or {}
        wr, sr, ke = float(rb.get("weight", 1.0)), float(rb.get("soft_grant_ratio", 0.65)), int(rb.get("max_autonomous_extensions", 0))
        cells = []
        for tname, mult in (("S", ts), ("M", tm_v), ("L", tl)):
            htok = max(floor_tok, round(max_tok * wr * mult))
            stok = min(htok, max(floor_tok, round(htok * (1.0 if (tname == "S" or ke == 0) else sr))))
            cells.append(f"{b_sess * share * wr * mult:.2f} USD / {stok:,} tok")
        lines.append(f"| **{ROLE_VI_TITLES[rid]}** (`{rid}`) | {int(round(wr * 100))}% | {int(round(sr * 100))}% | {ke} đợt | {cells[0]} | {cells[1]} | {cells[2]} |")
    lines.append(f"*(Trần bước công cụ tối đa mỗi tác vụ: {max_st} bước, nhân theo tỷ trọng vai trò và cỡ việc, luôn bảo đảm tối thiểu 5 bước.)*")
    return "\n".join(lines)

def _render_role_facts(rid: str, rp: Dict[str, Any]) -> str:
    ind, mnt, rb = (rp.get("independence") or {}), (rp.get("mounts") or {}), (rp.get("budgets") or {})
    distinct = ", ".join(f"`{r}`" for r in (ind.get("distinct_from_roles") or [])) or "Không bắt buộc tách vai khác"
    fresh = "Mở phiên mới sạch ngữ cảnh cho mỗi tác vụ" if ind.get("fresh_session_per_task") else "Duy trì nhịp điều phối xuyên suốt kèm điểm lưu ngoài"
    skills = ", ".join(f"`{s}`" for s in (rp.get("allowed_skills") or []))
    kpis = " · ".join(f"`{o['id']}`" for o in (rp.get("objectives") or []) if isinstance(o, dict) and o.get("id"))
    approver = f"`{rb['extension_approver']}`" if rb.get("extension_approver") else "Không tự gia hạn (khóa cứng theo phiên)"
    w_pct, sr_pct = int(round(float(rb.get("weight", 1.0)) * 100)), int(round(float(rb.get("soft_grant_ratio", 1.0)) * 100))
    lines = [
        f"- **Phân nhóm & Bậc mô hình:** {_vi('functional_team', rp['functional_team'])} · {_vi('role_class', rp['role_class'])} · {_vi('maker_checker_class', rp['maker_checker_class'])} · {_vi('model_tier', rp['model_tier'])}.",
        f"- **Công cụ & Dòng lệnh:** {_vi_list('allowed_tools', rp.get('allowed_tools') or [])} · Chính sách dòng lệnh: {_vi('shell_policy', rp['shell_policy'])} · Trần tác dụng phụ: {_vi('max_side_effect_class', rp['max_side_effect_class'])}.",
        f"- **Phạm vi đọc & ghi:** Đọc: {_vi_list('read_scope', rp.get('read_scope') or [])} · Ghi: {_vi_list('write_scope', rp.get('write_scope') or [], 'Không được ghi (chỉ-đọc)')}.",
        f"- **Vùng gắn kết (Mounts):** Đọc: {_vi_list('mounts', mnt.get('read') or [])} · Ghi: {_vi_list('mounts', mnt.get('write') or [], 'Không có vùng ghi')}.",
        f"- **Độc lập & Cách ly thông tin:** {fresh} · Tách biệt với: {distinct} · Vùng bịt mắt: {_vi_list('blind_to_inputs', ind.get('blind_to_inputs') or [], 'Không áp dụng bịt mắt')}.",
        f"- **Kỹ năng lõi, KPI & Đầu ra bàn giao:** Kỹ năng: {skills} · KPI: {kpis} · Đầu ra: {_vi_list('handoff_outputs', rp.get('handoff_outputs') or [])}.",
        f"- **Thẩm quyền đặc thù:** {_vi_list('authorized_actions', rp.get('authorized_actions') or [], 'Tác nghiệp trong phạm vi được giao')}.",
        f"- **Điều cấm cứng 0-token:** {_vi_list('forbidden_actions', rp.get('forbidden_actions') or [])}.",
        f"- **Hạn mức:** Tỷ trọng **{w_pct}%** · Cấp trước **{sr_pct}%** · Gia hạn tự chủ tối đa **{int(rb.get('max_autonomous_extensions', 0))} đợt** · Người duyệt gia hạn: {approver}.",
    ]
    nat_subs = ", ".join(f"`{s}`" for s in (rp.get("allowed_native_subagents") or [])) or "Không mở phiên phụ bản địa"
    nat_tags = ", ".join(f"`{t}`" for t in (rp.get("allowed_native_capability_tags") or [])) or "Không mở thẻ năng lực bản địa"
    lines.append(f"- **Năng lực CLI bản địa:** Phiên phụ: {nat_subs} · Thẻ năng lực: {nat_tags}.")
    if po := rp.get("phase_overrides"):
        notes = []
        if "tier_s_direct" in po:
            notes.append(f"Cỡ S tuần tự: mở vùng ghi {_vi_list('mounts', po['tier_s_direct'].get('mounts_write') or [])} kèm nhãn khôi phục Git")
        if "spike_ephemeral" in po:
            notes.append(f"Thăm dò Spike có hạn giờ: {_vi('shell_policy', po['spike_ephemeral']['shell_policy'])}, ghi {_vi_list('write_scope', po['spike_ephemeral'].get('write_scope') or [])} tại {_vi_list('mounts', po['spike_ephemeral'].get('mounts_write') or [])}")
        if "standalone_invocation" in po:
            notes.append(f"Khi Chủ nhân gọi lẻ độc lập: {_vi('shell_policy', po['standalone_invocation']['shell_policy'])}")
        if "phase2_post_seal" in po:
            notes.append(f"Pha 2 sau khi niêm phong hợp lệ: mở thêm phạm vi đọc {_vi_list('read_scope', po['phase2_post_seal'].get('read_scope_add') or [])}")
        if notes:
            lines.append(f"- **Ngoại lệ có điều kiện theo pha:** {' · '.join(notes)}.")
    return "\n".join(lines)

def render_workforce_blocks(roles: Dict[str, Dict[str, Any]], policy: Dict[str, Any]) -> Dict[str, str]:
    blocks: Dict[str, str] = {"ROLES-MATRIX": _render_roles_matrix(roles), "BUDGET-EXAMPLES": _render_budget_examples(roles, policy)}
    for rid in ROLE_ORDER:
        blocks[f"ROLE-FACTS:{rid}"] = _render_role_facts(rid, roles[rid])
    return blocks

def _locate_sync_spans(text: str) -> List[Tuple[int, int, int, int, str]]:
    spans: List[Tuple[int, int, int, int, str]] = []
    for bid in MANAGED_BLOCK_IDS:
        st, en = f"<!-- 1GOV:SYNC:{bid}:START -->", f"<!-- 1GOV:SYNC:{bid}:END -->"
        if text.count(st) != 1 or text.count(en) != 1:
            raise ValueError(f"BROKEN_SYNC_MARKER: block '{bid}' marker missing or duplicated")
        s_idx, e_idx = text.index(st), text.index(en)
        if e_idx < s_idx + len(st):
            raise ValueError(f"BROKEN_SYNC_MARKER: block '{bid}' END marker appears before START marker")
        spans.append((s_idx, s_idx + len(st), e_idx, e_idx + len(en), bid))
    spans.sort(key=lambda x: x[0])
    for prev, cur in zip(spans, spans[1:]):
        if prev[3] > cur[0]:
            raise ValueError(f"BROKEN_SYNC_MARKER: overlapping or nested markers '{prev[4]}' and '{cur[4]}'")
    return spans

def strip_managed_blocks(text: str) -> str:
    out, cursor = [], 0
    for s0, _, _, e1, bid in _locate_sync_spans(text):
        out.extend([text[cursor:s0], f"[[MANAGED:{bid}]]"])
        cursor = e1
    out.append(text[cursor:])
    return "".join(out)

def sync_workforce_doc(doc_path: Path, roles: Dict[str, Dict[str, Any]], policy: Dict[str, Any], *, check_only: bool = False) -> Dict[str, Any]:
    path = Path(doc_path)
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(f"MISSING_WORKFORCE_BOOK: '{path}' missing or symlinked")
    raw = path.read_text(encoding="utf-8")
    spans, rendered = _locate_sync_spans(raw), render_workforce_blocks(roles, policy)
    drifted, parts, cursor = [], [], 0
    for _, inner_s, inner_e, _, bid in spans:
        exp = f"\n{rendered[bid]}\n"
        if raw[inner_s:inner_e] != exp:
            drifted.append(bid)
        parts.extend([raw[cursor:inner_s], exp])
        cursor = inner_e
    parts.append(raw[cursor:])
    new_text = "".join(parts)
    changed = new_text != raw
    if not check_only and changed:
        atomic_write_text(path, new_text, secret_policy="reject")
    return {
        "passed": (not drifted) if check_only else True, "changed": changed,
        "drifted_blocks": drifted, "blocks_checked": len(MANAGED_BLOCK_IDS), "doc_path": str(path),
    }
