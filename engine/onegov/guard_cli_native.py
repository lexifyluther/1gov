from __future__ import annotations

import hashlib, hmac, ipaddress, os, re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from onegov.common import atomic_write_json, path_is_within, read_json, redact_secrets, state_lock, utc_now_iso, validate_safe_id
from onegov.guard_cmd import check_read_target_policy
from onegov.platform_compat import platform_temp_roots, safe_home_dir
from onegov.receipt_auth import sign_record, verify_record_hmac
from onegov.roles_data import NARRATIVE_KEYWORDS, RoleCapability
from onegov.roles_session import CORE_ROLE_IDS, FORBIDDEN_SUBAGENT_ROLES, normalize_role_id

NATIVE_SUBAGENT_NAMES: FrozenSet[str] = frozenset({"browser", "research", "explore", "image-generator"})
WEB_TOOLS_ALL: FrozenSet[str] = frozenset({"web_search", "search_web", "webfetch", "web_fetch", "google_web_search"})
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_TARGET_KEYS = ("type_name", "subagent_type", "agent_name", "agent_type")
_URL_RE = re.compile(r"(?i)\b(?:https?|file|data|javascript|blob|chrome|view-source|wss?|ftp)://[^\s<>'\"`\)]+|\b(?:javascript|data|blob|chrome|view-source):[^\s<>'\"`\)]+")
_ALT_IPV4_RE = re.compile(r"\A(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}\Z", re.I)
_SECRET_PATH_RE = re.compile(r"(?i)(?:^|[\s'\"`=,(])(?:[^\s'\"`,)]*(?:\.env(?:\.[a-z0-9_-]+)?|\.pem|\.key|id_rsa|id_ed25519|\.ssh[/\\]|\.aws[/\\]|\.kube[/\\]|\.hmac_key|waiver\.key|secrets[/\\]|browser_sandbox[/\\]uploads))(?=$|[\s'\"`,;)])")
_CAPTCHA_BYPASS_RE = re.compile(r"(?i)\b(?:solve|bypass|click\s+through|wait\s+out|defeat|circumvent)\b.{0,40}\b(?:captcha|recaptcha|hcaptcha|turnstile|altcha|anti-?bot|proof-of-work|payment|checkout)\b|\b(?:captcha|recaptcha|hcaptcha|turnstile)\b.{0,30}\b(?:bypass|solve|solver|token)\b")
_BLIND_HARD_RE = re.compile(r"(?i)(?:handoffs/|build_packet|debug_packet|review_packet|staging_handoffs|diff-capsule|review-capsule|capsules/review|\.hmac_key|waiver\.key)")
_BLIND_SOFT_RE = re.compile(r"(?i)(?:(?:build|test)[^/\s]*log\b|" + "|".join(re.escape(k) for k in NARRATIVE_KEYWORDS) + r")")
_FAST_MODELS = frozenset({"flash", "flash_lite", "haiku", "mini", "fast"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _nk(k: Any) -> str:
    return _CAMEL_RE.sub("_", str(k)).replace("-", "_").lower()
def _norm_multi(raw_roots: Sequence[Any]) -> Dict[str, List[Any]]:
    out: Dict[str, List[Any]] = {}
    for box in raw_roots:
        if isinstance(box, dict):
            for k, v in box.items():
                out.setdefault(_nk(k), []).append(v)
    return out
def canonical_prompt(text: str) -> str:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
def canonical_prompt_sha256(text: str) -> str:
    return hashlib.sha256(canonical_prompt(text).encode("utf-8")).hexdigest()
def canonicalize_origin(raw_url: str) -> Tuple[Optional[Tuple[str, str, int]], Optional[str]]:
    u = (raw_url or "").strip()
    if not u:
        return None, "EMPTY_BROWSER_URL"
    if any(ord(c) < 32 or ord(c) > 126 for c in u) or "\\" in u:
        return None, f"UNSAFE_BROWSER_URL_CHARS: '{u[:80]}' contains backslash, control, or non-ASCII characters"
    low = u.lower()
    if low.startswith("file:"):
        return None, f"FORBIDDEN_FILE_URI: file:// URI '{u[:80]}' is forbidden by default"
    sp = urlsplit(u)
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, f"FORBIDDEN_BROWSER_SCHEME: scheme '{scheme}' denied"
    if "@" in (sp.netloc or "") or sp.username is not None or sp.password is not None:
        return None, f"FORBIDDEN_URL_USERINFO: '@' userinfo in '{u[:80]}' denied"
    host = (sp.hostname or "").strip().lower()
    if not host or host.startswith("xn--") or ".xn--" in host:
        return None, f"INVALID_BROWSER_HOST: missing or IDNA-encoded host in '{u[:80]}'"
    try:
        port = sp.port if sp.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return None, f"INVALID_BROWSER_PORT: invalid port in '{u[:80]}'"
    return (scheme, host, int(port)), None


def _is_forbidden_ip_host(host: str) -> Optional[str]:
    if host in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
        return f"FORBIDDEN_SSRF_HOST: unspecified address '{host}' denied"
    if host.startswith("::ffff:") or host.startswith("0:0:0:0:0:ffff:"):
        return f"FORBIDDEN_SSRF_HOST: IPv4-mapped IPv6 '{host}' denied"
    if _ALT_IPV4_RE.match(host):
        parts = host.split(".")
        if len(parts) != 4 or any((len(p) > 1 and p.startswith("0")) or p.lower().startswith("0x") for p in parts):
            return f"FORBIDDEN_ALT_IP_REPRESENTATION: ambiguous IP host '{host}' denied"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if host in _LOOPBACK_HOSTS:
        return None
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return f"FORBIDDEN_SSRF_HOST: non-public IP '{host}' denied"
    return None


def _collect_nested_strings(node: Any, out: List[str], depth: int = 0) -> bool:
    if depth > 6:
        return False
    if isinstance(node, str):
        out.append(node) if node.strip() else None
        return True
    if isinstance(node, dict):
        return all(_collect_nested_strings(v, out, depth + 1) for v in node.values())
    return all(_collect_nested_strings(v, out, depth + 1) for v in node) if isinstance(node, (list, tuple)) else True
def _slot_is_disabled(disabled_list: Sequence[Any], target: str) -> bool:
    tl = target.strip().lower()
    return any((sl := str(s or "").strip().lower()) == tl or sl.endswith("." + tl) for s in disabled_list)
def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return h in _LOOPBACK_HOSTS or h.endswith(".localhost")
def validate_browser_url(raw_url: str, policy: Mapping[str, Any], *, allow_public_ro: bool = False) -> Optional[str]:
    orig, err = canonicalize_origin(raw_url)
    if err or orig is None:
        return err or "INVALID_BROWSER_URL"
    scheme, host, port = orig
    if ierr := _is_forbidden_ip_host(host):
        return ierr
    if allow_public_ro:
        return None if not _is_loopback_host(host) else f"FORBIDDEN_WEB_FETCH_LOOPBACK: '{host}' denied on public web tool"
    if host in _LOOPBACK_HOSTS:
        return None
    aut = policy.get("autonomy") if isinstance(policy.get("autonomy"), Mapping) else {}
    sec = policy.get("security") if isinstance(policy.get("security"), Mapping) else {}
    if bool(aut.get("network_isolated", False)) or bool(sec.get("offline_sandbox", False)):
        return f"OFFLINE_SANDBOX_BROWSER_ORIGIN_FORBIDDEN: '{scheme}://{host}:{port}' blocked under network_isolated/offline_sandbox"
    ver = policy.get("verification") if isinstance(policy.get("verification"), Mapping) else {}
    allowed_raw = ver.get("browser_allowed_origins") if isinstance(ver.get("browser_allowed_origins"), list) else []
    for item in allowed_raw:
        if isinstance(item, str) and (a_orig := canonicalize_origin(item)[0]) is not None and a_orig == (scheme, host, port):
            return None
    return f"FORBIDDEN_BROWSER_ORIGIN: '{scheme}://{host}:{port}' not in loopback or verification.browser_allowed_origins"
def _strip_locked_acc_verbatim(text: str, locked_acc_content: str) -> str:
    if not text or not locked_acc_content:
        return text
    stripped = text
    for ln in locked_acc_content.splitlines():
        if len(s := ln.strip()) >= 12 and s in stripped:
            stripped = stripped.replace(s, " ")
    return stripped
def validate_native_browser_prompt(
    prompt_text: str, policy: Mapping[str, Any], *, blind_active: bool = True,
    locked_acc_content: str = "", state_dir: Optional[Path] = None,
) -> Optional[str]:
    txt = canonical_prompt(prompt_text)
    if not txt:
        return "EMPTY_NATIVE_BROWSER_PROMPT"
    if _CAPTCHA_BYPASS_RE.search(txt):
        return "ANTI_CAPTCHA_POLICY_VIOLATION: CAPTCHA, anti-bot, or payment bypass directives are forbidden"
    if redact_secrets(txt)[1]:
        return "SECRET_LEAK_IN_NATIVE_PROMPT: secret token detected in native browser prompt"
    if _SECRET_PATH_RE.search(txt):
        return "FORBIDDEN_SECRET_PATH_IN_PROMPT: sensitive credential or upload path referenced in browser prompt"
    if state_dir is not None and str(state_dir).replace("\\", "/").lower() in txt.replace("\\", "/").lower():
        return "FORBIDDEN_STATE_DIR_IN_PROMPT: 1GOV state_dir path cannot be passed to native browser"
    if blind_active and _BLIND_HARD_RE.search(txt):
        return "FORBIDDEN_BLIND_CONTAMINATION: builder/review/debug artifact path forbidden in blind browser prompt"
    check_soft = _strip_locked_acc_verbatim(txt, locked_acc_content)
    if blind_active and _BLIND_SOFT_RE.search(check_soft):
        return "FORBIDDEN_BLIND_CONTAMINATION: narrative or build-log contamination detected in blind browser prompt"
    for m in _URL_RE.finditer(check_soft):
        if uerr := validate_browser_url(m.group(0).rstrip(".,;:)"), policy):
            return uerr
    for m in _URL_RE.finditer(txt):
        u = m.group(0).rstrip(".,;:)")
        if u.lower().startswith("file:"):
            return f"FORBIDDEN_FILE_URI: file:// URI '{u[:80]}' is forbidden by default"
    return None


def extract_native_delegate_target(raw_roots: Sequence[Any], extra_native_names: Sequence[str] = ()) -> Tuple[str, str, Optional[str]]:
    nm = _norm_multi(raw_roots)
    found: List[Tuple[str, str]] = []
    for k in _TARGET_KEYS:
        for val in nm.get(k, ()):
            if not isinstance(val, str):
                return "", "", f"AMBIGUOUS_NATIVE_TARGET_KEY: non-string target value on '{k}'"
            if val != val.strip() or not val.strip() or any(ord(c) < 32 or ord(c) > 126 for c in val):
                return "", "", f"AMBIGUOUS_NATIVE_TARGET_KEY: whitespace-wrapped or non-ASCII target '{k}'"
            found.append((k, val.strip()))
    if not found:
        return "", "", None
    vals = {v.lower() for _, v in found}
    if len(vals) > 1 or len(found) > 1 and len({k for k, _ in found}) > 1:
        return "", "", f"AMBIGUOUS_NATIVE_TARGET_KEY: conflicting or duplicate delegate target keys {[k for k, _ in found]}"
    raw_v = found[0][1]
    low = raw_v.lower()
    native_set = NATIVE_SUBAGENT_NAMES | {n.strip().lower() for n in extra_native_names if n.strip()}
    if low in native_set:
        return "native", low, None
    norm = normalize_role_id(raw_v)
    if norm in CORE_ROLE_IDS or norm in FORBIDDEN_SUBAGENT_ROLES:
        return "1gov", norm, None
    return "other", low, None


def record_native_delegation(state_dir: Path, *, subagent_type: str, parent_session_id: str, target_url: str = "", stage_id: str = "", brief_sha256: str = "", child_conv_id: str = "") -> Path:
    sd = Path(state_dir)
    path = sd / "sessions" / "native-delegations.json"
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("NATIVE_DELEGATION_SYMLINK_FORBIDDEN")
    with state_lock(sd, "native-delegations"):
        prev = read_json(path, default=None)
        rows = list(prev.get("delegations") or []) if isinstance(prev, dict) and isinstance(prev.get("delegations"), list) else []
        rows.append({"subagent_type": subagent_type, "parent_session_id": parent_session_id, "child_conv_id": child_conv_id, "stage_id": stage_id, "target_url": target_url, "brief_sha256": brief_sha256, "invoked_at_utc": utc_now_iso()})
        body = {"schema_version": "2.4", "delegations": rows[-200:], "updated_at_utc": utc_now_iso()}
        atomic_write_json(path, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, sd)}, secret_policy="redact")
    return path


def _find_active_unsealed_round_dir(state_dir: Path, stage_id: str = "") -> Optional[Tuple[str, Path, Dict[str, Any]]]:
    vroot = Path(state_dir) / "verify"
    if not vroot.is_dir() or vroot.is_symlink():
        return None
    sids = [validate_safe_id(stage_id, "stage_id")] if stage_id else sorted(p.name for p in vroot.iterdir() if p.is_dir() and not p.is_symlink())
    for sid in sids:
        rbase = vroot / sid / "rounds"
        if not rbase.is_dir():
            continue
        for rdir in reversed(sorted(p for p in rbase.glob("round-*") if p.is_dir() and not p.is_symlink())):
            if (Path(state_dir) / "evidence" / sid / "rounds" / rdir.name / "phase1-seal.json").is_file():
                continue
            ctx_p = rdir / "phase1-context.json"
            if ctx_p.is_file() and not ctx_p.is_symlink() and isinstance(cdoc := read_json(ctx_p, default=None), dict):
                return sid, rdir, cdoc
    return None


def _record_capture_attempt(state_dir: Path, rdir: Path, *, brief_sha: str, target_url: str) -> None:
    ap = rdir / "capture-attempts.json"
    if ap.is_symlink():
        raise ValueError("CAPTURE_ATTEMPTS_SYMLINK_FORBIDDEN")
    with state_lock(state_dir, f"cap-attempts-{rdir.parent.parent.name}"):
        prev = read_json(ap, default=None)
        atts = list(prev.get("attempts") or []) if isinstance(prev, dict) and isinstance(prev.get("attempts"), list) else []
        atts.append({"attempt_id": f"ATT-{len(atts) + 1:03d}", "brief_sha256": brief_sha, "target_url": target_url, "invoked_at_utc": utc_now_iso(), "ingested": False})
        body = {"schema_version": "2.4", "attempts": atts, "updated_at_utc": utc_now_iso()}
        atomic_write_json(ap, {**body, "hmac_signed": True, "receipt_hmac": sign_record(body, state_dir)}, secret_policy="redact")


def check_native_subagent_call(
    raw_roots: Sequence[Any], *, cap: RoleCapability, repo: Path, state_dir: Path, policy: Mapping[str, Any],
    top_level: bool, stage_id: str = "", parent_session_id: str = "",
) -> Tuple[Optional[str], Optional[str]]:
    kind, target, err = extract_native_delegate_target(raw_roots)
    if err:
        return err, None
    if kind != "native":
        return None, None
    eco = policy.get("ecosystem") if isinstance(policy.get("ecosystem"), Mapping) else {}
    if eco.get("cli_native_enabled") is False or _slot_is_disabled(eco.get("disabled_cli_native_slots") or (), target):
        return f"CLI_NATIVE_SLOT_DISABLED: native subagent '{target}' disabled by policy", target
    if not top_level and target not in (cap.allowed_native_subagents or ()):
        return f"FORBIDDEN_NATIVE_SUBAGENT_ROLE: role '{cap.role_id}' is not authorized to invoke native subagent '{target}'", target
    nm = _norm_multi(raw_roots)
    prompts = [v for k in ("prompt", "instructions", "task") for v in nm.get(k, ()) if isinstance(v, str) and v.strip()]
    if len({canonical_prompt(p) for p in prompts}) > 1:
        return "AMBIGUOUS_NATIVE_PROMPT_KEYS: conflicting duplicate prompt keys blocked", target
    prompt_txt = prompts[0] if prompts else ""
    conv_ids = [v.strip() for k in ("child_conv_id", "conversation_id") for v in nm.get(k, ()) if isinstance(v, str) and v.strip()]
    cid = conv_ids[0] if len(set(conv_ids)) == 1 else ""
    if target == "browser":
        models = [str(v).strip().lower() for v in nm.get("model", ()) if isinstance(v, str) and v.strip()]
        if not models or len(set(models)) > 1 or any(m not in _FAST_MODELS for m in models):
            return f"NATIVE_FAST_TIER_REQUIRED: native 'browser' delegation requires explicit fast-tier Model (got {models!r})", target
        active = _find_active_unsealed_round_dir(state_dir, stage_id)
        locked_txt = str(active[2].get("locked_acc_content") or "") if active else ""
        if perr := validate_native_browser_prompt(prompt_txt, policy, blind_active=True, locked_acc_content=locked_txt, state_dir=state_dir):
            return perr, target
        if top_level:
            ver = policy.get("verification") if isinstance(policy.get("verification"), Mapping) else {}
            if str(ver.get("browser_proxy_mode") or "fallback_only").strip() == "disabled":
                return "BROWSER_PROXY_DISABLED: orchestrator Mode-B browser proxy disabled by policy", target
            if active is None:
                return "MISSING_ACTIVE_PHASE1_FOR_BROWSER_PROXY: Mode-B browser proxy requires unsealed phase1-context.json", target
            sid, rdir, _ = active
            bp = rdir / "browser-brief.json"
            bdoc = read_json(bp, default=None) if (bp.is_file() and not bp.is_symlink()) else None
            if not isinstance(bdoc, dict) or not verify_record_hmac(bdoc, state_dir, sig_field="receipt_hmac")[0]:
                return "MISSING_OR_INVALID_BROWSER_BRIEF: Mode-B browser proxy requires verifier-authored HMAC browser-brief.json", target
            exp_sha, act_sha = str(bdoc.get("brief_sha256") or "").strip().lower(), canonical_prompt_sha256(prompt_txt)
            if not exp_sha or not hmac.compare_digest(act_sha, exp_sha):
                return f"PROXY_BRIEF_HASH_MISMATCH: orchestrator prompt hash {act_sha[:12]} != verifier brief {exp_sha[:12]}", target
            _record_capture_attempt(state_dir, rdir, brief_sha=exp_sha, target_url=str(bdoc.get("target_url") or ""))
            record_native_delegation(state_dir, subagent_type=target, parent_session_id=parent_session_id, target_url=str(bdoc.get("target_url") or ""), stage_id=sid, brief_sha256=exp_sha, child_conv_id=cid)
            return None, target
        record_native_delegation(state_dir, subagent_type=target, parent_session_id=parent_session_id, stage_id=(active[0] if active else stage_id), child_conv_id=cid)
        return None, target
    if any(redact_secrets(p)[1] for p in prompts):
        return "SECRET_LEAK_IN_NATIVE_PROMPT: secret token detected in native subagent prompt", target
    record_native_delegation(state_dir, subagent_type=target, parent_session_id=parent_session_id, stage_id=stage_id, child_conv_id=cid)
    return None, target


def check_send_message_guard(
    raw_roots: Sequence[Any], *, is_subagent: bool, parent_session_id: str, state_dir: Path, policy: Mapping[str, Any], stage_id: str = "",
) -> Optional[str]:
    if not is_subagent:
        return None
    nm = _norm_multi(raw_roots)
    recips = [v.strip() for k in ("recipient", "to", "conversation_id") for v in nm.get(k, ()) if isinstance(v, str) and v.strip()]
    msgs = [v for k in ("message", "content", "text") for v in nm.get(k, ()) if isinstance(v, str)]
    if not recips or len(set(recips)) > 1:
        return "FORBIDDEN_SUBAGENT_PEER_MESSAGE: missing or conflicting recipient on delegated send_message"
    recip, msg = recips[0], "\n".join(msgs)
    if recip.lower() == "parent" or (parent_session_id and recip == parent_session_id):
        return None
    ndp = Path(state_dir) / "sessions" / "native-delegations.json"
    if ndp.is_symlink():
        return "FORBIDDEN_SUBAGENT_PEER_MESSAGE: native-delegations.json symlink rejected"
    nd = read_json(ndp, default=None) if ndp.is_file() else None
    if isinstance(nd, dict) and not verify_record_hmac(nd, state_dir, sig_field="receipt_hmac")[0]:
        return "FORBIDDEN_SUBAGENT_PEER_MESSAGE: tampered native-delegations.json rejected"
    tracked_browsers = {str(r.get("child_conv_id") or "") for r in (nd.get("delegations") or []) if isinstance(r, dict) and r.get("subagent_type") == "browser" and r.get("child_conv_id")} if isinstance(nd, dict) else set()
    if recip not in tracked_browsers:
        return f"FORBIDDEN_SUBAGENT_PEER_MESSAGE: subagent cannot message arbitrary peer '{recip}'"
    active = _find_active_unsealed_round_dir(state_dir, stage_id)
    return validate_native_browser_prompt(msg, policy, blind_active=True, locked_acc_content=(str(active[2].get("locked_acc_content") or "") if active else ""), state_dir=state_dir)


def check_web_tool_guard(
    tool_name: str, raw_roots: Sequence[Any], *, cap: RoleCapability, policy: Mapping[str, Any], pre_seal: bool, top_level: bool,
) -> Optional[str]:
    tlow = (tool_name or "").strip().lower()
    if tlow not in WEB_TOOLS_ALL:
        return None
    eco = policy.get("ecosystem") if isinstance(policy.get("ecosystem"), Mapping) else {}
    if eco.get("cli_native_enabled") is False or _slot_is_disabled(eco.get("disabled_cli_native_slots") or (), "web_search"):
        return f"CLI_NATIVE_SLOT_DISABLED: web tool '{tool_name}' disabled by policy"
    if not top_level and (cap.base_role_id in ("arbitrator", "reviewer") or (cap.base_role_id == "verifier" and pre_seal)):
        return f"FORBIDDEN_BLIND_WEB_TOOL: blind role '{cap.role_id}' cannot invoke '{tool_name}'"
    cap_tags = {str(t).strip().lower() for t in (getattr(cap, "allowed_native_capability_tags", None) or ())}
    if not top_level and cap.base_role_id != "orchestrator" and not (cap_tags & {"web.lookup", "web.search", "web_search", "docs.lookup"}):
        return f"FORBIDDEN_NATIVE_WEB_TOOL_ROLE: role '{cap.role_id}' lacks web lookup capability tag for '{tool_name}'"
    auto = policy.get("autonomy") if isinstance(policy.get("autonomy"), Mapping) else {}
    sec = policy.get("security") if isinstance(policy.get("security"), Mapping) else {}
    if (os.environ.get("ONEGOV_OFFLINE_SANDBOX") or "").strip().lower() in ("1", "true", "yes") or sec.get("offline_sandbox") is True or (str(auto.get("mode") or "").upper() in ("A3", "A4") and auto.get("network_isolated") is True):
        return f"OFFLINE_SANDBOX_WEB_TOOL_BLOCKED: '{tool_name}' blocked in offline sandbox"
    texts: List[str] = []
    if not _collect_nested_strings(list(raw_roots), texts):
        return f"WEB_TOOL_NESTING_OVERFLOW: payload nesting depth exceeded limit on '{tool_name}'"
    joined = "\n".join(texts)
    if redact_secrets(joined)[1]:
        return f"WEB_TOOL_SECRET_EXFIL_BLOCKED: secret detected in outbound '{tool_name}' arguments"
    for m in _URL_RE.finditer(joined):
        if uerr := validate_browser_url(m.group(0).rstrip(".,;:)"), policy, allow_public_ro=True):
            return uerr
    return None


def check_ingest_source_path(
    source_path: Path, *, repo: Path, state_dir: Path, cap: RoleCapability, policy: Dict[str, Any], pre_seal: bool, channel: str,
) -> Tuple[Optional[Path], Optional[str]]:
    raw_s = str(source_path)
    if not raw_s or "\x00" in raw_s or raw_s.startswith("~") or not Path(raw_s).is_absolute() or ".." in Path(raw_s).parts:
        return None, f"INVALID_EVIDENCE_SOURCE_PATH: '{raw_s}' must be a canonical absolute path"
    p = Path(raw_s)
    cur = Path(p.parts[0])
    for part in p.parts[1:]:
        cur = cur / part
        if str(cur) not in ("/var", "/tmp", "/etc") and cur.is_symlink():
            return None, f"EVIDENCE_SOURCE_SYMLINK_FORBIDDEN: symlink component '{cur}' rejected"
    if not p.is_file():
        return None, f"EVIDENCE_SOURCE_NOT_FOUND: '{p}'"
    p_real, repo_real, state_real = Path(os.path.realpath(str(p))), Path(os.path.realpath(str(repo))), Path(os.path.realpath(str(state_dir)))
    if path_is_within(p_real, repo_real / ".git", strict_allow=True)[0] or path_is_within(p_real, state_real, strict_allow=True)[0]:
        return None, f"EVIDENCE_SOURCE_FORBIDDEN_ROOT: source cannot reside inside .git or state_dir ('{p_real}')"
    if path_is_within(p_real, repo_real, strict_allow=True)[0]:
        if rerr := check_read_target_policy(str(p_real), repo_real, repo_real, state_real, cap, policy, pre_seal):
            return None, f"EVIDENCE_SOURCE_POLICY_DENIED: {rerr}"
    if _SECRET_PATH_RE.search(f" {p_real} "):
        return None, f"EVIDENCE_SOURCE_SECRET_PATH_FORBIDDEN: '{p_real}'"
    if channel in ("cli_native_browser", "cli_native_proxy") and not path_is_within(p_real, repo_real, strict_allow=True)[0]:
        roots = [safe_home_dir() / ".gemini" / "antigravity" / "brain", *platform_temp_roots()]
        if ev := (os.environ.get("ONEGOV_NATIVE_SANDBOX_ROOT") or "").strip():
            roots.append(Path(ev))
        if not any(path_is_within(p_real, Path(os.path.realpath(str(r))), strict_allow=True)[0] for r in roots if r.exists()):
            return None, f"EVIDENCE_SOURCE_OUTSIDE_SANDBOX: native browser artifact '{p_real}' outside allowed host sandbox"
    return p_real, None


__all__ = [
    "NATIVE_SUBAGENT_NAMES", "WEB_TOOLS_ALL", "canonical_prompt", "canonical_prompt_sha256",
    "canonicalize_origin", "check_ingest_source_path", "check_native_subagent_call",
    "check_send_message_guard", "check_web_tool_guard", "extract_native_delegate_target",
    "record_native_delegation", "validate_browser_url", "validate_native_browser_prompt",
]
