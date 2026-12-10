"""1GOV Optional Zero-Prose Project Specialists & Repo Slots 3-State Trust Machine."""
from __future__ import annotations

import hmac, json, os, re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov import PLUGIN_ROOT
from onegov.common import (
    atomic_write_json, atomic_write_text, file_sha256, glob_is_subset, hmac_sha256_hex,
    is_agent_session, is_num, load_signing_key, paths_overlap, read_json, utc_now_iso,
)
from onegov.roles_data import (
    EXTENDABLE_ROLES, ROLE_ORDER, TIER_ORDER, RoleCapability,
    load_policy_docs_safe, load_role_profile, resolve_write_globs,
)
from onegov.schema_check import validate_against_schema
from onegov.targets import (
    PROTECTED_PATTERNS_LOW, is_protected_governance_ancestor,
    is_protected_governance_rel, norm_rel, path_is_within,
)
from onegov.yamlish import load_yaml_file

TRUST_MANIFEST_NAME, SCHEMA_VERSION = "trusted-roles.json", "2.2"
SLOT_EXTS: Tuple[str, ...] = (".yaml", ".yml", ".json")
PROJECT_ROLES_START, PROJECT_ROLES_END = "<!-- 1GOV:PROJECT-ROLES:START -->", "<!-- 1GOV:PROJECT-ROLES:END -->"
_TRUST_ENV: Tuple[str, ...] = ("ONEGOV_WAIVER_SIGNING_KEY", "ONEGOV_SEAL_SIGNING_KEY")
_FORBIDDEN_SYNC_BASENAMES: FrozenSet[str] = frozenset({"AGENTS.MD", "CLAUDE.MD", "GEMINI.MD"})
_WIN_DRIVE_RE = re.compile(r"\A[A-Za-z]:[\\/]")

def _load_trust_key() -> Optional[bytes]:
    return load_signing_key(_TRUST_ENV, Path.home() / ".config" / "1gov" / "waiver.key", "ONEGOV_WAIVER_KEY_FILE")

def _find_symlinks(target_dir: Path, dot1gov: Path) -> List[str]:
    if dot1gov.is_symlink() or target_dir.is_symlink():
        return [f"SYMLINK_FORBIDDEN: '{dot1gov if dot1gov.is_symlink() else target_dir}' cannot be a symlink"]
    if not target_dir.is_dir():
        return []
    return [
        f"SYMLINK_FORBIDDEN: '{p}' inside '{target_dir.name}/' cannot be a symlink"
        for e in sorted(target_dir.iterdir())
        for p in ([e] if e.is_symlink() else (sorted(e.rglob("*")) if e.is_dir() else ()))
        if p.is_symlink()
    ]

def _load_and_verify_trust_manifest(state_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    tp = Path(os.path.realpath(str(state_dir))) / TRUST_MANIFEST_NAME
    if tp.is_symlink() or not tp.is_file():
        return None, "trusted-roles.json symlinked or missing"
    try:
        doc = read_json(tp, default=None)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return None, f"trusted-roles.json unreadable: {exc}"
    if not isinstance(doc, dict) or not isinstance(doc.get("roles"), dict) or (doc.get("slots") is not None and not isinstance(doc.get("slots"), dict)) or (doc.get("schema_version") is not None and doc.get("schema_version") != SCHEMA_VERSION):
        return None, "trusted-roles.json malformed"
    raw_sig = doc.get("manifest_hmac")
    if raw_sig is not None and not isinstance(raw_sig, str):
        return None, "trusted-roles.json invalid manifest_hmac type"
    key, sig = _load_trust_key(), (raw_sig or "").strip()
    if (key and not sig) or (sig and not key) or (bool(doc.get("hmac_signed")) and not sig) or (bool(sig) and doc.get("hmac_signed") is False):
        return None, "trust manifest HMAC mismatch or anti-downgrade violation"
    if key and sig and not hmac.compare_digest(hmac_sha256_hex({k: v for k, v in doc.items() if k not in ("hmac_signed", "manifest_hmac")}, key), sig):
        return None, "invalid trust manifest HMAC signature"
    return doc, None

def _validate_write_prefix(raw_p: Any, parent_ws: Tuple[str, ...], parent_ef: Tuple[str, ...], parent_id: str) -> Optional[str]:
    if not isinstance(raw_p, str) or not raw_p.strip() or "\x00" in raw_p:
        return f"INVALID_PREFIX: empty or non-string prefix {raw_p!r}"
    s_fwd, p = raw_p.strip().replace("\\", "/"), norm_rel(raw_p.strip().replace("\\", "/"))
    if s_fwd.startswith(("/", "~")) or _WIN_DRIVE_RE.match(s_fwd) or ".." in [seg for seg in s_fwd.split("/") if seg] or not p or p.startswith("/") or ".." in p.split("/"):
        return f"FORBIDDEN_PREFIX_PATH: '{raw_p}' cannot be absolute, tilde, empty, or contain '..'"
    if is_protected_governance_rel(p) or is_protected_governance_ancestor(p) or any(paths_overlap(p.lower(), g) for g in PROTECTED_PATTERNS_LOW):
        return f"FORBIDDEN_PROTECTED_PREFIX: '{p}' overlaps protected governance zone"
    if not any(glob_is_subset(p, pg) for pg in parent_ws):
        return f"PREFIX_EXCEEDS_PARENT_SCOPE: '{p}' is not a subset of '{parent_id}' write_scope"
    return f"PREFIX_OVERLAPS_PARENT_FORBIDDEN: '{p}' overlaps '{parent_id}' forbidden zone" if any(paths_overlap(p.lower(), ef.lower()) for ef in parent_ef) else None

def validate_specialist_profile(sp: Dict[str, Any], filename_stem: str, plugin_root: Path = PLUGIN_ROOT, *, policy: Optional[Dict[str, Any]] = None, repo_root: Optional[Path] = None) -> List[str]:
    """Validate a project specialist against role.schema.json Branch A and T04 3-class non-weakening laws."""
    if not isinstance(sp, dict):
        return ["INVALID_SPECIALIST_TYPE: specialist profile must be a mapping"]
    proot = Path(plugin_root) if plugin_root is not None else PLUGIN_ROOT
    errs = ["MISSING_EXTENDS: project specialist must declare 'extends' (Branch A)"] if "extends" not in sp else list(validate_against_schema(sp, "role.schema.json", plugin_root=proot))
    rid, pid = sp.get("role_id"), sp.get("extends")
    if rid != filename_stem:
        errs.append(f"FILENAME_ROLE_ID_MISMATCH: role_id '{rid}' must equal filename stem '{filename_stem}'")
    if isinstance(rid, str) and rid in ROLE_ORDER:
        errs.append(f"CORE_ROLE_SHADOW_FORBIDDEN: specialist cannot shadow core role '{rid}'")
    if not isinstance(pid, str) or pid not in EXTENDABLE_ROLES:
        return list(dict.fromkeys([*errs, f"NON_EXTENDABLE_PARENT: extends '{pid}' must be one of {sorted(EXTENDABLE_ROLES)}"]))
    pprof = load_role_profile(pid, proot)
    p_ws, p_ef = resolve_write_globs(pprof.get("write_scope") or [], policy, repo_root=repo_root)
    p_cls, p_w, p_tier = str(pprof.get("role_class") or ""), float((pprof.get("budgets") or {}).get("weight", 1.0)), str(pprof.get("model_tier") or "standard")
    sp_b = sp.get("budgets")
    sp_w = float(sp_b["weight"]) if isinstance(sp_b, dict) and is_num(sp_b.get("weight")) else None
    sp_t = sp.get("model_tier") if isinstance(sp.get("model_tier"), str) else None
    if p_cls == "write":
        prefs = sp.get("allowed_path_prefixes")
        errs.extend([f"WRITE_SPECIALIST_PREFIXES_REQUIRED: '{pid}' specialist requires non-empty allowed_path_prefixes"] if not isinstance(prefs, list) or not prefs else [e for raw_p in prefs if (e := _validate_write_prefix(raw_p, p_ws, p_ef, pid))])
        if sp_w is not None and sp_w > p_w:
            errs.append(f"WEIGHT_EXCEEDS_PARENT: specialist weight {sp_w} > parent '{pid}' weight {p_w}")
    else:
        if "allowed_path_prefixes" in sp:
            errs.append(f"FORBIDDEN_ALLOWED_PREFIXES: {p_cls} specialist '{pid}' forbids allowed_path_prefixes")
        if p_cls == "gatekeeper_diag" and sp_w is not None and abs(sp_w - p_w) > 1e-9:
            errs.append(f"GATEKEEPER_WEIGHT_WEAKENED: '{pid}' specialist weight {sp_w} must equal parent {p_w}")
        if p_cls == "gatekeeper_diag" and sp_t is not None and TIER_ORDER.get(sp_t, -1) < TIER_ORDER.get(p_tier, 0):
            errs.append(f"GATEKEEPER_TIER_WEAKENED: '{pid}' specialist model_tier '{sp_t}' < parent '{p_tier}'")
        if p_cls == "scout" and sp_w is not None and sp_w > p_w:
            errs.append(f"WEIGHT_EXCEEDS_PARENT: scout specialist weight {sp_w} > parent '{pid}' weight {p_w}")
    return list(dict.fromkeys(errs))

def _merge_specialist_profile(sp: Dict[str, Any], pprof: Dict[str, Any]) -> Dict[str, Any]:
    pid = str(sp["extends"])
    merged: Dict[str, Any] = {
        **pprof, "budgets": dict(pprof.get("budgets") or {}), "mounts": dict(pprof.get("mounts") or {}),
        "independence": dict(pprof.get("independence") or {}), "role_id": str(sp["role_id"]), "extends": pid,
        "base_role_id": pid, "is_specialist": True, "parent_write_scope": list(pprof.get("write_scope") or []),
        **{k: [str(x) for x in sp[k]] for k in ("focus_path_prefixes", "preferred_ecosystem_slots", "domain_tags") if isinstance(sp.get(k), list)},
    }
    merged.pop("human_label", None)
    if str(pprof.get("role_class") or "") == "write":
        clean_ws = list(dict.fromkeys(norm_rel(str(x).strip()) for x in (sp.get("allowed_path_prefixes") or [])))
        merged["write_scope"], merged["allowed_path_prefixes"] = clean_ws, clean_ws
    if isinstance(sp.get("model_tier"), str):
        merged["model_tier"] = sp["model_tier"]
    if isinstance(sp.get("budgets"), dict) and is_num(sp["budgets"].get("weight")):
        merged["budgets"]["weight"] = float(sp["budgets"]["weight"])
    return merged

def _load_and_validate_roles(yaml_files: Sequence[Path], proot: Path, policy: Optional[Dict[str, Any]], repo_real: Path) -> Tuple[List[Tuple[Dict[str, Any], Dict[str, Any]]], List[str]]:
    specs, errs = [], []
    for rf in yaml_files:
        try:
            sp = load_yaml_file(rf)
        except (OSError, ValueError) as exc:
            errs.append(f"{rf.name}: YAML_PARSE_ERROR: {exc}")
            continue
        if verrs := validate_specialist_profile(sp, rf.stem, proot, policy=policy, repo_root=repo_real):
            errs.extend(f"{rf.name}: {e}" for e in verrs)
        else:
            specs.append((sp, load_role_profile(str(sp["extends"]), proot)))
    return specs, errs

def _inspect_result(passed: bool, state: str, *, warn_only: bool = False, active: Optional[Dict[str, Any]] = None, warnings: Optional[List[str]] = None, errors: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"passed": passed, "state": state, "warning_only": warn_only, "active_specialists": active or {}, "warnings": warnings or [], "errors": errors or []}

def inspect_project_roles(repo_root: Path, state_dir: Path, plugin_root: Path = PLUGIN_ROOT, *, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Evaluate 3-state external SHA-256 trust machine for .1gov/roles/*.yaml."""
    proot, repo_real = (Path(plugin_root) if plugin_root is not None else PLUGIN_ROOT), Path(os.path.realpath(str(repo_root)))
    dot1gov = repo_real / ".1gov"
    rdir, sdir = dot1gov / "roles", dot1gov / "slots"
    if sym_errs := list(dict.fromkeys(_find_symlinks(rdir, dot1gov) + _find_symlinks(sdir, dot1gov))):
        return _inspect_result(False, "INVALID_SYMLINK", errors=sym_errs)
    if rdir.exists() and not rdir.is_dir():
        return _inspect_result(False, "INVALID", errors=["INVALID_ROLES_DIR: '.1gov/roles' is not a directory"])
    yaml_files = sorted(p for p in rdir.iterdir() if p.is_file() and p.suffix.lower() == ".yaml") if rdir.is_dir() else []
    if not yaml_files:
        return _inspect_result(True, "ABSENT")
    trust, terr = _load_and_verify_trust_manifest(state_dir)
    if trust is None:
        return _inspect_result(True, "UNTRUSTED", warn_only=True, warnings=[f"UNTRUSTED_PROJECT_ROLES: {terr}; run '1gov roles trust' as Owner"])
    pinned = trust.get("roles") or {}
    if drifted := [rf.name for rf in yaml_files if not isinstance(pinned.get(rf.name), str) or not hmac.compare_digest(pinned[rf.name], file_sha256(rf))]:
        return _inspect_result(True, "HASH_DRIFTED", warn_only=True, warnings=[f"HASH_DRIFTED_PROJECT_ROLES: drifted/unpinned {drifted}; run '1gov roles trust' as Owner"])
    specs, errs = _load_and_validate_roles(yaml_files, proot, policy, repo_real)
    return _inspect_result(False, "INVALID", errors=errs) if errs else _inspect_result(True, "TRUSTED", active={str(sp["role_id"]): _merge_specialist_profile(sp, pprof) for sp, pprof in specs})

def _render_project_roles_block(specs: Sequence[Tuple[Dict[str, Any], Dict[str, Any]]]) -> str:
    if not specs:
        return f"{PROJECT_ROLES_START}\n_No active project specialists._\n{PROJECT_ROLES_END}"
    rows = [PROJECT_ROLES_START, "| Role ID | Extends | Label | Scope / Focus | Tier | Weight |", "| --- | --- | --- | --- | --- | --- |"]
    for sp, pprof in specs:
        rid, pid = str(sp["role_id"]), str(sp["extends"])
        lbl = str(sp.get("human_label") or rid).replace("|", "/").replace("\n", " ").strip()
        scope = ", ".join(f"`{p}`" for p in sp["allowed_path_prefixes"]) if sp.get("allowed_path_prefixes") else (("focus: " + ", ".join(f"`{p}`" for p in sp["focus_path_prefixes"])) if sp.get("focus_path_prefixes") else "(inherits parent)")
        tier, pw = str(sp.get("model_tier") or pprof.get("model_tier") or "standard"), float((pprof.get("budgets") or {}).get("weight", 1.0))
        w = float((sp.get("budgets") or {}).get("weight", pw)) if isinstance(sp.get("budgets"), dict) else pw
        rows.append(f"| `{rid}` | `{pid}` | {lbl} | {scope} | `{tier}` | `{w:.2f}` |")
    return "\n".join([*rows, PROJECT_ROLES_END])

def _sync_overview_roster(repo_real: Path, policy: Optional[Dict[str, Any]], specs: Sequence[Tuple[Dict[str, Any], Dict[str, Any]]]) -> bool:
    ov_raw = str(load_policy_docs_safe(repo_real, policy).get("overview_roadmap_path") or "").strip()
    if not ov_raw or "\x00" in ov_raw or ov_raw.startswith("~"):
        return False
    cand = Path(ov_raw) if Path(ov_raw).is_absolute() else (repo_real / ov_raw)
    log_p, phys_p = Path(os.path.normpath(str(cand))), Path(os.path.realpath(str(cand)))
    in_l, rel_l = path_is_within(log_p, repo_real, strict_allow=True, follow_symlinks=False)
    in_p, rel_p = path_is_within(phys_p, repo_real, strict_allow=True)
    parts = Path(rel_l).parts if rel_l else ()
    if (not in_l or not in_p or not rel_l or not rel_p or rel_l != rel_p or cand.is_symlink()
            or any(repo_real.joinpath(*parts[: k + 1]).is_symlink() for k in range(len(parts)))
            or is_protected_governance_rel(rel_p) or is_protected_governance_ancestor(rel_p)
            or log_p.name.upper() in _FORBIDDEN_SYNC_BASENAMES or phys_p.name.upper() in _FORBIDDEN_SYNC_BASENAMES or not phys_p.is_file()):
        return False
    existing, block = phys_p.read_text(encoding="utf-8"), _render_project_roles_block(specs)
    s_idx = existing.find(PROJECT_ROLES_START)
    e_idx = existing.find(PROJECT_ROLES_END, s_idx + len(PROJECT_ROLES_START)) if s_idx != -1 else -1
    if s_idx != -1 and e_idx != -1:
        updated = existing[:s_idx] + block + existing[e_idx + len(PROJECT_ROLES_END) :]
    elif specs:
        updated = existing + ("" if (not existing or existing.endswith("\n\n")) else ("\n" if existing.endswith("\n") else "\n\n")) + block + "\n"
    else:
        return False
    if updated != existing:
        atomic_write_text(phys_p, updated, secret_policy="reject")
    return True

def trust_project_roles(repo_root: Path, state_dir: Path, policy: Optional[Dict[str, Any]] = None, plugin_root: Path = PLUGIN_ROOT) -> Dict[str, Any]:
    """Owner-only SHA-256 (+ optional HMAC) pinning for .1gov/roles/*.yaml & .1gov/slots/*.{yaml,yml,json}."""
    if is_agent_session():
        return {"passed": False, "error": "OWNER_ONLY_ACTION: '1gov roles trust' is restricted to Owner (LAW-13.1)"}
    proot, repo_real = (Path(plugin_root) if plugin_root is not None else PLUGIN_ROOT), Path(os.path.realpath(str(repo_root)))
    dot1gov = repo_real / ".1gov"
    rdir, sdir = dot1gov / "roles", dot1gov / "slots"
    sym_errs = list(dict.fromkeys(_find_symlinks(rdir, dot1gov) + _find_symlinks(sdir, dot1gov) + (["INVALID_ROLES_DIR: '.1gov/roles' is not a directory"] if rdir.exists() and not rdir.is_dir() else []) + (["INVALID_SLOTS_DIR: '.1gov/slots' is not a directory"] if sdir.exists() and not sdir.is_dir() else [])))
    if sym_errs:
        return {"passed": False, "errors": sym_errs, "error": sym_errs[0]}
    role_files = sorted(p for p in rdir.iterdir() if p.is_file() and p.suffix.lower() == ".yaml") if rdir.is_dir() else []
    specs, val_errs = _load_and_validate_roles(role_files, proot, policy, repo_real)
    if val_errs:
        return {"passed": False, "errors": val_errs, "error": val_errs[0]}
    roles_h = {rf.name: file_sha256(rf) for rf in role_files}
    slots_h = {sf.name: file_sha256(sf) for sf in (sorted(p for p in sdir.iterdir() if p.is_file() and not p.is_symlink() and p.suffix.lower() in SLOT_EXTS) if sdir.is_dir() else [])}
    tp = Path(os.path.realpath(str(state_dir))) / TRUST_MANIFEST_NAME
    if tp.is_symlink():
        return {"passed": False, "error": f"SYMLINK_FORBIDDEN: '{tp}' cannot be a symlink"}
    body: Dict[str, Any] = {"schema_version": SCHEMA_VERSION, "repo_root": str(repo_real), "trusted_at_utc": utc_now_iso(), "roles": roles_h, "slots": slots_h}
    key = _load_trust_key()
    doc = {**body, "hmac_signed": True, "manifest_hmac": hmac_sha256_hex(body, key)} if key else {**body, "hmac_signed": False}
    atomic_write_json(tp, doc, secret_policy="reject")
    return {"passed": True, "trusted_roles": sorted(roles_h), "trusted_slots": sorted(slots_h), "trust_manifest": str(tp), "hmac_signed": bool(key), "overview_synced": _sync_overview_roster(repo_real, policy, specs)}

def resolve_effective_role(repo_root: Optional[Path], state_dir: Optional[Path], role_id: str, plugin_root: Optional[Path] = None, *, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve immutable core profile or merged trusted specialist profile (human_label stripped)."""
    rid = (role_id or "").strip()
    if rid in ROLE_ORDER:
        return {**load_role_profile(rid, plugin_root), "base_role_id": rid, "is_specialist": False}
    if not rid or repo_root is None or state_dir is None:
        raise ValueError(f"UNTRUSTED_OR_UNKNOWN_ROLE: '{rid}' (state=UNAVAILABLE)")
    insp = inspect_project_roles(Path(repo_root), Path(state_dir), Path(plugin_root) if plugin_root is not None else PLUGIN_ROOT, policy=policy)
    if insp["state"] != "TRUSTED" or rid not in insp["active_specialists"]:
        raise ValueError(f"UNTRUSTED_OR_UNKNOWN_ROLE: '{rid}' (state={insp['state']})")
    return {k: v for k, v in insp["active_specialists"][rid].items() if k != "human_label"}

def build_capability_from_profile(profile: Dict[str, Any], policy: Optional[Dict[str, Any]] = None, repo_root: Optional[Path] = None) -> RoleCapability:
    """Build an immutable RoleCapability directly from any resolved core or merged specialist profile."""
    rid = str(profile.get("role_id") or "").strip()
    base_id = str(profile.get("base_role_id") or profile.get("extends") or rid).strip() or rid
    ws, ef = resolve_write_globs(profile.get("write_scope") or [], policy, repo_root=repo_root)
    if profile.get("is_specialist") or base_id != rid:
        pws = profile.get("parent_write_scope")
        _, p_ef = resolve_write_globs(pws, policy, repo_root=repo_root) if isinstance(pws, (list, tuple)) else (resolve_write_globs(["product_code"], policy, repo_root=repo_root) if base_id == "builder" else ((), ()))
        ef = tuple(dict.fromkeys((*ef, *p_ef)))
    sec, ind, mnt = (str(profile.get("max_side_effect_class") or "read_only").strip() or "read_only"), (profile.get("independence") if isinstance(profile.get("independence"), dict) else {}), (profile.get("mounts") if isinstance(profile.get("mounts"), dict) else {})
    tup = lambda xs: tuple(str(x).strip() for x in (xs or []) if str(x).strip())
    return RoleCapability(role_id=rid, base_role_id=base_id, role_class=str(profile.get("role_class") or "scout"), side_effect_class=sec, read_only=(sec == "read_only" or not ws), write_scope=ws, extra_forbidden=ef, read_scope=tup(profile.get("read_scope")), allowed_tools=tup(profile.get("allowed_tools")), shell_policy=str(profile.get("shell_policy") or "none").strip() or "none", allowed_skills=tup(profile.get("allowed_skills")), blind_to_inputs=tup(ind.get("blind_to_inputs")), mounts_write=tup(mnt.get("write")))

def is_project_slot_trusted(repo_root: Path, state_dir: Path, slot_path: Path) -> Tuple[bool, Optional[str]]:
    """Enforce external SHA-256 (+ HMAC) trust pinning on repo-local .1gov/slots/*.{yaml,yml,json}."""
    repo_real = Path(os.path.realpath(str(repo_root)))
    dot1gov, sp_raw = repo_real / ".1gov", Path(slot_path)
    sdir = dot1gov / "slots"
    if dot1gov.is_symlink() or sdir.is_symlink() or not sdir.is_dir() or _find_symlinks(sdir, dot1gov) or sp_raw.is_symlink():
        return False, f"UNTRUSTED_PROJECT_SLOT: '{slot_path}' or '.1gov/slots' missing/symlinked"
    cand = sp_raw if sp_raw.is_absolute() else (repo_real / sp_raw)
    log_p, phys_p = Path(os.path.normpath(str(cand))), Path(os.path.realpath(str(cand)))
    in_l, rel_l = path_is_within(log_p, sdir, strict_allow=True, follow_symlinks=False)
    in_p, rel_p = path_is_within(phys_p, sdir, strict_allow=True)
    if not in_l or not in_p or not rel_p or rel_l != rel_p or "/" in rel_p or not phys_p.is_file() or phys_p.is_symlink() or phys_p.suffix.lower() not in SLOT_EXTS:
        return False, f"UNTRUSTED_PROJECT_SLOT: '{slot_path}' not a valid direct slot file inside '.1gov/slots/'"
    trust, terr = _load_and_verify_trust_manifest(state_dir)
    if trust is None:
        return False, f"UNTRUSTED_PROJECT_SLOT: {terr}"
    expected = (trust.get("slots") or {}).get(phys_p.name)
    return (True, None) if (isinstance(expected, str) and expected and hmac.compare_digest(expected, file_sha256(phys_p))) else (False, f"UNTRUSTED_PROJECT_SLOT: '{phys_p.name}' untrusted or SHA-256 drifted; run '1gov roles trust'")

def check_specialist_admissibility(role_profile: Dict[str, Any], task_scope: Sequence[str], *, policy: Optional[Dict[str, Any]] = None, repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Check whether task_scope globs fit within a write specialist's narrowed write_scope."""
    if not isinstance(role_profile, dict):
        return {"admissible": False, "action": "split_or_fallback_core", "outside_globs": [str(g) for g in task_scope]}
    is_spec, rclass = bool(role_profile.get("is_specialist") or role_profile.get("extends")), str(role_profile.get("role_class") or "")
    ws, _ = resolve_write_globs(role_profile.get("write_scope") or role_profile.get("allowed_path_prefixes") or [], policy, repo_root=repo_root)
    if not is_spec or not ws or (rclass and rclass != "write"):
        return {"admissible": True, "action": "allow", "outside_globs": []}
    outside = [s for raw_g in task_scope if (s := str(raw_g).strip()) and (not (ng := norm_rel(s)) or ng.startswith("/") or ".." in ng.split("/") or not any(glob_is_subset(ng, w) for w in ws))]
    return {"admissible": False, "action": "split_or_fallback_core", "outside_globs": outside} if outside else {"admissible": True, "action": "allow", "outside_globs": []}
