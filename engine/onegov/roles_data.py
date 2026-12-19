from __future__ import annotations

import hmac, os, re, shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.common import (
    canonical_sha256, file_sha256, glob_is_subset, glob_match, hmac_sha256_hex,
    load_signing_key, normalize_role_id, paths_overlap, read_json,
    resolve_worktree_anchor, validate_safe_id,
)
from onegov.platform_compat import safe_home_dir, strip_exe_suffix
from onegov.receipt_auth import verify_record_hmac
from onegov.roles_lease import (
    ROLE_1GOV_RBAC, _BASE_1GOV, _BOOL_FLAGS, _ONE_WORD, _OP_1GOV, _OWNER_PAIRS, _OWNER_SINGLE,
    bind_session_role, check_1gov_role_rbac, extract_1gov_sub_pos, is_pure_1gov_help_or_version,
    record_pending_delegation, resolve_active_spike_workdir, resolve_active_spike_workdirs,
    resolve_session_role_lease, write_spike_meta,
)
from onegov.targets import (
    PROTECTED_PATTERNS_LOW, CanonicalTarget, is_protected_governance_ancestor,
    is_protected_governance_rel, is_trusted_exe_path, norm_rel, path_is_within,
)
from onegov.yamlish import load_yaml_file

ROLE_ORDER: Tuple[str, ...] = ("orchestrator", "architect", "scout", "builder", "debugger", "reviewer", "verifier", "arbitrator")
EXTENDABLE_ROLES: FrozenSet[str] = frozenset({"architect", "scout", "builder", "debugger", "reviewer", "verifier"})
TIER_ORDER: Dict[str, int] = {"fast": 0, "standard": 1, "deep": 2}
NARRATIVE_KEYWORDS: Tuple[str, ...] = (
    "builder-note", "builder_note", "builder-report", "builder_report", "architect-note", "architect_note",
    "author-note", "author_note", "persuasion", "rationale", "walkthrough", "commentary", "pr-body", "pr_body", "pr-desc", "pr_desc",
)
_SPEC_KEYS = frozenset({"schema_version", "role_id", "extends", "human_label", "allowed_path_prefixes", "focus_path_prefixes", "preferred_ecosystem_slots", "domain_tags", "model_tier", "budgets"})
_DEFAULT_DOCS = {"overview_roadmap_path": "docs/PROJECT-OVERVIEW.md", "current_stage_path": "docs/CURRENT-STAGE.md", "decisions_traps_path": "docs/DECISIONS-AND-TRAPS.md", "archive_dir": "docs/archive"}
_PY_EXE_RE, _SAFE_PY_1GOV = re.compile(r"\Apython\d*(?:\.\d+)*\Z"), frozenset("BvquIEs")
_TRUST_ENV = ("ONEGOV_WAIVER_SIGNING_KEY", "ONEGOV_SEAL_SIGNING_KEY")
_SEAL_ENV = ("ONEGOV_SEAL_SIGNING_KEY", "ONEGOV_WAIVER_SIGNING_KEY")
_SENS_STATE = frozenset({"owner-unlock.sha256", "runtime_manifest.json", "trusted-roles.json", "waivers", "waivers.json", "stage1_spec_approval.json", ".hmac_key", "sessions", "merge_clearances.json", "native-delegations.json"})


def _default_trust_key() -> Path:
    return safe_home_dir() / ".config" / "1gov" / "waiver.key"
_PRE_SEAL_FILES = frozenset({"handoffs/build_packet.json", "handoffs/debug_packet.json", "handoffs/review_packet.json"})
_ARB_STATE = frozenset({"handoffs/review_packet.json", "handoffs/verify_phase1_seal.json", "handoffs/verify_phase2_report.json", "handoffs/appeal_packet.json"})
_ARB_BUNDLED = frozenset({"skills/1gov-converge/templates/milestone-brief.md", "prompts/on-error/scope-appeal.md"})

@dataclass(frozen=True)
class RoleCapability:
    role_id: str
    base_role_id: str
    role_class: str
    side_effect_class: str
    read_only: bool
    write_scope: Tuple[str, ...]
    extra_forbidden: Tuple[str, ...]
    read_scope: Tuple[str, ...]
    allowed_tools: Tuple[str, ...]
    shell_policy: str
    allowed_skills: Tuple[str, ...]
    blind_to_inputs: Tuple[str, ...]
    mounts_write: Tuple[str, ...]
    allowed_native_capability_tags: Tuple[str, ...] = ()
    allowed_native_subagents: Tuple[str, ...] = ()

def resolve_roles_dir(plugin_root: Optional[Path] = None) -> Path:
    here = Path(__file__).resolve()
    if plugin_root is not None:
        rdir = Path(plugin_root) / "roles"
    elif len(here.parents) > 1 and here.parents[1].name == "_shared":
        rdir = here.parents[1] / "roles"
    elif len(here.parents) > 2 and (here.parents[2] / "engine" / "onegov" / "cli.py").is_file():
        rdir = here.parents[2] / "roles"
    elif env_r := os.environ.get("ONEGOV_PLUGIN_ROOT", "").strip():
        rdir = Path(env_r) / "roles"
    else:
        raise FileNotFoundError("MISSING_ROLES_SOURCE: unable to locate authentic roles/ directory")
    if rdir.is_symlink() or not rdir.is_dir():
        raise FileNotFoundError(f"MISSING_ROLES_SOURCE: '{rdir}' missing or symlinked")
    return rdir

def load_role_profile(role_id: str, plugin_root: Optional[Path] = None) -> Dict[str, Any]:
    rid = normalize_role_id(role_id)
    if rid not in ROLE_ORDER:
        raise ValueError(f"UNKNOWN_ROLE_ID: '{role_id}' (expected one of {', '.join(ROLE_ORDER)})")
    rf = resolve_roles_dir(plugin_root) / f"{rid}.yaml"
    if rf.is_symlink() or not rf.is_file():
        raise FileNotFoundError(f"MISSING_ROLES_SOURCE: role file '{rf}' missing or symlinked")
    loaded = load_yaml_file(rf)
    if not isinstance(loaded, dict) or loaded.get("role_id") != rid:
        raise ValueError(f"CORRUPT_ROLE_PROFILE: '{rf}' invalid or mismatched role_id")
    return dict(loaded)

def load_policy_docs_safe(repo_root: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    docs, src = dict(_DEFAULT_DOCS), (policy.get("docs") if isinstance(policy, dict) else None)
    if not isinstance(src, dict) and repo_root is not None:
        anc, _ = resolve_worktree_anchor(Path(repo_root))
        pf = next((p for p in (anc / ".1gov" / "policy.yaml", Path(repo_root) / ".1gov" / "policy.yaml") if p.is_file() and not p.is_symlink()), None)
        if pf is not None:
            try:
                ld = load_yaml_file(pf)
                src = ld.get("docs") if isinstance(ld, dict) else None
            except (OSError, ValueError):
                src = None
    if isinstance(src, dict):
        docs.update({k: src[k].strip() for k in _DEFAULT_DOCS if isinstance(src.get(k), str) and src[k].strip()})
    return docs

def resolve_sdd_doc_globs(policy: Optional[Dict[str, Any]] = None, repo_root: Optional[Path] = None) -> Tuple[str, ...]:
    d = load_policy_docs_safe(repo_root, policy)
    arch, cs = norm_rel(d["archive_dir"]).rstrip("/"), norm_rel(d["current_stage_path"])
    specs = f"{cs.rsplit('/', 1)[0]}/specs/**" if "/" in cs else "docs/specs/**"
    gs = [norm_rel(d[k]) for k in ("overview_roadmap_path", "current_stage_path", "decisions_traps_path")] + [specs] + ([f"{arch}/**"] if arch else [])
    return tuple(dict.fromkeys(g for g in gs if g))

def resolve_write_globs(write_scope: Sequence[str], policy: Optional[Dict[str, Any]] = None, *, repo_root: Optional[Path] = None) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    sdd, allow, forb = resolve_sdd_doc_globs(policy, repo_root), [], []
    for tok in (str(x).strip() for x in write_scope if str(x).strip() and str(x).strip() != "ephem_code"):
        if tok == "product_code":
            allow.append("**")
            forb.extend(sdd)
        else:
            allow.extend(sdd) if tok == "sdd_docs" else allow.append(norm_rel(tok))
    return tuple(dict.fromkeys(allow)), tuple(dict.fromkeys(forb))

def load_role_capability(role_id: str, plugin_root: Optional[Path] = None, *, policy: Optional[Dict[str, Any]] = None, repo_root: Optional[Path] = None) -> RoleCapability:
    rid = normalize_role_id(role_id)
    rp = load_role_profile(rid, plugin_root)
    ws, ef = resolve_write_globs(rp.get("write_scope") or [], policy, repo_root=repo_root)
    sec, ind, mnt = (str(rp.get("max_side_effect_class") or "read_only").strip() or "read_only"), (rp.get("independence") or {}), (rp.get("mounts") or {})
    tup = lambda xs: tuple(str(x).strip() for x in (xs or []) if str(x).strip())
    return RoleCapability(
        role_id=rid, base_role_id=rid, role_class=str(rp.get("role_class") or "scout"),
        side_effect_class=sec, read_only=(sec == "read_only" or not ws), write_scope=ws, extra_forbidden=ef,
        read_scope=tup(rp.get("read_scope")), allowed_tools=tup(rp.get("allowed_tools")),
        shell_policy=str(rp.get("shell_policy") or "none").strip() or "none",
        allowed_skills=tup(rp.get("allowed_skills")), blind_to_inputs=tup(ind.get("blind_to_inputs")), mounts_write=tup(mnt.get("write")),
        allowed_native_capability_tags=tup(rp.get("allowed_native_capability_tags")),
        allowed_native_subagents=tup(rp.get("allowed_native_subagents")),
    )

def _verify_trust_doc(state_dir: Path) -> Dict[str, Any]:
    tp = Path(state_dir) / "trusted-roles.json"
    doc = read_json(tp, default=None) if tp.is_file() and not tp.is_symlink() else None
    if not isinstance(doc, dict) or not isinstance(doc.get("roles"), dict):
        raise ValueError("UNTRUSTED_PROJECT_ROLE: trusted-roles.json missing or malformed")
    key, sig = load_signing_key(_TRUST_ENV, _default_trust_key(), "ONEGOV_WAIVER_KEY_FILE"), str(doc.get("manifest_hmac") or "").strip()
    if (key and not sig) or (sig and not key) or (doc.get("hmac_signed") and not sig):
        raise ValueError("UNTRUSTED_PROJECT_ROLE: trust manifest HMAC mismatch/downgrade")
    if key and sig and not hmac.compare_digest(hmac_sha256_hex({k: v for k, v in doc.items() if k not in ("hmac_signed", "manifest_hmac")}, key), sig):
        raise ValueError("UNTRUSTED_PROJECT_ROLE: invalid trust manifest HMAC")
    return doc

def load_effective_capability(role_id: str, *, repo_root: Optional[Path] = None, state_dir: Optional[Path] = None, policy: Optional[Dict[str, Any]] = None, plugin_root: Optional[Path] = None) -> RoleCapability:
    rid = normalize_role_id(role_id)
    if rid in ROLE_ORDER:
        return load_role_capability(rid, plugin_root, policy=policy, repo_root=repo_root)
    if not rid or repo_root is None or state_dir is None:
        raise ValueError(f"UNKNOWN_ROLE_ID: '{rid}'")
    validate_safe_id(rid, "role_id")
    anc, _ = resolve_worktree_anchor(Path(repo_root))
    base_repo = anc if ((anc / ".1gov" / "roles").exists() or (anc / ".1gov").is_symlink()) else Path(repo_root)
    rdir, rf = base_repo / ".1gov" / "roles", base_repo / ".1gov" / "roles" / f"{rid}.yaml"
    if (base_repo / ".1gov").is_symlink() or rdir.is_symlink() or not rdir.is_dir() or rf.is_symlink() or not rf.is_file() or any(p.is_symlink() for p in rdir.rglob("*")):
        raise ValueError(f"UNTRUSTED_PROJECT_ROLE: '{rid}' missing or symlinked")
    if str(_verify_trust_doc(state_dir)["roles"].get(rf.name) or "") != file_sha256(rf):
        raise ValueError(f"UNTRUSTED_PROJECT_ROLE: SHA-256 mismatch for '{rf.name}'")
    sp = load_yaml_file(rf)
    pid = str(sp.get("extends") or "").strip() if isinstance(sp, dict) else ""
    if not isinstance(sp, dict) or sp.get("role_id") != rid or (set(sp) - _SPEC_KEYS) or pid not in EXTENDABLE_ROLES:
        raise ValueError(f"INVALID_PROJECT_ROLE: '{rid}' invalid schema/prose/parent")
    pp, pcap = load_role_profile(pid, plugin_root), load_role_capability(pid, plugin_root, policy=policy, repo_root=repo_root)
    pw = float((pp.get("budgets") or {}).get("weight", 1.0))
    sw = float((sp.get("budgets") or {}).get("weight", pw)) if isinstance(sp.get("budgets"), dict) else pw
    if pcap.role_class == "write":
        prefs = sp.get("allowed_path_prefixes")
        if not isinstance(prefs, list) or not prefs or sw > pw:
            raise ValueError(f"INVALID_PROJECT_ROLE: write specialist '{rid}' invalid prefixes/weight")
        clean_ws = [norm_rel(str(x).strip()) for x in prefs]
        for p in clean_ws:
            if (not p or p.startswith("/") or ".." in p.split("/") or is_protected_governance_rel(p) or is_protected_governance_ancestor(p)
                    or any(paths_overlap(p.lower(), g) for g in PROTECTED_PATTERNS_LOW)
                    or not any(glob_is_subset(p, pg) for pg in pcap.write_scope)
                    or any(paths_overlap(p.lower(), ef.lower()) for ef in pcap.extra_forbidden)):
                raise ValueError(f"INVALID_PROJECT_ROLE: invalid prefix '{p}' for '{rid}'")
        ws = tuple(dict.fromkeys(clean_ws))
    else:
        if sp.get("allowed_path_prefixes"):
            raise ValueError(f"INVALID_PROJECT_ROLE: non-write specialist '{rid}' forbids allowed_path_prefixes")
        mt = str(sp.get("model_tier") or pp["model_tier"])
        if pcap.role_class == "gatekeeper_diag" and (abs(sw - pw) > 1e-9 or TIER_ORDER.get(mt, -1) < TIER_ORDER.get(str(pp["model_tier"]), 0)):
            raise ValueError(f"INVALID_PROJECT_ROLE: gatekeeper_diag '{rid}' cannot weaken weight/tier")
        if pcap.role_class == "scout" and sw > pw:
            raise ValueError(f"INVALID_PROJECT_ROLE: scout specialist '{rid}' weight exceeds parent")
        ws = pcap.write_scope
    return RoleCapability(
        role_id=rid, base_role_id=pid, role_class=pcap.role_class, side_effect_class=pcap.side_effect_class,
        read_only=pcap.read_only, write_scope=ws, extra_forbidden=pcap.extra_forbidden, read_scope=pcap.read_scope,
        allowed_tools=pcap.allowed_tools, shell_policy=pcap.shell_policy, allowed_skills=pcap.allowed_skills,
        blind_to_inputs=pcap.blind_to_inputs, mounts_write=pcap.mounts_write,
        allowed_native_capability_tags=pcap.allowed_native_capability_tags,
        allowed_native_subagents=pcap.allowed_native_subagents,
    )

def _stage_seal_valid(state_dir: Path, sid: str, ctx_p: Path, key: Optional[bytes], round_dir: str = "") -> bool:
    ctx = read_json(ctx_p, default=None) if ctx_p.is_file() and not ctx_p.is_symlink() else None
    sp = (Path(state_dir) / "evidence" / sid / "rounds" / round_dir / "phase1-seal.json") if round_dir else (Path(state_dir) / "evidence" / sid / "phase1-seal.json")
    seal = read_json(sp, default=None) if sp.is_file() and not sp.is_symlink() else None
    if not isinstance(ctx, dict) or not isinstance(seal, dict):
        return False
    ctx_h, st_h = str(ctx.get("context_hash") or ""), str(seal.get("seal_hash") or "").strip().lower()
    body = {k: v for k, v in seal.items() if k not in ("seal_hash", "seal_hmac")}
    if not ctx_h or not st_h or not hmac.compare_digest(ctx_h, canonical_sha256({k: v for k, v in ctx.items() if k != "context_hash"})):
        return False
    if not hmac.compare_digest(st_h, canonical_sha256(body)) or not hmac.compare_digest(str(seal.get("phase1_context_hash") or ""), ctx_h):
        return False
    st_hmac = str(seal.get("seal_hmac") or "").strip().lower()
    if (key and (not st_hmac or not hmac.compare_digest(st_hmac, hmac_sha256_hex(body, key)))) or (st_hmac and not key):
        return False
    return verify_record_hmac(body, state_dir, sig_field="receipt_hmac")[0]

def is_verifier_pre_seal_active(state_dir: Path, stage_id: str = "") -> bool:
    vdir = Path(state_dir) / "verify"
    entries: List[Tuple[str, str, Path]] = []
    if vdir.is_dir():
        entries.extend((cp.parent.name, "", cp) for cp in sorted(vdir.glob("*/phase1-context.json")))
        entries.extend((cp.parents[2].name, cp.parent.name, cp) for cp in sorted(vdir.glob("*/rounds/round-*/phase1-context.json")))
    if not entries:
        return True
    key = load_signing_key(_SEAL_ENV)
    for csid, rdir, cp in entries:
        fin_p = cp.parent / "phase2-finalized.json"
        fin = read_json(fin_p, default=None) if fin_p.is_file() and not fin_p.is_symlink() else None
        if not (isinstance(fin, dict) and fin.get("passed") is True) and not _stage_seal_valid(state_dir, csid, cp, key, rdir):
            return True
    if sid := stage_id.strip():
        r_hits = [(csid, rdir, cp) for csid, rdir, cp in entries if csid == sid and rdir]
        target = r_hits[-1] if r_hits else (sid, "", vdir / sid / "phase1-context.json")
        return not _stage_seal_valid(state_dir, target[0], target[2], key, target[1])
    return False

def _resolve_authentic_plugin_root(repo_real: Path) -> Optional[Path]:
    for cand_fn in (lambda: resolve_roles_dir().parent, lambda: Path(os.environ.get("ONEGOV_PLUGIN_ROOT", "").strip()) if os.environ.get("ONEGOV_PLUGIN_ROOT", "").strip() else None):
        try:
            cand = cand_fn()
        except FileNotFoundError:
            cand = None
        if cand is not None and (cand / "engine" / "onegov" / "cli.py").is_file():
            return Path(os.path.realpath(str(cand)))
    if (w := shutil.which("1gov")) and not path_is_within(Path(w), repo_real)[0] and not path_is_within(wr := Path(os.path.realpath(w)), repo_real)[0]:
        return wr.parents[1] if len(wr.parents) > 1 and (wr.parents[1] / "engine" / "onegov" / "cli.py").is_file() else None
    return None

def is_authentic_1gov_invocation(toks: Sequence[str], cur: Sequence[Path], repo_real: Path) -> Tuple[bool, Optional[List[str]], Optional[str]]:
    if not toks:
        return False, None, None
    exe = strip_exe_suffix(Path(toks[0]).name.lower())
    if exe == "1gov":
        if ("/" in toks[0] or "\\" in toks[0] or toks[0].startswith("~")) and not all(is_trusted_exe_path(toks[0], c, repo_real) for c in cur):
            return False, None, f"FORBIDDEN_UNTRUSTED_1GOV_PATH: '{toks[0]}' not authentic 1gov"
        return True, list(toks[1:]), None
    if not _PY_EXE_RE.match(exe):
        return False, None, None
    has_iso, i = False, 1
    while i < len(toks) and toks[i].startswith("-") and toks[i] != "-":
        a = toks[i]
        if a == "--":
            i += 1
            break
        if a.startswith("--"):
            return False, None, None
        for j, ch in enumerate(a[1:], 1):
            if ch in _SAFE_PY_1GOV:
                has_iso |= ch == "I"
            elif ch == "m":
                mod = a[j + 1 :] if j + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else "")
                rest = list(toks[i + 1 :] if j + 1 < len(a) else toks[i + 2 :])
                if mod.lower() != "onegov.cli":
                    return False, None, None
                return (True, rest, None) if has_iso else (False, None, "FORBIDDEN_UNISOLATED_1GOV_MODULE: '-m onegov.cli' requires '-I'")
            else:
                return False, None, None
        i += 1
    if i >= len(toks):
        return False, None, None
    if not (proot := _resolve_authentic_plugin_root(repo_real)):
        return False, None, "FORBIDDEN_UNTRUSTED_1GOV_PATH: authentic plugin root unavailable"
    auth = {Path(os.path.realpath(str(proot / p))) for p in ("bin/1gov", "bin/1gov.cmd", "engine/onegov/cli.py")}
    return (True, list(toks[i + 1 :]), None) if all(Path(os.path.realpath(str(Path(toks[i]) if Path(toks[i]).is_absolute() else (c / toks[i])))) in auth for c in cur) else (False, None, None)

def check_1gov_out_target(sub_pos: Sequence[str], out_path: Path, repo_real: Path, state_real: Path, policy: Optional[Dict[str, Any]], *, is_doc_flag: bool = False) -> Optional[str]:
    log_p, phys_p = Path(os.path.normpath(str(out_path))), Path(os.path.realpath(str(out_path)))
    if is_doc_flag:
        ov = norm_rel(load_policy_docs_safe(repo_real, policy)["overview_roadmap_path"])
        in_p, rp = path_is_within(phys_p, repo_real, strict_allow=True)
        in_l, rl = path_is_within(log_p, repo_real, strict_allow=True, follow_symlinks=False)
        if sub_pos[:2] == ["converge", "assess"]:
            if not in_p or not in_l or out_path.is_symlink() or not rp or rl != rp or is_protected_governance_rel(rp) or is_protected_governance_ancestor(rp):
                return f"FORBIDDEN_1GOV_DOC_TARGET: --doc must be a non-protected path inside repo on converge assess"
            return None
        if sub_pos[:2] != ["converge", "finalize"] or not in_p or not in_l or out_path.is_symlink() or rp != ov or rl != ov or is_protected_governance_rel(ov) or is_protected_governance_ancestor(ov):
            return f"FORBIDDEN_1GOV_DOC_TARGET: --doc must match non-protected '{ov}' inside repo on converge finalize"
        return None
    if path_is_within(phys_p, repo_real)[0] or path_is_within(log_p, repo_real, follow_symlinks=False)[0]:
        return f"FORBIDDEN_1GOV_IN_REPO_OUT_TARGET: '{out_path}' cannot write inside repo"
    in_sp, rsp = path_is_within(phys_p, state_real, strict_allow=True)
    in_sl, rsl = path_is_within(log_p, state_real, strict_allow=True, follow_symlinks=False)
    if not in_sp or not in_sl or rsp is None or rsl != rsp or out_path.is_symlink():
        return f"FORBIDDEN_1GOV_OUT_TARGET: '{out_path}' must stay inside managed state_dir subdir"
    key, in_d = tuple(sub_pos[:2]), (lambda d: rsp == d or rsp.startswith(d + "/"))
    ok = (
        (key == ("index", "build") and rsp.startswith("index/")) or (key == ("codemap", "refresh") and in_d("codemap"))
        or (key == ("capsule", "build") and in_d("capsules")) or (key == ("worktree", "prepare") and in_d("worktrees"))
        or (key == ("converge", "finalize") and (rsp == "telemetry/roi.md" or rsp.startswith("telemetry/reports/")))
    )
    return None if ok else f"FORBIDDEN_1GOV_OUT_TARGET: '{rsp}' disallowed for '1gov {' '.join(key)}'"

def check_read_path_policy(ct: CanonicalTarget, cap: RoleCapability, repo_real: Path, state_real: Path, policy: Optional[Dict[str, Any]], *, pre_seal_active: bool = True, is_dir_list: bool = False) -> Optional[str]:
    _cred_names = (".env", ".netrc", "_netrc", ".npmrc", ".pypirc")
    _cred_dirs = frozenset({".ssh", ".aws", ".kube", "secrets"})
    if any(b in _cred_names or b.startswith((".env.", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")) or b.endswith((".pem", ".key")) for b in (ct.logical_path.name.lower(), ct.physical_path.name.lower())):
        return f"FORBIDDEN_SECRET_READ: reading secret file '{ct.raw}' blocked (LAW-03.1)"
    for p_chk in (ct.logical_path, ct.physical_path):
        pl = [pt.lower() for pt in p_chk.parts]
        if any(pt in _cred_dirs for pt in pl) or (len(pl) >= 2 and pl[-2] == ".docker" and pl[-1] == "config.json"):
            return f"FORBIDDEN_SECRET_READ: reading credential path '{ct.raw}' blocked (LAW-03.1)"
    rel_low = (ct.rel_path or "").lower()
    in_st, srel = path_is_within(ct.physical_path, state_real, strict_allow=True)
    in_stl, srel_log = path_is_within(ct.logical_path, state_real, strict_allow=True, follow_symlinks=False)
    srel_l, base = (srel or "").lower(), cap.base_role_id
    is_blind = base in ("reviewer", "arbitrator") or (base == "verifier" and pre_seal_active)
    for in_s, raw_s in ((in_st, srel), (in_stl, srel_log)):
        if not in_s:
            continue
        sl = (raw_s or "").lower()
        if (sl == "" and (not is_dir_list or is_blind)) or sl in _SENS_STATE or sl.startswith(("waivers/", "sessions/")) or sl == "scratch" or (sl.startswith("scratch/") and sl.endswith("/spike-meta.json")):
            return f"FORBIDDEN_SENSITIVE_STATE_READ: reading internal state '{raw_s or '<state_dir>'}' blocked (LAW-13.2)"
    in_staging = any(in_s and ((raw_s or "").lower() == "staging_handoffs" or (raw_s or "").lower().startswith("staging_handoffs/")) for in_s, raw_s in ((in_st, srel), (in_stl, srel_log)))
    probe = f"{rel_low} {srel_l} {ct.logical_path.name.lower()} {ct.physical_path.name.lower()}"
    if base == "reviewer" and (in_staging or any(kw in probe for kw in NARRATIVE_KEYWORDS)):
        return f"FORBIDDEN_REVIEWER_NARRATIVE_READ: reviewer cannot read persuasion note '{ct.raw}' (LAW-14.1)"
    if base == "verifier" and pre_seal_active and (
        in_staging
        or (in_st and (srel_l in _PRE_SEAL_FILES or srel_l == "handoffs" or srel_l.startswith("handoffs/") or srel_l == "capsules" or srel_l.startswith("capsules/review")))
        or any(kw in probe for kw in (*NARRATIVE_KEYWORDS, "diff-capsule", "review-capsule")) or bool(re.search(r"(?:build|test)[^/\s]*log", probe))
    ):
        return f"FORBIDDEN_VERIFIER_PRE_SEAL_READ: verifier blocked from '{ct.raw}' before Phase 1 seal (LAW-14.2)"
    if base == "arbitrator":
        if ct.in_repo and ct.rel_path and (ct.rel_path in (".1gov/policy.yaml", *_ARB_BUNDLED) or any(glob_match(ct.rel_path, g) for g in resolve_sdd_doc_globs(policy, repo_real))):
            return None
        if in_st and srel and (srel.startswith("capsules/review/") or srel in _ARB_STATE or (srel.startswith("evidence/") and srel.endswith("/phase1-seal.json"))):
            return None
        if (proot := _resolve_authentic_plugin_root(repo_real)) is not None and path_is_within(ct.physical_path, proot, strict_allow=True)[1] in _ARB_BUNDLED:
            return None
        return f"FORBIDDEN_ARBITRATOR_READ_SCOPE: arbitrator restricted to 4 appeal sources ('{ct.raw}') (LAW-15.3)"
    return None

__all__ = [
    "EXTENDABLE_ROLES", "NARRATIVE_KEYWORDS", "ROLE_1GOV_RBAC", "ROLE_ORDER", "RoleCapability", "TIER_ORDER",
    "_BASE_1GOV", "_BOOL_FLAGS", "_DEFAULT_DOCS", "_ONE_WORD", "_OP_1GOV", "_OWNER_PAIRS", "_OWNER_SINGLE", "_SENS_STATE",
    "bind_session_role", "check_1gov_out_target", "check_1gov_role_rbac", "check_read_path_policy",
    "extract_1gov_sub_pos", "is_authentic_1gov_invocation", "is_pure_1gov_help_or_version",
    "is_verifier_pre_seal_active", "load_effective_capability", "load_policy_docs_safe", "load_role_capability",
    "load_role_profile", "record_pending_delegation", "resolve_active_spike_workdir", "resolve_active_spike_workdirs",
    "resolve_roles_dir", "resolve_sdd_doc_globs", "resolve_session_role_lease", "resolve_write_globs", "write_spike_meta",
]
