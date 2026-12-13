from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from onegov.public_hygiene import BUILTIN_INTERNAL_TOKEN_SPECS, find_internal_token_hit, find_personal_path_hit
from onegov.public_hygiene_git import PERSONAL_EMAIL_DOMAINS, check_author_identity, resolve_history_ranges

_UDIR, _HDIR, _HARN = "Us" + "ers", "ho" + "me", "acme-dev" + "-harness"
_ST_DIR, _HEX12, _BS = ".local/state/" + "1gov/", ("012345" + "6789ab", "ABCDEF" + "012345"), chr(92)
_PREFIXES = ("~", "$HOME", "${HOME}")
_PATH_KINDS = ("posix_priv", "posix_exempt", "win_priv", "win_exempt", "state_hash", "state_placeholder", "dev_harness", "ws_priv", "ws_exempt")
_TOKEN_CASES: Tuple[Tuple[Optional[str], str, str], ...] = (
    ("TASK_V_ID", "TASK-" + "V23-01", "all"), ("DEF_INTERNAL_ID", "DEF-" + "DISC-01", "all"),
    ("RATCHET_NUM_ID", "RAT" + "CHET01", "all"), ("SPEC_CRIT_ID", "CRIT-" + "SPEC-01", "all"),
    ("ROUND_Z_ID", "R12-" + "Z3", "all"), ("PILOT_TCX_ID", "T1" + "-04", "all"),
    ("STAGE_V_ID", "STAGE-" + "V23-DISC", "all"), ("PILOT_RANGE_E", "E1" + "-E9", "all"),
    ("PILOT_ROUND_VI", "V" + chr(242) + "ng 2", "all"), ("PILOT_KEYWORD", "Post-" + "Pilot", "all"),
    ("INTERNAL_TEST_REF", "tests/" + "test_router.py", "no_tests_dir"),
    ("BARRIER_B_TAG", "(" + "B1)", "all"), ("INTERNAL_AUDIT_CODE", "(" + "N12)", "all"),
    ("RUNTIME_INT_TAG", "(" + "INT-004)", "non_template"),
    (None, "TASK-* and TASK-001", "clean"), (None, "DEF-* and Ratchet", "clean"),
    (None, "(LAW-03.1) protocol", "clean"), (None, "ratchet-verify.py", "clean"),
)
_ALLOWED_MAP: Dict[str, Tuple[str, ...]] = {"none": (), "noreply_only": ("*@users.noreply.github.com",), "allow_gmail": ("*@gmail.com",)}
_FORBID_MAP: Dict[str, Tuple[str, ...]] = {"none": (), "priv_pat": ("*private*",)}
_NOREPLY_ENDINGS = ("@users.noreply.github.com", "@users.noreply.gitlab.com")

def _build_path_sample(kind: str, prefix: str, variant: int) -> Tuple[str, bool]:
    table = {
        "posix_priv": (f"/{_UDIR}/alice/work" if variant == 0 else f"file:///{_HDIR}/bob/repo", True),
        "posix_exempt": (f"/{_UDIR}/user/proj" if variant == 0 else f"/{_HDIR}/docs.html", False),
        "win_priv": (f"C:{_BS}{_UDIR}{_BS}alice{_BS}repo", True),
        "win_exempt": (f"C:{_BS}{_UDIR}{_BS}example{_BS}repo", False),
        "state_hash": (f"{prefix}/{_ST_DIR}{_HEX12[variant]}/state.json", True),
        "state_placeholder": (f"{prefix}/{_ST_DIR}<sha256-12>/s.json" if variant == 0 else f"{prefix}/.local/bin", False),
        "dev_harness": (f"{prefix}/.local/share/{_HARN}/spec.md", True),
        "ws_priv": (f"{prefix}/Documents/client-alpha/plan.md" if variant == 0 else f"{prefix}/Projects/private-corp/run.sh", True),
        "ws_exempt": (f"{prefix}/Documents/example/demo.md" if variant == 0 else f"{prefix}/Code/du-an/app.py", False),
    }
    return table[kind]

def _path_eval(kind: str, prefix: str, variant: int) -> bool:
    return find_personal_path_hit(_build_path_sample(kind, prefix, variant)[0]) is not None

def _path_soundness(kind: str, prefix: str, variant: int) -> bool:
    if kind not in _PATH_KINDS or prefix not in _PREFIXES or variant not in (0, 1):
        return False
    sample, expect_hit = _build_path_sample(kind, prefix, variant)
    hit = find_personal_path_hit(sample)
    return (isinstance(hit, str) and bool(hit) and hit in sample) if expect_hit else (hit is None)

def _path_generic_cli_exempt(kind: str, prefix: str, variant: int) -> bool:
    if kind not in _PATH_KINDS or prefix not in _PREFIXES or variant not in (0, 1):
        return False
    return all(find_personal_path_hit(s) is None for s in (f"{prefix}/.claude/", f"{prefix}/.gemini/", f"{prefix}/.config/1gov/waiver.key", "Path.home()"))

def _token_eval(case_idx: int, rel: str, include_test_refs: bool) -> Optional[str]:
    hit = find_internal_token_hit(_TOKEN_CASES[case_idx][1], rel=rel, include_test_refs=include_test_refs)
    return hit[0] if hit else None

def _token_14_pattern_sound(case_idx: int, rel: str, include_test_refs: bool) -> bool:
    if not isinstance(case_idx, int) or not (0 <= case_idx < len(_TOKEN_CASES)) or not isinstance(rel, str):
        return False
    spec_tags = [tag for tag, _, _ in BUILTIN_INTERNAL_TOKEN_SPECS]
    if len(spec_tags) != 14 or len(set(spec_tags)) != 14:
        return False
    exp_tag, text, scope = _TOKEN_CASES[case_idx]
    hit = find_internal_token_hit(text, rel=rel, include_test_refs=include_test_refs)
    is_tpl = rel.startswith("skills/") and "/templates/" in rel
    should_hit = exp_tag is not None and not ((scope == "no_tests_dir" and not include_test_refs) or (scope == "non_template" and is_tpl))
    return (hit is not None and hit[0] == exp_tag and hit[1] in text) if should_hit else (hit is None)

def _token_self_hosting_and_tag_bijection(case_idx: int, rel: str, include_test_refs: bool) -> bool:
    if not isinstance(case_idx, int) or not (0 <= case_idx < len(_TOKEN_CASES)) or not isinstance(include_test_refs, bool):
        return False
    if [t for t, _, _ in BUILTIN_INTERNAL_TOKEN_SPECS] != [t for t, _, s in _TOKEN_CASES if s != "clean"]:
        return False
    return find_internal_token_hit("(" + "INT-001)", rel="skills/1gov-plan/templates/req.md", include_test_refs=True) is None

def _ident_eval(name: str, email: str, allowed_key: str, forbid_key: str, block_personal: bool) -> Optional[str]:
    res = check_author_identity(name, email, allowed_emails=_ALLOWED_MAP[allowed_key], forbidden_patterns=_FORBID_MAP[forbid_key], block_personal_emails=block_personal)
    return res[0] if res else None

def _ident_precedence_and_norm(name: str, email: str, allowed_key: str, forbid_key: str, block_personal: bool) -> bool:
    if allowed_key not in _ALLOWED_MAP or forbid_key not in _FORBID_MAP or not isinstance(block_personal, bool):
        return False
    code, low_n, norm_e = _ident_eval(name, email, allowed_key, forbid_key, block_personal), name.strip().lower(), email.strip().lower()
    if forbid_key == "priv_pat" and ("private" in low_n or "private" in norm_e):
        return code == "PUBLIC_HYGIENE_FORBIDDEN_AUTHOR"
    is_allow = (allowed_key == "noreply_only" and norm_e.endswith("@users.noreply.github.com")) or (allowed_key == "allow_gmail" and norm_e.endswith("@gmail.com"))
    if allowed_key != "none" and not is_allow:
        return code == "PUBLIC_HYGIENE_UNLISTED_AUTHOR_EMAIL"
    dom = norm_e.rsplit("@", 1)[-1] if "@" in norm_e else ""
    if block_personal and not is_allow and norm_e and not any(norm_e.endswith(s) for s in _NOREPLY_ENDINGS) and dom in PERSONAL_EMAIL_DOMAINS:
        return code == "PUBLIC_HYGIENE_PERSONAL_EMAIL"
    return code is None

def _ident_all_personal_domains(name: str, email: str, allowed_key: str, forbid_key: str, block_personal: bool) -> bool:
    if allowed_key not in _ALLOWED_MAP or forbid_key not in _FORBID_MAP or len(PERSONAL_EMAIL_DOMAINS) != 18:
        return False
    if name == "Release Bot" and email == "ops@yahoo.com" and allowed_key == "none" and forbid_key == "none" and block_personal:
        for d in PERSONAL_EMAIL_DOMAINS:
            r_blk = check_author_identity("Dev", f" User@{d.upper()} ", block_personal_emails=True)
            r_ok = check_author_identity("Dev", f"User@{d}", allowed_emails=(f"*@{d}",), block_personal_emails=True)
            if not (r_blk and r_blk[0] == "PUBLIC_HYGIENE_PERSONAL_EMAIL" and r_ok is None):
                return False
    return True

def _range_eval(rev_range: str) -> Tuple[int, bool]:
    ranges, err = resolve_history_ranges(".", rev_range=rev_range)
    return (len(ranges), err is None)

def _range_fail_closed(rev_range: Any) -> bool:
    if not isinstance(rev_range, str):
        return False
    ranges, err = resolve_history_ranges(".", rev_range=rev_range)
    raw = rev_range.strip()
    parts = [p.strip() for p in raw.split(",")] if raw else []
    valid = bool(parts) and all(t and not t.startswith(("-", "^")) and not any(c.isspace() or ord(c) < 32 for c in t) for t in parts)
    return (err is None and ranges == parts) if valid else (ranges == [] and isinstance(err, str) and bool(err))

V4_PROOFS: List[Dict[str, Any]] = [
    {
        "name": "home_and_workspace_path_soundness", "kind": "exhaustive",
        "domain": {"kind": _PATH_KINDS, "prefix": _PREFIXES, "variant": (0, 1)}, "fn": _path_eval,
        "axioms": {"private_blocked_and_exempt_allowed": _path_soundness, "generic_cli_home_exempt": _path_generic_cli_exempt},
        "falsifying_inputs": [{"kind": "invalid_kind", "prefix": "~", "variant": 0}],
    },
    {
        "name": "internal_token_14_pattern_soundness", "kind": "exhaustive",
        "domain": {"case_idx": tuple(range(len(_TOKEN_CASES))), "rel": ("engine/onegov/sample.py", "skills/1gov-plan/templates/spec.md"), "include_test_refs": (False, True)},
        "fn": _token_eval,
        "axioms": {"all_14_patterns_and_scopes_exact": _token_14_pattern_sound, "self_hosting_and_tag_bijection": _token_self_hosting_and_tag_bijection},
        "falsifying_inputs": [{"case_idx": -1, "rel": "bad.py", "include_test_refs": False}],
    },
    {
        "name": "author_committer_identity_soundness", "kind": "exhaustive",
        "domain": {
            "name": ("Alice Dev", "  PRIVATE-USER  ", "Release Bot"),
            "email": ("  Dev@GMAIL.COM ", "ops@yahoo.com", "123+bot@users.noreply.github.com", "456+bot@users.noreply.gitlab.com", "dev@corp.example", "  "),
            "allowed_key": ("none", "noreply_only", "allow_gmail"), "forbid_key": ("none", "priv_pat"), "block_personal": (False, True),
        },
        "fn": _ident_eval,
        "axioms": {"precedence_and_email_normalization": _ident_precedence_and_norm, "all_18_personal_domains_fail_closed": _ident_all_personal_domains},
        "falsifying_inputs": [{"name": "x", "email": "x@x", "allowed_key": "bogus", "forbid_key": "none", "block_personal": True}],
    },
    {
        "name": "rev_range_fail_closed_soundness", "kind": "exhaustive",
        "domain": ("main..HEAD", "a..b, c..d", "HEAD", "", "  ", "--exec=sh", "-n", "a..b,--all", "^HEAD", "a..b, ", "a b", "a" + chr(10) + "b", "a" + chr(0) + "b"),
        "fn": _range_eval,
        "axioms": {"flag_caret_ctrl_empty_fail_closed": _range_fail_closed},
        "falsifying_inputs": [123],
    },
]
