from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from onegov.common import decode_bytes_with_bom, glob_match, run_git
from onegov.public_hygiene_git import (
    PERSONAL_EMAIL_DOMAINS, check_author_identity, collect_target_files,
    read_target_bytes, resolve_history_ranges, scan_commit_diff_and_binaries,
    scan_commit_forbidden_paths, scan_commit_metadata_and_messages,
)

_EXEMPT_HOME_USERS = frozenset({"user", "username", "yourname", "example", "runner", "ubuntu", "ci", "app"})
_EXEMPT_WORKSPACE_NAMES = frozenset({
    "example", "my-project", "your-project", "my-app", "your-app",
    "project", "repo", "demo", "sample", "workspace", "app", "du-an",
})
_GENERIC_HARNESS_NAMES = frozenset({"tests", "harness", "test-harness", "external-tests"})
_POSIX_HOME_RE = re.compile(
    r"(?:(?P<uri>file://(?:localhost)?)|(?<![A-Za-z0-9._/\\-]))"
    r"/(?P<root>Users|home)/(?P<user>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(?=/|$|[\s\"'`),;:\]}])"
)
_WIN_HOME_RE = re.compile(
    r"(?:file://(?:localhost)?/)?(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)"
    r"(?P<user>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(?=\\\\|\\|/|$|[\s\"'`),;:\]}])",
    re.IGNORECASE,
)
_HOME_PREFIX = r"(?:(?<![A-Za-z0-9._/\\-])~|\$\{?HOME\}?|%USERPROFILE%|\$\{?USERPROFILE\}?)"
_HOME_STATE_HASH_RE = re.compile(rf"{_HOME_PREFIX}[/\\]\.local[/\\]state[/\\]1gov[/\\][0-9a-fA-F]{{12}}(?=[/\\]|$|[\s\"'`),;:\]}}])", re.IGNORECASE)
_DEV_HARNESS_RE = re.compile(rf"(?:{_HOME_PREFIX}[/\\]\.local[/\\]share[/\\]|/[A-Za-z0-9._/-]+/)?[A-Za-z0-9._-]+-dev-harness\b", re.I)
_HOME_PRIVATE_WORKSPACE_RE = re.compile(
    rf"{_HOME_PREFIX}[/\\](?:Documents|Desktop|Downloads|Projects|Workspaces?|Code)[/\\](?P<proj>[A-Za-z0-9][A-Za-z0-9._-]{{0,63}})(?=[/\\]|$|[\s\"'`),;:\]}}])",
    re.IGNORECASE,
)
BUILTIN_INTERNAL_TOKEN_SPECS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    ("TASK_V_ID", re.compile(r"\bTASK-" r"V\d+[A-Za-z0-9._-]*\b"), "all"),
    ("DEF_INTERNAL_ID", re.compile(r"\bDEF-(?:" r"DISC|BLIND|PLAN|AUDIT|PILOT|V\d+)[A-Za-z0-9._-]*\b"), "all"),
    ("RATCHET_NUM_ID", re.compile(r"\bRAT" r"CHET-?\d+[A-Za-z0-9._-]*\b"), "all"),
    ("SPEC_CRIT_ID", re.compile(r"\b(?:CRIT|HIGH|MED)-" r"SPEC-\d+\b"), "all"),
    ("ROUND_Z_ID", re.compile(r"\bR\d+-" r"Z[A-Za-z0-9._-]*\b"), "all"),
    ("PILOT_TCX_ID", re.compile(r"\b(?:T1|CX)" r"-\d+[A-Za-z0-9._-]*\b"), "all"),
    ("STAGE_V_ID", re.compile(r"\bSTAGE-" r"V\d+[A-Za-z0-9._-]*\b"), "all"),
    ("PILOT_RANGE_E", re.compile(r"\bE\d+[" "\u2013" r"-]E\d+\b"), "all"),
    ("PILOT_ROUND_VI", re.compile(r"(?i)\bV" "\u00f2" r"ng\s+\d+\b"), "all"),
    ("PILOT_KEYWORD", re.compile(r"(?i)\bPost-" r"Pilot\b|\bDOG" r"FOOD-\d+\b|(?:(?<![A-Za-z])|_)dog" r"food(?:ing|ed)?(?:(?![A-Za-z])|_)"), "all"),
    ("INTERNAL_TEST_REF", re.compile(r"\btests/" r"test_[A-Za-z0-9_.-]+"), "no_tests_dir"),
    ("BARRIER_B_TAG", re.compile(r"\(" r"B[12](?:/B[12])?\)|\bBar" r"rier\s+B\+"), "all"),
    ("INTERNAL_AUDIT_CODE", re.compile(r"\bI\d+/I\d+\b|\bI\d+-[A-Z]\b|\(N\d+\)|\bGit\s+c" "\u00f4" r"\s+l" "\u1ead" r"p\s+G\d+\b|\(G\d+[a-z]?(?:/[A-Z0-9._-]+)?\)"), "all"),
    ("RUNTIME_INT_TAG", re.compile(r"\(" r"INT-\d+\)"), "non_template"),
)
_BINARY_SCAN_LIMIT = 2 * 1024 * 1024
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_UTF16BE_RUN_RE = re.compile(rb"(?:\x00[\x20-\x7e]){4,}")
_MAX_VIOLATIONS = 200
_POLICY_REL = ".1gov/policy.yaml"


def _clip(text: str, limit: int = 120) -> str:
    s = " ".join((text or "").strip().split())
    return s if len(s) <= limit else (s[: limit - 3] + "...")


def _add_violation(
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
    code: str, scope: str, location: str, snippet: str, fix_hint: str,
) -> None:
    if len(violations) >= _MAX_VIOLATIONS or (key := (code, scope, location)) in seen:
        return
    seen.add(key)
    violations.append({"code": code, "scope": scope, "location": location, "snippet": _clip(snippet), "fix_hint": fix_hint})


def find_personal_path_hit(line: str, *, check_dev_harness: bool = True) -> Optional[str]:
    for m in _POSIX_HOME_RE.finditer(line):
        user = m.group("user")
        if user.lower() in _EXEMPT_HOME_USERS:
            continue
        if m.group("root") == "home" and not m.group("uri") and line[m.end() : m.end() + 1] != "/" and "." in user:
            continue
        return m.group(0)
    for m in _WIN_HOME_RE.finditer(line):
        if m.group("user").lower() not in _EXEMPT_HOME_USERS:
            return m.group(0)
    if m := _HOME_STATE_HASH_RE.search(line):
        return m.group(0)
    if check_dev_harness and (m := _DEV_HARNESS_RE.search(line)):
        return m.group(0)
    for m in _HOME_PRIVATE_WORKSPACE_RE.finditer(line):
        if m.group("proj").lower() not in _EXEMPT_WORKSPACE_NAMES:
            return m.group(0)
    return None


_find_personal_path_hit = find_personal_path_hit


def find_internal_token_hit(line: str, *, rel: str = "", include_test_refs: bool = False) -> Optional[Tuple[str, str]]:
    is_tpl = rel.startswith("skills/") and "/templates/" in rel
    for tag, pattern, scope in BUILTIN_INTERNAL_TOKEN_SPECS:
        if (scope == "no_tests_dir" and not include_test_refs) or (scope == "non_template" and is_tpl):
            continue
        if m := pattern.search(line):
            return (tag, m.group(0))
    return None


def _extract_harness_terms(policy: Dict[str, Any]) -> List[Tuple[str, str]]:
    ver = policy.get("verification") if isinstance(policy, dict) and isinstance(policy.get("verification"), dict) else {}
    raw_val = str(ver.get("external_test_harness_dir") or "").strip().rstrip("/\\")
    if not raw_val:
        return []
    out: List[Tuple[str, str]] = [(raw_val, raw_val.lower())]
    base = Path(raw_val).name.strip()
    if len(base) >= 8 and base.lower() not in _GENERIC_HARNESS_NAMES and base.lower() != raw_val.lower():
        out.append((base, base.lower()))
    return out


def _scan_text_lines(
    text: str, *, scope: str, loc_prefix: str, rel: str, block_personal: bool,
    block_tokens: bool, include_test_refs: bool,
    terms: Sequence[Tuple[str, str]], harness_terms: Sequence[Tuple[str, str]],
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]], check_terms: bool = True,
) -> None:
    p_hint = (
        "Rewrite or squash outgoing commit history to remove concrete home path (LAW-03.1)." if scope == "commit_diff"
        else "Replace concrete home path with Path.home(), $HOME, or a generic user placeholder (LAW-03.1)."
    )
    t_hint = (
        "Rewrite or squash outgoing commit history to remove configured redaction term (LAW-03.1)." if scope == "commit_diff"
        else "Remove or redact policy-configured redaction term from public surface (LAW-03.1)."
    )
    k_hint = "Scrub internal audit, pilot, or dev-tracking token to neutral protocol language (LAW-03.1)."
    for idx, line in enumerate(text.splitlines(), 1):
        if len(violations) >= _MAX_VIOLATIONS:
            return
        low = line.lower()
        if block_personal:
            if hit := find_personal_path_hit(line, check_dev_harness=check_terms):
                _add_violation(violations, seen, "PUBLIC_HYGIENE_PERSONAL_PATH", scope, f"{loc_prefix}:{idx}", hit, p_hint)
            if check_terms and (raw_h := next((r for r, l in harness_terms if l in low), None)):
                _add_violation(violations, seen, "PUBLIC_HYGIENE_PERSONAL_PATH", scope, f"{loc_prefix}:{idx}", f"matched configured dev-harness path ({len(raw_h)} chars)", p_hint)
        if check_terms and (raw_t := next((r for r, l in terms if l in low), None)):
            _add_violation(violations, seen, "PUBLIC_HYGIENE_REDACTION_TERM", scope, f"{loc_prefix}:{idx}", f"matched configured redaction term ({len(raw_t)} chars)", t_hint)
        if block_tokens and (thit := find_internal_token_hit(line, rel=rel, include_test_refs=include_test_refs)):
            _add_violation(violations, seen, "PUBLIC_HYGIENE_INTERNAL_TOKEN", scope, f"{loc_prefix}:{idx}", f"{thit[0]}: {thit[1]}", k_hint)


def _filter_utf16_runs(primary: Sequence[Tuple[int, int, str]], other: Sequence[Tuple[int, int, str]]) -> List[str]:
    out, j, m = [], 0, len(other)
    for s, e, txt in primary:
        while j < m and other[j][1] <= s:
            j += 1
        k = j
        while k < m and other[k][0] < e and (other[k][1] - other[k][0]) <= (e - s):
            k += 1
        if not (k < m and other[k][0] < e):
            out.append(txt)
    return out


def _extract_binary_runs(raw_b: bytes) -> List[str]:
    chunk = raw_b[:_BINARY_SCAN_LIMIT]
    runs = [m.group(0).decode("ascii") for m in _ASCII_RUN_RE.finditer(chunk)]
    le = [(m.start(), m.end(), m.group(0)[0::2].decode("ascii")) for m in _UTF16LE_RUN_RE.finditer(chunk)]
    be = [(m.start(), m.end(), m.group(0)[1::2].decode("ascii")) for m in _UTF16BE_RUN_RE.finditer(chunk)]
    runs.extend(_filter_utf16_runs(le, be))
    runs.extend(_filter_utf16_runs(be, le))
    return list(dict.fromkeys(runs))


def _scan_raw_blob(
    raw_b: bytes, *, scope: str, loc_prefix: str, rel: str, block_personal: bool,
    block_tokens: bool, include_test_refs: bool,
    terms: Sequence[Tuple[str, str]], harness_terms: Sequence[Tuple[str, str]],
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]], check_terms: bool = True,
) -> None:
    txt = decode_bytes_with_bom(raw_b)
    if txt is not None:
        _scan_text_lines(txt, scope=scope, loc_prefix=loc_prefix, rel=rel, block_personal=block_personal, block_tokens=block_tokens, include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms, violations=violations, seen=seen, check_terms=check_terms)
        if "\x00" not in txt:
            return
    if runs := _extract_binary_runs(raw_b):
        _scan_text_lines("\n".join(runs), scope=scope, loc_prefix=f"{loc_prefix}:bin", rel=rel, block_personal=block_personal, block_tokens=block_tokens, include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms, violations=violations, seen=seen, check_terms=check_terms)


def _scan_history_ranges(
    repo_root: Path, hist_ranges: Sequence[str], *, forb_globs: Sequence[str],
    allowed_emails: Sequence[str], forbidden_authors: Sequence[str], block_personal_emails: bool,
    block_personal: bool, block_tokens: bool, include_test_refs: bool,
    terms: Sequence[Tuple[str, str]], harness_terms: Sequence[Tuple[str, str]],
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
) -> int:
    scanned_commits, seen_commits = 0, set()
    def _blob_cb(raw_b: bytes, loc_prefix: str, rel: str) -> None:
        _scan_raw_blob(raw_b, scope="commit_diff", loc_prefix=loc_prefix, rel=rel, block_personal=block_personal, block_tokens=block_tokens, include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms, violations=violations, seen=seen, check_terms=(rel != _POLICY_REL))
    for rr in hist_ranges:
        if not scan_commit_forbidden_paths(repo_root, rr, forb_globs, _add_violation, violations, seen):
            continue
        scanned_commits += scan_commit_metadata_and_messages(
            repo_root, rr, allowed_emails=allowed_emails, forbidden_patterns=forbidden_authors,
            block_personal_emails=block_personal_emails, block_personal_paths=block_personal,
            block_internal_tokens=block_tokens, include_test_refs=include_test_refs,
            terms=terms, harness_terms=harness_terms, find_personal_fn=find_personal_path_hit,
            find_token_fn=find_internal_token_hit, add_vio_fn=_add_violation,
            violations=violations, seen=seen, seen_commits=seen_commits,
        )
        if ("PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "git_history", rr) not in seen:
            scan_commit_diff_and_binaries(
                repo_root, rr, block_personal_paths=block_personal, block_internal_tokens=block_tokens,
                include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms,
                find_personal_fn=find_personal_path_hit, find_token_fn=find_internal_token_hit,
                scan_blob_fn=_blob_cb, add_vio_fn=_add_violation, violations=violations, seen=seen,
            )
    return scanned_commits


def scan_public_hygiene(
    repo_root: Path, policy: Dict[str, Any], *,
    base_ref: Optional[str] = None, staged: bool = False,
    scan_history: Optional[bool] = None, release_check: bool = False, rev_range: Optional[str] = None,
) -> Dict[str, Any]:
    ph = policy.get("public_hygiene") if isinstance(policy, dict) and isinstance(policy.get("public_hygiene"), dict) else {}
    if not bool(ph.get("enabled", True)) and not release_check:
        return {"gate_id": "v1-public-hygiene", "passed": True, "skipped": True, "scanned_files": 0, "scanned_commits": 0, "violations": []}
    block_personal = bool(ph.get("block_personal_paths", True))
    block_tokens = bool(ph.get("block_internal_tokens", True)) or release_check
    has_tests = (repo_root / "tests").is_dir() and bool((run_git(repo_root, ["ls-files", "--", "tests"]).stdout or "").strip())
    include_test_refs = bool(ph.get("block_internal_test_refs", False)) or (release_check and not has_tests)
    forb_globs = [str(g).strip() for g in (ph.get("forbidden_paths") or []) if str(g).strip()]
    terms = [(t, t.lower()) for raw in (ph.get("redaction_terms") or []) if (t := str(raw).strip())]
    harness_terms = _extract_harness_terms(policy)
    allowed_emails = [str(e).strip() for e in (ph.get("allowed_author_emails") or []) if str(e).strip()]
    forbidden_authors = [str(p).strip() for p in (ph.get("forbidden_author_patterns") or []) if str(p).strip()]
    block_personal_emails = bool(release_check) and bool(ph.get("block_personal_emails_on_release", True))
    violations: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str, str]] = set()
    want_hist = True if rev_range is not None else (bool(scan_history) if scan_history is not None else bool(ph.get("scan_commit_history", True)))
    hist_ranges: List[str] = []
    if want_hist:
        hist_ranges, h_err = resolve_history_ranges(repo_root, base_ref=base_ref, staged=staged, release_check=release_check, rev_range=rev_range)
        if h_err:
            _add_violation(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "git_history", str(rev_range or base_ref or "HEAD"), h_err, "Pass a valid non-flag git revision range or base_ref (LAW-03.1).")
            return {"gate_id": "v1-public-hygiene", "passed": False, "scanned_files": 0, "scanned_commits": 0, "violations": violations}
    files, file_scope, f_err = collect_target_files(repo_root, base_ref=base_ref, staged=staged, release_check=release_check)
    if f_err:
        _add_violation(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", file_scope, str(base_ref or "HEAD"), f_err, "Ensure repository git state and base_ref are valid before running hygiene scan (LAW-03.1).")
        return {"gate_id": "v1-public-hygiene", "passed": False, "scanned_files": 0, "scanned_commits": 0, "violations": violations}
    scanned_files = 0
    for rel in files:
        if any(glob_match(rel, g) for g in forb_globs):
            _add_violation(violations, seen, "PUBLIC_HYGIENE_FORBIDDEN_PATH", file_scope, rel, rel, "Remove or exclude forbidden path before merge or public release (LAW-03.1).")
        raw_b, rerr = read_target_bytes(repo_root, rel, staged=(staged and not release_check))
        if rerr:
            _add_violation(violations, seen, "PUBLIC_HYGIENE_READ_ERROR", file_scope, rel, rerr, "Ensure file is readable or remove dangling entry (LAW-03.1).")
        elif raw_b is not None:
            scanned_files += 1
            _scan_raw_blob(raw_b, scope=file_scope, loc_prefix=rel, rel=rel, block_personal=block_personal, block_tokens=block_tokens, include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms, violations=violations, seen=seen, check_terms=(rel != _POLICY_REL))
    scanned_commits = _scan_history_ranges(
        repo_root, hist_ranges, forb_globs=forb_globs, allowed_emails=allowed_emails,
        forbidden_authors=forbidden_authors, block_personal_emails=block_personal_emails,
        block_personal=block_personal, block_tokens=block_tokens, include_test_refs=include_test_refs,
        terms=terms, harness_terms=harness_terms, violations=violations, seen=seen,
    ) if hist_ranges else 0
    return {"gate_id": "v1-public-hygiene", "passed": not violations, "scanned_files": scanned_files, "scanned_commits": scanned_commits, "violations": violations}


__all__ = [
    "BUILTIN_INTERNAL_TOKEN_SPECS", "PERSONAL_EMAIL_DOMAINS",
    "check_author_identity", "collect_target_files", "find_internal_token_hit",
    "find_personal_path_hit", "read_target_bytes", "resolve_history_ranges",
    "scan_commit_diff_and_binaries", "scan_commit_forbidden_paths",
    "scan_commit_metadata_and_messages", "scan_public_hygiene",
]
