from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from onegov.common import glob_match, norm_rel, run_git

PERSONAL_EMAIL_DOMAINS: FrozenSet[str] = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com", "outlook.com",
    "live.com", "msn.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com",
    "aol.com", "zoho.com", "yandex.ru", "qq.com", "163.com",
})
_NOREPLY_SUFFIXES = ("@users.noreply.github.com", "@users.noreply.gitlab.com")
_COMMIT_MSG_NOISE_RE = re.compile(
    r"(?i)(?:^\s*(?:wip|fixup!|squash!|amend!|tmp|temp)\s*(?:[:!\-/\s]|$)|\b(?:do\s+not\s+merge|don't\s+merge|dont\s+merge|dnm)\b)"
)
_COMMIT_HDR_PREFIX, _BIN_COMMIT_HDR = "\x00COMMIT:", "\x01COMMIT:"
_MAX_VIOLATIONS, _POLICY_REL = 200, ".1gov/policy.yaml"
_SCOPE_HINT = "Pass a valid non-flag git revision range or commit tip and verify repository history (LAW-03.1)."
_PATH_HINT = "Rewrite or squash outgoing commit history to remove concrete home or dev-harness path (LAW-03.1)."
_TERM_HINT = "Rewrite or squash outgoing commit history to remove configured redaction term (LAW-03.1)."
_TOKEN_HINT = "Rewrite or squash outgoing commit history to remove internal audit/pilot tokens (LAW-03.1)."

def check_author_identity(
    name: str, email: str, *, allowed_emails: Sequence[str] = (),
    forbidden_patterns: Sequence[str] = (), block_personal_emails: bool = True,
) -> Optional[Tuple[str, str]]:
    low_name, norm_email = (name or "").strip().lower(), (email or "").strip().lower()
    for pat in (str(p).strip().lower() for p in forbidden_patterns if str(p).strip()):
        if fnmatch.fnmatchcase(low_name, pat) or fnmatch.fnmatchcase(norm_email, pat):
            return ("PUBLIC_HYGIENE_FORBIDDEN_AUTHOR", f"identity matched forbidden pattern '{pat}'")
    norm_allowed = [str(p).strip().lower() for p in allowed_emails if str(p).strip()]
    is_allowed = bool(norm_allowed) and any(fnmatch.fnmatchcase(norm_email, pat) for pat in norm_allowed)
    if norm_allowed and not is_allowed:
        return ("PUBLIC_HYGIENE_UNLISTED_AUTHOR_EMAIL", f"email '{norm_email or '<empty>'}' not in allowed_author_emails")
    if block_personal_emails and not is_allowed and norm_email and not any(norm_email.endswith(s) for s in _NOREPLY_SUFFIXES):
        domain = norm_email.rsplit("@", 1)[-1] if "@" in norm_email else ""
        if domain in PERSONAL_EMAIL_DOMAINS:
            return ("PUBLIC_HYGIENE_PERSONAL_EMAIL", f"personal consumer email domain '@{domain}' blocked on public release")
    return None

def resolve_history_ranges(
    repo_root: Path, *, base_ref: Optional[str] = None, staged: bool = False,
    release_check: bool = False, rev_range: Optional[str] = None,
) -> Tuple[List[str], Optional[str]]:
    if rev_range is not None:
        raw = str(rev_range).strip()
        if not raw:
            return [], "rev_range is empty"
        ranges: List[str] = []
        for part in raw.split(","):
            tok = part.strip()
            if not tok or tok.startswith("-") or tok.startswith("^") or any(c.isspace() or ord(c) < 32 for c in tok):
                return [], f"unsafe or invalid rev_range token: {tok!r}"
            ranges.append(tok)
        return ranges, None
    if run_git(repo_root, ["rev-parse", "--verify", "--quiet", "HEAD"]).returncode != 0:
        return [], None
    if release_check:
        if base_ref and base_ref not in ("HEAD", "--cached", "STAGED"):
            return ([], f"unsafe base_ref: {base_ref!r}") if str(base_ref).startswith("-") else ([f"{base_ref}..HEAD"], None)
        if run_git(repo_root, ["rev-parse", "--verify", "--quiet", "origin/main"]).returncode == 0:
            return ["origin/main..HEAD"], None
        if run_git(repo_root, ["rev-parse", "--verify", "--quiet", "main"]).returncode == 0:
            mb, hd = run_git(repo_root, ["merge-base", "HEAD", "main"]), run_git(repo_root, ["rev-parse", "HEAD"])
            if mb.returncode == 0 and hd.returncode == 0 and mb.stdout.strip() and mb.stdout.strip() != hd.stdout.strip():
                return [f"{mb.stdout.strip()}..HEAD"], None
        return ["HEAD"], None
    if not staged and base_ref and base_ref not in ("HEAD", "--cached", "STAGED"):
        return ([], f"unsafe base_ref: {base_ref!r}") if str(base_ref).startswith("-") else ([f"{base_ref}..HEAD"], None)
    return [], None

def _git_z_list(repo_root: Path, args: Sequence[str], label: str) -> Tuple[List[str], Optional[str]]:
    proc = run_git(repo_root, args)
    if proc.returncode != 0:
        return [], f"{label} failed: {(proc.stderr or '').strip() or proc.returncode}"
    return [p for p in (proc.stdout or "").split("\x00") if p], None

def _not_specify(rel: str) -> bool:
    return bool(rel) and rel != ".specify" and not rel.startswith(".specify/")

def collect_target_files(
    repo_root: Path, *, base_ref: Optional[str], staged: bool, release_check: bool,
) -> Tuple[List[str], str, Optional[str]]:
    if release_check:
        t_list, err = _git_z_list(repo_root, ["ls-files", "-z"], "git ls-files")
        if err:
            return [], "tracked_tree", err
        u_list, err = _git_z_list(repo_root, ["ls-files", "--others", "--exclude-standard", "-z"], "git ls-files --others")
        return ([], "tracked_tree", err) if err else (sorted({r for p in (*t_list, *u_list) if _not_specify(r := norm_rel(p))}), "tracked_tree", None)
    if staged:
        s_list, err = _git_z_list(repo_root, ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRTUXB"], "git diff --cached")
        return ([], "staged", err) if err else (sorted({r for p in s_list if _not_specify(r := norm_rel(p))}), "staged", None)
    eff_base = base_ref if (base_ref and base_ref not in ("--cached", "STAGED")) else "HEAD"
    if str(eff_base).startswith("-"):
        return [], "working_tree", f"unsafe base_ref: {eff_base!r}"
    rels: List[str] = []
    if run_git(repo_root, ["rev-parse", "--verify", "--quiet", "HEAD"]).returncode == 0 or eff_base != "HEAD":
        d_list, err = _git_z_list(repo_root, ["diff", "--name-only", "-z", "--diff-filter=ACMRTUXB", eff_base, "--"], f"git diff {eff_base}")
        if err:
            return [], "working_tree", err
        rels.extend(d_list)
    u_list, err = _git_z_list(repo_root, ["ls-files", "--others", "--exclude-standard", "-z"], "git ls-files --others")
    if err:
        return [], "working_tree", err
    return sorted({r for p in (*rels, *u_list) if _not_specify(r := norm_rel(p))}), "working_tree", None

def read_target_bytes(repo_root: Path, rel: str, *, staged: bool) -> Tuple[Optional[bytes], Optional[str]]:
    if staged:
        sp = run_git(repo_root, ["show", f":{rel}"], text=False)
        return (sp.stdout, None) if sp.returncode == 0 else (None, f"git show :{rel} failed (exit={sp.returncode})")
    fp = repo_root / rel
    if fp.is_symlink() or fp.is_dir() or not fp.is_file():
        return None, None
    try:
        return fp.read_bytes(), None
    except OSError as exc:
        return None, str(exc)

def scan_commit_forbidden_paths(
    repo_root: Path, rev_range: str, forb_globs: Sequence[str],
    add_vio_fn: Callable[..., None], violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
) -> bool:
    if not forb_globs:
        return True
    np = run_git(repo_root, ["log", "--name-status", "--diff-filter=ACMRTUXB", "--format=COMMIT:%H", rev_range, "--"], timeout=60)
    if np.returncode != 0:
        add_vio_fn(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "git_history", rev_range, (np.stderr or "").strip() or f"git log --name-status exited {np.returncode}", _SCOPE_HINT)
        return False
    cur_sha = ""
    for line in (np.stdout or "").splitlines():
        if len(violations) >= _MAX_VIOLATIONS:
            break
        if line.startswith("COMMIT:"):
            cur_sha = line[7:].strip()
        elif "\t" in line:
            rel = norm_rel(line.split("\t")[-1].strip())
            if rel and any(glob_match(rel, g) for g in forb_globs):
                add_vio_fn(violations, seen, "PUBLIC_HYGIENE_FORBIDDEN_PATH", "commit_diff", f"{cur_sha[:12]}:{rel}", rel, "Rewrite or squash outgoing commit history to remove forbidden path (LAW-03.1).")
    return True

def _scan_commit_line(
    line: str, *, scope: str, loc: str, rel: str, check_terms: bool, check_msg_noise: bool,
    block_personal_paths: bool, block_internal_tokens: bool, include_test_refs: bool,
    terms: Sequence[Tuple[str, str]], harness_terms: Sequence[Tuple[str, str]],
    find_personal_fn: Callable[[str], Optional[str]], find_token_fn: Callable[..., Optional[Tuple[str, str]]],
    add_vio_fn: Callable[..., None], violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
) -> None:
    low = line.lower()
    if block_personal_paths:
        rem, deny = line, ("/users/", "/home/", "\\users\\", ":/users/", "/documents/", "/desktop/", "/downloads/", "/projects/", "/workspace", "/code/")
        while hit := find_personal_fn(rem):
            if scope != "commit_diff" or rel != _POLICY_REL or "-dev-harness" not in (hl := hit.lower()) or any(m in hl for m in deny) or hit not in rem:
                add_vio_fn(violations, seen, "PUBLIC_HYGIENE_PERSONAL_PATH", scope, loc, hit, _PATH_HINT)
                break
            rem = rem.replace(hit, " ")
        if check_terms and (raw_h := next((r for r, l in harness_terms if l in low), None)):
            add_vio_fn(violations, seen, "PUBLIC_HYGIENE_PERSONAL_PATH", scope, loc, f"matched configured dev-harness path ({len(raw_h)} chars)", _PATH_HINT)
    if check_terms and (raw_t := next((r for r, l in terms if l in low), None)):
        add_vio_fn(violations, seen, "PUBLIC_HYGIENE_REDACTION_TERM", scope, loc, f"matched configured redaction term ({len(raw_t)} chars)", _TERM_HINT)
    if block_internal_tokens:
        if check_msg_noise and (m := _COMMIT_MSG_NOISE_RE.search(line)):
            add_vio_fn(violations, seen, "PUBLIC_HYGIENE_INTERNAL_COMMIT_MSG", scope, loc, m.group(0).strip(), "Rewrite or squash WIP/temporary/internal commit messages before public release (LAW-03.1).")
        if thit := find_token_fn(line, rel=rel, include_test_refs=include_test_refs):
            add_vio_fn(violations, seen, "PUBLIC_HYGIENE_INTERNAL_TOKEN", scope, loc, f"{thit[0]}: {thit[1]}", _TOKEN_HINT)

def scan_commit_metadata_and_messages(
    repo_root: Path, rev_range: str, *, allowed_emails: Sequence[str], forbidden_patterns: Sequence[str],
    block_personal_emails: bool, block_personal_paths: bool, block_internal_tokens: bool, include_test_refs: bool,
    terms: Sequence[Tuple[str, str]], find_personal_fn: Callable[[str], Optional[str]],
    find_token_fn: Callable[..., Optional[Tuple[str, str]]], add_vio_fn: Callable[..., None],
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
    harness_terms: Sequence[Tuple[str, str]] = (), seen_commits: Optional[Set[str]] = None,
) -> int:
    mp = run_git(repo_root, ["log", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00", rev_range, "--"], timeout=60)
    if mp.returncode != 0:
        add_vio_fn(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "git_history", rev_range, (mp.stderr or "").strip() or f"git log exited {mp.returncode}", _SCOPE_HINT)
        return 0
    parts, commits, i = (mp.stdout or "").split("\x00"), 0, 0
    while i + 5 < len(parts):
        sha, an, ae, cn, ce, body = parts[i].strip(), parts[i + 1], parts[i + 2], parts[i + 3], parts[i + 4], parts[i + 5]
        i += 6
        if not sha or (seen_commits is not None and sha in seen_commits):
            continue
        if seen_commits is not None:
            seen_commits.add(sha)
        commits += 1
        for role_lbl, nm, em in (("author", an, ae), ("committer", cn, ce)):
            if ident := check_author_identity(nm, em, allowed_emails=allowed_emails, forbidden_patterns=forbidden_patterns, block_personal_emails=block_personal_emails):
                add_vio_fn(violations, seen, ident[0], "commit_metadata", f"{sha[:12]}:{role_lbl}", f"{role_lbl}: {ident[1]}", "Amend or rewrite outgoing commits with an approved public author/committer identity (LAW-03.1).")
        for idx, line in enumerate(body.splitlines(), 1):
            if len(violations) >= _MAX_VIOLATIONS:
                break
            _scan_commit_line(line, scope="commit_message", loc=f"{sha[:12]}:msg:{idx}", rel="", check_terms=True, check_msg_noise=True, block_personal_paths=block_personal_paths, block_internal_tokens=block_internal_tokens, include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms, find_personal_fn=find_personal_fn, find_token_fn=find_token_fn, add_vio_fn=add_vio_fn, violations=violations, seen=seen)
    return commits

def _scan_commit_binary_blobs(
    repo_root: Path, rev_range: str, *, extra_targets: Sequence[Tuple[str, str]],
    scan_blob_fn: Callable[[bytes, str, str], None], add_vio_fn: Callable[..., None],
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
) -> None:
    np = run_git(repo_root, ["log", "--no-renames", "--diff-filter=ACMRTUXB", "--numstat", "-z", f"--format=%x00{_BIN_COMMIT_HDR}%H%x00", rev_range, "--"], timeout=60)
    if np.returncode != 0:
        add_vio_fn(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "git_history", rev_range, (np.stderr or "").strip() or f"git log --numstat exited {np.returncode}", _SCOPE_HINT)
        return
    targets, cur_sha, seen_pairs = [], "", set()
    for tok in (np.stdout or "").split("\x00"):
        if tok.startswith(_BIN_COMMIT_HDR):
            cur_sha = tok[len(_BIN_COMMIT_HDR) :].strip()
        elif cur_sha and len(ps := tok.split("\t", 2)) == 3 and ps[0].lstrip("\r\n") == "-" and ps[1] == "-" and ps[2]:
            targets.append((cur_sha, ps[2]))
    for sha, raw_p in (*targets, *extra_targets):
        if len(violations) >= _MAX_VIOLATIONS:
            break
        if (sha, raw_p) in seen_pairs:
            continue
        seen_pairs.add((sha, raw_p))
        rel, sp = norm_rel(raw_p), run_git(repo_root, ["show", f"{sha}:{raw_p}"], text=False, timeout=60)
        if sp.returncode != 0:
            add_vio_fn(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "commit_diff", f"{sha[:12]}:{rel}", f"git show {sha[:12]}:{rel} failed (exit={sp.returncode})", _SCOPE_HINT)
        else:
            scan_blob_fn(sp.stdout or b"", f"{sha[:12]}:{rel}", rel)

def scan_commit_diff_and_binaries(
    repo_root: Path, rev_range: str, *, block_personal_paths: bool, block_internal_tokens: bool, include_test_refs: bool,
    terms: Sequence[Tuple[str, str]], harness_terms: Sequence[Tuple[str, str]],
    find_personal_fn: Callable[[str], Optional[str]], find_token_fn: Callable[..., Optional[Tuple[str, str]]],
    scan_blob_fn: Callable[[bytes, str, str], None], add_vio_fn: Callable[..., None],
    violations: List[Dict[str, str]], seen: Set[Tuple[str, str, str]],
) -> None:
    if not block_personal_paths and not block_internal_tokens and not terms and not harness_terms:
        return
    dp = run_git(repo_root, ["log", "-p", "--format=%x00COMMIT:%H%x00", rev_range, "--"], timeout=60)
    if dp.returncode != 0:
        add_vio_fn(violations, seen, "PUBLIC_HYGIENE_GIT_SCOPE_ERROR", "git_history", rev_range, (dp.stderr or "").strip() or f"git log -p exited {dp.returncode}", _SCOPE_HINT)
        return
    cur_sha, cur_file, in_hdr, extra_bin = "", "", False, []
    for line in (dp.stdout or "").splitlines():
        if len(violations) >= _MAX_VIOLATIONS:
            break
        if line.startswith(_COMMIT_HDR_PREFIX):
            cur_sha, cur_file, in_hdr = line[len(_COMMIT_HDR_PREFIX) :].split("\x00", 1)[0].strip(), "", False
        elif line.startswith("diff --git "):
            cur_file, in_hdr = "", True
        elif in_hdr and line.startswith("+++ b/"):
            cur_file, in_hdr = norm_rel(line[6:].strip()), False
        elif in_hdr and line.startswith("+++ /dev/null"):
            cur_file, in_hdr = "", False
        elif line.startswith("@@ "):
            in_hdr = False
        elif not in_hdr and line.startswith("+"):
            added = line[1:]
            if "\x00" in added and cur_sha and cur_file:
                extra_bin.append((cur_sha, cur_file))
            _scan_commit_line(added, scope="commit_diff", loc=f"{cur_sha[:12]}:{cur_file or 'diff'}", rel=cur_file, check_terms=(cur_file != _POLICY_REL), check_msg_noise=False, block_personal_paths=block_personal_paths, block_internal_tokens=block_internal_tokens, include_test_refs=include_test_refs, terms=terms, harness_terms=harness_terms, find_personal_fn=find_personal_fn, find_token_fn=find_token_fn, add_vio_fn=add_vio_fn, violations=violations, seen=seen)
    _scan_commit_binary_blobs(repo_root, rev_range, extra_targets=extra_bin, scan_blob_fn=scan_blob_fn, add_vio_fn=add_vio_fn, violations=violations, seen=seen)
