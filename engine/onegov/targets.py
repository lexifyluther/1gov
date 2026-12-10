"""Canonical target, RFC 8089 URI, symlink-glob, executable trust & patch path primitives (PEP 420)."""
from __future__ import annotations

import glob, os, re, sys, urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import FrozenSet, List, Optional, Sequence, Tuple

from onegov.glob_algebra import glob_is_subset, glob_match, paths_overlap

PROTECTED_FILES: FrozenSet[str] = frozenset({
    ".1gov/policy.yaml", ".gitattributes", "docs/01-CONSTITUTION.md", "docs/02-LAWS.md", "docs/03-PLAYBOOK-OVERVIEW.md",
    "docs/04-RUNTIME-INFRASTRUCTURE.md", "docs/04-FORMAL-INVARIANTS.md", "docs/05-WORKFORCE-AND-ROLES.md", "registry/laws.registry.json",
})
PROTECTED_PREFIXES: Tuple[str, ...] = (
    ".1gov/", ".1gov-runtime/", ".git/", ".github/", ".husky/", ".githooks/", ".lefthook/",
    ".claude/", ".cursor/", ".gemini/", ".codex/", ".agents/", ".opencode/", "roles/", "workflows/", "schemas/",
)
_PROTECTED_FILES_LOW: FrozenSet[str] = frozenset(p.lower() for p in PROTECTED_FILES)
_PROTECTED_PREFIXES_LOW: Tuple[str, ...] = tuple(p.lower() for p in PROTECTED_PREFIXES)
DEFAULT_FORBIDDEN_SCOPE = ",".join((*sorted(PROTECTED_FILES), *(f"{p}**" for p in PROTECTED_PREFIXES)))
PROTECTED_PATTERNS_LOW: Tuple[str, ...] = tuple(sorted({*_PROTECTED_FILES_LOW, *(p.rstrip("/") for p in _PROTECTED_PREFIXES_LOW), *(f"{p}**" for p in _PROTECTED_PREFIXES_LOW)}))
_URI_SCHEME_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*):")
_WIN_DRIVE_RE = re.compile(r"\A[A-Za-z]:[\\/]")
_RESIDUAL_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_TRUSTED_BIN_PREFIXES: Tuple[str, ...] = ("/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/Applications/Xcode.app/", "/Library/Developer/", "/System/Library/")
_VENV_ALLOWED_BASENAMES: FrozenSet[str] = frozenset({"python", "python3", "pytest", "mypy", "ruff", "flake8"})
_PY_BASENAME_RE = re.compile(r"\Apython\d*(?:\.\d+)*\Z")
_GLOB_EXPANSION_CAP = 2000
_PATCH_SYMLINK_MODE_RE = re.compile(r"(?m)^(?:(?:(?:new|old|deleted)\s+(?:file\s+)?mode|mode)\s+[^\n]*|index\s+[0-9a-fA-F]+(?:,[0-9a-fA-F]+)*\.\.[0-9a-fA-F]+\s+)\b(?:120|160)\d{3}\b")
_PATCH_EXACT_RE = re.compile(r"^(?:\*\*\*\s+(?:Update|Delete|Add)\s+File:\s*|\*\*\*\s+Move\s+to:\s*|(?:rename|copy)\s+(?:from|to)\s+)(.+?)(?:\t.*)?$", re.M)
_PATCH_DIFF_GIT_RE = re.compile(r'^diff\s+--git\s+("(?:\\.|[^"\\])+"|\S+)\s+("(?:\\.|[^"\\])+"|\S+)\s*$', re.M)
_PATCH_HDR_RE = re.compile(r"^(?:\+\+\+|---)\s+(.+)$", re.M)
_QUOTED_HEAD_RE = re.compile(r'^"((?:\\.|[^"\\])*)"')
_C_ESC_MAP = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, "\\": 92, '"': 34, "'": 39}

@dataclass(frozen=True)
class CanonicalTarget:
    raw: str
    logical_path: Path
    physical_path: Path
    in_repo: bool
    rel_path: Optional[str]
    in_state_dir: bool
    is_protected: bool
    is_protected_ancestor: bool
    has_git_part: bool
    has_glob: bool
    has_brace: bool

def _state_roots(state_dir: Optional[Path]) -> List[Path]:
    return [Path(os.path.realpath(str(Path.home() / ".local" / "state" / "1gov"))), *([Path(os.path.realpath(str(state_dir)))] if state_dir is not None else [])]
def norm_rel(path: str, *, strict: bool = False) -> str:
    if strict and "\x00" in path:
        raise ValueError(f"INVALID_PATH_NULL_BYTE: {path!r}")
    s = re.sub(r"/{2,}", "/", path.strip("\r\n").strip("\"'`").replace("\\", "/"))
    lead, trail = ("/" if s.startswith("/") else ""), ("/" if s.endswith("/") and s != "/" else "")
    segs = [seg for seg in s.split("/") if seg and seg != "."]
    if strict and any(seg == ".." for seg in segs):
        raise ValueError(f"PATH_TRAVERSAL_FORBIDDEN: {path!r}")
    return (lead + "/".join(segs) + trail) if segs else lead
def is_protected_governance_rel(rel_path: str) -> bool:
    low = norm_rel(rel_path).lower()
    base = low.rstrip("/")
    return base in _PROTECTED_FILES_LOW or base.rsplit("/", 1)[-1] == ".gitattributes" or any(low == p[:-1] or low.startswith(p) for p in _PROTECTED_PREFIXES_LOW)
def is_protected_governance_ancestor(rel_path: str) -> bool:
    low = norm_rel(rel_path).strip("/").lower()
    return True if not low else (any(f.startswith(low + "/") for f in _PROTECTED_FILES_LOW) or any(p.startswith(low + "/") for p in _PROTECTED_PREFIXES_LOW))
def has_git_dir_part(path: Path) -> bool:
    return any(part.lower() == ".git" for part in path.parts)
def is_glob_pattern(text: str) -> bool:
    return any(ch in text for ch in ("*", "?", "[", "]"))

def is_verified_linked_worktree(repo_real: Path) -> bool:
    """Pure-stdlib bidirectional Git linked-worktree verifier defeating forged .git pointer files."""
    try:
        rr = Path(os.path.realpath(str(repo_real)))
        gf = rr / ".git"
        if gf.is_symlink() or not gf.is_file() or gf.stat().st_size > 4096:
            return False
        raw = gf.read_text(encoding="utf-8", errors="replace").strip()
        if not raw.startswith("gitdir:") or not (gds := raw[7:].strip()):
            return False
        gd = Path(os.path.realpath(str(Path(gds) if Path(gds).is_absolute() else (rr / gds))))
        back = gd / "gitdir"
        if not gd.is_dir() or gd.parent.name != "worktrees" or not (gd.parent.parent / "HEAD").is_file() or back.is_symlink() or not back.is_file() or back.stat().st_size > 4096:
            return False
        bt = back.read_text(encoding="utf-8", errors="replace").strip()
        return bool(bt) and os.path.realpath(str(Path(bt) if Path(bt).is_absolute() else (gd / bt))) == os.path.realpath(str(gf))
    except OSError:
        return False

def path_is_within(child: Path, parent: Path, *, strict_allow: bool = False, follow_symlinks: bool = True) -> Tuple[bool, Optional[str]]:
    """OS-independent case-aware containment via realpath or logical normpath + samefile."""
    p_real = Path(os.path.realpath(str(parent)))
    if not follow_symlinks:
        p_log, parts = Path(os.path.abspath(str(parent))), Path(os.path.abspath(str(child))).parts
        for k in range(1, len(parts) + 1):
            anc = Path(*parts[:k])
            if anc in (p_real, p_log) or (anc.exists() and p_real.exists() and not anc.is_symlink() and _safe_samefile(anc, p_real)):
                return True, norm_rel("/".join(parts[k:])) if k < len(parts) else ""
        return False, None
    c_real = Path(os.path.realpath(str(child)))
    if c_real == p_real:
        return True, ""
    if p_real in c_real.parents:
        return True, norm_rel(str(c_real.relative_to(p_real)))
    cp, pp = c_real.parts, p_real.parts
    if len(cp) >= len(pp) and [x.lower() for x in cp[: len(pp)]] == [x.lower() for x in pp]:
        anc, rel = Path(*cp[: len(pp)]), (norm_rel("/".join(cp[len(pp) :])) if len(cp) > len(pp) else "")
        if anc.exists() and p_real.exists():
            try:
                return (True, rel) if os.path.samefile(anc, p_real) else (False, None)
            except OSError:
                return (False, None) if strict_allow else (True, rel)
        return (False, None) if strict_allow else (True, rel)
    return False, None

def _safe_samefile(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def decode_target_uri(raw: str, *, force_uri: bool = False) -> Tuple[Optional[str], Optional[str]]:
    """Decode RFC 8089 file URI or pass plain path; preserve literal spaces & single-pass unquote."""
    s = (raw or "").strip("\r\n")
    if "\x00" in s:
        return None, "FORBIDDEN_NULL_BYTE_PATH: NUL byte in target path"
    s_tr = s.strip()
    m = None if _WIN_DRIVE_RE.match(s_tr) else _URI_SCHEME_RE.match(s_tr)
    if m is None and not force_uri:
        return (s if s_tr else ""), None
    if m is not None:
        scheme = m.group(1).lower()
        if scheme != "file":
            return None, f"FORBIDDEN_URI_SCHEME: non-file URI scheme '{scheme}:' blocked"
        parsed = urllib.parse.urlsplit(s_tr)
        if parsed.query or parsed.fragment:
            return None, "FORBIDDEN_URI_QUERY_OR_FRAGMENT: file URI cannot carry query or fragment"
        if parsed.netloc.lower() not in ("", "localhost"):
            return None, f"FORBIDDEN_URI_AUTHORITY: non-local file URI host '{parsed.netloc}' blocked"
        target_str = parsed.path
    else:
        target_str = s_tr
    if re.search(r"%(?![0-9A-Fa-f]{2})", target_str):
        return None, "FORBIDDEN_MALFORMED_URI_PERCENT: malformed percent sequence in file URI"
    p1 = urllib.parse.unquote(target_str)
    if urllib.parse.unquote(p1) != p1:
        return None, "FORBIDDEN_DOUBLE_ENCODED_URI: double percent-encoded file URI blocked"
    if "\x00" in p1:
        return None, "FORBIDDEN_NULL_BYTE_PATH: decoded NUL byte in file URI"
    if _RESIDUAL_PCT_RE.search(p1):
        return None, "FORBIDDEN_RESIDUAL_URI_ENCODING: undecoded percent sequence in file URI"
    return (p1, None) if p1 else (None, "EMPTY_URI_PATH: empty path in file URI")


def resolve_canonical_target(raw_path: str, base_cwd: Path, repo_root: Path, state_dir: Optional[Path] = None, *, force_uri: bool = False, is_registered_worktree: Optional[bool] = None) -> Tuple[Optional[CanonicalTarget], Optional[str]]:
    decoded, err = decode_target_uri(raw_path, force_uri=force_uri)
    if err or decoded is None:
        return None, err or "EMPTY_TARGET_PATH"
    if not decoded or decoded.startswith("~"):
        return None, f"OUT_OF_REPO_WRITE_FORBIDDEN: '{raw_path}' tilde/empty path blocked"
    repo_real, base_real = Path(os.path.realpath(str(repo_root))), Path(os.path.realpath(str(base_cwd)))
    joined = Path(decoded) if Path(decoded).is_absolute() else (base_real / decoded)
    log_p, phys_p = Path(os.path.normpath(str(joined))), Path(os.path.realpath(str(joined)))
    sroots = _state_roots(state_dir)
    in_state = ".local/state/1gov" in decoded.replace("\\", "/") or any(path_is_within(phys_p, sr)[0] or path_is_within(log_p, sr, follow_symlinks=False)[0] for sr in sroots)
    in_phys, rel_phys = path_is_within(phys_p, repo_real, strict_allow=True)
    in_log, _ = path_is_within(log_p, repo_real, strict_allow=True, follow_symlinks=False)
    in_repo = bool(in_phys and in_log)
    rel = rel_phys if in_repo else None
    git_part = has_git_dir_part(phys_p) or has_git_dir_part(log_p)
    is_wt = is_verified_linked_worktree(repo_real) if is_registered_worktree is None else bool(is_registered_worktree)
    if in_state and in_repo and is_wt and not git_part:
        in_state = False
    return CanonicalTarget(
        raw=decoded, logical_path=log_p, physical_path=phys_p, in_repo=in_repo, rel_path=rel, in_state_dir=in_state,
        is_protected=git_part or (rel is not None and is_protected_governance_rel(rel)),
        is_protected_ancestor=rel is not None and is_protected_governance_ancestor(rel),
        has_git_part=git_part, has_glob=is_glob_pattern(decoded), has_brace=("{" in decoded or "}" in decoded),
    ), None

def validate_repo_cwd(raw_cwd: str, repo_root: Path, *, require_exists: bool = False, require_searchable: bool = False) -> Tuple[Optional[Path], Optional[str]]:
    s = (raw_cwd or "").strip("\r\n")
    if not s or not s.strip() or "\x00" in s or s.lstrip().startswith("~"):
        return None, f"OUT_OF_REPO_CWD_FORBIDDEN: cwd '{raw_cwd}' empty/tilde/NUL blocked"
    if any(ch in s for ch in ("$", "`", "*", "?", "[", "{", "}")):
        return None, f"OUT_OF_REPO_CWD_FORBIDDEN: cwd '{raw_cwd}' dynamic/glob path blocked"
    repo_real = Path(os.path.realpath(str(repo_root)))
    joined = Path(s) if Path(s).is_absolute() else (repo_real / s)
    log_p, phys_p = Path(os.path.normpath(str(joined))), Path(os.path.realpath(str(joined)))
    in_phys, rel = path_is_within(phys_p, repo_real, strict_allow=True)
    in_log, _ = path_is_within(log_p, repo_real, strict_allow=True, follow_symlinks=False)
    if not in_phys or not in_log:
        return None, f"OUT_OF_REPO_CWD_FORBIDDEN: cwd '{raw_cwd}' escapes repo root"
    if has_git_dir_part(phys_p) or has_git_dir_part(log_p) or (rel and is_protected_governance_rel(rel)):
        return None, f"PROTECTED_CWD_FORBIDDEN: cwd '{raw_cwd}' inside protected governance path"
    if require_exists and not phys_p.is_dir():
        return None, f"NONEXISTENT_CWD_FORBIDDEN: cwd '{raw_cwd}' does not exist"
    if require_searchable and not os.access(str(phys_p), os.X_OK):
        return None, f"UNSEARCHABLE_CWD_FORBIDDEN: cwd '{raw_cwd}' is not searchable"
    return phys_p, None


def _check_glob_hit(
    matched: Path, repo_real: Path, sroots: Sequence[Path], role_ws: Sequence[str], task_ws: Sequence[str],
    task_forb: Sequence[str], eff_role: str, forbid_out: bool, out: List[str], *, check_scope: bool = True,
) -> None:
    phys = Path(os.path.realpath(str(matched)))
    inside, m_rel = path_is_within(phys, repo_real, strict_allow=True)
    if any(path_is_within(phys, sr)[0] for sr in sroots) and not (inside and is_verified_linked_worktree(repo_real) and not has_git_dir_part(phys)):
        out.append("FORBIDDEN_STATE_DIR_WRITE: glob target resolves into external 1gov state_dir")
        return
    if not inside or m_rel is None:
        if eff_role or forbid_out:
            out.append(f"OUT_OF_REPO_WRITE_FORBIDDEN: glob match '{matched}' escapes repo root")
        return
    if has_git_dir_part(phys) or is_protected_governance_rel(m_rel) or is_protected_governance_ancestor(m_rel):
        out.append(f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: glob match '{m_rel}' touches protected path")
        return
    if not check_scope:
        return
    rlow = m_rel.lower()
    if any(glob_match(m_rel, p, dir_prefix=True) or glob_match(rlow, p.lower(), dir_prefix=True) for p in task_forb):
        out.append(f"FORBIDDEN_TASK_SCOPE_WRITE: glob match '{m_rel}' matches task forbidden rule")
        return
    if role_ws and not any(glob_match(m_rel, pat) for pat in role_ws):
        out.append(f"OUT_OF_ROLE_WRITE_SCOPE: glob match '{m_rel}' outside role '{eff_role}' write_scope")
    if task_ws and not any(glob_match(m_rel, pat) for pat in task_ws):
        out.append(f"OUT_OF_TASK_WRITE_SCOPE: glob match '{m_rel}' outside task write_scope")


def expand_and_check_glob_target(
    raw_pattern: str, base_cwd: Path, repo_root: Path, state_dir: Optional[Path], *,
    role_ws: Sequence[str], task_ws: Sequence[str], task_forb: Sequence[str],
    eff_role: str, forbid_out_of_repo: bool = False,
) -> List[str]:
    """Enforce symlink-through-glob & state_dir glob containment via prefix + bounded disk + static NFA checks."""
    out: List[str] = []
    repo_real, sroots = Path(os.path.realpath(str(repo_root))), _state_roots(state_dir)
    norm_pat = raw_pattern.replace("\\", "/")
    parts = [p for p in norm_pat.split("/") if p and p != "."]
    g_idx = next((i for i, p in enumerate(parts) if is_glob_pattern(p)), len(parts))
    static_prefix = ("/" + "/".join(parts[:g_idx])) if norm_pat.startswith("/") else ("/".join(parts[:g_idx]) or ".")
    tail_segs = parts[g_idx:]
    if ".." in tail_segs:
        return [f"FORBIDDEN_GLOB_TRAVERSAL: '..' segment inside globbed target '{raw_pattern}' blocked"]
    pref_tgt, perr = resolve_canonical_target(static_prefix, base_cwd, repo_real, state_dir)
    if perr or pref_tgt is None:
        return [perr or f"OUT_OF_REPO_WRITE_FORBIDDEN: '{raw_pattern}' invalid glob prefix"]
    if pref_tgt.in_state_dir:
        return ["FORBIDDEN_STATE_DIR_WRITE: glob prefix enters external 1gov state_dir"]
    if pref_tgt.is_protected or pref_tgt.has_git_part:
        return [f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: glob prefix '{static_prefix}' is protected"]
    if (eff_role or forbid_out_of_repo) and not pref_tgt.in_repo:
        return [f"OUT_OF_REPO_WRITE_FORBIDDEN: glob prefix '{static_prefix}' escapes repo root"]
    if tail_segs and pref_tgt.physical_path.is_dir():
        esc_base, acc = glob.escape(str(pref_tgt.physical_path)), []
        for seg in tail_segs[:-1]:
            acc.append(seg)
            for idx, hit in enumerate(glob.iglob(os.path.join(esc_base, *acc), recursive=True)):
                if idx >= _GLOB_EXPANSION_CAP:
                    out.append("GLOB_EXPANSION_LIMIT_EXCEEDED: intermediate glob exceeded cap")
                    break
                if Path(hit).is_symlink():
                    _check_glob_hit(Path(hit), repo_real, sroots, role_ws, task_ws, task_forb, eff_role, forbid_out_of_repo, out, check_scope=False)
        for idx, hit in enumerate(glob.iglob(os.path.join(esc_base, *tail_segs), recursive=True)):
            if idx >= _GLOB_EXPANSION_CAP:
                out.append("GLOB_EXPANSION_LIMIT_EXCEEDED: glob expanded past safe cap")
                break
            _check_glob_hit(Path(hit), repo_real, sroots, role_ws, task_ws, task_forb, eff_role, forbid_out_of_repo, out)
    if pref_tgt.in_repo and pref_tgt.rel_path is not None:
        rel_glob = norm_rel("/".join(x for x in (pref_tgt.rel_path, *tail_segs) if x))
        rlow = rel_glob.lower()
        if any(paths_overlap(rlow, pat) for pat in PROTECTED_PATTERNS_LOW):
            out.append(f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: wildcard '{rel_glob}' overlaps protected paths")
        elif any(paths_overlap(rlow, pat.lower()) for pat in task_forb):
            out.append(f"FORBIDDEN_TASK_SCOPE_WRITE: wildcard '{rel_glob}' overlaps task forbidden rule")
        else:
            if role_ws and not any(glob_is_subset(rel_glob, pat) for pat in role_ws):
                out.append(f"OUT_OF_ROLE_WRITE_SCOPE: wildcard '{rel_glob}' exceeds role '{eff_role}' write_scope")
            if task_ws and not any(glob_is_subset(rel_glob, pat) for pat in task_ws):
                out.append(f"OUT_OF_TASK_WRITE_SCOPE: wildcard '{rel_glob}' exceeds task write_scope")
    return out


def is_trusted_exe_path(w0: str, base_cwd: Path, repo_root: Optional[Path]) -> bool:
    """Post-CWD logical+physical samefile executable trust & basename compatibility check."""
    if not w0 or "\x00" in w0 or w0.startswith("~") or ".." in Path(w0).parts:
        return False
    raw_p = Path(w0)
    cand = raw_p if raw_p.is_absolute() else (base_cwd / raw_p)
    cand_log, cand_real = Path(os.path.normpath(str(cand))), Path(os.path.realpath(str(cand)))
    if repo_root is not None and (path_is_within(cand_log, repo_root, follow_symlinks=False)[0] or path_is_within(cand_real, repo_root)[0]):
        return False
    w_name, r_name = raw_p.name.lower(), cand_real.name.lower()
    if w_name == "1gov" and r_name == "1gov":
        mod_root = Path(__file__).resolve().parents[2]
        auth_bin = mod_root / "bin" / "1gov"
        if (mod_root / "engine" / "onegov" / "cli.py").is_file() and auth_bin.is_file():
            return bool(cand_real.is_file() and _safe_samefile(cand_real, auth_bin))
        env_root = os.environ.get("ONEGOV_PLUGIN_ROOT", "").strip()
        env_bin = (Path(env_root) / "bin" / "1gov") if env_root else None
        return bool(env_bin and env_bin.is_file() and cand_real.is_file() and _safe_samefile(cand_real, env_bin))
    if not ((w_name == r_name) or (bool(_PY_BASENAME_RE.match(w_name)) and bool(_PY_BASENAME_RE.match(r_name)))):
        return False
    if raw_p.is_absolute() and str(cand_log).startswith(_TRUSTED_BIN_PREFIXES) and str(cand_real).startswith(_TRUSTED_BIN_PREFIXES):
        return True
    py_log, py_real = Path(os.path.normpath(sys.executable)), Path(os.path.realpath(sys.executable))
    if cand_real == py_real:
        return True
    if cand_log.parent == py_log.parent or cand_real.parent == py_real.parent:
        return w_name in _VENV_ALLOWED_BASENAMES or bool(_PY_BASENAME_RE.match(w_name))
    return False


def unescape_c_quoted(raw: str) -> str:
    buf, i, n = bytearray(), 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in "01234567":
                j = i + 1
                while j < min(n, i + 4) and raw[j] in "01234567":
                    j += 1
                buf.append(int(raw[i + 1 : j], 8) & 0xFF)
                i = j
            elif nxt == "x" and i + 3 < n and all(c in "0123456789abcdefABCDEF" for c in raw[i + 2 : i + 4]):
                buf.append(int(raw[i + 2 : i + 4], 16))
                i += 4
            else:
                buf.extend(bytes([_C_ESC_MAP[nxt]]) if nxt in _C_ESC_MAP else nxt.encode("utf-8"))
                i += 2
            continue
        buf.extend(ch.encode("utf-8"))
        i += 1
    return buf.decode("utf-8", errors="replace")

def _parse_patch_path(line_val: str) -> List[str]:
    s = line_val.strip()
    if m := _QUOTED_HEAD_RE.match(s):
        return [unescape_c_quoted(m.group(1))]
    raw = re.split(r"\t|\s{2,}|\s+\d{4}-\d{2}-\d{2}", s, maxsplit=1)[0].strip().strip('"')
    cands = ([raw] + ([raw.split()[0]] if " " in raw else [])) if raw else []
    return list(dict.fromkeys(c for c in cands if c))


def extract_patch_targets(patch_text: str) -> Tuple[List[str], Optional[str]]:
    """Extract all patch targets; fail-closed on mode 120000/160000, absolute, or '..' paths."""
    if _PATCH_SYMLINK_MODE_RE.search(patch_text):
        return [], "FORBIDDEN_SYMLINK_PATCH_MODE: symlink/gitlink mode 120000/160000 in patch is blocked"
    out: List[str] = []
    for m in _PATCH_EXACT_RE.finditer(patch_text):
        out.extend(c for c in _parse_patch_path(m.group(1)) if c and c != "/dev/null")
    for m in _PATCH_DIFF_GIT_RE.finditer(patch_text):
        for grp in (m.group(1), m.group(2)):
            out.extend(g[2:] if g.startswith(("a/", "b/")) else g for g in _parse_patch_path(grp) if g and g != "/dev/null")
    for m in _PATCH_HDR_RE.finditer(patch_text):
        for cand in _parse_patch_path(m.group(1)):
            if not cand or cand == "/dev/null":
                continue
            cleaned = cand[2:] if cand.startswith(("a/", "b/")) else cand
            out.append(cleaned)
            if not cand.startswith(("a/", "b/")) and "/" in cleaned:
                out.append(cleaned.split("/", 1)[1])
    dedup = list(dict.fromkeys(c for c in out if c and c != "/dev/null"))
    for cand in dedup:
        norm_c = cand.replace("\\", "/")
        if "\x00" in norm_c or norm_c.startswith(("/", "~")) or ".." in [s for s in norm_c.split("/") if s]:
            return [], f"FORBIDDEN_PATCH_PATH_TRAVERSAL: unsafe path '{cand}' in patch"
    return dedup, None
