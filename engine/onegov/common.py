"""Shared zero-dependency primitives for 1GOV Layer 5 engine & bundled skills (PEP 420)."""
from __future__ import annotations

import contextlib, datetime as dt, hashlib, hmac, json, math, os, re, subprocess, tempfile, threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from onegov.glob_algebra import glob_escape, glob_is_subset, glob_match, glob_to_regex, paths_overlap
from onegov.targets import DEFAULT_FORBIDDEN_SCOPE, PROTECTED_FILES, PROTECTED_PREFIXES, has_git_dir_part, is_protected_governance_ancestor, is_protected_governance_rel, norm_rel, path_is_within, validate_repo_cwd

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover
    _fcntl = None  # type: ignore[assignment]

SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
VALID_SECRET_POLICIES: Tuple[str, ...] = ("reject", "redact", "raw_user_config")
_LOCK_GUARD, _LOCKS = threading.Lock(), {}
_GIT_DANGEROUS_ENV_KEYS: Tuple[str, ...] = (
    "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_CONFIG", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_OBJECT_DIRECTORY", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS",
    "GIT_EXTERNAL_DIFF", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_PROXY_COMMAND",
)
_GIT_SAFE_CONFIG_FLAGS: Tuple[str, ...] = (
    "--no-pager", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
    "-c", "core.hooksPath=/dev/null", "-c", "core.excludesFile=/dev/null", "-c", "core.attributesFile=/dev/null",
    "-c", "protocol.ext.allow=never", "-c", "color.ui=false", "-c", "color.diff=false", "-c", "color.status=false",
    "-c", "diff.relative=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false", "-c", "diff.srcPrefix=a/", "-c", "diff.dstPrefix=b/",
)
_PLACEHOLDER_RE = re.compile(
    r"\A(?i:redacted|\[redacted(?::[a-z0-9_]+)?\]|example|example[_-]?(?:key|token|secret|password|value)|"
    r"changeme|change[_-]?me|your[_-]api[_-]?key|your[_-]secret(?:[_-]?key)?|your[_-](?:access[_-]?|auth[_-]?)?token|"
    r"your[_-]password|placeholder|placeholder[_-]?(?:key|token|secret|password|value)|"
    r"dummy|dummy[_-]?(?:key|token|secret|password|value)|test[_-]?only)\Z"
)
_SECRET_RULES: Tuple[Tuple[str, re.Pattern, int, bool], ...] = (
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), 0, False),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), 0, False),
    ("CLOUD_ACCESS_KEY", re.compile(r"(?<![A-Za-z0-9])(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Za-z0-9])"), 0, False),
    ("VCS_TOKEN", re.compile(r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255}|glpat-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"), 0, False),
    ("API_SECRET_KEY", re.compile(r"(?<![A-Za-z0-9_-])(?:(?:sk|pk|rk)_(?:live|test|proj|prod)_[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,})(?![A-Za-z0-9_-])"), 0, False),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), 0, False),
    ("AWS_SECRET_KEY", re.compile(r"(?i)(\baws[_-]?secret[_-]?(?:access[_-]?)?key\b['\"]?\s*[:=]\s*['\"]?)([A-Za-z0-9/+=]{40})(['\"]?)"), 2, True),
    ("BEARER_TOKEN", re.compile(r"(?i)\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{20,})"), 2, True),
    ("DB_CREDENTIAL_URI", re.compile(r"\b((?:postgres|postgresql|mysql|mongodb|redis|amqp)s?://[^:\s/@]+:)([^@\s/]+)(@)"), 2, True),
    ("GENERIC_SECRET", re.compile(r"(?i)(\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|db[_-]?password|database[_-]?password|password|passwd|webhook[_-]?secret)\b['\"]?\s*[:=]\s*['\"]?)([A-Za-z0-9/+._~-]{12,})(['\"]?)"), 2, True),
)

def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)
def format_utc(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def utc_now_iso() -> str:
    return format_utc(utc_now())
def parse_utc(value: Any) -> dt.datetime:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("INVALID_UTC_TIMESTAMP: expected trimmed ISO-8601 string")
    parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
def is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)
def is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))
def is_agent_session() -> bool:
    sess, role = os.environ.get("ONEGOV_AGENT_SESSION", "").strip().lower(), os.environ.get("ONEGOV_ROLE", "").strip().lower()
    return (sess not in ("", "0", "false", "no")) or (bool(role) and role != "owner")
def effective_session_role(explicit: Optional[str] = None) -> Optional[str]:
    r = (explicit or os.environ.get("ONEGOV_ROLE") or "").strip()
    return r or ("scout" if is_agent_session() else None)
def validate_safe_id(value: str, label: str = "id") -> str:
    if not isinstance(value, str) or not SAFE_ID_RE.match(value) or ".." in value:
        raise ValueError(f"INVALID_{label.upper()}: {value!r}")
    return value
def bounded_checkpoint_id(prefix: str, ident: str) -> str:
    sp, si = validate_safe_id(prefix, "checkpoint_prefix"), validate_safe_id(ident, "checkpoint_ident")
    cand = f"{sp}-{si}"
    if len(cand) <= 64:
        return cand
    keep = max(1, 64 - len(sp) - 8)
    return f"{sp}-{si[:keep]}-{hashlib.sha256(si.encode('utf-8')).hexdigest()[:6]}"

@contextlib.contextmanager
def state_lock(state_dir: Path, name: str) -> Iterator[None]:
    ldir = Path(state_dir) / ".locks"
    ldir.mkdir(parents=True, exist_ok=True)
    lp = ldir / f"{validate_safe_id(name, 'lock_name')}.lock"
    with _LOCK_GUARD:
        tlock = _LOCKS.setdefault(os.path.realpath(str(lp)), threading.RLock())
    with tlock:
        fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            yield
        finally:
            if _fcntl is not None:
                with contextlib.suppress(OSError):
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
            os.close(fd)

def redact_secrets(text: str) -> Tuple[str, List[Dict[str, Any]]]:
    if not text:
        return text, []
    findings, redacted = [], text
    for kind, pattern, grp, allow_ph in _SECRET_RULES:
        def _repl(m: re.Match, _k: str = kind, _g: int = grp, _ph: bool = allow_ph) -> str:
            val = m.group(_g) if _g else m.group(0)
            cleaned = val.strip().strip("'\"")
            if _ph and (_PLACEHOLDER_RE.fullmatch(cleaned) or cleaned.startswith(("os.environ", "process.env", "args.", "${"))):
                return m.group(0)
            findings.append({"kind": _k, "line": redacted.count("\n", 0, m.start()) + 1, "sha256_prefix": hashlib.sha256(val.encode("utf-8")).hexdigest()[:12], "length": len(val)})
            tok = f"[REDACTED:{_k}]"
            if _g == 0:
                return tok
            return f"{m.group(1) if m.lastindex and m.lastindex >= 1 else ''}{tok}{m.group(3) if m.lastindex and m.lastindex >= 3 else ''}"
        redacted = pattern.sub(_repl, redacted)
    return redacted, findings

def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj)[0]
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(x) for x in obj)
    if isinstance(obj, dict):
        return {(redact_secrets(k)[0] if isinstance(k, str) else k): redact_obj(v) for k, v in obj.items()}
    return obj

def decode_bytes_with_bom(raw: bytes) -> Optional[str]:
    if not raw:
        return ""
    head = raw[:4096]
    for bom, enc in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if head.startswith(bom):
            return raw.decode(enc, errors="replace").lstrip("\ufeff")
    return None if b"\x00" in head else raw.decode("utf-8", errors="replace").lstrip("\ufeff")
def read_text_with_bom(path: Path) -> Optional[str]:
    return decode_bytes_with_bom(Path(path).read_bytes())
def estimate_tokens(text: str) -> int:
    return (len(text) + 3) // 4 if text else 0
def calc_md_fence(contents: Sequence[str]) -> str:
    return "`" * max(3, max((len(m.group(0)) for c in contents if "`" in c for m in re.finditer(r"`+", c)), default=0) + 1)

def _enforce_secret_policy(text: str, secret_policy: str, *, is_json: bool = False) -> str:
    if secret_policy not in VALID_SECRET_POLICIES:
        raise ValueError(f"INVALID_SECRET_POLICY: {secret_policy!r}")
    if secret_policy == "raw_user_config":
        return text
    red, hits = redact_secrets(text)
    if secret_policy == "reject":
        if hits:
            raise ValueError(f"SECRET_PERSISTENCE_BLOCKED (LAW-03.1): {sorted({h['kind'] for h in hits})}")
        return text
    if is_json and hits:
        try:
            json.loads(red)
        except json.JSONDecodeError as exc:
            raise ValueError(f"SECRET_REDACTION_CORRUPTED_JSON: {exc}") from exc
    return red

def _serialize_json_safe(data: Any, secret_policy: str) -> str:
    if secret_policy not in VALID_SECRET_POLICIES:
        raise ValueError(f"INVALID_SECRET_POLICY: {secret_policy!r}")
    payload = redact_obj(data) if secret_policy == "redact" else data
    raw = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return _enforce_secret_policy(raw, secret_policy, is_json=True)

def atomic_write_text(path: Path, text: str, mode: Optional[int] = None, *, secret_policy: str = "reject") -> None:
    safe_text = _enforce_secret_policy(text, secret_policy)
    target, tmp_path = Path(path), None
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp", delete=False) as fh:
            tmp_path = fh.name
            fh.write(safe_text)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, str(target))
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)

def atomic_write_json(path: Path, data: Any, *, secret_policy: str = "reject") -> None:
    raw = _serialize_json_safe(data, secret_policy)
    atomic_write_text(path, raw, secret_policy="raw_user_config" if secret_policy == "raw_user_config" else "reject")

def write_exclusive_json(path: Path, data: Any, *, secret_policy: str = "reject") -> bool:
    raw = _serialize_json_safe(data, secret_policy).encode("utf-8")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(target), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        return False
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    return True

def read_json(path: Path, default: Any = None) -> Any:
    target = Path(path)
    return json.loads(target.read_text(encoding="utf-8")) if target.exists() else default
def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()
def hmac_sha256_hex(obj: Any, key: bytes) -> str:
    return hmac.new(key, canonical_bytes(obj), hashlib.sha256).hexdigest()

def load_signing_key(env_names: Sequence[str], default_file: Optional[Path] = None, file_env: str = "") -> Optional[bytes]:
    for env_name in env_names:
        if val := os.environ.get(env_name, "").strip():
            return val.encode("utf-8")
    kf = os.environ.get(file_env, "").strip() if file_env else ""
    cand = Path(kf).expanduser() if kf else default_file
    return (cand.read_bytes().strip() or None) if (cand is not None and cand.is_file()) else None

def run_git(repo: Path, args: Sequence[str], *, check: bool = False, text: bool = True, input_bytes: Optional[bytes] = None, timeout: int = 30) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_DANGEROUS_ENV_KEYS and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"})
    eff_args = [args[0], "--no-ext-diff", "--no-textconv", *args[1:]] if (args and args[0] in ("diff", "show", "log")) else list(args)
    proc = subprocess.run(["git", "-C", str(repo), *_GIT_SAFE_CONFIG_FLAGS, *eff_args], input=input_bytes, capture_output=True, encoding="utf-8" if text else None, errors="replace" if text else None, timeout=timeout, check=False, env=env)
    if check and proc.returncode != 0:
        err = proc.stderr if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"git {' '.join(args)} failed (exit {proc.returncode}): {err.strip()}")
    return proc

def _nearest_existing_dir(path: Path) -> Path:
    cand = path
    while not cand.exists() and cand != cand.parent:
        cand = cand.parent
    return cand.parent if cand.is_file() else cand
def is_inside_any_git_repo(path: Path) -> bool:
    p = Path(os.path.realpath(str(path)))
    cand = _nearest_existing_dir(p)
    return True if (has_git_dir_part(p) or has_git_dir_part(cand)) else (cand.is_dir() and (gt := run_git(cand, ["rev-parse", "--is-inside-work-tree"])).returncode == 0 and (gt.stdout or "").strip() == "true")

def check_agent_out_path(out_path: Path, repo_root: Path) -> Optional[str]:
    if not is_agent_session():
        return None
    out_real = Path(os.path.realpath(str(out_path)))
    if has_git_dir_part(out_real):
        return f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent cannot write inside '.git' ({out_path}) (LAW-13.1)"
    roots, cand = [Path(os.path.realpath(str(repo_root)))], _nearest_existing_dir(out_real)
    if cand.is_dir() and (gt := run_git(cand, ["rev-parse", "--show-toplevel"])).returncode == 0 and (gt.stdout or "").strip():
        roots.append(Path(os.path.realpath(gt.stdout.strip())))
    for rr in dict.fromkeys(roots):
        inside, rel = path_is_within(out_real, rr)
        if inside and (not rel or is_protected_governance_rel(rel) or is_protected_governance_ancestor(rel)):
            return "FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent cannot overwrite repo root (LAW-13.1)" if not rel else f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent cannot write '{rel}' (LAW-13.1)"
    return None

def resolve_repo_root(raw: Optional[str]) -> Path:
    orig = Path(raw or ".").expanduser().resolve()
    cand = _nearest_existing_dir(orig)
    while has_git_dir_part(cand) and cand != cand.parent:
        cand = cand.parent
    return Path(p.stdout.strip()).resolve() if (cand.is_dir() and (p := run_git(cand, ["rev-parse", "--show-toplevel"])).returncode == 0 and (p.stdout or "").strip()) else orig

def resolve_worktree_anchor(repo: Path) -> Tuple[Path, Optional[Path]]:
    """Return verified (main_worktree_root, common_git_dir) or (repo_real, None) if unregistered."""
    repo_real = Path(os.path.realpath(str(repo)))
    cg = run_git(repo_real, ["rev-parse", "--git-common-dir"])
    if cg.returncode != 0 or not (cg_s := (cg.stdout or "").strip()):
        return repo_real, None
    raw_cg = Path(cg_s)
    common_git = Path(os.path.realpath(str(raw_cg if raw_cg.is_absolute() else (repo_real / raw_cg))))
    wt = run_git(repo_real, ["worktree", "list", "--porcelain"])
    wts = [Path(os.path.realpath(ln[9:].strip())) for ln in (wt.stdout or "").splitlines() if ln.startswith("worktree ")] if wt.returncode == 0 else []
    tp = run_git(repo_real, ["rev-parse", "--show-toplevel"])
    top_real = Path(os.path.realpath(tp.stdout.strip())) if (tp.returncode == 0 and (tp.stdout or "").strip()) else repo_real
    return (wts[0], common_git) if (wts and (repo_real in wts or top_real in wts)) else (repo_real, None)

def normalize_spec_key(path: Path, repo: Path) -> str:
    raw_p = Path(path)
    p_real = Path(os.path.realpath(str(raw_p if raw_p.is_absolute() else (Path(repo) / raw_p))))
    inside, rel = path_is_within(p_real, Path(os.path.realpath(str(repo))), strict_allow=True)
    return rel if (inside and rel is not None) else str(p_real)

def resolve_state_dir(repo_root: Path, override: Optional[str] = None) -> Path:
    repo_real = Path(os.path.realpath(str(Path(repo_root).expanduser())))
    anchor_root, _ = resolve_worktree_anchor(repo_real)
    chosen = (override or "").strip() or os.environ.get("ONEGOV_STATE_DIR", "").strip()
    cand = Path(os.path.realpath(str(Path(chosen).expanduser()))) if chosen else Path(os.path.realpath(str(Path.home() / ".local" / "state" / "1gov" / hashlib.sha256(str(anchor_root).encode("utf-8")).hexdigest()[:12])))
    if has_git_dir_part(cand) or path_is_within(cand, repo_real)[0] or path_is_within(cand, anchor_root)[0]:
        raise ValueError(f"STATE_DIR_INSIDE_REPO_FORBIDDEN (LAW-13.2): '{cand}' inside '{anchor_root}'")
    return cand

def validate_state_dir(state_dir: Path, repo_root: Optional[Path] = None) -> Optional[str]:
    sd = Path(state_dir).resolve()
    if has_git_dir_part(sd) or is_inside_any_git_repo(sd):
        return f"STATE_DIR_INSIDE_REPO_FORBIDDEN: '{sd}' cannot reside inside a git repository (LAW-13.2)"
    return check_agent_out_path(sd, repo_root) if repo_root is not None else None

def resolve_effective_task_scope(state_dir: Path, task_id: str = "", scope_csv: str = "", *, use_env: bool = True) -> Tuple[Optional[str], List[str], List[str]]:
    raw_sc = scope_csv or (os.environ.get("ONEGOV_TASK_SCOPE") or "" if use_env else "")
    t_scope, t_forb, tid = [x.strip() for x in raw_sc.split(",") if x.strip()], [], (task_id or (os.environ.get("ONEGOV_TASK_ID") or "" if use_env else "")).strip()
    if not tid:
        return None, t_scope, t_forb
    try:
        tfp = Path(state_dir) / "tasks" / f"{validate_safe_id(tid, 'task_id')}.json"
    except ValueError as exc:
        return f"INVALID_TASK_ID: {exc}", [], []
    if not tfp.is_file():
        return None, t_scope, t_forb
    try:
        tmeta = json.loads(tfp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"CORRUPT_TASK_METADATA: cannot read {tfp}: {exc}", [], []
    if isinstance(tmeta, dict):
        rec_sc = [str(x).strip() for x in (tmeta.get("effective_write_scope") or []) if str(x).strip()]
        t_forb = [str(x).strip() for x in (tmeta.get("forbidden") or []) if str(x).strip()]
        if rec_sc:
            t_scope = rec_sc if not t_scope else ([p for p in t_scope if any(glob_is_subset(p, r) for r in rec_sc)] or rec_sc)
    return None, t_scope, t_forb

def collect_state_holds(state_dir: Path) -> Dict[str, Any]:
    ids, branches, paths, q_names, tmap, corrupt = set(), set(), set(), set(), {}, []
    def _read_dict(fp: Path, tag: str) -> Optional[Dict[str, Any]]:
        with contextlib.suppress(OSError, json.JSONDecodeError):
            d = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        if tag:
            corrupt.append(tag)
        return None
    def _idx(d: Dict[str, Any]) -> None:
        tid, br = str(d.get("task_id") or "").strip(), str(d.get("branch") or "").strip()
        if tid:
            ids.add(tid)
        if br and br not in ("HEAD", "unknown"):
            branches.add(br)
            if "/" in br:
                ids.add(br.split("/")[-1])
        paths.update(os.path.realpath(str(d[k]).strip()) for k in ("worktree_path", "worktree", "repo") if str(d.get(k) or "").strip())
    for fp in sorted((state_dir / "tasks").glob("*.json")) if (state_dir / "tasks").is_dir() else ():
        if (d := _read_dict(fp, "")) and str(d.get("worktree_path") or "").strip():
            tmap[os.path.realpath(str(d["worktree_path"]).strip())] = d
    for fp in sorted((state_dir / "inbox").glob("*.json")) if (state_dir / "inbox").is_dir() else ():
        if (d := _read_dict(fp, f"inbox_corrupt:{fp.name}")) is not None and str(d.get("status", "pending")).strip().lower() != "resolved":
            _idx(d)
    for e in sorted((state_dir / "quarantine").iterdir()) if (state_dir / "quarantine").is_dir() else ():
        q_names.add(e.name)
        if e.is_dir() and (e / "manifest.json").is_file() and (d := _read_dict(e / "manifest.json", f"quarantine_corrupt:{e.name}")) is not None:
            _idx(d)
    return {"ids": ids, "branches": branches, "paths": paths, "q_names": q_names, "tmap": tmap, "corrupt": corrupt}

def worktree_is_held(holds: Dict[str, Any], wt_path: str, branch: Optional[str] = None, task_id: Optional[str] = None) -> List[str]:
    if holds["corrupt"]:
        return list(holds["corrupt"])
    wt_real = os.path.realpath(wt_path)
    meta, name = holds["tmap"].get(wt_real, {}), Path(wt_real).name
    br_set = {b for b in ((branch or "").strip(), str(meta.get("branch") or "").strip(), f"1gov/{name}") if b and b not in ("HEAD", "unknown")}
    id_set = {x for x in (name, (task_id or "").strip(), str(meta.get("task_id") or "").strip()) if x} | {b.split("/")[-1] for b in br_set if "/" in b}
    hits = ["inbox_or_quarantine_hold"] if (wt_real in holds["paths"] or (br_set & holds["branches"]) or (id_set & holds["ids"])) else []
    hits.extend(f"quarantine:{q}" for q in sorted(holds["q_names"]) if any(q == cid or q.startswith(cid + "-") for cid in id_set))
    return hits
