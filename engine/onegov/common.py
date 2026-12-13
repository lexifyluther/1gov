from __future__ import annotations

import contextlib, datetime as dt, hashlib, hmac, json, math, os, re, tempfile, threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from onegov.common_git import (
    SAFE_ID_RE, SessionKind, _GIT_DANGEROUS_ENV_KEYS, _GIT_SAFE_CONFIG_FLAGS, _nearest_existing_dir,
    check_agent_out_path, classify_session, collect_state_holds, effective_session_role,
    effective_session_role_env, is_agent_session, is_agent_session_env, is_inside_any_git_repo,
    normalize_role_id, normalize_spec_key, resolve_effective_task_scope, resolve_repo_root,
    resolve_state_dir, resolve_worktree_anchor, run_git, validate_safe_id, validate_state_dir,
    worktree_is_held,
)
from onegov.glob_algebra import glob_escape, glob_is_subset, glob_match, glob_to_regex, paths_overlap
from onegov.targets import (
    DEFAULT_FORBIDDEN_SCOPE, PROTECTED_FILES, PROTECTED_PREFIXES, has_git_dir_part,
    is_protected_governance_ancestor, is_protected_governance_rel, norm_rel, path_is_within,
    validate_repo_cwd,
)

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover
    _fcntl = None  # type: ignore[assignment]

VALID_SECRET_POLICIES: Tuple[str, ...] = ("reject", "redact", "raw_user_config")
_LOCK_GUARD, _LOCKS = threading.Lock(), {}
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
