from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from onegov.platform_compat import binary_open_flags, devnull_path, lock_file_exclusive, unlock_file

HMAC_KEY_FILENAME = ".hmac_key"
SEAL_SIGNING_KEY_ENV = "ONEGOV_SEAL_SIGNING_KEY"
HMAC_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SIG_FIELDS: Tuple[str, ...] = ("hmac_signed", "receipt_hmac", "capsule_hmac", "seal_hmac")
_KEY_LOCK_GUARD = threading.Lock()
_KEY_LOCKS: Dict[str, threading.RLock] = {}
_GIT_DANGEROUS_ENV_KEYS: Tuple[str, ...] = (
    "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_CONFIG", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_OBJECT_DIRECTORY", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS",
    "GIT_EXTERNAL_DIFF", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_PROXY_COMMAND",
)
_DEVNULL = devnull_path()
_GIT_SAFE_CONFIG_FLAGS: Tuple[str, ...] = (
    "--no-pager", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
    "-c", f"core.hooksPath={_DEVNULL}", "-c", f"core.excludesFile={_DEVNULL}", "-c", f"core.attributesFile={_DEVNULL}",
    "-c", "protocol.ext.allow=never", "-c", "color.ui=false", "-c", "color.diff=false", "-c", "color.status=false",
    "-c", "diff.relative=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
    "-c", "diff.srcPrefix=a/", "-c", "diff.dstPrefix=b/",
)

def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical_bytes(obj)).hexdigest()

def _hmac_hex(obj: Any, key: bytes) -> str:
    return hmac.new(key, _canonical_bytes(obj), hashlib.sha256).hexdigest()

@contextlib.contextmanager
def _key_lock(state_dir: Path) -> Iterator[None]:
    ldir = Path(state_dir) / ".locks"
    ldir.mkdir(parents=True, exist_ok=True)
    lp = ldir / "hmac_key.lock"
    with _KEY_LOCK_GUARD:
        tlock = _KEY_LOCKS.setdefault(os.path.realpath(str(lp)), threading.RLock())
    with tlock:
        fd = os.open(str(lp), os.O_CREAT | os.O_RDWR | binary_open_flags(), 0o600)
        try:
            lock_file_exclusive(fd)
            yield
        finally:
            unlock_file(fd)
            os.close(fd)

def _env_override_key() -> Optional[bytes]:
    val = os.environ.get(SEAL_SIGNING_KEY_ENV, "").strip()
    return val.encode("utf-8") if val else None

def load_receipt_hmac_key(state_dir: Path) -> Optional[bytes]:
    if env_key := _env_override_key():
        return env_key
    kp = Path(state_dir) / HMAC_KEY_FILENAME
    if kp.is_symlink() or not kp.is_file():
        return None
    try:
        raw = kp.read_bytes().strip()
    except OSError:
        return None
    return raw or None

def ensure_hmac_key(state_dir: Path) -> bytes:
    if env_key := _env_override_key():
        return env_key
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    kp = sd / HMAC_KEY_FILENAME
    with _key_lock(sd):
        if kp.is_symlink():
            raise ValueError(f"HMAC_KEY_SYMLINK_FORBIDDEN: '{kp}' cannot be a symlink")
        if kp.is_file():
            raw = kp.read_bytes().strip()
            if not raw:
                raise ValueError(f"HMAC_KEY_EMPTY: '{kp}' is empty")
            return raw
        key_hex = secrets.token_hex(32)
        payload = (key_hex + "\n").encode("ascii")
        try:
            fd = os.open(str(kp), os.O_CREAT | os.O_EXCL | os.O_WRONLY | binary_open_flags(), 0o600)
        except FileExistsError:
            if kp.is_symlink():
                raise ValueError(f"HMAC_KEY_SYMLINK_FORBIDDEN: '{kp}' cannot be a symlink")
            raw = kp.read_bytes().strip()
            if not raw:
                raise ValueError(f"HMAC_KEY_EMPTY: '{kp}' is empty")
            return raw
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.chmod(str(kp), 0o600)
        return key_hex.encode("ascii")

def _strip_sig_fields(body: Dict[str, Any], extra: Sequence[str] = ()) -> Dict[str, Any]:
    excl = set(_SIG_FIELDS) | set(extra)
    return {k: v for k, v in body.items() if k not in excl}

def sign_record(body: Dict[str, Any], state_dir: Path) -> str:
    if not isinstance(body, dict):
        raise ValueError("INVALID_SIGN_RECORD_BODY: expected dict")
    key = ensure_hmac_key(state_dir)
    return _hmac_hex(_strip_sig_fields(body), key)

def verify_record_hmac(
    doc: Dict[str, Any],
    state_dir: Path,
    *,
    sig_field: str = "receipt_hmac",
) -> Tuple[bool, Optional[str]]:
    if not isinstance(doc, dict):
        return False, "INVALID_RECORD_TYPE"
    raw_sig = doc.get(sig_field)
    if not isinstance(raw_sig, str) or not HMAC_HEX_RE.match(raw_sig.strip().lower()):
        return False, f"MISSING_OR_INVALID_{sig_field.upper()}"
    if sig_field == "receipt_hmac" and doc.get("hmac_signed") is not True:
        return False, "UNSIGNED_RECEIPT_FLAG"
    key = load_receipt_hmac_key(state_dir)
    if not key:
        return False, "MISSING_HMAC_KEY"
    expected = _hmac_hex(_strip_sig_fields(doc, (sig_field,)), key)
    if not hmac.compare_digest(expected, raw_sig.strip().lower()):
        return False, f"INVALID_{sig_field.upper()}_SIGNATURE"
    return True, None

def capsule_hmac_binding(cap: Dict[str, Any]) -> Dict[str, Any]:
    sf = cap.get("spec_files_sha256")
    bound: Dict[str, Any] = {
        "capsule_sha256": str(cap.get("capsule_sha256") or ""),
        "review_subject": str(cap.get("review_subject") or ""),
        "head_rev": str(cap.get("head_rev") or ""),
        "author_session": str(cap.get("author_session") or cap.get("builder_session") or ""),
        "reviewer_session": str(cap.get("reviewer_session") or ""),
        "spec_files_sha256": dict(sf) if isinstance(sf, dict) else {},
    }
    if "assurance_tier" in cap:
        bound["assurance_tier"] = str(cap.get("assurance_tier") or "")
    return bound

def verify_capsule_hmac(cap: Dict[str, Any], state_dir: Path) -> Tuple[bool, Optional[str]]:
    if not isinstance(cap, dict):
        return False, "INVALID_CAPSULE_TYPE"
    bound = {**capsule_hmac_binding(cap), "capsule_hmac": cap.get("capsule_hmac")}
    return verify_record_hmac(bound, state_dir, sig_field="capsule_hmac")

def _run_git_raw(repo: Path, args: Sequence[str], *, text: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_DANGEROUS_ENV_KEYS and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
    eff_args = [args[0], "--no-ext-diff", "--no-textconv", *args[1:]] if (args and args[0] in ("diff", "show", "log")) else list(args)
    cmd_argv = ["git", "-C", str(repo), *_GIT_SAFE_CONFIG_FLAGS, *eff_args]
    try:
        return subprocess.run(
            cmd_argv, capture_output=True, encoding="utf-8" if text else None,
            errors="replace" if text else None, timeout=timeout, check=False, env=env,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd_argv, 127, "" if text else b"", "git executable not found" if text else b"git executable not found")

def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def compute_repo_snapshot_sha(repo: Path) -> str:
    rp = Path(repo)
    queries: Tuple[Tuple[List[str], bool], ...] = (
        (["rev-parse", "HEAD"], True),
        (["status", "--porcelain"], True),
        (["diff", "--binary"], False),
        (["diff", "--cached", "--binary"], False),
        (["ls-files", "--others", "--exclude-standard", "-z"], False),
    )
    if (rp / ".git").exists():
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(_run_git_raw, rp, q_args, text=q_txt) for q_args, q_txt in queries]
            head, st_p, d_wt_p, d_idx_p, ut_p = [f.result() for f in futs]
    else:
        head, st_p, d_wt_p, d_idx_p, ut_p = [_run_git_raw(rp, q_args, text=q_txt) for q_args, q_txt in queries]
    head_s = (head.stdout or "").rstrip("\r\n") if head.returncode == 0 and (head.stdout or "").rstrip("\r\n") else "UNBORN"
    st = st_p.stdout or ""
    d_wt = hashlib.sha256(d_wt_p.stdout or b"").hexdigest()
    d_idx = hashlib.sha256(d_idx_p.stdout or b"").hexdigest()
    ut_raw = ut_p.stdout or b""
    untracked: Dict[str, str] = {}
    for ent in sorted(x.decode("utf-8", errors="surrogateescape") for x in ut_raw.split(b"\x00") if x):
        fp = rp / ent
        untracked[ent] = f"link:{os.readlink(fp)}" if fp.is_symlink() else (_file_sha256(fp) if fp.is_file() else "nonfile")
    return _canonical_sha256({"head": head_s, "status": st, "diff_wt": d_wt, "diff_idx": d_idx, "untracked": untracked})

__all__ = [
    "HMAC_HEX_RE",
    "HMAC_KEY_FILENAME",
    "SEAL_SIGNING_KEY_ENV",
    "capsule_hmac_binding",
    "compute_repo_snapshot_sha",
    "ensure_hmac_key",
    "load_receipt_hmac_key",
    "sign_record",
    "verify_capsule_hmac",
    "verify_record_hmac",
]
