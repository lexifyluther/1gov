from __future__ import annotations

import contextlib
import ctypes
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

_WIN_EXE_SUFFIXES: Tuple[str, ...] = (".exe", ".cmd", ".bat", ".com")
_RFC8089_DRIVE_RE = re.compile(r"\A/[A-Za-z]:/")
_DRIVE_REL_RE = re.compile(r"\A[A-Za-z]:(?![/\\])")
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:[/\\]")


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def is_windows() -> bool:
    return sys.platform == "win32" or os.name == "nt"


def devnull_path() -> str:
    return os.devnull


def binary_open_flags() -> int:
    return int(getattr(os, "O_BINARY", 0))


def strip_exe_suffix(name: str) -> str:
    raw = str(name or "")
    low = raw.lower()
    for sfx in _WIN_EXE_SUFFIXES:
        if low.endswith(sfx) and len(raw) > len(sfx):
            return raw[: -len(sfx)]
    return raw


def strip_rfc8089_drive_slash(path_str: str) -> str:
    s = str(path_str or "")
    return s[1:] if _RFC8089_DRIVE_RE.match(s) else s


def is_drive_relative(path_str: str) -> bool:
    return bool(_DRIVE_REL_RE.match(str(path_str or "")))


def has_windows_drive_prefix(path_str: str) -> bool:
    return bool(_WIN_DRIVE_PREFIX_RE.match(str(path_str or "")))


def safe_home_dir() -> Path:
    try:
        return Path.home()
    except RuntimeError:
        for env_k in ("HOME", "USERPROFILE"):
            val = (os.environ.get(env_k) or "").strip()
            if val:
                return Path(val)
        return Path(tempfile.gettempdir())


def platform_temp_roots() -> List[Path]:
    raws: List[str] = ["/tmp", "/private/tmp", tempfile.gettempdir()]
    for key in ("TMPDIR", "TEMP", "TMP"):
        val = (os.environ.get(key) or "").strip()
        if val:
            raws.append(val)
    out: List[Path] = []
    seen = set()
    for raw in raws:
        try:
            rp = Path(os.path.realpath(raw))
        except OSError:
            continue
        k = os.path.normcase(str(rp))
        if k not in seen:
            seen.add(k)
            out.append(rp)
    return out


def is_path_within_case_aware(child: Path, parent: Path) -> bool:
    try:
        c_norm = Path(os.path.normcase(os.path.realpath(str(child))))
        p_norm = Path(os.path.normcase(os.path.realpath(str(parent))))
        return c_norm == p_norm or c_norm.is_relative_to(p_norm)
    except (OSError, ValueError):
        return False


def lock_file_exclusive(fd: int, timeout_sec: float = 30.0) -> None:
    if _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_EX)
        return
    if _msvcrt is None:
        return
    deadline = time.monotonic() + max(1.0, float(timeout_sec))
    with contextlib.suppress(OSError):
        if os.fstat(fd).st_size == 0:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"\x00")
    delay = 0.005
    while True:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise TimeoutError("STATE_LOCK_TIMEOUT: could not acquire exclusive file lock")
            time.sleep(delay)
            delay = min(0.05, delay * 1.5)


def unlock_file(fd: int) -> None:
    if _fcntl is not None:
        try:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        except OSError:
            return
        return
    if _msvcrt is not None:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        except OSError:
            return


def probe_windows_ram_mb() -> Tuple[int, int]:
    if not is_windows():
        return 0, 0
    try:
        st = _MemoryStatusEx()
        st.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
            return int(st.ullAvailPhys // (1024 * 1024)), int(st.ullTotalPhys // (1024 * 1024))
    except (AttributeError, OSError, ValueError):
        return 0, 0
    return 0, 0


def probe_disk_free_mb(path: Path) -> int:
    try:
        return int(shutil.disk_usage(str(path)).free // (1024 * 1024))
    except OSError:
        return 0


def reap_posix_children() -> List[int]:
    if not (hasattr(os, "waitpid") and hasattr(os, "WNOHANG")):
        return []
    reaped: List[int] = []
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except (ChildProcessError, OSError):
            break
        if pid <= 0:
            break
        reaped.append(pid)
    return reaped


def utf8_subprocess_kwargs() -> Dict[str, Any]:
    return {"encoding": "utf-8", "errors": "replace"}


def utf8_env(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def ro_state_path(tag: str) -> str:
    base = (os.environ.get("ONEGOV_FORMAL_RO_STATE") or "").strip()
    if base:
        return f"{base}-{tag}"
    if is_windows():
        return str(Path(tempfile.gettempdir()) / "1gov-ro-sentinel" / tag)
    return f"/dev/null/{tag}"


def formal_scratch_dir(tag: str) -> str:
    base = (os.environ.get("ONEGOV_FORMAL_TMP") or "").strip() or tempfile.gettempdir()
    p = Path(base) / tag
    p.mkdir(parents=True, exist_ok=True)
    return str(p)


def quote_hook_command(argv: List[str]) -> str:
    if is_windows():
        import subprocess as _sp
        return _sp.list2cmdline(argv)
    import shlex as _shlex
    return " ".join(_shlex.quote(a) for a in argv)


__all__ = [
    "binary_open_flags",
    "devnull_path",
    "formal_scratch_dir",
    "has_windows_drive_prefix",
    "is_drive_relative",
    "is_path_within_case_aware",
    "is_windows",
    "lock_file_exclusive",
    "platform_temp_roots",
    "probe_disk_free_mb",
    "probe_windows_ram_mb",
    "quote_hook_command",
    "reap_posix_children",
    "ro_state_path",
    "safe_home_dir",
    "strip_exe_suffix",
    "strip_rfc8089_drive_slash",
    "unlock_file",
    "utf8_env",
    "utf8_subprocess_kwargs",
]
