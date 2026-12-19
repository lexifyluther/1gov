from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

from onegov.platform_compat import is_windows, probe_disk_free_mb, probe_windows_ram_mb, utf8_subprocess_kwargs

_PAGE_SIZE_RE = re.compile(r"page size of (\d+) bytes", re.IGNORECASE)
_VM_LINE_RE = re.compile(r"^([^:]+):\s+(\d+)\.?$")
_MEMINFO_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+(\d+)\s*kB$")


def _run_short(cmd: List[str]) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=3.0, check=False, **utf8_subprocess_kwargs())
        return p.stdout if p.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _probe_ram() -> Tuple[int, int]:
    if is_windows():
        return probe_windows_ram_mb()
    if sys.platform == "darwin":
        tot_s = _run_short(["sysctl", "-n", "hw.memsize"]).strip()
        tot_mb = int(tot_s) // (1024 * 1024) if tot_s.isdigit() else 0
        vm = _run_short(["vm_stat"])
        if not vm:
            return 0, tot_mb
        pm = _PAGE_SIZE_RE.search(vm)
        ps = int(pm.group(1)) if pm else 4096
        cnt = {m.group(1).strip().lower(): int(m.group(2)) for ln in vm.splitlines() for m in [_VM_LINE_RE.match(ln.strip())] if m}
        free_mb = (sum(cnt.get(k, 0) for k in ("pages free", "pages inactive", "pages speculative", "pages purgeable")) * ps) // (1024 * 1024)
        return (min(free_mb, tot_mb) if tot_mb > 0 else free_mb), tot_mb
    if sys.platform.startswith("linux") and Path("/proc/meminfo").is_file():
        try:
            vals = {m.group(1): int(m.group(2)) for ln in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines() for m in [_MEMINFO_RE.match(ln.strip())] if m}
        except OSError:
            return 0, 0
        free_kb = vals.get("MemAvailable", vals.get("MemFree", 0) + vals.get("Buffers", 0) + vals.get("Cached", 0))
        return free_kb // 1024, vals.get("MemTotal", 0) // 1024
    return 0, 0


def probe_hardware(repo_root: Path) -> Dict[str, Any]:
    free_ram_mb, total_ram_mb = _probe_ram()
    target = Path(repo_root).expanduser()
    while not target.exists() and target != target.parent:
        target = target.parent
    free_disk_mb = probe_disk_free_mb(target)
    cpu_count = os.cpu_count() or 1
    try:
        load_1m = float(os.getloadavg()[0])
    except (OSError, AttributeError):
        load_1m = 0.0
    return {
        "platform": sys.platform, "free_ram_mb": free_ram_mb, "total_ram_mb": total_ram_mb,
        "free_disk_mb": free_disk_mb, "cpu_count": cpu_count, "load_1m": round(load_1m, 4),
        "cpu_load_ratio": round(load_1m / max(1, cpu_count), 4),
    }


def evaluate_headroom(policy: Dict[str, Any], repo_root: Path, requested_workers: int = 1) -> Dict[str, Any]:
    metrics = probe_hardware(repo_root)
    hw = policy.get("hardware", {}) if isinstance(policy, dict) else {}
    min_ram, min_disk = int(hw.get("min_free_ram_mb", 1024)), int(hw.get("min_free_disk_mb", 2048))
    max_cpu, max_workers = float(hw.get("max_cpu_load_ratio", 0.85)), max(1, int(hw.get("max_parallel_workers", 2)))
    requested = max(1, int(requested_workers))
    recommended, reasons, paused, throttled = min(requested, max_workers), [], False, False
    if requested > max_workers:
        throttled = True
        reasons.append(f"requested_workers={requested} exceeds max_parallel_workers={max_workers}")
    if metrics["free_disk_mb"] < min_disk:
        paused = True
        reasons.append(f"free_disk_mb={metrics['free_disk_mb']} < min_free_disk_mb={min_disk}")
    free_ram = metrics["free_ram_mb"]
    if free_ram < max(1, min_ram // 2):
        paused = True
        reasons.append(f"free_ram_mb={free_ram} critically below min_free_ram_mb={min_ram}")
    elif free_ram < min_ram:
        recommended, throttled = 1, True
        reasons.append(f"free_ram_mb={free_ram} < min_free_ram_mb={min_ram}; throttling to 1 worker")
    elif recommended > 1:
        ram_cap = max(1, free_ram // max(1, min_ram))
        if ram_cap < recommended:
            recommended, throttled = ram_cap, True
            reasons.append(f"free_ram_mb={free_ram} caps parallel workers to {recommended}")
    cpu = metrics["cpu_load_ratio"]
    if cpu >= max(1.5, max_cpu * 1.75):
        paused = True
        reasons.append(f"cpu_load_ratio={cpu} critically exceeds max_cpu_load_ratio={max_cpu}")
    elif cpu > max_cpu:
        recommended, throttled = 1, True
        reasons.append(f"cpu_load_ratio={cpu} > max_cpu_load_ratio={max_cpu}; throttling to 1 worker")
    if paused:
        return {"ok": False, "status": "paused", "recommended_workers": 0, "metrics": metrics, "reasons": reasons}
    return {"ok": True, "status": "throttled" if throttled else "ok", "recommended_workers": recommended, "metrics": metrics, "reasons": reasons}
