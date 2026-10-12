from __future__ import annotations

import os
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ControllerHostSampler:
    """Small, dependency-free sampler for the controller's physical host.

    O3 runs with the host network and without CPU or memory cgroup limits, so
    Linux's proc counters describe the controller host.  The data directory is
    a host bind mount and therefore reports the partition that holds O3 state.
    """

    def __init__(self, data_path: Path, *, proc_root: Path = Path("/proc")):
        self.data_path = data_path
        self.proc_root = proc_root
        self._lock = threading.Lock()
        self._previous_cpu = self._read_cpu()

    def _read_cpu(self) -> tuple[int, int] | None:
        try:
            fields = (self.proc_root / "stat").read_text().splitlines()[0].split()
            if not fields or fields[0] != "cpu":
                return None
            values = [int(value) for value in fields[1:]]
            total = sum(values)
            idle = (values[3] if len(values) > 3 else 0) + (
                values[4] if len(values) > 4 else 0
            )
            return total, idle
        except (OSError, ValueError, IndexError):
            return None

    def _cpu_percent(self) -> float | None:
        current = self._read_cpu()
        previous, self._previous_cpu = self._previous_cpu, current
        if current is None or previous is None:
            return None
        total_delta = current[0] - previous[0]
        idle_delta = current[1] - previous[1]
        if total_delta <= 0:
            return None
        return round(max(0.0, min(100.0, (total_delta - idle_delta) * 100 / total_delta)), 2)

    def _memory(self) -> tuple[int | None, int | None, float | None]:
        try:
            values = {}
            for line in (self.proc_root / "meminfo").read_text().splitlines():
                key, raw = line.split(":", 1)
                values[key] = int(raw.strip().split()[0]) * 1024
            total = values.get("MemTotal")
            available = values.get("MemAvailable")
            if not total or available is None:
                return total, None, None
            used = max(0, total - available)
            return total, used, round(used * 100 / total, 2)
        except (OSError, ValueError, IndexError):
            return None, None, None

    def _disk(self) -> tuple[int | None, int | None, float | None]:
        try:
            value = os.statvfs(self.data_path)
            total = value.f_blocks * value.f_frsize
            available = value.f_bavail * value.f_frsize
            used = max(0, total - available)
            return total, used, round(used * 100 / total, 2) if total else None
        except OSError:
            return None, None, None

    def _uptime(self) -> float | None:
        try:
            return round(float((self.proc_root / "uptime").read_text().split()[0]), 1)
        except (OSError, ValueError, IndexError):
            return None

    def sample(self) -> dict[str, Any]:
        with self._lock:
            cpu_percent = self._cpu_percent()
            memory_total, memory_used, memory_percent = self._memory()
            disk_total, disk_used, disk_percent = self._disk()
            return {
                "hostname": socket.gethostname(),
                "sampled_at": datetime.now(timezone.utc).isoformat(),
                "cpu_percent": cpu_percent,
                "memory_percent": memory_percent,
                "memory_used_bytes": memory_used,
                "memory_total_bytes": memory_total,
                "disk_percent": disk_percent,
                "disk_used_bytes": disk_used,
                "disk_total_bytes": disk_total,
                "uptime_seconds": self._uptime(),
            }
