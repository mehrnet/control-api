from __future__ import annotations

import fcntl
import json
import os
import time
from pathlib import Path
from typing import IO, Any


class WorkerLeadership:
    """Process-scoped singleton guard for controller background workers.

    The kernel releases the lock if a worker crashes.  The adjacent JSON file
    is diagnostic only; correctness comes from flock, not wall-clock leases.
    """

    def __init__(self, data_dir: Path, *, slot: str, build_id: str):
        self.lock_path = data_dir / "o3-worker.lock"
        self.state_path = data_dir / "o3-worker-leader.json"
        self.slot = slot
        self.build_id = build_id
        self.handle: IO[str] | None = None
        self.acquired_at: float | None = None

    @property
    def owned(self) -> bool:
        return self.handle is not None

    def acquire(self) -> bool:
        if self.handle is not None:
            return True
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.lock_path.open("a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            return False
        self.handle = handle
        self.acquired_at = time.time()
        self.write_state("active")
        return True

    def write_state(self, state: str) -> None:
        if not self.owned:
            return
        value: dict[str, Any] = {
            "pid": os.getpid(), "slot": self.slot, "build_id": self.build_id,
            "state": state, "acquired_at": self.acquired_at,
            "heartbeat_at": time.time(),
        }
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(value, separators=(",", ":")))
        os.replace(temporary, self.state_path)

    def release(self) -> None:
        if self.handle is None:
            return
        self.write_state("released")
        fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        self.handle.close()
        self.handle = None

