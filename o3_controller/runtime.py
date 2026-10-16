from __future__ import annotations

import fcntl
import json
import os
import random
import threading
import time
from pathlib import Path
from typing import IO, Any, Callable


class CrossProcessLock:
    """Crash-safe short-lived exclusion across controller replicas.

    PostgreSQL advisory locks are session scoped, so PostgreSQL releases the
    lock if a replica exits mid-operation.  The flock fallback provides the
    same behavior when replicas share one data directory without PostgreSQL.
    """

    def __init__(self, data_dir: Path, *, name: str, postgres_dsn: str = "",
                 postgres_connect: Callable[..., Any] | None = None):
        safe_name = "".join(
            character if character.isalnum() or character in "-." else "-"
            for character in str(name)
        ).strip("-") or "operation"
        self.lock_path = data_dir / f"o3-{safe_name}.lock"
        self.lock_name = f"o3-controller-{safe_name}"
        self.postgres_dsn = postgres_dsn.strip()
        self.postgres_connect = postgres_connect
        self.handle: IO[str] | None = None
        self.postgres = None

    @property
    def owned(self) -> bool:
        return self.handle is not None or self.postgres is not None

    def acquire(self, *, timeout: float = 0, poll_interval: float = 0.1) -> bool:
        if self.owned:
            return True
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            if self._try_acquire():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(max(0.01, float(poll_interval)), remaining))

    def _try_acquire(self) -> bool:
        if self.postgres_dsn:
            connect = self.postgres_connect
            if connect is None:
                try:
                    import psycopg
                except ImportError as exc:  # pragma: no cover - deployment dependency gate
                    raise RuntimeError("psycopg is required for PostgreSQL locking") from exc
                connect = psycopg.connect
            connection = connect(self.postgres_dsn, autocommit=True, connect_timeout=5)
            try:
                row = connection.execute(
                    "SELECT pg_try_advisory_lock(hashtextextended(%s,0))",
                    (self.lock_name,),
                ).fetchone()
                if not row or not bool(row[0]):
                    connection.close()
                    return False
            except Exception:
                connection.close()
                raise
            self.postgres = connection
            return True

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.lock_path.open("a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            return False
        self.handle = handle
        return True

    def release(self) -> None:
        if self.postgres is not None:
            connection, self.postgres = self.postgres, None
            try:
                connection.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s,0))",
                    (self.lock_name,),
                )
            finally:
                connection.close()
        if self.handle is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            self.handle.close()
            self.handle = None


class WorkerLeadership:
    """Process-scoped singleton guard for controller background workers.

    The kernel releases the lock if a worker crashes.  The adjacent JSON file
    is diagnostic only; correctness comes from flock, not wall-clock leases.
    """

    def __init__(self, data_dir: Path, *, slot: str, build_id: str,
                 postgres_dsn: str = "", postgres_connect: Callable[..., Any] | None = None):
        self.lock_path = data_dir / "o3-worker.lock"
        self.state_path = data_dir / "o3-worker-leader.json"
        self.slot = slot
        self.build_id = build_id
        self.handle: IO[str] | None = None
        self.postgres_dsn = postgres_dsn.strip()
        self.postgres_connect = postgres_connect
        self.postgres = None
        self.lock_name = "o3-controller-worker-leader"
        self.acquired_at: float | None = None

    @property
    def owned(self) -> bool:
        return self.handle is not None or self.postgres is not None

    def acquire(self) -> bool:
        if self.owned:
            return True
        if self.postgres_dsn:
            return self._acquire_postgres()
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

    def _acquire_postgres(self) -> bool:
        connect = self.postgres_connect
        if connect is None:
            try:
                import psycopg
            except ImportError as exc:  # pragma: no cover - deployment dependency gate
                raise RuntimeError("psycopg is required for PostgreSQL leadership") from exc
            connect = psycopg.connect
        connection = connect(self.postgres_dsn, autocommit=True, connect_timeout=5)
        try:
            row = connection.execute(
                "SELECT pg_try_advisory_lock(hashtextextended(%s,0))",
                (self.lock_name,),
            ).fetchone()
            if not row or not bool(row[0]):
                connection.close()
                return False
        except Exception:
            connection.close()
            raise
        self.postgres = connection
        self.acquired_at = time.time()
        self.write_state("active")
        return True

    def wait_for_acquire(
        self, stop_event: threading.Event, *, minimum_delay: float = 0.5,
        maximum_delay: float = 3.0, initial_delay: float = 0.0,
    ) -> bool:
        """Contend for leadership until acquired or shutdown is requested."""
        # A restarted former leader must not race ahead of the already-warm
        # contender. The application supplies a short startup grace; tests and
        # callers that already waited can leave it at zero.
        if initial_delay > 0 and stop_event.wait(float(initial_delay)):
            return False
        delay = max(0.05, float(minimum_delay))
        ceiling = max(delay, float(maximum_delay))
        while not stop_event.is_set():
            try:
                if self.acquire():
                    return True
            except Exception:
                # A coordination database outage leaves this process safely in
                # standby. Retrying is preferable to killing the warm replica.
                pass
            if stop_event.wait(random.uniform(delay, min(ceiling, delay * 1.5))):
                return False
            delay = min(ceiling, delay * 1.5)
        return False

    def refresh(self) -> bool:
        """Confirm the session-scoped lock still exists before worker activity."""
        if self.postgres is None:
            return self.handle is not None
        try:
            self.postgres.execute("SELECT 1").fetchone()
            return True
        except Exception:
            try:
                self.postgres.close()
            finally:
                self.postgres = None
            return False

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
        if not self.owned:
            return
        self.write_state("released")
        if self.postgres is not None:
            connection, self.postgres = self.postgres, None
            try:
                connection.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s,0))",
                    (self.lock_name,),
                )
            finally:
                connection.close()
        if self.handle is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            self.handle.close()
            self.handle = None
