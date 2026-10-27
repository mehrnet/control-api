from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable


@dataclass(frozen=True)
class MaintenanceScheduleServices:
    store: Any
    settings: Any
    stop_event: Any
    enqueue_certificate: Callable[..., dict[str, Any]]


class MaintenanceScheduleRunner:
    """Emit durable maintenance jobs without performing external work."""

    def __init__(self, services: MaintenanceScheduleServices) -> None:
        self.services = services

    def maintenance(self) -> None:
        service = self.services
        first_delay = min(60, service.settings.maintenance_interval_seconds)
        if service.stop_event.wait(first_delay):
            return
        while not service.stop_event.is_set():
            started = time.monotonic()
            try:
                job = service.store.enqueue_reconciliation(
                    "maintenance:periodic",
                    "maintenance.run",
                    scope_type="controller",
                    scope_id="maintenance",
                    trigger="scheduled.maintenance",
                    priority=10,
                    payload={"force_deep": False},
                    reason="scheduled controller maintenance",
                    max_attempts=3,
                )
                service.store.record_worker_health(
                    "maintenance-scheduler",
                    success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={"work_key": job["work_key"]},
                )
            except Exception as exc:
                service.store.record_worker_health(
                    "maintenance-scheduler",
                    success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if service.stop_event.wait(
                service.settings.maintenance_interval_seconds,
            ):
                return

    def certificates(self) -> None:
        service = self.services
        if service.stop_event.wait(10):
            return
        while not service.stop_event.is_set():
            started = time.monotonic()
            service.store.record_worker_health(
                "certificates",
                started_at=datetime.now(timezone.utc).isoformat(),
            )
            try:
                queued = 0
                for row in service.store.due_certificates(3):
                    service.enqueue_certificate(
                        str(row["panel_id"]), str(row["domain"]),
                    )
                    queued += 1
                service.store.record_worker_health(
                    "certificates",
                    success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={"queued": queued},
                )
            except Exception as exc:
                service.store.record_worker_health(
                    "certificates",
                    success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if service.stop_event.wait(60):
                return


__all__ = ["MaintenanceScheduleRunner", "MaintenanceScheduleServices"]
