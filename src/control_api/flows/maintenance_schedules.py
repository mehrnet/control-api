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
                    "maintenance:housekeeping",
                    "maintenance.housekeeping",
                    scope_type="controller",
                    scope_id="maintenance",
                    trigger="scheduled.maintenance",
                    priority=10,
                    payload={},
                    reason="scheduled controller database housekeeping",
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

    def audit(self) -> None:
        service = self.services
        interval = max(300, int(service.settings.deep_audit_interval_seconds))
        last_ms = int(
            service.store.controller_setting("last_deep_audit_ms", 0) or 0
        )
        age_seconds = max(0.0, time.time() - last_ms / 1000) if last_ms else interval
        delay = max(0.0, interval - age_seconds)
        if delay and service.stop_event.wait(delay):
            return
        self._periodic_job(
            worker="maintenance-audit-scheduler",
            work_key="maintenance:audit",
            kind="maintenance.audit",
            scope_id="maintenance-audit",
            trigger="scheduled.maintenance-audit",
            reason="scheduled infrastructure consistency audit",
            interval_seconds=interval,
            priority=15,
        )

    def server_audits(self) -> None:
        """Schedule isolated, leased audits instead of probing a fleet inline."""
        service = self.services
        interval = max(300, int(service.settings.deep_audit_interval_seconds))
        while not service.stop_event.is_set():
            started = time.monotonic()
            try:
                queued = []
                for server in service.store.zone_connections():
                    server_id = str(server["zone_id"])
                    job = service.store.enqueue_reconciliation(
                        f"zone-audit:{server_id}", "zone.audit",
                        scope_type="zone", scope_id=server_id,
                        trigger="scheduled.server-audit", priority=20,
                        payload={"zone_id": server_id},
                        reason="scheduled independent server drift audit",
                        max_attempts=3,
                    )
                    queued.append(str(job["work_key"]))
                service.store.record_worker_health(
                    "server-audit-scheduler", success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={"queued": len(queued), "work_keys": queued},
                )
            except Exception as exc:
                service.store.record_worker_health(
                    "server-audit-scheduler", success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if service.stop_event.wait(interval):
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

    def _periodic_job(self, *, worker: str, work_key: str, kind: str,
                      scope_id: str, trigger: str, reason: str,
                      interval_seconds: int, priority: int = 10) -> None:
        service = self.services
        while not service.stop_event.is_set():
            started = time.monotonic()
            try:
                job = service.store.enqueue_reconciliation(
                    work_key, kind, scope_type="controller", scope_id=scope_id,
                    trigger=trigger, priority=priority, payload={},
                    reason=reason, max_attempts=3,
                )
                service.store.record_worker_health(
                    worker, success=True,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    details={"work_key": job["work_key"]},
                )
            except Exception as exc:
                service.store.record_worker_health(
                    worker, success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if service.stop_event.wait(interval_seconds):
                return

    def provider_cache(self) -> None:
        self._periodic_job(
            worker="server-provider-cache-scheduler",
            work_key="provider-cache:refresh",
            kind="provider-cache.refresh",
            scope_id="providers",
            trigger="scheduled.provider-cache",
            reason="refresh due provider catalogs and metrics",
            interval_seconds=30,
        )

    def recovery_drills(self) -> None:
        self._periodic_job(
            worker="recovery-drill-monitor-scheduler",
            work_key="recovery-drills:monitor",
            kind="recovery-drills.monitor",
            scope_id="recovery-drills",
            trigger="scheduled.recovery-drill-monitor",
            reason="verify scheduled recovery drill freshness",
            interval_seconds=15 * 60,
        )

    def probe_availability(self) -> None:
        self._periodic_job(
            worker="probe-availability-scheduler",
            work_key="probe-availability:process",
            kind="probe-availability.process",
            scope_id="probe-availability",
            trigger="scheduled.probe-availability",
            reason="process due probe outage and recovery notifications",
            interval_seconds=30,
            priority=20,
        )

    def radar_monitoring(self) -> None:
        self._periodic_job(
            worker="radar-monitoring-import-scheduler",
            work_key="radar-monitoring:import",
            kind="radar-monitoring.import",
            scope_id="radar-monitoring",
            trigger="scheduled.radar-monitoring",
            reason="import new Mehr Radar monitoring observations",
            interval_seconds=60,
            priority=20,
        )

    def orphan_cleanup(self) -> None:
        self._periodic_job(
            worker="orphan-cleanup-scheduler",
            work_key="cleanup:panel-nodes",
            kind="cleanup.orphans",
            scope_id="panels",
            trigger="scheduled.orphan-cleanup",
            reason="scheduled orphan panel-node audit",
            interval_seconds=max(
                300, int(self.services.settings.deep_audit_interval_seconds),
            ),
            priority=10,
        )

    def rollback_drill(self) -> None:
        self._periodic_job(
            worker="route-rollback-drill-scheduler",
            work_key="maintenance:rollback-drill",
            kind="maintenance.rollback-drill.schedule",
            scope_id="routing",
            trigger="scheduled.rollback-drill-evaluation",
            reason="evaluate weekly retained route rollback readiness drill",
            interval_seconds=60 * 60,
            priority=5,
        )


__all__ = ["MaintenanceScheduleRunner", "MaintenanceScheduleServices"]
