from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable


@dataclass(frozen=True)
class PanelScheduleServices:
    store: Any
    settings: Any
    stop_event: Any
    enqueue_panel_scan: Callable[..., dict[str, Any]]


class PanelScheduleRunner:
    """Produce durable panel Flow jobs without executing panel operations.

    Schedules are deliberately separated from operation handlers. They only
    observe persisted deadlines/configuration and enqueue typed, coalesced
    jobs; the leased Flow executor owns all subsequent behavior.
    """

    def __init__(self, services: PanelScheduleServices) -> None:
        self.services = services

    def inventory_audit(self) -> None:
        service = self.services
        interval = max(
            300,
            service.settings.deep_audit_interval_seconds,
            service.settings.scan_interval_seconds,
        )
        while not service.stop_event.wait(interval):
            started = time.monotonic()
            scheduled: list[str] = []
            failures: list[dict[str, str]] = []
            try:
                for panel in service.store.panel_configs():
                    try:
                        job = service.enqueue_panel_scan(
                            panel.id,
                            trigger="scheduled.deep-audit",
                            reason="scheduled independent panel inventory audit",
                            priority=15,
                        )
                        scheduled.append(str(job["work_key"]))
                    except Exception as exc:
                        failures.append({
                            "panel_id": panel.id,
                            "error": str(exc),
                        })
                service.store.record_worker_health(
                    "scanner",
                    success=not failures,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=failures[0]["error"] if failures else None,
                    details={
                        "mode": "queued-per-panel",
                        "scheduled": scheduled,
                        "failures": failures,
                    },
                )
            except Exception as exc:
                service.store.record_worker_health(
                    "scanner",
                    success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                    details={"mode": "queued-per-panel"},
                )

    def fingerprints(self) -> None:
        service = self.services
        if service.stop_event.wait(20):
            return
        while not service.stop_event.is_set():
            started = time.monotonic()
            panels = list(service.store.panel_configs())
            if not panels:
                if service.stop_event.wait(
                    max(30, service.settings.scan_interval_seconds),
                ):
                    return
                continue
            spacing = max(
                10.0,
                service.settings.scan_interval_seconds / len(panels),
            )
            service.store.record_worker_health(
                "panel-fingerprints",
                started_at=datetime.now(timezone.utc).isoformat(),
                details={"panels_total": len(panels), "panels_scheduled": 0},
            )
            for index, panel in enumerate(panels, 1):
                try:
                    service.store.enqueue_reconciliation(
                        f"panel-fingerprint:{panel.id}",
                        "panel.fingerprint",
                        scope_type="panel",
                        scope_id=panel.id,
                        trigger="external.change.poll",
                        priority=20,
                        payload={"panel_id": panel.id},
                        reason="scheduled lightweight external-change probe",
                        max_attempts=3,
                    )
                    service.store.record_worker_health(
                        "panel-fingerprints",
                        success=True,
                        duration_ms=round((time.monotonic() - started) * 1000),
                        details={
                            "panels_total": len(panels),
                            "panels_scheduled": index,
                            "last_panel_id": panel.id,
                            "spacing_seconds": spacing,
                        },
                    )
                except sqlite3.Error as exc:
                    try:
                        service.store.record_worker_health(
                            "panel-fingerprints",
                            success=False,
                            error=str(exc),
                            details={"last_panel_id": panel.id},
                        )
                    except sqlite3.Error:
                        pass
                if service.stop_event.wait(spacing):
                    return

    def inventory_freshness(self) -> None:
        service = self.services
        while not service.stop_event.is_set():
            started = time.monotonic()
            scheduled: list[str] = []
            failures: list[dict[str, str]] = []
            try:
                for head in service.store.due_panel_inventories(limit=100):
                    panel_id = str(head["panel_id"])
                    work_key = f"panel-scan:{panel_id}"
                    if service.store.reconciliation_job_status(work_key) in {
                        "pending", "running",
                    }:
                        continue
                    try:
                        job = service.enqueue_panel_scan(
                            panel_id,
                            trigger="panel.freshness.due",
                            reason=(
                                "panel inventory has no published generation"
                                if head.get("state") == "missing"
                                else "panel inventory freshness deadline elapsed"
                            ),
                            priority=45,
                        )
                        scheduled.append(str(job["work_key"]))
                    except Exception as exc:
                        failures.append({
                            "panel_id": panel_id,
                            "error": str(exc),
                        })
                service.store.record_worker_health(
                    "panel-freshness",
                    success=not failures,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=failures[0]["error"] if failures else None,
                    details={"scheduled": scheduled, "failures": failures},
                )
            except Exception as exc:
                service.store.record_worker_health(
                    "panel-freshness",
                    success=False,
                    duration_ms=round((time.monotonic() - started) * 1000),
                    error=str(exc),
                )
            if service.stop_event.wait(15):
                return

    def node_health(self) -> None:
        service = self.services
        if service.stop_event.wait(20):
            return
        while not service.stop_event.is_set():
            started = time.monotonic()
            scheduled: list[str] = []
            failures: list[dict[str, str]] = []
            for panel in service.store.panel_configs():
                try:
                    job = service.store.enqueue_reconciliation(
                        f"panel-node-audit:{panel.id}",
                        "panel.node-audit",
                        scope_type="panel",
                        scope_id=panel.id,
                        trigger="scheduled.node-health",
                        priority=75,
                        payload={"panel_id": panel.id},
                        max_attempts=3,
                        reason=(
                            "scheduled independent master/agent node health "
                            "audit"
                        ),
                    )
                    scheduled.append(str(job["work_key"]))
                except Exception as exc:
                    failures.append({
                        "panel_id": panel.id,
                        "error": str(exc),
                    })
            service.store.record_worker_health(
                "panel-node-health",
                success=not failures,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=failures[0]["error"] if failures else None,
                details={"scheduled": scheduled, "failures": failures},
            )
            if service.stop_event.wait(60):
                return

    def versioning(self) -> None:
        """Schedule revision observation and application as leased Flow jobs."""
        service = self.services
        next_backend_observation = 0.0
        while not service.stop_event.wait(5):
            started = time.monotonic()
            scheduled: list[str] = []
            failures: list[dict[str, str]] = []
            jobs = [
                (
                    "versions:subscriptions:due", "versions.process-due",
                    "subscription-versions", "scheduled.versioning",
                    "process due subscription revision changes",
                ),
                (
                    "versions:backend:due", "backend-versions.process-due",
                    "backend-versions", "scheduled.backend-versioning",
                    "process due backend provision revisions",
                ),
            ]
            if time.monotonic() >= next_backend_observation:
                jobs.insert(1, (
                    "versions:backend:observe", "backend-versions.observe",
                    "backend-versions", "scheduled.backend-observation",
                    "observe effective backend provision state",
                ))
                next_backend_observation = time.monotonic() + 15
            for work_key, kind, scope_id, trigger, reason in jobs:
                try:
                    job = service.store.enqueue_reconciliation(
                        work_key, kind, scope_type="controller",
                        scope_id=scope_id, trigger=trigger,
                        priority=(30 if kind == "backend-versions.observe" else 25),
                        payload={}, reason=reason, max_attempts=3,
                        depends_on=(
                            ["versions:backend:observe"]
                            if kind == "backend-versions.process-due" else None
                        ),
                        exclusion_key=(
                            "versions:backend"
                            if kind.startswith("backend-versions.")
                            else "versions:subscriptions"
                        ),
                    )
                    scheduled.append(str(job["work_key"]))
                except Exception as exc:
                    failures.append({"kind": kind, "error": str(exc)})
            service.store.record_worker_health(
                "versioning-scheduler", success=not failures,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=failures[0]["error"] if failures else None,
                details={"scheduled": scheduled, "failures": failures},
            )


__all__ = ["PanelScheduleRunner", "PanelScheduleServices"]
