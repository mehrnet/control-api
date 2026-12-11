from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


def _control_product_only() -> bool:
    """Whether legacy VPN/panel product surfaces are disabled."""
    return os.getenv("O3_LEGACY_PRODUCT_SURFACE", "").strip().lower() not in {
        "1", "true", "yes",
    }


def enqueue_radar_monitoring_sync(
    store: Any,
    *,
    dry_run: bool,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Queue one Radar topology synchronization behind a global lease."""
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError("Radar sync idempotency key must contain 1 to 200 characters")
    return store.enqueue_reconciliation(
        f"radar-monitoring:sync:{request_key}",
        "radar-monitoring.sync",
        scope_type="controller",
        scope_id="radar-monitoring",
        trigger="operator.radar-monitoring-sync",
        priority=45,
        payload={"dry_run": bool(dry_run), "idempotency_key": request_key},
        reason="operator requested Radar monitoring synchronization",
        # A real sync can create or update remote objects. Until that remote
        # transaction is resumable, an ambiguous failure requires an explicit
        # operator retry. Read-only dry runs are safe to retry automatically.
        max_attempts=3 if dry_run else 1,
        lane="maintenance",
        exclusion_key="radar-monitoring:sync",
    )


def enqueue_housekeeping_graph(
    store: Any, *, trigger: str, priority: int,
    include_audit: bool = False,
) -> list[dict[str, Any]]:
    """Enqueue ordered housekeeping jobs without executing maintenance inline."""
    retention = store.enqueue_reconciliation(
        "maintenance:retention", "maintenance.retention",
        scope_type="controller", scope_id="storage-retention",
        trigger=trigger, priority=priority, payload={},
        reason="prune controller data beyond configured retention",
        max_attempts=3,
    )
    accounting = store.enqueue_reconciliation(
        "maintenance:storage-accounting", "maintenance.storage-accounting",
        scope_type="controller", scope_id="storage-accounting",
        trigger=trigger, priority=max(1, priority - 5), payload={},
        reason="refresh storage accounting after retention",
        max_attempts=3, depends_on=[str(retention["work_key"])],
    )
    jobs = [retention, accounting]
    if include_audit:
        jobs.append(store.enqueue_reconciliation(
            "maintenance:audit", "maintenance.audit",
            scope_type="controller", scope_id="maintenance-audit",
            trigger=trigger, priority=priority, payload={},
            reason="run infrastructure consistency audit after housekeeping",
            max_attempts=3, depends_on=[str(accounting["work_key"])],
        ))
    return jobs


def human_elapsed(milliseconds: int) -> str:
    seconds = max(0, int(milliseconds) // 1000)
    if seconds < 60:
        return f"{seconds} seconds"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} hour{'s' if hours != 1 else ''}"
    days = hours // 24
    return f"{days} day{'s' if days != 1 else ''}"


@dataclass(frozen=True)
class MaintenanceFlowServices:
    store: Any
    settings: Any
    certificates: Any
    server_providers: Any
    notification_service: Any
    drill_histories: dict[str, Any]
    monitor_recovery_drills_impl: Callable[..., dict[str, Any]]
    publish_system_step: Callable[..., dict[str, Any]]
    cleanup_orphan_panel_nodes: Callable[..., dict[str, Any]]
    enqueue_infrastructure_dns: Callable[..., dict[str, Any]]
    radar_importer: Any
    blob_spool: Any
    radar_setting_key: str
    radar_monitoring_setting: Callable[[], dict[str, Any]]
    sync_radar_monitoring: Callable[..., dict[str, Any]]


def register_maintenance_operations(
    registry: OperationRegistry,
    *,
    services: MaintenanceFlowServices,
) -> None:
    """Register controller maintenance jobs with the generic executor."""

    def issue_certificate(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        panel_id = str(payload["panel_id"])
        domain = str(payload["domain"])
        context.mark("acme-issuance", {
            "panel_id": panel_id,
            "domain": domain,
        })
        return services.certificates.issue(
            panel_id,
            domain,
            force=bool(payload.get("force")),
        )

    def cleanup_orphans(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("panel-cleanup", {})
        result = services.cleanup_orphan_panel_nodes(services.store)
        if result.get("failures"):
            raise RuntimeError(str(result["failures"][0].get("error")))
        return result

    def run_housekeeping(context: OperationContext,
                         payload: dict[str, Any]) -> dict[str, Any]:
        """Create the ordered database-maintenance job graph."""
        context.mark("maintenance-housekeeping", {"status": "planning"})
        retention, accounting = enqueue_housekeeping_graph(
            services.store, trigger="maintenance.housekeeping", priority=15,
        )
        result = {
            "status": "queued",
            "retention_job": str(retention["work_key"]),
            "accounting_job": str(accounting["work_key"]),
        }
        context.mark("maintenance-housekeeping", result)
        return result

    def run_retention(context: OperationContext,
                      payload: dict[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        context.mark("storage-retention", {"status": "pruning"})
        try:
            result: dict[str, Any] = {
                "operations": services.store.prune_operations(
                    retention_days=30, keep_latest=2000,
                ),
                "reconciliation_jobs": services.store.prune_reconciliation_jobs(
                    retention_days=7, keep_latest=500,
                ),
                "inventory": services.store.prune_inventory(
                    detailed_hours=services.settings.inventory_detailed_hours,
                    archive_days=services.settings.inventory_archive_days,
                    batch_size=20,
                ),
                "event_journals": services.store.prune_event_journals(),
                "probe_observability": services.store.prune_probe_observability(
                    retention_hours=24,
                ),
                "flow_blobs": services.blob_spool.prune(
                    older_than_seconds=24 * 60 * 60,
                ),
            }
            services.store.record_storage_retention({
                "main.controller_operations": result["operations"],
                "main.reconciliation_jobs": result["reconciliation_jobs"],
                "main.scans": result["inventory"]["scans"],
                "main.inventory_resources": result["inventory"]["inventory_rows"],
                "main.notification_delivery_logs":
                    result["event_journals"]["notification_delivery_logs"],
                "main.certificate_events":
                    result["event_journals"]["certificate_events"],
                "main.probe_vantage_reports": result["probe_observability"]["reports"],
                "main.probe_subscription_results":
                    result["probe_observability"]["subscription_results"],
                "main.probe_subscription_latest":
                    result["probe_observability"]["subscription_latest"],
            })
            result.update({
                "status": "ok",
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "duration_ms": round((time.monotonic() - started) * 1000),
            })
            services.store.record_worker_health(
                "maintenance-retention", success=True,
                duration_ms=result["duration_ms"], details=result,
            )
            context.mark("storage-retention", result)
            return result
        except Exception as exc:
            services.store.record_worker_health(
                "maintenance-retention", success=False,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=str(exc),
            )
            raise

    def refresh_storage_accounting(context: OperationContext,
                                   payload: dict[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        now_ms = int(time.time() * 1000)
        last_ms = int(services.store.controller_setting(
            "storage_accounting_last_ms", 0,
        ) or 0)
        if not bool(payload.get("force")) and now_ms - last_ms < 60 * 60 * 1000:
            result = {"status": "cached", "last_refresh_ms": last_ms}
        else:
            context.mark("storage-accounting", {"status": "refreshing"})
            result = dict(services.store.refresh_storage_accounting())
            result.setdefault("status", "refreshed")
            services.store.save_controller_setting(
                "storage_accounting_last_ms", now_ms,
            )
        services.store.record_worker_health(
            "maintenance-storage-accounting", success=True,
            duration_ms=round((time.monotonic() - started) * 1000),
            details=result,
        )
        context.mark("storage-accounting", result)
        return result

    def run_audit(context: OperationContext,
                  payload: dict[str, Any]) -> dict[str, Any]:
        """Build a dependency-aware route and DNS consistency job graph."""
        started = time.monotonic()
        context.mark("maintenance-audit", {"status": "planning"})
        try:
            control_only = _control_product_only()
            route_job = None
            if not control_only:
                route_job = services.store.enqueue_reconciliation(
                    "routing:plan", "routing.plan", scope_type="routing",
                    scope_id="global", trigger="maintenance.audit", priority=35,
                    payload={"panel_ids": [], "scan_ids": []},
                    reason="scheduled route-plan consistency audit",
                    lane="edge", exclusion_key="routing:global",
                )
            dns_job = services.enqueue_infrastructure_dns(
                zone_ids=[
                    str(server["zone_id"])
                    for server in services.store.zone_connections()
                ],
                route_numbers=[
                    int(route["route_number"])
                    for route in services.store.route_bindings()
                ],
                trigger="maintenance.audit",
                reason="scheduled infrastructure DNS drift audit",
                depends_on=(
                    [str(route_job["work_key"])] if route_job else []
                ),
            )
            result = {
                "status": "queued",
                "dns_job": str(dns_job["work_key"]),
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "duration_ms": round((time.monotonic() - started) * 1000),
            }
            if route_job is not None:
                result["routing_job"] = str(route_job["work_key"])
            services.store.save_controller_setting(
                "last_deep_audit_ms", int(time.time() * 1000),
            )
            services.store.save_controller_setting(
                "last_deep_audit_result", result,
            )
            services.store.record_worker_health(
                "maintenance", success=True,
                duration_ms=result["duration_ms"], details=result,
            )
            context.mark("maintenance-audit", result)
            return result
        except Exception as exc:
            services.store.record_worker_health(
                "maintenance", success=False,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=str(exc),
            )
            raise

    def refresh_provider_cache(context: OperationContext,
                               payload: dict[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        context.mark("provider-cache-refresh", {"status": "refreshing"})
        try:
            flavors = services.server_providers.refresh_due_openstack_flavors()
            metrics = services.server_providers.refresh_due_metrics()
            failures = [
                *(
                    {"kind": "openstack-flavors", **item}
                    for item in flavors.get("failures") or []
                ),
                *(
                    {"kind": "provider-metrics", **item}
                    for item in metrics.get("failures") or []
                ),
            ]
            result = {
                "flavors": flavors, "metrics": metrics, "failures": failures,
            }
            services.store.record_worker_health(
                "server-provider-cache", success=not failures,
                duration_ms=round((time.monotonic() - started) * 1000),
                details={"flavors": flavors, "metrics": metrics},
                error=(
                    json.dumps(failures, separators=(",", ":"))[:2000]
                    if failures else None
                ),
            )
            context.mark("provider-cache-refresh", {
                "status": "degraded" if failures else "ok",
                "failure_count": len(failures),
            })
            return result
        except Exception as exc:
            services.store.record_worker_health(
                "server-provider-cache", success=False,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=str(exc),
            )
            raise

    def monitor_recovery_drills(context: OperationContext,
                                payload: dict[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        context.mark("recovery-drill-monitor", {"status": "checking"})
        try:
            result = services.monitor_recovery_drills_impl(
                services.store,
                services.notification_service,
                services.drill_histories,
                now=time.time(),
            )
            details = {
                "healthy": result["healthy"],
                "notifications_sent": result["notifications_sent"],
                "checks": {
                    key: {
                        "healthy": value["healthy"],
                        "reason": value["reason"],
                        "age_seconds": value["age_seconds"],
                    }
                    for key, value in result["checks"].items()
                },
            }
            services.store.record_worker_health(
                "recovery-drill-monitor", success=True,
                duration_ms=round((time.monotonic() - started) * 1000),
                details=details,
            )
            context.mark("recovery-drill-monitor", details)
            return result
        except Exception as exc:
            services.store.record_worker_health(
                "recovery-drill-monitor", success=False,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=str(exc),
            )
            raise

    def process_probe_availability(context: OperationContext,
                                   payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("probe-availability", {"status": "processing"})
        started = time.monotonic()
        failures: list[dict[str, str]] = []
        actions: list[dict[str, Any]] = []
        try:
            actions = services.store.claim_probe_vantage_notifications()
            for action in actions:
                elapsed = human_elapsed(
                    int(time.time() * 1000)
                    - int(action["outage_started_at_ms"])
                )
                name = str(action["vantage_name"])
                if action["action"] == "recovered":
                    title = "Probe reporting restored"
                    status = "healthy"
                    icon = "🟢"
                    details = (
                        f"{name} is reporting again after {elapsed}.\n"
                        "Its new evidence will be evaluated normally; no route change "
                        "is implied by recovery alone."
                    )
                    event_type = "system.probe.reporting.recovered"
                elif action["action"] == "offline":
                    title = "Probe stopped reporting"
                    status = "offline"
                    icon = "🔴"
                    details = (
                        f"No report has arrived from {name} for {elapsed}.\n"
                        "Evidence from this vantage is unavailable. Active routes remain "
                        "unchanged and this probe cannot authorize remediation while offline."
                    )
                    event_type = "system.probe.reporting.missing"
                else:
                    title = "Probe is still offline"
                    status = "offline"
                    icon = "🟠"
                    details = (
                        f"{name} has shown no signs of life for {elapsed}.\n"
                        "Evidence remains suppressed; active routes remain unchanged."
                    )
                    event_type = "system.probe.reporting.reminder"
                try:
                    report = services.publish_system_step(
                        event_type, title=title, step="probe availability",
                        status=status, details=details, icon=icon,
                    )
                    deliveries = report.get("deliveries") or []
                    delivered = any(
                        row.get("status") == "success" for row in deliveries
                    )
                    error = None if delivered else str(
                        (deliveries[0] if deliveries else {}).get("error")
                        or "no enabled system notification destination"
                    )
                    services.store.acknowledge_probe_vantage_notification(
                        str(action["incident_id"]), str(action["action"]),
                        delivered=delivered, error=error,
                    )
                    if not delivered:
                        failures.append({
                            "vantage_id": str(action["vantage_id"]),
                            "error": error,
                        })
                except Exception as exc:
                    services.store.acknowledge_probe_vantage_notification(
                        str(action["incident_id"]), str(action["action"]),
                        delivered=False, error=str(exc),
                    )
                    failures.append({
                        "vantage_id": str(action["vantage_id"]),
                        "error": str(exc),
                    })
            result = {"actions": len(actions), "failures": failures}
            services.store.record_worker_health(
                "probe-availability", success=not failures,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=failures[0]["error"] if failures else None,
                details=result,
            )
            context.mark("probe-availability", {
                "status": "degraded" if failures else "ok", **result,
            })
            return result
        except Exception as exc:
            services.store.record_worker_health(
                "probe-availability", success=False,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=str(exc),
            )
            raise

    def import_radar_monitoring(context: OperationContext,
                                payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("radar-monitoring-import", {"status": "importing"})
        started = time.monotonic()
        try:
            result = services.radar_importer.run()
            services.store.record_worker_health(
                "radar-monitoring-import", success=True,
                duration_ms=round((time.monotonic() - started) * 1000),
                details=result,
            )
            context.mark("radar-monitoring-import", result)
            return result
        except Exception as exc:
            services.store.record_worker_health(
                "radar-monitoring-import", success=False,
                duration_ms=round((time.monotonic() - started) * 1000),
                error=str(exc),
            )
            raise

    def sync_radar_integration(context: OperationContext,
                               payload: dict[str, Any]) -> dict[str, Any]:
        dry_run = bool(payload.get("dry_run", True))
        context.mark("radar-monitoring-sync", {
            "status": "planning" if dry_run else "synchronizing",
            "dry_run": dry_run,
        })
        value = services.radar_monitoring_setting()
        try:
            result = services.sync_radar_monitoring(value, dry_run=dry_run)
        except Exception as exc:
            if not dry_run:
                value["last_sync_status"] = "failed"
                value["last_sync_error"] = str(exc)
                services.store.save_controller_setting(
                    services.radar_setting_key, value,
                )
            raise
        context.mark("radar-monitoring-sync", {
            "status": "planned" if dry_run else "synchronized",
            "dry_run": dry_run,
            "actions": len(result.get("actions") or []),
        })
        return result

    def schedule_route_rollback_drill(context: OperationContext,
                                      payload: dict[str, Any]) -> dict[str, Any]:
        if _control_product_only():
            return {
                "status": "deferred",
                "reason": "routing rollback drills are disabled in control-only mode",
            }
        context.mark("route-rollback-drill", {"status": "evaluating"})
        now_ms = int(time.time() * 1000)
        last_drill_ms = int(services.store.controller_setting(
            "last_route_rollback_drill_ms", 0,
        ) or 0)
        if not bool(payload.get("force")) and (
            now_ms - last_drill_ms < 7 * 24 * 60 * 60 * 1000
        ):
            return {"status": "deferred", "reason": "weekly cadence not due"}
        active_plan_id = services.store.active_route_plan_id()
        source_plan = next((
            row for row in services.store.route_plan_history(limit=20)["plans"]
            if int(row["id"]) != int(active_plan_id or 0)
            and bool(row.get("healthy"))
        ), None)
        if source_plan is None:
            return {
                "status": "deferred",
                "reason": "no healthy retained non-active plan",
            }
        drill_job = services.store.enqueue_reconciliation(
            f"routing:rollback-drill:{source_plan['id']}",
            "routing.rollback-drill", scope_type="routing",
            scope_id=str(source_plan["id"]),
            trigger="scheduled.rollback-drill", priority=5,
            payload={"source_plan_id": int(source_plan["id"])},
            reason="weekly retained route rollback readiness drill",
        )
        services.store.save_controller_setting(
            "last_route_rollback_drill_ms", now_ms,
        )
        result = {
            "status": "queued", "work_key": str(drill_job["work_key"]),
            "source_plan_id": int(source_plan["id"]),
        }
        context.mark("route-rollback-drill", result)
        return result

    registry.register("certificates", "issue", issue_certificate)
    registry.register("maintenance", "cleanup-orphans", cleanup_orphans)
    registry.register("maintenance", "housekeeping", run_housekeeping)
    registry.register("maintenance", "retention", run_retention)
    registry.register(
        "maintenance", "storage-accounting", refresh_storage_accounting,
    )
    registry.register("maintenance", "audit", run_audit)
    registry.register("maintenance", "provider-cache.refresh", refresh_provider_cache)
    registry.register("maintenance", "recovery-drills.monitor", monitor_recovery_drills)
    registry.register(
        "maintenance", "probe-availability.process", process_probe_availability,
    )
    registry.register(
        "maintenance", "radar-monitoring.import", import_radar_monitoring,
    )
    registry.register(
        "maintenance", "radar-monitoring.sync", sync_radar_integration,
    )
    registry.register(
        "maintenance", "rollback-drill.schedule", schedule_route_rollback_drill,
    )
    registry.bind_job_kind("certificate.issue", "certificates", "issue")
    registry.bind_job_kind(
        "cleanup.orphans", "maintenance", "cleanup-orphans",
    )
    registry.bind_job_kind(
        "maintenance.housekeeping", "maintenance", "housekeeping",
    )
    registry.bind_job_kind(
        "maintenance.retention", "maintenance", "retention",
    )
    registry.bind_job_kind(
        "maintenance.storage-accounting", "maintenance", "storage-accounting",
    )
    registry.bind_job_kind("maintenance.audit", "maintenance", "audit")
    registry.bind_job_kind(
        "provider-cache.refresh", "maintenance", "provider-cache.refresh",
    )
    registry.bind_job_kind(
        "recovery-drills.monitor", "maintenance", "recovery-drills.monitor",
    )
    registry.bind_job_kind(
        "probe-availability.process", "maintenance", "probe-availability.process",
    )
    registry.bind_job_kind(
        "radar-monitoring.import", "maintenance", "radar-monitoring.import",
    )
    registry.bind_job_kind(
        "radar-monitoring.sync", "maintenance", "radar-monitoring.sync",
    )
    registry.bind_job_kind(
        "maintenance.rollback-drill.schedule",
        "maintenance", "rollback-drill.schedule",
    )


__all__ = [
    "MaintenanceFlowServices", "enqueue_housekeeping_graph",
    "enqueue_radar_monitoring_sync", "human_elapsed",
    "register_maintenance_operations",
]
