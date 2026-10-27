from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class MaintenanceFlowServices:
    store: Any
    certificates: Any
    cleanup_orphan_panel_nodes: Callable[..., dict[str, Any]]
    run_housekeeping: Callable[[], dict[str, Any]]
    run_audit: Callable[[], dict[str, Any]]
    refresh_provider_cache: Callable[[], dict[str, Any]]
    monitor_recovery_drills: Callable[[], dict[str, Any]]
    process_probe_availability: Callable[[], dict[str, Any]]
    import_radar_monitoring: Callable[[], dict[str, Any]]
    schedule_route_rollback_drill: Callable[[], dict[str, Any]]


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
        context.mark("maintenance-housekeeping", {})
        return services.run_housekeeping()

    def run_audit(context: OperationContext,
                  payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("maintenance-audit", {})
        return services.run_audit()

    def refresh_provider_cache(context: OperationContext,
                               payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("provider-cache-refresh", {})
        return services.refresh_provider_cache()

    def monitor_recovery_drills(context: OperationContext,
                                payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("recovery-drill-monitor", {})
        return services.monitor_recovery_drills()

    def process_probe_availability(context: OperationContext,
                                   payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("probe-availability", {"status": "processing"})
        return services.process_probe_availability()

    def import_radar_monitoring(context: OperationContext,
                                payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("radar-monitoring-import", {"status": "importing"})
        return services.import_radar_monitoring()

    def schedule_route_rollback_drill(context: OperationContext,
                                      payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("route-rollback-drill", {"status": "evaluating"})
        return services.schedule_route_rollback_drill()

    registry.register("certificates", "issue", issue_certificate)
    registry.register("maintenance", "cleanup-orphans", cleanup_orphans)
    registry.register("maintenance", "housekeeping", run_housekeeping)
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
        "maintenance", "rollback-drill.schedule", schedule_route_rollback_drill,
    )
    registry.bind_job_kind("certificate.issue", "certificates", "issue")
    registry.bind_job_kind(
        "cleanup.orphans", "maintenance", "cleanup-orphans",
    )
    registry.bind_job_kind(
        "maintenance.housekeeping", "maintenance", "housekeeping",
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
        "maintenance.rollback-drill.schedule",
        "maintenance", "rollback-drill.schedule",
    )


__all__ = ["MaintenanceFlowServices", "register_maintenance_operations"]
