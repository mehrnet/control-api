from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class MaintenanceFlowServices:
    store: Any
    certificates: Any
    cleanup_orphan_panel_nodes: Callable[..., dict[str, Any]]
    run_maintenance: Callable[..., dict[str, Any]]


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

    def run_maintenance(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        force_deep = bool(payload.get("force_deep"))
        context.mark("maintenance-run", {"force_deep": force_deep})
        return services.run_maintenance(force_deep=force_deep)

    registry.register("certificates", "issue", issue_certificate)
    registry.register("maintenance", "cleanup-orphans", cleanup_orphans)
    registry.register("maintenance", "run", run_maintenance)
    registry.bind_job_kind("certificate.issue", "certificates", "issue")
    registry.bind_job_kind(
        "cleanup.orphans", "maintenance", "cleanup-orphans",
    )
    registry.bind_job_kind("maintenance.run", "maintenance", "run")


__all__ = ["MaintenanceFlowServices", "register_maintenance_operations"]
