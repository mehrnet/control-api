from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class ScopeFlowServices:
    store: Any
    routing: Any
    managed_hosts: Any
    cleanup_orphan_panel_nodes: Callable[..., dict[str, Any]]
    enqueue_panel_scan: Callable[..., dict[str, Any]]


def register_scope_operations(
    registry: OperationRegistry,
    *,
    services: ScopeFlowServices,
) -> None:
    """Register O³ scope intent fan-out and convergence barriers."""

    def queue_scope_change(context: OperationContext,
                           payload: dict[str, Any]) -> dict[str, Any]:
        enabled = bool(payload.get("enabled"))
        panel_id = str(payload["panel_id"])
        active = {
            str(row.get("zone_id") or row.get("id"))
            for row in services.store.current_zones()
            if str(row.get("status") or "").lower() == "connected"
        }
        servers = [
            row for row in services.store.zone_connections()
            if str(row["zone_id"]) in active
        ]
        physical_keys: list[str] = []
        all_keys: list[str] = []
        for server in sorted(
            servers, key=lambda row: row["role"] != "physical",
        ):
            server_id = str(server["zone_id"])
            dependencies = physical_keys if server["role"] == "relay" else []
            child = services.store.enqueue_reconciliation(
                f"zone-reconcile:{server_id}",
                "zone.reconcile",
                scope_type="zone",
                scope_id=server_id,
                trigger="o3.scope.changed",
                priority=100,
                payload={"zone_id": server_id},
                reason=f"apply {payload.get('scope_name')} desired state",
                depends_on=dependencies,
            )
            all_keys.append(child["work_key"])
            if server["role"] == "physical":
                physical_keys.append(child["work_key"])
        finalizer = services.store.enqueue_reconciliation(
            f"scope-finalize:{payload.get('scope_name')}",
            "scope.finalize",
            scope_type="panel",
            scope_id=panel_id,
            trigger="o3.scope.changed",
            priority=90,
            payload=payload,
            reason=f"verify {payload.get('scope_name')} convergence",
            depends_on=all_keys,
        )
        context.mark("fleet-queued", {
            "servers": all_keys,
            "finalizer": finalizer["work_key"],
        })
        return {
            "status": "queued",
            # Keep the legacy key until all API consumers use server wording.
            "zones": all_keys,
            "servers": all_keys,
            "finalizer": finalizer["work_key"],
            "enabled": enabled,
        }

    def finish_scope_change(context: OperationContext,
                            payload: dict[str, Any]) -> dict[str, Any]:
        enabled = bool(payload.get("enabled"))
        panel_id = str(payload["panel_id"])
        core_id = payload.get("core_id")
        tag = payload.get("tag")

        def finish(*, error: bool) -> None:
            if core_id is None:
                services.store.finish_panel_o3_change(
                    panel_id, enabled, error=error,
                )
            elif tag is None:
                services.store.finish_core_o3_change(
                    panel_id, str(core_id), enabled, error=error,
                )
            else:
                services.store.finish_inbound_o3_change(
                    panel_id, str(core_id), str(tag), enabled, error=error,
                )

        try:
            plan = services.routing.build_plan()
            hosts = services.managed_hosts.reconcile_diversity(
                plan_id=int((plan.get("plan") or {})["id"]),
            )
            cleanup = (
                services.cleanup_orphan_panel_nodes(
                    services.store, {panel_id},
                )
                if not enabled else None
            )
            finish(error=False)
            scan = services.enqueue_panel_scan(
                panel_id,
                trigger="o3.scope.changed",
                reason=f"{payload.get('scope_name')} converged",
                priority=65,
            )
            return {
                "status": "converged",
                "hosts": hosts,
                "cleanup": cleanup,
                "scan_work_key": scan["work_key"],
            }
        except Exception:
            finish(error=True)
            raise

    registry.register("o3", "scope.queue", queue_scope_change)
    registry.register("o3", "scope.finalize", finish_scope_change)
    registry.bind_job_kind("scope.change", "o3", "scope.queue")
    registry.bind_job_kind("scope.finalize", "o3", "scope.finalize")


__all__ = ["ScopeFlowServices", "register_scope_operations"]
