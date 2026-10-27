from __future__ import annotations

from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


def register_controller_operations(
    registry: OperationRegistry,
    *,
    store: Any,
    retained_inventory: Any,
    enqueue_panel_scan: Callable[..., dict[str, Any]],
) -> None:
    """Bind trusted controller services to account-visible Flow operations.

    This is the anti-corruption boundary while the legacy composition root is
    dismantled. It may call existing domain services, but orchestration and
    operation selection belong to the generic Flow executor.
    """

    def panel_id(context: OperationContext) -> str:
        connection_id = str(context.connection_id or "")
        if not connection_id.startswith("panel:"):
            raise ValueError("panel flow operation requires a panel connection")
        return connection_id.split(":", 1)[1]

    def panel_inventory(context: OperationContext,
                        config: dict[str, Any]) -> dict[str, Any]:
        selected = panel_id(context)
        rows = [
            row for row in store.panel_inventory_freshness()
            if str(row.get("panel_id") or "") == selected
        ]
        return {"panel_id": selected, "inventory": rows[0] if rows else None}

    def panel_resource(context: OperationContext,
                       config: dict[str, Any]) -> dict[str, Any]:
        selected = panel_id(context)
        resource = str(config.get("resource") or "")
        query = config.get("query") or {}
        if not isinstance(query, dict):
            raise ValueError("panel resource query must be an object")
        return retained_inventory.list_resource(selected, resource, query)

    def panel_scan(context: OperationContext,
                   config: dict[str, Any]) -> dict[str, Any]:
        selected = panel_id(context)
        job = enqueue_panel_scan(
            selected, trigger="flow.run",
            reason=f"flow {context.run_id} requested a panel inventory scan",
            priority=int(config.get("priority") or 60),
        )
        return {
            "panel_id": selected, "status": "queued",
            "work_key": job["work_key"], "generation": job["generation"],
        }

    def published_inventory(context: OperationContext,
                            payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        if not selected:
            raise ValueError("panel inventory job has no panel id")
        route_job = store.enqueue_reconciliation(
            "routing:plan", "routing.plan", scope_type="routing",
            scope_id="global", trigger="panel.inventory", priority=85,
            payload={
                "panel_ids": [selected],
                "scan_ids": ([int(payload["scan_id"])]
                             if payload.get("scan_id") is not None else []),
            },
            reason=f"published inventory changed for {selected}",
            lane="edge", exclusion_key="routing:global",
        )
        return {
            "panel_id": selected, "status": "published",
            "routing_work_key": route_job["work_key"],
            "routing_generation": route_job["generation"],
        }

    registry.register("panels", "inventory.read", panel_inventory)
    registry.register("panels", "resource.read", panel_resource)
    registry.register("panels", "scan.request", panel_scan)
    registry.register("panels", "inventory.published", published_inventory)
    registry.bind_job_kind("panel.inventory", "panels", "inventory.published")
