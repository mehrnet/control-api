from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class RoutingFlowServices:
    store: Any
    edge_lifecycle: Any
    remediate_reachability: Callable[..., dict[str, Any]]
    operation_event: Callable[..., Any]


def register_routing_operations(
    registry: OperationRegistry,
    *,
    services: RoutingFlowServices,
) -> None:
    """Register routing observations and non-mutating recovery drills.

    Keeping these handlers behind the same registry as user-authored Flows
    removes scheduler-specific dispatch while preserving the leased job and
    operation timeline contracts.
    """

    def evaluate_health(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        transitions = payload.get("transitions") or []
        if not isinstance(transitions, list):
            raise ValueError("routing health transitions must be a list")
        vantage_id = str(payload.get("vantage_id") or "unknown")
        context.mark("routing-health", {
            "vantage_id": vantage_id,
            "transition_count": len(transitions),
        })
        return services.remediate_reachability(
            transitions,
            vantage_id,
            operation_id=context.operation_id,
        )

    def drill_rollback(context: OperationContext,
                       payload: dict[str, Any]) -> dict[str, Any]:
        source_plan_id = int(payload.get("source_plan_id") or 0)
        if source_plan_id <= 0:
            raise ValueError("rollback drill has no retained source plan")
        preview = services.store.rollback_plan_preview(source_plan_id)
        if preview.get("active_plan_id") == source_plan_id:
            raise ValueError("rollback drill requires a non-active retained plan")
        context.mark("rollback-drill-archive", {
            "source_plan_id": source_plan_id,
            "preview": preview,
        })
        archive = services.store.route_plan_archive(source_plan_id)
        active = services.store.routing_overview()
        # A drill reads a retained plan directly. It deliberately does not
        # clone or stage a plan that an operator could mistake for a pending
        # production mutation.
        candidate = services.store.routing_overview(source_plan_id)
        decision = services.edge_lifecycle.evaluate_candidate(
            active,
            candidate,
            trigger="scheduled.rollback-drill",
            operation_id=context.operation_id,
        )
        context.mark("rollback-drill-gates", {
            "source_plan_id": source_plan_id,
            "decision_id": decision.get("id"),
            "healthy_source": bool(archive.get("healthy")),
        })
        ready = bool(preview.get("healthy")) and not any(
            gate.get("required") and gate.get("status") == "failed"
            for gate in decision.get("gates") or []
        )
        services.operation_event(
            context.operation_id,
            "routing.rollback.drill",
            "Retained route rollback drill completed",
            level="info" if ready else "warning",
            details={
                "source_plan_id": source_plan_id,
                "ready": ready,
                "decision_id": decision.get("id"),
                "preview": preview,
            },
        )
        return {
            "status": "ready" if ready else "attention",
            "dry_run": True,
            "source_plan_id": source_plan_id,
            "preview": preview,
            "decision": decision,
            "snapshot_sha256": archive.get("snapshot_sha256"),
            "would_mutate": [],
        }

    registry.register("routing", "health.evaluate", evaluate_health)
    registry.register("routing", "rollback.drill", drill_rollback)
    registry.bind_job_kind("routing.health", "routing", "health.evaluate")
    registry.bind_job_kind(
        "routing.rollback-drill", "routing", "rollback.drill",
    )


__all__ = ["RoutingFlowServices", "register_routing_operations"]
