from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class OperationFlowServices:
    store: Any


def _authorized(context: OperationContext, operation: dict[str, Any]) -> bool:
    principal = context.principal
    if str(principal.get("role") or "") == "root":
        return True
    account_id = str(context.account_id)
    if str(operation.get("actor_id") or "") == account_id:
        return True
    return str(operation.get("panel_id") or "") in {
        str(value) for value in principal.get("panel_ids") or []
    }


def register_operation_operations(
    registry: OperationRegistry, *, services: OperationFlowServices,
) -> None:
    """Expose the operation journal without broadening account visibility."""

    def list_runs(context: OperationContext, config: dict[str, Any]) -> dict[str, Any]:
        limit = min(100, max(1, int(config.get("limit") or 25)))
        filters = {
            key: config.get(key)
            for key in ("panel_id", "status", "kind", "reason", "since", "until", "cursor")
            if config.get(key) not in (None, "")
        }
        # Fetch a bounded superset and apply the account's actor/panel scope.
        # Root retains the complete operational view.
        rows = services.store.operations(
            limit=limit if context.principal.get("role") == "root" else 500,
            include_events=bool(config.get("include_events", False)),
            **filters,
        )
        visible = [row for row in rows if _authorized(context, row)][:limit]
        return {
            "operations": visible,
            "count": len(visible),
            "next_cursor": visible[-1].get("requested_at") if len(visible) == limit else None,
        }

    def get_run(context: OperationContext, config: dict[str, Any]) -> dict[str, Any]:
        operation_id = str(config.get("operation_id") or "").strip()
        if not operation_id:
            raise ValueError("operation_id is required")
        operation = services.store.operation(operation_id)
        if operation is None or not _authorized(context, operation):
            raise LookupError("operation not found")
        return {"operation": operation}

    registry.register("operations", "runs.list", list_runs)
    registry.register("operations", "runs.get", get_run)


__all__ = ["OperationFlowServices", "register_operation_operations"]
