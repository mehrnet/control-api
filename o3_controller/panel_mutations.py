"""Durable upstream panel mutation execution outside the app composer."""
from __future__ import annotations

from typing import Any, Callable

from .client import panel_client
from .panel_adapters import PanelResourceAdapter
from .panel_contracts import build_panel_contract


def execute_panel_action(
    *, store: Any, job: dict[str, Any], payload: dict[str, Any],
    checkpoint: Callable[[str, dict[str, Any]], None],
    enqueue_panel_scan: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    panel_id = str(payload.get("panel_id") or job.get("scope_id") or "")
    resource = str(payload.get("resource") or "").strip()
    action = str(payload.get("action") or "").strip()
    ids = payload.get("ids")
    params = payload.get("params") or {}
    panel = store.panel_config(panel_id)
    if panel is None:
        raise RuntimeError(f"panel {panel_id} no longer exists")
    if not resource or not action or not isinstance(ids, list) or not isinstance(params, dict):
        raise ValueError("panel action job is incomplete")

    # Authority is deliberately re-evaluated at execution time. A queued
    # mutation must not retain permissions revoked after acceptance.
    contract = build_panel_contract(panel, store.latest_panel_snapshot(panel_id))
    action_id = f"{resource}.{action}"
    action_contract = next(
        (item for item in contract.get("actions", []) if item.get("id") == action_id),
        None,
    )
    if (not action_contract
            or action_contract.get("authority") != "upstream"
            or not action_contract.get("enabled")):
        raise PermissionError(
            (action_contract or {}).get("reason")
            or "panel action is no longer authorized"
        )
    checkpoint("panel-mutation", {
        "panel_id": panel_id, "resource": resource, "action": action,
        "requested": len(ids),
    })
    result = PanelResourceAdapter(
        panel_client(panel), str(contract.get("adapter") or "unknown")
    ).batch_action(resource, action, ids, params)
    checkpoint("panel-verify", {
        "panel_id": panel_id, "resource": resource, "action": action,
        "affected": result.get("affected"),
    })
    scan_job = enqueue_panel_scan(
        panel_id, trigger="panel.action.completed",
        reason=f"{resource}.{action} changed upstream panel state",
        priority=75,
    )
    return {**result, "scan_work_key": scan_job["work_key"]}
