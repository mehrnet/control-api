from unittest.mock import Mock

import pytest

from control_api.flows.executor import OperationContext, OperationRegistry
from control_api.flows.notification_operations import (
    NotificationFlowServices, register_notification_operations,
)
from control_api.flows.operation_operations import (
    OperationFlowServices, register_operation_operations,
)


def context(*, account_id="account-a", role="operator", panels=None,
            connection_id=None):
    principal = {
        "account_id": account_id, "role": role,
        "panel_ids": list(panels or []),
    }
    return OperationContext(
        account_id=account_id, actor=account_id, operation_id="operation-flow",
        run_id="run-a", step_id="step-a", connection_id=connection_id,
        principal=principal,
    )


def test_operation_reads_are_limited_to_actor_or_assigned_panels() -> None:
    store = Mock()
    store.operations.return_value = [
        {"id": "own", "actor_id": "account-a", "panel_id": None},
        {"id": "panel", "actor_id": "root", "panel_id": "panel-a"},
        {"id": "foreign", "actor_id": "root", "panel_id": "panel-b"},
    ]
    store.operation.side_effect = lambda operation_id: next(
        (row for row in store.operations.return_value if row["id"] == operation_id), None,
    )
    registry = OperationRegistry()
    register_operation_operations(
        registry, services=OperationFlowServices(store=store),
    )
    scoped = context(panels=["panel-a"])

    listed = registry.execute("operations", "runs.list", scoped, {})
    assert [row["id"] for row in listed["operations"]] == ["own", "panel"]
    assert registry.execute(
        "operations", "runs.get", scoped, {"operation_id": "panel"},
    )["operation"]["id"] == "panel"
    with pytest.raises(LookupError, match="not found"):
        registry.execute(
            "operations", "runs.get", scoped, {"operation_id": "foreign"},
        )


def test_notification_destination_listing_is_secret_free_and_panel_scoped() -> None:
    store = Mock()
    store.notification_destinations.return_value = [{
        "id": 7, "name": "Admin", "token_configured": True,
    }]
    registry = OperationRegistry()
    register_notification_operations(registry, services=NotificationFlowServices(
        store=store, notification_service=Mock(),
    ))

    result = registry.execute(
        "notifications", "destinations.list",
        context(panels=["panel-a"], connection_id="notification:panel-a:7"), {},
    )
    assert result == {
        "panel_id": "panel-a",
        "destinations": [{"id": 7, "name": "Admin", "token_configured": True}],
    }
    store.notification_destinations.assert_called_once_with("panel-a")

    with pytest.raises(PermissionError, match="unavailable"):
        registry.execute(
            "notifications", "destinations.list",
            context(panels=["panel-a"]), {"panel_id": "panel-b"},
        )
