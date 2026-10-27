from unittest.mock import Mock

import pytest

from control_api.flows.executor import OperationContext, OperationRegistry
from control_api.flows.catalog import build_module_catalog
from control_api.flows.radar_operations import (
    RadarFlowServices,
    register_radar_operations,
)


def runtime() -> tuple[OperationRegistry, Mock, Mock]:
    client = Mock()
    client.probes.return_value = [
        {"id": "source-a", "name": "Panel subscription", "status": "active",
         "group_id": "group-a"},
        {"id": "config-a", "name": "Germany", "status": "active",
         "group_id": "group-a", "subscription_order": 0,
         "content_hash": "hash-a"},
        {"id": "config-b", "name": "France", "status": "active",
         "group_id": "group-a", "subscription_order": 1,
         "content_hash": "hash-b"},
    ]
    load_setting = Mock(return_value={
        "enabled": True,
        "api_url": "https://radar.example",
        "api_token": "secret",
        "scopes": [{
            "subscriptions": {
                "panel-a": {
                    "radar_group_id": "group-a", "probe_id": "source-a",
                },
            },
        }],
    })
    registry = OperationRegistry()
    register_radar_operations(registry, services=RadarFlowServices(
        load_setting=load_setting,
        client_factory=Mock(return_value=client),
        current_config_probes=Mock(return_value={
            "config-a": "panel-a", "config-b": "panel-a",
        }),
    ))
    return registry, client, load_setting


def context(connection_id: str = "radar:panel-a") -> OperationContext:
    return OperationContext(
        account_id="account-a", actor="account-a", operation_id="operation-a",
        run_id="run-a", step_id="step-a", connection_id=connection_id,
    )


def test_latest_checks_returns_bounded_samples_for_authorized_subscription() -> None:
    registry, client, _setting = runtime()
    client.checks.return_value = [
        {"id": "a3", "probe_id": "config-a", "node_id": "mci",
         "received_at": 300, "ok": True, "latency_ms": 90,
         "private": "must not escape"},
        {"id": "a2", "probe_id": "config-a", "node_id": "mtn",
         "received_at": 200, "ok": False, "error": "timeout"},
        {"id": "a1", "probe_id": "config-a", "node_id": "de-h",
         "received_at": 100, "ok": True, "latency_ms": 20},
        {"id": "b1", "probe_id": "config-b", "node_id": "mci",
         "received_at": 250, "ok": True, "latency_ms": 110},
    ]

    result = registry.execute(
        "radar", "checks.latest", context(), {"samples": 2},
    )

    assert result["panel_id"] == "panel-a"
    assert result["samples_per_probe"] == 2
    by_probe = {row["probe_id"]: row["checks"] for row in result["probes"]}
    assert [row["id"] for row in by_probe["config-a"]] == ["a3", "a2"]
    assert by_probe["config-a"][1]["error"] == "timeout"
    assert "private" not in by_probe["config-a"][0]
    assert [row["id"] for row in by_probe["config-b"]] == ["b1"]
    requested = client.checks.call_args.args[0]
    assert requested == ["config-a", "config-b"]


def test_window_and_status_are_scoped_to_connection_panel() -> None:
    registry, client, _setting = runtime()
    client.checks.return_value = [{
        "id": "a1", "probe_id": "config-a", "node_id": "mci",
        "received_at": 100, "ok": True, "latency_ms": 91,
    }]

    window = registry.execute(
        "radar", "checks.window", context(), {"range_seconds": 1},
    )
    assert window["range_seconds"] == 60
    assert window["checks"][0]["probe_id"] == "config-a"

    status = registry.execute("radar", "probe.status", context(), {})
    assert status["source"] == {
        "probe_id": "source-a", "name": "Panel subscription",
        "status": "active", "group_id": "group-a", "source": True,
        "subscription_order": None, "content_hash": None,
    }
    assert [row["probe_id"] for row in status["configurations"]] == [
        "config-a", "config-b",
    ]


def test_radar_operation_rejects_missing_or_cross_module_connection() -> None:
    registry, _client, _setting = runtime()
    with pytest.raises(ValueError, match="requires a Radar connection"):
        registry.execute("radar", "checks.latest", context("panel:panel-a"), {})


def test_radar_operation_fails_closed_without_synchronized_subscription() -> None:
    registry, _client, setting = runtime()
    setting.return_value["scopes"] = []
    with pytest.raises(RuntimeError, match="no synchronized Radar subscription"):
        registry.execute("radar", "probe.status", context(), {})


def test_radar_catalog_operations_are_live_for_authorized_accounts() -> None:
    catalog = build_module_catalog(
        principal={
            "account_id": "account-a", "role": "operator",
            "capabilities": ["radar", "flows", "flows:admin"],
        },
        connections=[{
            "id": "radar:panel-a", "module": "radar",
            "name": "Panel A", "kind": "subscription-monitor",
        }],
    )
    radar = next(row for row in catalog["modules"] if row["id"] == "radar")
    assert {row["id"] for row in radar["operations"]} == {
        "checks.latest", "checks.window", "probe.status",
    }
    assert all(row["executable"] for row in radar["operations"])
