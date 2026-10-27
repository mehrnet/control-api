from types import SimpleNamespace
from unittest.mock import Mock

from control_api.flows.radar_integration import (
    RadarIntegrationServices,
    RadarMonitoringIntegration,
)


def integration(store: Mock, client: Mock) -> RadarMonitoringIntegration:
    return RadarMonitoringIntegration(RadarIntegrationServices(
        store=store,
        setting_key="radar.monitoring.integration.v1",
        scope_defaults=((
            "customer", "Customer", ("panel-a",), "Cloudflare · customer",
        ),),
        client_factory=Mock(return_value=client),
    ))


def test_load_setting_normalizes_legacy_subscription_and_nodes() -> None:
    store = Mock()
    store.controller_setting.return_value = {
        "api_token": "secret",
        "node_id": "node-a",
        "node_ids": ["node-b", "node-a"],
        "scopes": [{
            "scope_id": "customer",
            "name": "Old name",
            "panel_ids": ["panel-a"],
            "radar_group_id": "group-a",
            "probe_ids": {"panel-a": "probe-a"},
        }],
    }

    value = integration(store, Mock()).load_setting()

    assert value["api_url"] == "https://radar-api.mehrnet.com"
    assert value["node_ids"] == ["node-b", "node-a"]
    assert value["node_id"] == "node-b"
    scope = value["scopes"][0]
    assert scope["name"] == "Customer"
    assert scope["domain_provider_name"] == "Cloudflare · customer"
    assert scope["subscriptions"]["panel-a"] == {
        "radar_group_id": "group-a",
        "probe_id": "probe-a",
        "group_name": "customer / panel-a",
    }


def test_sync_dry_run_plans_without_remote_or_local_mutation() -> None:
    store = Mock()
    store.panel_configs.return_value = [SimpleNamespace(id="panel-a")]
    store.monitored_subscription_url.return_value = "https://sub.example/a"
    client = Mock()
    client.identity.return_value = {"id": "user-a", "role": "user"}
    client.node_probers.return_value = {"fetch", "xray"}
    client.groups.return_value = []
    client.probes.return_value = []
    value = {
        "api_url": "https://radar.example",
        "api_token": "secret",
        "mode": "authoritative",
        "node_ids": ["node-a"],
        "scopes": [{
            "scope_id": "customer", "panel_ids": ["panel-a"],
            "subscriptions": {},
        }],
    }

    result = integration(store, client).sync(value, dry_run=True)

    assert result["dry_run"] is True
    assert [row["action"] for row in result["actions"]] == [
        "create_group", "create_subscription",
    ]
    client.create_group.assert_not_called()
    client.create_subscription_probe.assert_not_called()
    store.save_controller_setting.assert_not_called()


def test_sync_apply_creates_subscription_topology_and_persists_ids() -> None:
    store = Mock()
    store.panel_configs.return_value = [SimpleNamespace(id="panel-a")]
    store.monitored_subscription_url.return_value = "https://sub.example/a"
    client = Mock()
    client.identity.return_value = {
        "id": "user-a", "name": "Radar user", "role": "user",
    }
    client.node_probers.return_value = {"fetch", "xray"}
    client.groups.return_value = []
    client.probes.return_value = []
    client.create_group.return_value = {"id": "group-a"}
    client.create_subscription_probe.return_value = {"id": "probe-a"}
    value = {
        "api_url": "https://radar.example",
        "api_token": "secret",
        "mode": "authoritative",
        "node_ids": ["node-a"],
        "scopes": [{
            "scope_id": "customer", "panel_ids": ["panel-a"],
            "subscriptions": {}, "probe_ids": {"legacy": "probe-old"},
            "radar_group_id": "group-old",
        }],
    }

    result = integration(store, client).sync(value, dry_run=False)

    client.create_group.assert_called_once_with(
        "customer / panel-a", node_ids=["node-a"],
    )
    client.create_subscription_probe.assert_called_once_with(
        "group-a", "panel-a", "https://sub.example/a",
        node_ids=["node-a"],
    )
    subscription = value["scopes"][0]["subscriptions"]["panel-a"]
    assert subscription["radar_group_id"] == "group-a"
    assert subscription["probe_id"] == "probe-a"
    assert value["scopes"][0]["probe_ids"] == {}
    assert value["scopes"][0]["radar_group_id"] == ""
    assert value["last_sync_status"] == "ok"
    store.save_controller_setting.assert_called_once_with(
        "radar.monitoring.integration.v1", value,
    )
    assert result["configuration"]["token_configured"] is True
