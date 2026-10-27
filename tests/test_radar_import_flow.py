from unittest.mock import Mock

from control_api.flows import RadarImportServices, RadarMonitoringImporter


def test_radar_import_materializes_lowest_successful_attempt() -> None:
    store = Mock()
    store.controller_setting.return_value = {"received_at_ms": 900}
    store.vantage_probe_config.return_value = {
        "endpoints": [{
            "panel_id": "panel-a", "host": "edge.example", "port": 443,
            "backend_alias": "edge-a", "relay_zone": "server-a",
        }],
    }
    store.probe_vantages.return_value = []
    client = Mock()
    client.probes.return_value = [{"id": "source-a"}]
    client.nodes.return_value = [{"id": "node-mci", "name": "MCI"}]
    client.checks.return_value = [
        {
            "id": "check-failed", "probe_id": "config-a",
            "node_id": "node-mci", "received_at": 1000,
            "ok": False, "latency_ms": None, "error": "timeout",
        },
        {
            "id": "check-slow", "probe_id": "config-a",
            "node_id": "node-mci", "received_at": 1000,
            "ok": True, "latency_ms": 120,
        },
        {
            "id": "check-fast", "probe_id": "config-a",
            "node_id": "node-mci", "received_at": 1000,
            "ok": True, "latency_ms": 80,
        },
    ]
    setting = {
        "enabled": True, "api_url": "https://radar.example",
        "api_token": "account:secret",
        "scopes": [{
            "subscriptions": {
                "panel-a": {"radar_group_id": "group-a", "probe_id": "source-a"},
            },
        }],
    }
    importer = RadarMonitoringImporter(RadarImportServices(
        store=store,
        setting_key="radar.setting",
        load_setting=lambda: setting,
        client_factory=lambda api_url, token: client,
        current_config_probes=lambda probes, subscriptions, groups: {
            "config-a": "panel-a",
        },
        config_metadata=lambda probe: {
            "config_id": "config-a", "endpoint_host": "edge.example",
            "endpoint_port": 443,
        },
        resolve_endpoint=lambda candidates: (
            candidates[0], "matched", candidates,
        ),
    ))

    result = importer.run()

    assert result == {
        "enabled": True, "imported": 1, "checks": 3, "through_ms": 1000,
    }
    store.create_probe_vantage.assert_called_once_with(
        name="MCI", vantage_id=store.create_probe_vantage.call_args.kwargs["vantage_id"],
        color="blue",
    )
    report = store.save_probe_vantage_report.call_args.kwargs
    assert report["state"] == "healthy"
    assert report["authoritative"] is True
    assert report["payload"]["xray_results"][0]["status"] == "ok"
    assert report["payload"]["xray_results"][0]["warm_ttfb_ms"] == 80.0
    store.save_controller_setting.assert_any_call(
        "radar.monitoring.import.cursor.v1", {"received_at_ms": 1000},
    )


def test_radar_import_is_idle_without_token() -> None:
    store = Mock()
    importer = RadarMonitoringImporter(RadarImportServices(
        store=store,
        setting_key="radar.setting",
        load_setting=lambda: {"enabled": True, "api_token": ""},
        client_factory=Mock(), current_config_probes=Mock(),
        config_metadata=Mock(), resolve_endpoint=Mock(),
    ))

    assert importer.run() == {
        "enabled": True, "imported": 0, "reason": "token_missing",
    }
