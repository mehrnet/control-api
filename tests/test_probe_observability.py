import time

from o3_controller.store import Store


def report_payload(results):
    return {
        "network": {},
        "classification": {
            "domestic": {"passing": 4, "total": 4},
            "global": {"passing": 2, "total": 2},
        },
        "results": [],
        "xray_results": results,
        "circuit_breaker": {"open": False},
    }


def save_report(store, checked_at_ms, results):
    store.save_probe_vantage_report(
        vantage_id="cellular-primary",
        checked_at_ms=checked_at_ms,
        state="healthy",
        authoritative=True,
        suppressed_reason=None,
        duration_ms=1000,
        controller_latency_ms=100,
        payload=report_payload(results),
    )


def test_failed_monitor_endpoint_replaces_stale_configs_and_is_not_route_failure(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    save_report(store, now - 1000, [
        {
            "panel_id": "panel-a", "config_id": "subscription-fetch",
            "protocol": "subscription", "status": "ok",
        },
        {
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": "ok", "warm_ttfb_ms": 120,
        },
    ])
    save_report(store, now, [{
        "panel_id": "panel-a", "config_id": "subscription-fetch",
        "protocol": "subscription", "status": "failed",
        "error": "HTTP Error 404",
    }])

    value = store.probe_observability()
    panel = value["subscription_panels"][0]
    assert panel["monitoring_state"] == "subscription_unavailable"
    assert panel["subscription_endpoint_ok"] is False
    assert panel["passing"] == 0
    assert panel["total"] == 0
    assert len(panel["results"]) == 1
    assert panel["results"][0]["diagnosis"] == "monitoring_subscription_unavailable"
    assert value["summary"]["subscriptions"]["total"] == 0


def test_reachable_empty_subscription_is_distinct_from_failed_configs(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    save_report(store, now, [{
        "panel_id": "panel-a", "config_id": "subscription-fetch",
        "protocol": "subscription", "status": "ok",
    }])

    panel = store.probe_observability()["subscription_panels"][0]
    assert panel["monitoring_state"] == "no_results"
    assert panel["subscription_endpoint_ok"] is True


def test_probe_config_checks_active_hostname_but_standby_candidate_by_ip(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.routing_overview = lambda: {"assignments": [{
        "panel_id": "panel-a", "host_id": "host-1", "remark": "DE",
        "addresses": ["customer.example"], "public_port": 31234,
        "route_host": "n-live.o3.w4r.app", "relay_zone": "live",
        "physical_zone": "live", "path_mode": "direct",
    }]}
    store.endpoint_leases = lambda: []
    store.routable_zone_connections = lambda: [
        {"zone_id": "live", "address": "192.0.2.10"},
        {"zone_id": "standby", "observed_ipv4": "192.0.2.20"},
    ]

    value = store.vantage_probe_config()
    assert value["zone_targets"]["live"] == [{
        "host": "customer.example", "port": 31234,
        "panel_id": "panel-a", "host_id": "host-1",
        "target_role": "active-ingress",
    }]
    assert value["zone_targets"]["standby"] == [{
        "host": "192.0.2.20", "port": 31234,
        "panel_id": "panel-a", "host_id": "host-1",
        "target_role": "standby-candidate",
    }]


def test_duplicate_config_identity_is_stored_once(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    duplicate = {
        "panel_id": "panel-a", "config_id": "same-config",
        "protocol": "vless", "status": "failed",
    }
    save_report(store, now, [duplicate, {**duplicate, "status": "ok"}])
    panel = store.probe_observability()["subscription_panels"][0]
    assert panel["total"] == 1
    assert panel["passing"] == 1
