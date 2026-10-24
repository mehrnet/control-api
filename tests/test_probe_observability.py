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


def test_failed_probe_prefers_correlated_node_evidence_over_network_guess(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    health = {
        "authoritative": True,
        "evidence": [{
            "zone_id": "sv1", "container_name": "o3-panel-a",
            "remote_node_id": "42", "master_state": "connected",
            "agent_state": "online", "container_healthy": False,
            "data_plane_healthy": False, "generation_current": True,
            "diagnosis": "container_runtime_unhealthy",
        }],
    }
    store.record_panel_node_health_evidence("panel-a", health, scan_id=1)
    store.record_panel_node_health_evidence("panel-a", health, scan_id=2)
    save_report(store, now, [{
        "panel_id": "panel-a", "config_id": "config-1",
        "connection_id": "connection-1", "protocol": "vless",
        "status": "failed", "physical_zone": "sv1",
    }])

    result = store.probe_observability()["subscription_panels"][0]["results"][0]

    assert result["diagnosis"] == "container_runtime_unhealthy"
    assert result["route_health"]["node_evidence"]["state"] == "confirmed"
    assert result["route_health"]["node_evidence"]["evidence"]["agent_state"] == "online"


def test_probe_observability_keeps_vantages_and_histories_separate(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(name="m15", vantage_id="m15", primary=True)
    store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=False,
    )
    now = int(time.time() * 1000)
    store.save_probe_vantage_report(
        vantage_id="m15", checked_at_ms=now - 1000, state="healthy",
        authoritative=True, suppressed_reason=None, duration_ms=800,
        controller_latency_ms=40,
        payload=report_payload([{
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": "ok", "warm_ttfb_ms": 120,
        }]),
    )
    store.save_probe_vantage_report(
        vantage_id="hamrah-aval", checked_at_ms=now, state="degraded",
        authoritative=False, suppressed_reason="vantage_network_degraded",
        duration_ms=1200, controller_latency_ms=90,
        payload={**report_payload([{
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": "failed",
        }]), "spool": {
            "queued_reports": 3, "queued_bytes": 4096,
            "consecutive_delivery_failures": 2,
        }},
    )

    value = store.probe_observability()
    assert value["summary"]["vantage_id"] == "m15"
    comparisons = {row["vantage_id"]: row for row in value["vantage_comparison"]}
    assert comparisons["m15"]["subscriptions"]["passing"] == 1
    assert comparisons["hamrah-aval"]["subscriptions"]["passing"] == 0
    assert comparisons["hamrah-aval"]["name"] == "Hamrah Aval"
    assert comparisons["hamrah-aval"]["spool"]["queued_reports"] == 3
    assert {row["vantage_id"] for row in value["history"]} == {
        "m15", "hamrah-aval",
    }


def test_probe_observability_marks_old_vantage_report_stale(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(name="m15", vantage_id="m15", primary=True)
    checked_at_ms = int(time.time() * 1000) - 11 * 60 * 1000
    store.save_probe_vantage_report(
        vantage_id="m15", checked_at_ms=checked_at_ms, state="healthy",
        authoritative=True, suppressed_reason=None, duration_ms=800,
        controller_latency_ms=40, payload=report_payload([]),
    )

    value = store.probe_observability()
    comparison = value["vantage_comparison"][0]
    assert value["summary"]["state"] == "stale"
    assert value["summary"]["authoritative"] is False
    assert value["summary"]["suppression_reason"] == "report_stale"
    assert comparison["state"] == "stale"
    assert comparison["authoritative"] is False
    assert comparison["suppressed_reason"] == "report_stale"


def test_fresh_heartbeat_cannot_keep_old_subscription_result_green(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=True,
    )
    now = int(time.time() * 1000)
    store.save_probe_vantage_report(
        vantage_id="hamrah-aval", checked_at_ms=now - 16 * 60 * 1000,
        state="healthy", authoritative=True, suppressed_reason=None,
        duration_ms=1000, controller_latency_ms=40,
        payload=report_payload([{
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": "ok", "warm_ttfb_ms": 120,
        }]),
    )
    # Control/device heartbeats are more frequent than full Xray cycles and
    # intentionally contain no subscription results.
    store.save_probe_vantage_report(
        vantage_id="hamrah-aval", checked_at_ms=now,
        state="healthy", authoritative=True, suppressed_reason=None,
        duration_ms=1000, controller_latency_ms=40,
        payload=report_payload([]),
    )

    value = store.probe_observability()
    panel = value["subscription_panels"][0]
    assert panel["passing"] == 0
    assert panel["monitoring_state"] == "incomplete"
    assert panel["results"][0]["status"] == "stale"
    assert panel["results"][0]["observed_status"] == "ok"
    assert panel["results"][0]["warm_ttfb_ms"] is None


def test_started_cycle_preserves_previous_results_while_checking(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=True,
    )
    now = int(time.time() * 1000)
    store.save_probe_vantage_report(
        vantage_id="hamrah-aval", checked_at_ms=now - 1_000,
        state="healthy", authoritative=True, suppressed_reason=None,
        duration_ms=1000, controller_latency_ms=40,
        payload=report_payload([{
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": "ok", "warm_ttfb_ms": 120,
        }]),
    )
    store.record_probe_cycle("hamrah-aval", {
        "probe_contract_version": 3, "boot_id": "boot-a",
        "cycle_id": "boot-a:1", "cycle_sequence": 1,
        "cycle_state": "completed", "cycle_started_uptime_ms": 1_000,
        "completed_uptime_ms": 2_000, "reported_uptime_ms": 2_000,
        "next_cycle_due_uptime_ms": 122_000,
    })
    store.record_probe_cycle("hamrah-aval", {
        "probe_contract_version": 3, "boot_id": "boot-a",
        "cycle_id": "boot-a:2", "cycle_sequence": 2,
        "cycle_state": "started", "cycle_started_uptime_ms": 123_000,
        "reported_uptime_ms": 123_000,
    })

    panel = store.probe_observability()["subscription_panels"][0]
    assert panel["passing"] == 1
    assert panel["monitoring_state"] == "healthy"
    assert panel["freshness_state"] == "checking"
    assert panel["checking"] is True
    assert panel["checked_at_ms"] == now - 1_000
    assert panel["results"][0]["status"] == "ok"
    assert panel["results"][0]["observed_status"] == "ok"
    assert panel["results"][0]["freshness_state"] == "checking"
    assert panel["results"][0]["warm_ttfb_ms"] == 120


def test_disabled_vantage_is_history_only_not_current_comparison(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(name="m15", vantage_id="m15", primary=False)
    store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=True,
    )
    store.update_probe_vantage("m15", enabled=False)
    now = int(time.time() * 1000)
    store.save_probe_vantage_report(
        vantage_id="hamrah-aval", checked_at_ms=now, state="healthy",
        authoritative=True, suppressed_reason=None, duration_ms=1000,
        controller_latency_ms=40, payload=report_payload([]),
    )

    value = store.probe_observability()
    assert [row["vantage_id"] for row in value["vantage_comparison"]] == [
        "hamrah-aval"
    ]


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


def test_unexecuted_probe_is_pending_not_a_failed_configuration(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    save_report(store, now, [
        {
            "panel_id": "panel-a", "config_id": "subscription-fetch",
            "protocol": "subscription", "status": "ok",
        },
        {
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "shadowsocks", "status": "not_run",
            "error": "probe cycle ended before execution",
        },
    ])

    value = store.probe_observability()
    panel = value["subscription_panels"][0]
    assert panel["monitoring_state"] == "incomplete"
    assert panel["passing"] == 0
    assert panel["total"] == 1
    assert panel["attempted"] == 0
    assert panel["pending"] == 1
    assert panel["results"][1]["diagnosis"] == "probe_not_completed"
    assert value["summary"]["subscriptions"]["pending"] == 1


def test_probe_config_uses_xray_only_for_standby_candidate_ip(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.routing_overview = lambda: {"assignments": [{
        "panel_id": "panel-a", "host_id": "host-1", "remark": "DE",
        "addresses": ["customer.example"], "public_port": 31234,
        "route_host": "n-live.o3.w4r.app", "relay_zone": "live",
        "physical_zone": "live", "path_mode": "direct",
    }]}
    store.endpoint_leases = lambda: []
    store.zone_connections = lambda: [
        {"zone_id": "live", "address": "192.0.2.10"},
        {"zone_id": "standby", "observed_ipv4": "192.0.2.20"},
    ]

    value = store.vantage_probe_config()
    assert value["probe_contract_version"] == 2
    assert value["xray_delay_test_url"] == "https://www.gstatic.com/generate_204"
    assert value["zone_targets"] == {}
    candidate = value["candidate_xray_tests"][0]
    assert candidate["zone_id"] == "standby"
    assert candidate["candidate_address"] == "192.0.2.20"
    assert candidate["selectors"] == [{
        "panel_id": "panel-a", "host_id": "host-1",
        "endpoint_host": "customer.example", "endpoint_port": 31234,
    }]


def test_probe_config_excludes_non_edge_lifecycle_and_operator_zones(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.routing_overview = lambda: {"assignments": [{
        "panel_id": "panel-a", "host_id": "host-1", "remark": "DE",
        "addresses": ["customer.example"], "public_port": 31234,
        "route_host": "n-live.o3.w4r.app", "relay_zone": "live",
        "physical_zone": "live", "path_mode": "direct",
    }]}
    store.endpoint_leases = lambda: []
    base = {
        "enabled": 1, "edge_enabled": 1, "lifecycle_state": "active",
        "provision_state": "ready", "role": "physical",
    }
    store.zone_connections = lambda: [
        {**base, "zone_id": "live", "address": "192.0.2.10"},
        {**base, "zone_id": "eligible", "address": "192.0.2.20"},
        {**base, "zone_id": "operator-excluded", "address": "192.0.2.21",
         "edge_enabled": 0},
        {**base, "zone_id": "retired", "address": "192.0.2.22",
         "lifecycle_state": "retired"},
        {**base, "zone_id": "disabled", "address": "192.0.2.23", "enabled": 0},
        {**base, "zone_id": "pending", "address": "192.0.2.24",
         "provision_state": "pending"},
        {**base, "zone_id": "unclassified", "address": "192.0.2.25", "role": "auto"},
    ]

    value = store.vantage_probe_config()

    assert [row["zone_id"] for row in value["candidate_xray_tests"]] == ["eligible"]


def test_display_rows_sharing_a_connection_are_preserved(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    duplicate = {"panel_id": "panel-a", "connection_id": "same-connection",
                 "protocol": "vless", "status": "ok"}
    save_report(store, now, [
        {**duplicate, "config_id": "display-a", "remark": "Primary", "subscription_index": 0},
        {**duplicate, "config_id": "display-b", "remark": "Backup", "subscription_index": 1},
    ])
    panel = store.probe_observability()["subscription_panels"][0]
    assert panel["total"] == 2
    assert panel["passing"] == 2
    assert [row["remark"] for row in panel["results"]] == ["Primary", "Backup"]


def test_ignored_configs_keep_source_order_and_do_not_affect_health(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    save_report(store, now, [
        {
            "panel_id": "panel-a", "config_id": "subscription-fetch",
            "protocol": "subscription", "status": "ok",
        },
        {
            "panel_id": "panel-a", "config_id": "second",
            "protocol": "trojan", "status": "ok", "warm_ttfb_ms": 420,
            "subscription_index": 1,
        },
        {
            "panel_id": "panel-a", "config_id": "placeholder",
            "protocol": "vless", "status": "ignored",
            "display_state": "ignored", "ignore_reason": "placeholder_endpoint",
            "endpoint_host": "always.update.please", "endpoint_port": 443,
            "subscription_index": 0,
        },
    ])

    value = store.probe_observability()
    panel = value["subscription_panels"][0]
    config_rows = [
        row for row in panel["results"]
        if row["config_id"] != "subscription-fetch"
    ]
    assert [row["config_id"] for row in config_rows] == ["placeholder", "second"]
    assert panel["ignored"] == 1
    assert panel["passing"] == 1
    assert panel["total"] == 1
    assert panel["monitoring_state"] == "healthy"
    assert config_rows[0]["diagnosis"] == "ignored"
    assert value["summary"]["subscriptions"]["passing"] == 1
    assert value["summary"]["subscriptions"]["total"] == 1


def test_subscription_probe_history_rolls_raw_samples_into_hourly_and_daily_rows(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    # Keep both samples within one deterministic UTC hour. Using `now - 2d`
    # made this test cross an hour boundary whenever CI started at xx:59.
    checked = ((now - 2 * 86_400_000) // 3_600_000) * 3_600_000 + 10 * 60_000
    save_report(store, checked, [{
        "panel_id": "panel-a", "config_id": "config-1", "remark": "Germany",
        "protocol": "vless", "status": "ok", "warm_ttfb_ms": 120,
        "cold_ttfb_ms": 240, "endpoint_host": "edge.example", "endpoint_port": 443,
        "relay_zone": "edge-a", "physical_zone": "server-a",
    }])
    save_report(store, checked + 60_000, [{
        "panel_id": "panel-a", "config_id": "config-1", "remark": "Germany",
        "protocol": "vless", "status": "failed", "endpoint_host": "edge.example",
        "endpoint_port": 443, "relay_zone": "edge-a", "physical_zone": "server-a",
    }])

    first = store.rollup_probe_observability(now)
    second = store.rollup_probe_observability(now)
    history = store.probe_subscription_history(
        range_ms=7 * 86_400_000, panel_id="panel-a", config_id="config-1"
    )

    assert first == second == {"hourly": 1, "daily": 1}
    assert history["granularity"] == "hour"
    assert len(history["series"]) == 1
    point = history["series"][0]["points"][0]
    assert point["samples"] == 2
    assert point["passing"] == 1
    assert point["failing"] == 1
    assert point["success_percent"] == 50.0
    assert point["warm_ttfb_average_ms"] == 120.0
    compact = store.probe_subscription_history(
        range_ms=7 * 86_400_000, panel_id="panel-a", compact=True,
    )
    assert compact["series"] == []
    compact_point = compact["vantage_series"][0]["points"][0]
    assert compact_point["samples"] == 2
    assert compact_point["success_percent"] == 50.0
    assert compact_point["warm_ttfb_average_ms"] == 120.0
    with store.connect() as db:
        assert db.execute(
            "SELECT count(*) FROM probe_subscription_rollups WHERE granularity='day'"
        ).fetchone()[0] == 1


def test_subscription_history_does_not_count_unexecuted_work_as_failure(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    checked = ((now - 2 * 3_600_000) // 3_600_000) * 3_600_000 + 60_000
    for offset, status in enumerate(("unavailable", "not_run", "stale", "failed", "ok")):
        save_report(store, checked + offset * 1000, [{
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": status,
        }])

    store.rollup_probe_observability(now)
    history = store.probe_subscription_history(
        range_ms=24 * 3_600_000, panel_id="panel-a", config_id="config-1",
    )
    point = history["series"][0]["points"][0]
    assert point["passing"] == 1
    assert point["failing"] == 1
    assert point["success_percent"] == 50.0


def test_subscription_history_groups_all_enabled_vantages_with_weighted_points(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(name="m15", vantage_id="m15", primary=True)
    store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=False,
    )
    store.create_probe_vantage(
        name="Disabled reserve", vantage_id="disabled-reserve", primary=False,
    )
    now = int(time.time() * 1000)
    store.save_probe_vantage_report(
        vantage_id="m15", checked_at_ms=now, state="degraded",
        authoritative=True, suppressed_reason=None, duration_ms=800,
        controller_latency_ms=40,
        payload=report_payload([
            {"panel_id": "panel-a", "config_id": "a", "status": "ok",
             "protocol": "vless", "warm_ttfb_ms": 100},
            {"panel_id": "panel-a", "config_id": "b", "status": "ok",
             "protocol": "vless", "warm_ttfb_ms": 300},
            {"panel_id": "panel-a", "config_id": "c", "status": "failed",
             "protocol": "vless"},
        ]),
    )
    store.save_probe_vantage_report(
        vantage_id="disabled-reserve", checked_at_ms=now, state="healthy",
        authoritative=False, suppressed_reason=None, duration_ms=900,
        controller_latency_ms=60,
        payload=report_payload([{
            "panel_id": "panel-a", "config_id": "a", "status": "ok",
            "protocol": "vless", "warm_ttfb_ms": 90,
        }]),
    )
    store.update_probe_vantage("disabled-reserve", enabled=False)
    store.save_probe_vantage_report(
        vantage_id="hamrah-aval", checked_at_ms=now, state="degraded",
        authoritative=False, suppressed_reason="vantage_network_degraded",
        duration_ms=900, controller_latency_ms=60,
        payload=report_payload([
            {"panel_id": "panel-a", "config_id": "a", "status": "failed",
             "protocol": "vless"},
            {"panel_id": "panel-a", "config_id": "b", "status": "ignored",
             "protocol": "vless"},
            {"panel_id": "panel-a", "config_id": "c", "status": "ok",
             "protocol": "vless", "warm_ttfb_ms": 200},
        ]),
    )

    history = store.probe_subscription_history(
        range_ms=24 * 3_600_000, panel_id="panel-a",
    )

    assert [(row["vantage_id"], row["name"], row["primary"])
            for row in history["vantages"]] == [
        ("m15", "m15", True),
        ("hamrah-aval", "Hamrah Aval", False),
    ]
    grouped = {row["vantage_id"]: row for row in history["vantage_series"]}
    assert "disabled-reserve" not in grouped
    primary = grouped["m15"]["points"][0]
    assert primary["samples"] == 3
    assert primary["passing"] == 2
    assert primary["failing"] == 1
    assert primary["success_percent"] == 66.67
    assert primary["warm_ttfb_average_ms"] == 200.0
    secondary = grouped["hamrah-aval"]["points"][0]
    assert secondary["samples"] == 3
    assert secondary["passing"] == 1
    assert secondary["failing"] == 1
    assert secondary["ignored"] == 1
    assert secondary["success_percent"] == 50.0
    assert all(row["vantage_id"] in grouped for row in history["series"])

    compact = store.probe_subscription_history(
        range_ms=24 * 3_600_000, panel_id="panel-a", compact=True,
    )
    assert compact["series"] == []
    compact_grouped = {row["vantage_id"]: row for row in compact["vantage_series"]}
    assert compact_grouped["m15"]["points"] == grouped["m15"]["points"]
    assert compact_grouped["hamrah-aval"]["points"] == grouped["hamrah-aval"]["points"]


def test_subscription_history_without_explicit_vantage_reads_primary_raw_bucket(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(name="m15", vantage_id="m15", primary=True)
    now = int(time.time() * 1000)
    store.save_probe_vantage_report(
        vantage_id="m15", checked_at_ms=now, state="healthy",
        authoritative=True, suppressed_reason=None, duration_ms=800,
        controller_latency_ms=40,
        payload=report_payload([{
            "panel_id": "panel-a", "config_id": "config-1",
            "protocol": "vless", "status": "ok", "warm_ttfb_ms": 120,
        }]),
    )

    history = store.probe_subscription_history(
        range_ms=24 * 3_600_000, panel_id="panel-a",
    )

    assert history["vantage_series"][0]["vantage_id"] == "m15"
    assert history["vantage_series"][0]["points"][0]["samples"] == 1


def test_subscription_history_short_ranges_use_sub_hour_raw_buckets(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.create_probe_vantage(name="m15", vantage_id="m15", primary=True)
    now = int(time.time() * 1000)
    for age_minutes, latency in ((42, 110), (31, 120), (18, 130), (4, 140)):
        store.save_probe_vantage_report(
            vantage_id="m15", checked_at_ms=now - age_minutes * 60_000,
            state="healthy", authoritative=True, suppressed_reason=None,
            duration_ms=800, controller_latency_ms=40,
            payload=report_payload([{
                "panel_id": "panel-a", "config_id": "config-1",
                "protocol": "vless", "status": "ok", "warm_ttfb_ms": latency,
            }]),
        )

    one_hour = store.probe_subscription_history(
        range_ms=3_600_000, panel_id="panel-a", compact=False,
    )
    assert one_hour["granularity"] == "5m"
    assert one_hour["bucket_ms"] == 5 * 60_000
    assert len(one_hour["series"][0]["points"]) >= 3

    six_hours = store.probe_subscription_history(
        range_ms=6 * 3_600_000, panel_id="panel-a", compact=False,
    )
    assert six_hours["granularity"] == "15m"
    assert six_hours["bucket_ms"] == 15 * 60_000
    assert len(six_hours["series"][0]["points"]) >= 2
