import threading
import time
from pathlib import Path

from o3_controller.store import Store
from o3_controller.telemetry import (
    TelemetryCollector, _attach_access_log_health, _normalize_observability, _public_zone,
)


def test_public_zone_never_contains_control_plane_secrets() -> None:
    value = _public_zone({
        "zone_id": "sv1", "api_token": "agent-secret",
        "bedrock_secret": "recovery-secret", "bedrock_id": "public-identity",
    })
    assert value == {
        "zone_id": "sv1",
        "bedrock_id": "public-identity",
        "server_id": "sv1",
        "server_alias": None,
    }
    assert "api_token" not in value
    assert "bedrock_secret" not in value


def test_compact_pull_preserves_route_and_data_plane_health(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    collector = TelemetryCollector(store)
    collector._request_json = lambda _zone, path, _timeout: {  # type: ignore[method-assign]
        "schema": "compact-snapshot-v1",
        "control": {
            "generation": 9,
            "plan_id": 544,
            "configuration_match": True,
            "service_health": True,
            "routing_map_health": True,
            "data_plane_health": False,
            "data_plane_checked": True,
            "data_plane_failures": [{"port": 30100}],
            "data_plane_failed_panels": ["n9ne"],
        },
        "observability": {"counts": {"desired_containers": 1, "routes": 2}},
        "metering": {},
    } if path == "/v1/snapshot" else {}

    value = collector.probe_zone(store.zone_connection("sv1") or {})

    assert value["plan_id"] == 544
    assert value["data_plane_health"] is False
    assert value["data_plane_checked"] is True
    assert value["data_plane_failures"] == [{"port": 30100}]
    assert value["data_plane_failed_panels"] == ["n9ne"]


def test_persisted_zone_snapshot_never_contains_bedrock_secret(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.save_current_zones([{
        "zone_id": "sv1", "status": "connected", "api_token": "agent-secret",
        "bedrock_secret": "recovery-secret", "bedrock_id": "public-identity",
    }], 1000)
    assert store.current_zones() == [{
        "zone_id": "sv1", "status": "connected", "bedrock_id": "public-identity",
        "_collected_at_ms": 1000, "_metering_present": False,
        "_observability_sampled_at_ms": None,
    }]


def add_zone(store: Store, zone_id: str) -> None:
    store.upsert_zone({
        "id": zone_id, "node_number": int(zone_id[-1]), "name": zone_id,
        "role": "physical", "address": "127.0.0.1",
        "api_url": "http://127.0.0.1:30000", "api_token": "secret",
    })


def observed(zone: dict, cpu: float = 12) -> dict:
    return {
        **{key: value for key, value in zone.items() if key != "api_token"},
        "status": "connected",
        "observability": {"host": {
            "sampled_at": "2026-10-07T09:00:00Z", "cpu_percent": cpu,
            "memory_used_bytes": 50, "memory_total_bytes": 100,
            "network": {"interface": "eth0", "rx_bytes_total": 1,
                        "tx_bytes_total": 2, "rx_bytes_per_second": 3,
                        "tx_bytes_per_second": 4},
        }},
    }


def test_collects_in_parallel_and_keeps_partial_failure(tmp_path: Path, monkeypatch) -> None:
    # Snapshot equality must not depend on crossing a telemetry-age second.
    # Monotonic scheduling remains real so the overlap assertion still matters.
    fixed_now = time.time()
    monkeypatch.setattr("o3_controller.telemetry.time.time", lambda: fixed_now)
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    add_zone(store, "sv2")

    concurrency_lock = threading.Lock()
    both_running = threading.Event()
    active = 0
    peak = 0

    def probe(zone: dict) -> dict:
        nonlocal active, peak
        with concurrency_lock:
            active += 1
            peak = max(peak, active)
            if active >= 2:
                both_running.set()
        try:
            # Directly prove overlap instead of imposing a wall-clock deadline;
            # production-shaped CI may be CPU/I/O pressured while still
            # executing probes correctly in parallel.
            both_running.wait(2)
            if zone["zone_id"] == "sv2":
                return {**{k: v for k, v in zone.items() if k != "api_token"},
                        "status": "offline", "last_error": "unreachable"}
            return observed(zone)
        finally:
            with concurrency_lock:
                active -= 1

    collector = TelemetryCollector(store, probe=probe)
    zones = collector.collect_once(now_ms=1_000_000)

    assert peak == 2
    assert [zone["status"] for zone in zones] == ["connected", "offline"]
    assert store.telemetry_sample_count() == 2
    assert collector.latest_zones() == zones


def test_collection_does_not_overlap(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    entered = threading.Event()
    release = threading.Event()

    def probe(zone: dict) -> dict:
        entered.set()
        release.wait(1)
        return observed(zone)

    collector = TelemetryCollector(store, probe=probe)
    worker = threading.Thread(target=collector.collect_once)
    worker.start()
    assert entered.wait(1)
    assert collector.collect_once() == collector.latest_zones()
    release.set()
    worker.join(1)
    assert store.telemetry_sample_count() == 1


def test_push_fed_zone_is_not_marked_stale_when_pull_is_skipped(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    current = observed(store.zone_connection("sv1") or {})
    collector = TelemetryCollector(store, probe=lambda _zone: current)
    collector.accept_pushed(current)
    store.fresh_agent_telemetry_zones = lambda _since: {"sv1"}  # type: ignore[method-assign]

    zones = collector.collect_once(now_ms=1_000_000)

    assert zones[0]["status"] == "connected"
    assert zones[0].get("probe_backoff") is False


def test_push_fed_zone_uses_shared_snapshot_instead_of_worker_cache(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    stale = observed(store.zone_connection("sv1") or {}, 10)
    fresh = observed(store.zone_connection("sv1") or {}, 77)
    collector = TelemetryCollector(store, probe=lambda _zone: stale)
    collector.accept_pushed(stale)
    store.save_current_zones([fresh], 900_000)
    store.fresh_agent_telemetry_zones = lambda _since: {"sv1"}  # type: ignore[method-assign]

    zones = collector.collect_once(now_ms=1_000_000)

    assert zones[0]["observability"]["host"]["cpu_percent"] == 77
    current = store.current_zones()[0]
    assert current["observability"]["host"]["cpu_percent"] == 77
    assert current["_collected_at_ms"] == 900_000


def test_read_only_replica_reads_shared_current_snapshot(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    replica = TelemetryCollector(store, read_only=True)
    replica.accept_pushed(observed(store.zone_connection("sv1") or {}, 10))
    store.save_current_zones([observed(store.zone_connection("sv1") or {}, 88)], 1_000)

    zones = replica.latest_zones()

    assert zones[0]["observability"]["host"]["cpu_percent"] == 88


def test_history_is_bounded_and_reports_summary(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    collector = TelemetryCollector(store, probe=lambda zone: observed(zone, 91))
    end = 10_000_000
    for offset in range(0, 3_600_000, 30_000):
        collector.collect_once(now_ms=end - offset)

    history = collector.history("1h", now_ms=end)
    assert history["bucket_seconds"] == 30
    assert len(history["series"][0]["points"]) <= 120
    assert history["last_hour_summaries"][0]["cpu_sustained_samples"] > 0


def test_start_collects_immediately_and_stop_joins(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    called = threading.Event()

    def probe(zone: dict) -> dict:
        called.set()
        return observed(zone)

    collector = TelemetryCollector(store, interval_seconds=3600, probe=probe)
    collector.start()
    assert called.wait(1)
    collector.stop(timeout=1)

    assert store.telemetry_sample_count() == 1
    assert collector._thread is not None
    assert not collector._thread.is_alive()


def test_kernel_pressure_is_classified_and_retained(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    zone = observed(store.zone_connection("sv1") or {}, 70)
    host = zone["observability"]["host"]
    host.update({
        "load": {"one_per_cpu": 2.2},
        "pressure": {"cpu": {"some": {"avg10": 68}}},
        "tcp": {"retransmits_per_second": 75, "listen_drops_per_second": 0},
        "softnet": {"dropped_per_second": 0, "time_squeezed_per_second": 180},
        "conntrack": {"percent": 12},
    })
    _normalize_observability(zone["observability"])
    collector = TelemetryCollector(store, probe=lambda _zone: zone)
    collector.collect_once(now_ms=10_000_000)

    assert host["health"]["level"] == "critical"
    assert {item["code"] for item in host["health"]["warnings"]} >= {
        "cpu_pressure", "tcp_retransmits", "softnet_squeeze",
    }
    summary = collector.history("1h", now_ms=10_000_000)["summaries"][0]
    assert summary["cpu_pressure_peak"] == 68
    assert summary["retransmits_peak"] == 75
    assert summary["critical_samples"] == 1


def test_access_spool_pressure_and_stall_join_host_warnings() -> None:
    host = {"sampled_at": "2026-10-07T09:00:00Z"}
    _normalize_observability({"host": host})
    _attach_access_log_health(host, {
        "enabled": True, "spool_usage_percent": 76,
        "spool_batches": 4, "oldest_batch_age_seconds": 240,
    })

    warnings = {item["code"]: item for item in host["health"]["warnings"]}
    assert warnings["access_spool_pressure"]["severity"] == "warning"
    assert warnings["access_upload_stalled"]["value"] == 240


def test_corrupt_access_spool_is_critical() -> None:
    host: dict = {}
    _normalize_observability({"host": host})
    _attach_access_log_health(host, {
        "enabled": True, "corrupt_batches": 1, "quarantine_bytes": 8192,
    })

    assert host["health"]["level"] == "critical"
    assert any(item["code"] == "access_spool_corrupt"
               for item in host["health"]["warnings"])


def test_compact_meter_snapshot_hydrates_catalog_once(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    collector = TelemetryCollector(store)
    calls = []

    def request_json(_zone: dict, path: str, _timeout: float) -> dict:
        calls.append(path)
        assert path == "/v1/metering/metadata"
        return {
            "policy_hash": "policy-1",
            "meters": [{
                "meter_id": "meter-1", "panel_id": "premium",
                "backend_id": "sv2", "backend_ip": "192.0.2.2",
                "scope": "edge", "edge_accounted": True,
            }],
        }

    collector._request_json = request_json  # type: ignore[method-assign]
    zone = store.zone_connection("sv1") or {}
    payload = {
        "policy_hash": "policy-1", "counter_epoch": "epoch-1",
        "counters": [["meter-1", 10, 20, 1, 2]],
    }
    first = collector._hydrate_compact_metering("sv1", zone, payload)
    second = collector._hydrate_compact_metering("sv1", zone, payload)

    assert calls == ["/v1/metering/metadata"]
    assert first == second
    assert first["counters"][0]["panel_id"] == "premium"
    assert first["counters"][0]["backend_to_client_bytes"] == 20


def test_detailed_zones_fetches_topology_on_demand_and_caches_it(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "sv1")
    collector = TelemetryCollector(store, probe=lambda zone: observed(zone))
    collector.collect_once(now_ms=1_000_000)
    calls = []

    def request_json(_zone: dict, path: str, _timeout: float) -> dict:
        calls.append(path)
        return {
            "host": {"sampled_at": "2026-10-07T09:00:00Z"},
            "counts": {"desired_containers": 1, "routes": 2},
            "containers": [{"name": "o3-p1", "panel_id": "premium"}],
            "routes": [{"public_port": 31101, "destination_container": "o3-p1"}],
        }

    collector._request_json = request_json  # type: ignore[method-assign]
    first = collector.public_zones(detail=True)
    second = collector.public_zones(detail=True)

    assert calls == ["/v1/observability"]
    # The topology payload is cached; freshness age is intentionally computed
    # at read time and may cross a whole-second boundary on a pressured runner.
    assert first[0]["observability"] == second[0]["observability"]
    assert first[0]["status"] == second[0]["status"]
    assert first[0]["observability"]["containers"][0]["name"] == "o3-p1"
    assert first[0]["observability"]["routes"][0]["container_name"] == "o3-p1"
    assert "metering" not in first[0]
