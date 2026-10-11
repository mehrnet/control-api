from pathlib import Path

from o3_controller.store import Store


def payload(epoch: str, rx: int, tx: int, *, edge: bool = True,
            meter_id: str = "meter-1", public_port: int | None = None,
            inbound_id: str = "", protocol: str = "") -> dict:
    return {
        "counter_epoch": epoch,
        "counters": [{
            "meter_id": meter_id, "panel_id": "premium", "backend_id": "sv1",
            "backend_ip": "192.0.2.1", "scope": "hop", "edge_accounted": edge,
            "public_port": public_port, "inbound_id": inbound_id, "protocol": protocol,
            "client_to_backend_bytes": rx, "backend_to_client_bytes": tx,
            "client_to_backend_packets": rx // 10, "backend_to_client_packets": tx // 10,
        }],
    }


def test_metering_has_raw_rollup_and_independent_total(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    assert store.ingest_traffic("relay1", payload("a", 100, 200), 300_001) == 0
    assert store.ingest_traffic("relay1", payload("a", 160, 290), 330_001) == 1
    assert store.ingest_traffic("relay1", payload("a", 200, 350), 360_001) == 1

    raw = store.traffic("raw", None, 400_000)
    assert len(raw["series"]) == 1
    assert sum(p["rx_bytes"] for p in raw["series"][0]["points"]) == 100
    rollup = store.traffic("5m", None, 400_000)
    assert len(rollup["series"][0]["points"]) == 1
    assert rollup["series"][0]["points"][0]["tx_bytes"] == 150
    total = store.traffic("total", None, 400_000)
    assert total["panels"][0]["rx_bytes"] == 100
    assert total["totals"][0]["tx_bytes"] == 150

    store.prune_traffic(999_999, 999_999)
    assert store.traffic("raw", None, 1_000_000)["series"] == []
    assert store.traffic("5m", None, 1_000_000)["series"] == []
    assert store.traffic("total", None, 1_000_000)["panels"][0]["rx_bytes"] == 100


def test_metering_reset_establishes_new_baseline_without_double_count(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.ingest_traffic("relay1", payload("a", 100, 100), 1)
    store.ingest_traffic("relay1", payload("a", 150, 180), 2)
    assert store.ingest_traffic("relay1", payload("b", 20, 30), 3) == 0
    store.ingest_traffic("relay1", payload("b", 30, 50), 4)
    total = store.traffic("total", "premium", 10)
    assert total["panels"][0]["rx_bytes"] == 60
    assert total["panels"][0]["tx_bytes"] == 100


def test_physical_hop_does_not_enter_canonical_panel_total(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.ingest_traffic("sv1", payload("a", 10, 10, edge=False), 1)
    store.ingest_traffic("sv1", payload("a", 20, 40, edge=False), 2)
    total = store.traffic("total", None, 3)
    assert total["panels"] == []
    assert total["totals"][0]["rx_bytes"] == 10


def test_route_totals_are_split_by_public_port(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    for meter, port, inbound, rx, tx in (
        ("route-a", 31512, "12", 100, 250),
        ("route-b", 32513, "13", 50, 80),
    ):
        store.ingest_traffic("relay1", payload(
            "epoch", rx, tx, meter_id=meter, public_port=port,
            inbound_id=inbound, protocol="tcp",
        ), 1)
        store.ingest_traffic("relay1", payload(
            "epoch", rx + 10, tx + 20, meter_id=meter, public_port=port,
            inbound_id=inbound, protocol="tcp",
        ), 2)

    result = store.traffic("total", "premium", 3)
    assert [(row["public_port"], row["inbound_id"]) for row in result["routes"]] == [
        (31512, "12"), (32513, "13"),
    ]
    assert all(row["rx_bytes"] == 10 and row["tx_bytes"] == 20 for row in result["routes"])
    assert result["panels"][0]["rx_bytes"] == 20
    assert result["panels"][0]["tx_bytes"] == 40


def test_historical_import_is_idempotent_and_added_to_live_total(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel({"id": "premium", "name": "Premium", "base_url": "http://panel"})
    store.ingest_traffic("relay1", payload("a", 100, 200), 1000)
    store.ingest_traffic("relay1", payload("a", 110, 220), 2000)
    kwargs = dict(first_seen_ms=100, last_seen_ms=900, cutoff_ms=900,
                  rx_bytes=500, tx_bytes=700, sample_count=4,
                  metadata={"kind": "node_usages"})
    store.upsert_panel_traffic_history("premium", "panel-db", **kwargs)
    store.upsert_panel_traffic_history("premium", "panel-db", **kwargs)

    panel = store.traffic("total", "premium", 3000)["panels"][0]
    assert panel["rx_bytes"] == 510
    assert panel["tx_bytes"] == 720
    assert panel["historical_rx_bytes"] == 500
    assert panel["historical_tx_bytes"] == 700
    assert panel["historical_samples"] == 4


def test_live_traffic_returns_only_latest_sample_per_meter(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.ingest_traffic("relay1", payload("a", 100, 200), 300_000)
    store.ingest_traffic("relay1", payload("a", 130, 250), 330_000)
    store.ingest_traffic("relay1", payload("a", 170, 310), 360_000)

    live = store.live_traffic(370_000)

    assert len(live["samples"]) == 1
    assert live["samples"][0]["collected_at_ms"] == 360_000
    assert live["samples"][0]["rx_bytes"] == 40
    assert live["samples"][0]["tx_bytes"] == 60
    assert live["samples"][0]["sample_interval_ms"] == 30_000
    assert live["samples"][0]["rx_bytes_per_second"] == 40 / 30
    assert live["samples"][0]["stale"] is False


def test_live_traffic_uses_real_interval_and_marks_delayed_delta_stale(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.ingest_traffic("relay1", payload("a", 100, 200), 1_000)
    store.ingest_traffic("relay1", payload("a", 1_124, 2_248), 501_000)

    live = store.live_traffic(
        501_001, window_ms=600_000, expected_interval_ms=30_000
    )
    sample = live["samples"][0]

    assert sample["sample_interval_ms"] == 500_000
    assert sample["sample_seconds"] == 500
    assert sample["rx_bytes_per_second"] == 1024 / 500
    assert sample["tx_bytes_per_second"] == 2048 / 500
    assert sample["stale"] is True
    assert live["stale_sample_count"] == 1


def test_live_traffic_drops_stale_meter_samples(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.ingest_traffic("relay1", payload("a", 100, 200), 1)
    store.ingest_traffic("relay1", payload("a", 130, 250), 2)

    assert store.live_traffic(200_000, window_ms=90_000)["samples"] == []


def test_batch_ingestion_isolates_a_malformed_zone(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    good = payload("epoch", 10, 20)
    bad = payload("epoch", 10, 20)
    bad["counters"][0]["client_to_backend_bytes"] = "invalid"
    result = store.ingest_traffic_batch([("good", good), ("bad", bad)], 1000)
    assert result["accepted"] == 0
    assert result["failures"][0]["zone_id"] == "bad"
    good["counters"][0]["client_to_backend_bytes"] = 15
    result = store.ingest_traffic_batch([("good", good)], 2000)
    assert result["accepted"] == 1
