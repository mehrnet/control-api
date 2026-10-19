import asyncio
import gzip
import json
import time
from pathlib import Path

from o3_controller.app import create_app
from o3_controller.config import Settings
from o3_controller.store import Store


ROOT_UUID = "00000000-0000-4000-8000-000000000777"


def event(sequence: int, observed_at_ms: int, *, destination: str = "www.youtube.com",
          destination_port: int = 443, user_key: str = "customer@example.test",
          source_ip: str = "198.51.100.7", outcome: str = "accepted") -> dict:
    return {
        "sequence": sequence,
        "observed_at_ms": observed_at_ms,
        "panel_id": "panel-a",
        "container_name": "o3-panel-a",
        "user_key": user_key,
        "inbound_tag": "de-1",
        "source_ip": source_ip,
        "source_port": 49152,
        "destination": destination,
        "destination_port": destination_port,
        "network": "tcp",
        "outcome": outcome,
    }


def test_access_log_ingest_is_idempotent_and_compiles_positive_counts(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    observed = (int(time.time() * 1000) // 60_000) * 60_000 + 10_000
    payload = [event(1, observed), event(2, observed + 1_000)]
    first = store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", payload, 1, 2, observed + 2_000
    )
    replay = store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", payload, 1, 2, observed + 3_000
    )
    assert first["accepted"] == 2
    assert replay["duplicate"] is True
    with store.connect() as db:
        row = db.execute("SELECT connection_count FROM access_log_hourly_dest").fetchone()
        assert row[0] == 2

    gap = store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", [event(4, observed + 2_000)],
        4, 4, observed + 4_000,
    )
    assert gap["gap"] == {"first": 3, "last": 3}
    report = store.compile_access_logs(now_ms=observed + 2 * 3_600_000)
    assert report["compiled_hours"] == 1
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM access_log_minute").fetchone()[0] == 0
        hourly = db.execute(
            "SELECT connection_count,unique_client_ips,unique_destinations "
            "FROM access_log_hourly"
        ).fetchone()
        assert tuple(hourly) == (3, 1, 1)


def test_controller_restart_preserves_ack_and_deduplicates_agent_replay(tmp_path: Path) -> None:
    database = tmp_path / "o3.sqlite3"
    observed = (int(time.time() * 1000) // 60_000) * 60_000 + 10_000
    first_batch = [event(1, observed), event(2, observed + 1_000)]
    second_batch = [event(3, observed + 2_000), event(4, observed + 3_000)]

    before_restart = Store(database)
    ack = before_restart.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", first_batch, 1, 2, observed + 4_000,
    )
    assert ack["ack_sequence"] == 2

    # Re-open the durable store as a newly promoted controller replica. The
    # agent did not receive the first response and safely replays that batch.
    after_restart = Store(database)
    replay = after_restart.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", first_batch, 1, 2, observed + 5_000,
    )
    final = after_restart.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", second_batch, 3, 4, observed + 6_000,
    )
    assert replay["duplicate"] is True
    assert replay["ack_sequence"] == 2
    assert final["ack_sequence"] == 4
    with after_restart.connect() as db:
        assert db.execute(
            "SELECT sum(connection_count) FROM access_log_hourly_dest"
        ).fetchone()[0] == 4


def test_access_log_compiler_removes_a_closed_hour_immediately(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    hour = 10 * 3_600_000
    observed = hour + 10_000
    store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", [event(1, observed)],
        1, 1, observed + 1_000,
    )

    # Five minutes into the next hour is the close/grace boundary.  The old
    # implementation retained this minute detail for almost another hour and
    # needlessly recompiled it on every maintenance pass.
    first = store.compile_access_logs(now_ms=hour + 3_600_000 + 5 * 60_000)
    second = store.compile_access_logs(now_ms=hour + 3_600_000 + 6 * 60_000)

    assert first["compiled_hours"] == 1
    assert first["removed_rows"] == 0
    assert second["compiled_hours"] == 0
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM access_log_minute").fetchone()[0] == 0
        assert db.execute("SELECT connection_count FROM access_log_hourly").fetchone()[0] == 1


def test_panel_activity_combines_compacted_and_open_minutes_in_current_hour(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    hour = 10 * 3_600_000
    old = hour + 60_000
    recent = hour + 9 * 60_000
    store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a",
        [event(1, old), event(2, recent)], 1, 2, recent + 1_000,
    )

    report = store.compile_access_logs(
        now_ms=hour + 10 * 60_000, check_quota=False,
    )
    assert report["compiled_minutes"] == 0
    activity = store.panel_access_activity("panel-a", since_ms=hour)
    assert activity["summary"]["connections"] == 2


def test_access_log_compiler_chunks_large_minutes_atomically(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    hour = 10 * 3_600_000
    observed = hour + 10_000
    payload = [
        event(index + 1, observed, user_key=f"user-{index}@example.test")
        for index in range(2_100)
    ]
    # Simulate rows left by a pre-direct-hourly controller deployment.
    with store.connect() as db:
        db.executemany(
            """INSERT INTO access_log_minute
               (minute_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                source_ip,destination,destination_network,destination_port,network,outcome,
                connection_count,first_seen_ms,last_seen_ms)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(hour, "zone-a", "panel-a", "o3-panel-a", item["user_key"], "de-1",
              "198.51.100.7", "www.youtube.com", "www.youtube.com", 443, "tcp",
              "accepted", 1, observed, observed) for item in payload],
        )

    reports = [store.compile_access_logs(
        now_ms=hour + 10 * 60_000, check_quota=False,
    ) for _ in range(21)]

    assert all(report["processed_rows"] <= 100 for report in reports)
    assert sum(report["processed_rows"] for report in reports) == 2_100
    assert reports[-1]["compiled_minutes"] == 1
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM access_log_minute").fetchone()[0] == 0
        assert db.execute("SELECT sum(connection_count) FROM access_log_hourly_dest").fetchone()[0] == 2_100


def test_access_log_quota_check_reuses_cached_estimate(tmp_path: Path, monkeypatch) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    with store.connect() as db:
        db.execute(
            """INSERT INTO worker_health(worker,details)
               VALUES ('access-log-compiler',?)""",
            (json.dumps({"storage_bytes": 900 * 1024**2,
                         "database_bytes": store.path.stat().st_size}),),
        )
        for index in range(6_000):
            db.execute(
                """INSERT INTO access_log_hourly_dest
                   (hour_ms,zone_id,panel_id,container_name,user_key,inbound_tag,
                    source_ip,destination,destination_network,destination_port,
                    network,outcome,connection_count,first_seen_ms,last_seen_ms)
                   VALUES (0,'z','p','c',?, 'i','192.0.2.1','example.test',
                           'dns:example.test',443,'tcp','accepted',1,0,0)""",
                (f"user-{index}",),
            )

    def forbidden(_db):
        raise AssertionError("quota check performed a full logical-size scan")

    monkeypatch.setattr(store, "_access_log_storage_bytes", forbidden)
    report = store.compile_access_logs(now_ms=1, check_quota=True)

    assert report["quota_checked"] is True
    assert report["quota_removed_rows"] == 5_000
    assert report["storage_bytes"] < 900 * 1024**2
    assert report["database_bytes"] > 0


def test_panel_access_activity_retains_destinations_and_unknown_identity(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    now = 10 * 3_600_000
    observed = now - 2 * 3_600_000 + 10_000
    payload = [
        event(1, observed, destination="www.youtube.com"),
        event(2, observed + 1_000, destination="203.0.113.9", destination_port=8443,
              user_key="", source_ip="192.0.2.44", outcome="rejected"),
        event(3, observed + 2_000, destination="203.0.113.9", destination_port=8443,
              user_key="", source_ip="192.0.2.44", outcome="rejected"),
        event(4, observed + 3_000, destination="192.0.2.10", destination_port=62050,
              user_key="", source_ip="203.0.113.77", outcome="edge_attempt"),
    ]
    # Current agents aggregate pre-auth attempts by client/public port and do
    # not attach the ephemeral client source port.
    payload[-1]["source_port"] = 0
    result = store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", payload, 1, 4, observed + 4_000,
    )
    assert result["accepted"] == 4
    store.compile_access_logs(now_ms=now)

    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM access_log_minute").fetchone()[0] == 0
        detail = db.execute(
            "SELECT destination,destination_port,user_key,connection_count "
            "FROM access_log_hourly_dest ORDER BY connection_count DESC"
        ).fetchall()
        assert tuple(detail[0]) == ("203.0.113.9", 8443, "", 2)

    activity = store.panel_access_activity("panel-a", since_ms=observed - 1_000)
    assert activity["summary"]["connections"] == 4
    assert activity["summary"]["unknown_connections"] == 3
    assert activity["summary"]["edge_attempts"] == 1
    assert activity["summary"]["users"] == 1
    assert activity["summary"]["source_ips"] == 3
    # Internal edge/NAT targets are path segments, not user destinations.
    assert activity["summary"]["destinations"] == 2
    unknown = next(row for row in activity["rows"] if row["is_unknown"])
    assert unknown["user_key"] == "unknown"
    assert unknown["destination"] == "203.0.113.9"
    assert unknown["destination_port"] == 8443
    assert unknown["connection_count"] == 2


def test_access_log_settings_default_to_24_hours_and_validate_bounds(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    with store.connect() as db:
        indexes = {row[1] for row in db.execute("PRAGMA index_list(access_log_hourly_dest)")}
    assert "access_log_hourly_dest_by_panel_user" not in indexes
    assert "access_log_hourly_dest_by_panel_time" in indexes
    assert store.access_log_settings()["retention_hours"] == 24
    assert store.access_log_settings()["flush_interval_seconds"] == 5
    assert store.access_log_settings()["batch_events"] == 1000
    saved = store.save_access_log_settings({"retention_hours": 12, "enabled": False})
    assert saved["retention_hours"] == 12
    assert saved["enabled"] is False
    assert saved["hop_raw_minutes"] == 10
    assert saved["flush_interval_seconds"] == 5
    try:
        store.save_access_log_settings({"retention_hours": 0})
    except ValueError as exc:
        assert "retention_hours" in str(exc)
    else:
        raise AssertionError("invalid retention was accepted")
    try:
        store.save_access_log_settings({"flush_interval_seconds": 31})
    except ValueError as exc:
        assert "flush_interval_seconds" in str(exc)
    else:
        raise AssertionError("invalid flush interval was accepted")


def test_access_log_status_uses_refreshed_operational_counters(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    observed = 10 * 3_600_000
    store.ingest_access_log_batch(
        "zone-a", "instance-a", "boot-a", [event(1, observed)],
        1, 1, observed + 1_000,
    )

    refreshed = store.refresh_operational_counters()
    status = store.access_log_status()

    assert refreshed["measured_at"] == status["counter_measured_at"]
    assert "access_log_hourly_dest" in status["rows"]
    assert status["last_received_at_ms"] == observed + 1_000


def test_operational_counter_refresh_precomputes_dashboard_domains(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")

    access = store.refresh_operational_counters()
    counters = store.operational_counters()

    assert access == counters["access_logs"]
    assert set(counters) >= {
        "access_logs", "queue", "inventory", "fleet", "routes", "probes", "workers",
    }
    assert counters["queue"]["counts"] == {}
    assert counters["queue"]["panels"] == []
    assert counters["inventory"]["latest_rows"] == {
        "panels": 0, "nodes": 0, "inbounds": 0, "hosts": 0,
    }
    assert counters["fleet"]["total"] == 0
    assert counters["routes"]["assignments"] == 0
    assert counters["probes"]["configurations"] == 0
    assert counters["workers"]["total"] == 0


def test_hop_tuple_storage_preserves_edge_and_relay_ports_with_short_retention(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    for zone_id, address, role, number in (
        ("relay-a", "192.0.2.10", "relay", None),
        ("backend-a", "192.0.2.20", "physical", 1),
    ):
        store.upsert_zone({
            "id": zone_id, "node_number": number, "name": zone_id,
            "role": role, "address": address,
            "api_url": f"http://{address}:30000", "api_token": "secret",
        })
    observed = 10 * 3_600_000 + 10_000
    edge = event(
        1, observed, destination="192.0.2.20", destination_port=30101,
        user_key="", source_ip="198.51.100.8", outcome="edge_attempt",
    )
    edge.update({"source_port": 49152, "public_port": 31101})
    nat = {
        **edge, "sequence": 2, "outcome": "nat_mapping",
        "translated_source_port": 62016,
    }
    backend = event(
        1, observed + 1_000, destination="www.youtube.com", destination_port=443,
        source_ip="192.0.2.10",
    )
    backend["source_port"] = 62016
    store.ingest_access_log_batch(
        "relay-a", "relay-instance", "relay-boot", [edge, nat], 1, 2,
        observed + 2_000,
    )
    store.ingest_access_log_batch(
        "backend-a", "backend-instance", "backend-boot", [backend], 1, 1,
        observed + 3_000,
    )

    with store.connect_hop() as db:
        rows = db.execute(
            """SELECT zone_id,source_ip,source_port,public_port,
                      translated_source_port,outcome
               FROM access_log_hop_5s ORDER BY zone_id"""
        ).fetchall()
    assert [tuple(row) for row in rows] == [
        ("backend-a", "192.0.2.10", 62016, 0, 0, "accepted"),
        ("relay-a", "198.51.100.8", 49152, 31101, 62016, "nat_mapping"),
    ]
    activity = store.panel_access_activity("panel-a", since_ms=observed - 1)
    assert activity["hop_summary"]["observations"] == 2
    assert activity["hop_summary"]["edge_tuples"] == 1
    assert activity["hop_summary"]["backend_tuples"] == 1
    assert activity["correlation_summary"]["matched_connections_shown"] == 1
    assert activity["correlations"][0]["confidence"] == "exact-nat"
    assert activity["correlations"][0]["client_ip"] == "198.51.100.8"
    assert activity["correlations"][0]["client_port"] == 49152
    assert activity["correlations"][0]["translated_source_port"] == 62016
    assert activity["correlations"][0]["user_key"] == "customer@example.test"

    store.compile_access_logs(now_ms=observed + 61 * 60_000, check_quota=False)
    with store.connect_hop() as db:
        assert db.execute("SELECT count(*) FROM access_log_hop_5s").fetchone()[0] == 0


def test_hop_correlation_follows_multiple_nodes_and_exposes_panel_username(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    for number, (zone_id, address, role) in enumerate((
        ("edge-a", "192.0.2.10", "relay"),
        ("middle-a", "192.0.2.20", "relay"),
        ("backend-a", "192.0.2.30", "physical"),
    ), 1):
        store.upsert_zone({
            "id": zone_id, "node_number": number if role == "physical" else None,
            "name": zone_id, "role": role, "address": address,
            "api_url": f"http://{address}:30000", "api_token": "secret",
        })
    observed = 10 * 3_600_000 + 10_000
    root = event(1, observed, destination="192.0.2.20", destination_port=31101,
                 user_key="", source_ip="198.51.100.8", outcome="nat_mapping")
    root.update({"source_port": 49152, "public_port": 31101,
                 "translated_source_port": 62016})
    middle = event(1, observed + 2_000, destination="192.0.2.30",
                   destination_port=31101, user_key="", source_ip="192.0.2.10",
                   outcome="nat_mapping")
    middle.update({"source_port": 62016, "public_port": 31101,
                   "translated_source_port": 62080})
    backend = event(1, observed + 3_000, destination="www.youtube.com",
                    destination_port=443, user_key="42.alice@example.test",
                    source_ip="192.0.2.20")
    backend["source_port"] = 62080
    for zone_id, item in (("edge-a", root), ("middle-a", middle),
                          ("backend-a", backend)):
        store.ingest_access_log_batch(
            zone_id, zone_id + "-instance", zone_id + "-boot", [item], 1, 1,
            observed + 4_000,
        )

    activity = store.panel_access_activity("panel-a", since_ms=observed - 1)
    path = activity["correlations"][0]
    assert path["user_key"] == "alice@example.test"
    assert path["identity_key"] == "42.alice@example.test"
    assert path["path_zones"] == ["edge-a", "middle-a", "backend-a"]
    assert path["hop_count"] == 2
    assert activity["rows"][0]["source_ip"] == "198.51.100.8"
    assert activity["rows"][0]["destination"] == "www.youtube.com"
    assert activity["rows"][0]["user_key"] == "alice@example.test"


def settings(tmp_path: Path) -> Settings:
    return Settings(
        root_uuid=ROOT_UUID,
        database_path=tmp_path / "api.sqlite3",
        scan_interval_seconds=0,
        panels=(),
        public_url="https://o3.example.test",
        controller_cidrs="127.0.0.1/32",
        telemetry_interval_seconds=3600,
        telemetry_retention_days=7,
        account_id="account1",
        account_secret="A" * 43,
    )


async def asgi_post(app, path: str, data: bytes, headers: dict[str, str]):
    raw_headers = [(key.lower().encode(), value.encode()) for key, value in headers.items()]
    raw_headers.append((b"content-length", str(len(data)).encode()))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "https", "path": path, "raw_path": path.encode(),
        "query_string": b"", "root_path": "", "headers": raw_headers,
        "client": ("198.51.100.20", 4242), "server": ("o3.example.test", 443),
    }
    sent = False
    messages = []

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": data, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    await app(scope, receive, send)
    status = next(item["status"] for item in messages if item["type"] == "http.response.start")
    body = b"".join(item.get("body", b"") for item in messages
                    if item["type"] == "http.response.body")
    return status, json.loads(body)


def test_agent_can_upload_gzip_batch_with_zone_token(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "zone-a", "node_number": 1, "name": "Zone A", "role": "physical",
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:30000",
        "api_token": "zone-secret",
    })
    observed = int(time.time() * 1000)
    payload = {
        "version": 1, "node_id": "zone-a", "instance_id": "instance-a",
        "boot_id": "boot-a", "first_sequence": 1, "last_sequence": 1,
        "events": [event(1, observed)],
    }
    status, body = asyncio.run(asgi_post(
        app, f"/{ROOT_UUID}/agent/access-logs/zone-a",
        gzip.compress(json.dumps(payload).encode()),
        {"authorization": "Bearer zone-secret", "content-encoding": "gzip",
         "content-type": "application/json"},
    ))
    assert status == 200
    assert body["accepted"] == 1
    assert body["ack_sequence"] == 1
