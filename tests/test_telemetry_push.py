import asyncio
import gzip
import json
import time
from pathlib import Path

from o3_controller.app import create_app
from o3_controller.config import Settings


ROOT_UUID = "00000000-0000-4000-8000-000000000778"


def settings(tmp_path: Path) -> Settings:
    return Settings(
        root_uuid=ROOT_UUID, database_path=tmp_path / "api.sqlite3",
        scan_interval_seconds=0, panels=(), public_url="https://o3.example.test",
        controller_cidrs="127.0.0.1/32", telemetry_interval_seconds=30,
        telemetry_retention_days=7, account_id="account1", account_secret="A" * 43,
    )


async def post(app, path: str, payload: dict):
    data = gzip.compress(json.dumps(payload).encode())
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "https", "path": path,
        "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": [
            (b"authorization", b"Bearer zone-secret"),
            (b"content-encoding", b"gzip"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(data)).encode()),
        ],
        "client": ("192.0.2.10", 4242), "server": ("o3.example.test", 443),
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


def batch(sequence: int, captured_at_ms: int, rx: int, tx: int) -> dict:
    sampled_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(captured_at_ms / 1000))
    return {
        "version": 1, "node_id": "zone-a", "instance_id": "instance-a",
        "boot_id": "boot-a", "sequence": sequence,
        "captured_at_ms": captured_at_ms,
        "snapshot": {
            "schema": "compact-snapshot-v1", "control": {
                "generation": 7, "configuration_match": True,
                "service_health": True, "routing_map_health": True,
                "access_logs": {}, "telemetry_spool": {"spool_batches": 1},
            },
            "observability": {
                "identity": {"generation": 7},
                "counts": {"desired_containers": 2, "routes": 4},
                "host": {
                    "sampled_at": sampled_at, "cpu_percent": 12.5,
                    "memory_used_bytes": 1024, "memory_total_bytes": 4096,
                    "network": {"rx_bytes_total": 1000, "tx_bytes_total": 2000,
                                "rx_bytes_per_second": 100, "tx_bytes_per_second": 200},
                },
            },
            "metering": {
                "counter_epoch": "epoch-a", "policy_hash": "policy-a",
                "counters": [{
                    "meter_id": "meter-a", "panel_id": "panel-a",
                    "backend_id": "backend-a", "backend_ip": "192.0.2.20",
                    "scope": "ingress", "edge_accounted": True,
                    "public_port": 30101, "inbound_id": "01", "protocol": "tcp",
                    "core_id": "core-a", "inbound_tag": "de",
                    "client_to_backend_bytes": rx, "backend_to_client_bytes": tx,
                    "client_to_backend_packets": rx // 100,
                    "backend_to_client_packets": tx // 100,
                }],
            },
        },
    }


def test_durable_agent_telemetry_is_atomic_and_idempotent(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "zone-a", "node_number": 1, "name": "Zone A", "role": "physical",
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:63003",
        "api_token": "zone-secret",
    })
    now = int(time.time() * 1000)
    path = f"/{ROOT_UUID}/agent/telemetry/zone-a"
    first_status, first = asyncio.run(post(app, path, batch(1, now - 30_000, 1000, 2000)))
    second_status, second = asyncio.run(post(app, path, batch(2, now, 4000, 7000)))
    replay_status, replay = asyncio.run(post(app, path, batch(2, now, 4000, 7000)))

    assert (first_status, second_status, replay_status) == (200, 200, 200)
    assert first["ack_sequence"] == 1
    assert second["accepted"] == 1
    assert replay["duplicate"] is True
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM zone_telemetry_samples").fetchone()[0] == 2
        traffic = db.execute(
            "SELECT rx_bytes,tx_bytes,sample_interval_ms FROM traffic_meter_raw"
        ).fetchone()
        assert tuple(traffic) == (3000, 5000, 30000)
        assert db.execute(
            "SELECT last_sequence FROM agent_telemetry_ingest_cursors"
        ).fetchone()[0] == 2


def test_historical_spool_replay_does_not_replace_newer_current_snapshot(
    tmp_path: Path,
) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "zone-a", "node_number": 1, "name": "Zone A", "role": "physical",
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:63003",
        "api_token": "zone-secret",
    })
    now = int(time.time() * 1000)
    store.save_current_zones([{
        "zone_id": "zone-a", "status": "connected",
        "observability": {"host": {"sampled_at": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now / 1000)
        )}},
    }], now)

    status, _ = asyncio.run(post(
        app, f"/{ROOT_UUID}/agent/telemetry/zone-a",
        batch(1, now - 60_000, 1000, 2000),
    ))

    assert status == 200
    current = store.current_zones()[0]
    assert current["_collected_at_ms"] == now


def test_drained_unassigned_zone_telemetry_does_not_enqueue_reconcile(
    tmp_path: Path,
) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "zone-a", "node_number": 1, "name": "Zone A", "role": "physical",
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:63003",
        "api_token": "zone-secret",
    })
    with store.connect() as db:
        db.execute(
            "UPDATE o3_zones SET lifecycle_state='drained' WHERE zone_id='zone-a'"
        )
    payload = batch(1, int(time.time() * 1000), 1000, 2000)
    payload["snapshot"]["control"].update({
        "plan_id": 1,
        "data_plane_health": False,
        "data_plane_failures": [{"port": 30101}],
    })

    status, response = asyncio.run(post(
        app, f"/{ROOT_UUID}/agent/telemetry/zone-a", payload,
    ))

    assert status == 200
    assert response["ack_sequence"] == 1
    assert store.reconciliation_job_status("zone:zone-a") is None
