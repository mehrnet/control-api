import asyncio
import json
import sqlite3
import threading
from http.cookies import SimpleCookie
from pathlib import Path

import pytest

from o3_controller.app import create_app
from o3_controller.config import Settings
from o3_controller.incarnations import (
    IncarnationError,
    IncarnationIdentity,
    IncarnationService,
    identity_from_headers,
    valid_boot_id,
)
from o3_controller.postgres_compat import translate_sql
from o3_controller.store import Store


BOOT_A = "mv8366nj-0000000000000001"
BOOT_B = "mv8366nk-0000000000000002"
ROOT_UUID = "00000000-0000-4000-8000-000000000991"


def add_zone(store: Store, zone_id: str = "zone-a") -> None:
    store.upsert_zone({
        "id": zone_id, "node_number": 1, "name": "Zone A", "role": "physical",
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:63003",
        "api_token": "zone-secret",
    })


def test_schema_is_additive_and_event_ids_are_postgres_serial(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    with store.connect() as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(o3_zones)")}
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
    assert {
        "active_boot_id", "active_instance_id", "active_kernel_boot_id",
        "lease_generation", "lease_acquired_at_ms", "lease_last_seen_at_ms",
        "lease_expires_at_ms", "incarnation_state", "incarnation_detail",
    } <= columns
    assert {"o3_node_incarnations", "o3_node_incarnation_events"} <= tables
    sql, returning = translate_sql(
        "INSERT INTO o3_node_incarnation_events(zone_id,event_type) VALUES (?,?)"
    )
    assert sql.endswith("RETURNING id")
    assert returning is True


def test_existing_sqlite_zone_table_is_migrated_additively(tmp_path: Path) -> None:
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE o3_zones (
                 zone_id TEXT PRIMARY KEY,node_number INTEGER UNIQUE,node_alias TEXT UNIQUE,
                 name TEXT NOT NULL,role TEXT NOT NULL,address TEXT NOT NULL,
                 api_url TEXT NOT NULL,api_token TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
                 created_at TEXT NOT NULL,updated_at TEXT NOT NULL
               )"""
        )
    store = Store(path)
    with store.connect() as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(o3_zones)")}
    assert "active_boot_id" in columns
    assert "lease_generation" in columns
    assert "incarnation_state" in columns
    assert store.controller_setting("agent_incarnation_mode", "observe") == "observe"


def test_identity_parser_and_random_bearing_id_validation() -> None:
    identity = identity_from_headers({
        "x-o3-node-id": "zone-a", "x-o3-boot-id": BOOT_A,
        "x-o3-instance-id": "instance-a", "x-o3-lease-generation": "7",
    })
    assert identity == IncarnationIdentity(
        "zone-a", BOOT_A, "instance-a", lease_generation=7
    )
    assert identity.capable is True
    assert valid_boot_id(BOOT_A)
    assert not valid_boot_id("linux-kernel-uuid")
    assert not valid_boot_id("mv8366nj")
    with pytest.raises(IncarnationError, match="integer"):
        identity_from_headers({"x-o3-lease-generation": "not-a-number"})


def test_observe_mode_preserves_legacy_and_shadow_records_conflict(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = IncarnationService(store)
    assert service.mode == "observe"
    assert service.observe("zone-a", IncarnationIdentity("zone-a", ""))["code"] == "legacy"

    first = service.observe(
        "zone-a", IncarnationIdentity("zone-a", BOOT_A, "instance-a"),
        now_ms=1_000_000,
    )
    conflict = service.observe(
        "zone-a", IncarnationIdentity("zone-a", BOOT_B, "instance-b"),
        now_ms=1_001_000,
    )
    assert first["claimed"] is True and first["lease_generation"] == 1
    assert conflict["accepted"] is True
    assert conflict["code"] == "incarnation_conflict"
    listing = store.list_incarnations("zone-a", now_ms=1_001_000)
    assert listing["active_boot_id"] == BOOT_A
    assert [row["status"] for row in listing["incarnations"]] == ["active", "candidate"]
    assert [row["event_type"] for row in listing["events"]] == [
        "conflict_observed", "claimed",
    ]


def test_require_and_enforce_policy_matrix(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = IncarnationService(store)
    store.save_controller_setting("agent_incarnation_mode", "require")
    with pytest.raises(IncarnationError) as missing:
        service.observe("zone-a", IncarnationIdentity("zone-a", ""))
    assert missing.value.code == "incarnation_required"
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_A), now_ms=1_000_000)
    assert service.observe(
        "zone-a", IncarnationIdentity("zone-a", BOOT_B), now_ms=1_001_000
    )["accepted"] is True

    store.save_controller_setting("agent_incarnation_mode", "enforce")
    with pytest.raises(IncarnationError) as conflict:
        service.observe(
            "zone-a", IncarnationIdentity("zone-a", BOOT_B), now_ms=1_002_000
        )
    assert conflict.value.code == "incarnation_conflict"
    assert conflict.value.detail["active_boot_id"] == BOOT_A
    assert service.validate(
        "zone-a", IncarnationIdentity("zone-a", BOOT_A, lease_generation=1),
        now_ms=1_002_000,
    )["accepted"] is True
    with pytest.raises(IncarnationError) as generation:
        service.validate(
            "zone-a", IncarnationIdentity("zone-a", BOOT_A, lease_generation=2),
            now_ms=1_002_000,
        )
    assert generation.value.code == "incarnation_generation_mismatch"
    with pytest.raises(IncarnationError) as expired:
        service.validate(
            "zone-a", IncarnationIdentity("zone-a", BOOT_A, lease_generation=1),
            now_ms=1_121_000,
        )
    assert expired.value.code == "incarnation_lease_expired"
    assert store.list_incarnations("zone-a", now_ms=1_121_000)["lease_state"] == "stale"


def test_claim_is_serialized_when_two_boots_race(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    barrier = threading.Barrier(2)
    results = []

    def claim(boot_id: str) -> None:
        barrier.wait()
        results.append(store.observe_incarnation(
            "zone-a", boot_id=boot_id, mode="observe", now_ms=1_000_000,
        ))

    threads = [threading.Thread(target=claim, args=(boot,)) for boot in (BOOT_A, BOOT_B)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(bool(row["claimed"]) for row in results) == 1
    assert len({row["active_boot_id"] for row in results}) == 1
    assert store.zone_record("zone-a")["lease_generation"] == 1


def test_promotion_release_and_dismiss_use_exact_cas(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = IncarnationService(store)
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_A), now_ms=1_000_000)
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_B), now_ms=1_001_000)

    with pytest.raises(IncarnationError) as stale:
        service.promote(
            "zone-a", BOOT_B, expected_active_boot_id=BOOT_A,
            expected_generation=0,
        )
    assert stale.value.code == "incarnation_cas_conflict"
    promoted = service.promote(
        "zone-a", BOOT_B, expected_active_boot_id=BOOT_A,
        expected_generation=1,
    )
    assert promoted["active_boot_id"] == BOOT_B
    assert promoted["lease_generation"] == 2

    with pytest.raises(IncarnationError):
        service.release(
            "zone-a", expected_active_boot_id=BOOT_A, expected_generation=1,
        )
    released = service.release(
        "zone-a", expected_active_boot_id=BOOT_B, expected_generation=2,
    )
    assert released["active_boot_id"] is None
    assert released["lease_generation"] == 3

    # A subsequent observation can claim the released slot with a new fence.
    again = service.observe(
        "zone-a", IncarnationIdentity("zone-a", BOOT_A), now_ms=2_000_000,
    )
    assert again["lease_generation"] == 4
    dismissed = service.dismiss("zone-a", BOOT_B, expected_generation=4)
    assert dismissed["status"] == "dismissed"
    assert any(
        event["event_type"] == "dismissed"
        for event in store.list_incarnations("zone-a")["events"]
    )


def test_rollout_guards_require_capabilities_and_safe_runtime(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = IncarnationService(store)
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_A), now_ms=1_000_000)
    with store.connect() as db:
        db.execute(
            """INSERT INTO controller_zone_current
               (zone_id,collected_at_ms,status,observability_sampled_at_ms,
                observability_present,metering_present,metering_error,payload_json)
               VALUES (?,?,?,?,?,?,?,?)""",
            ("zone-a", 1_000_000, "connected", 1_000_000, 1, 1, None,
             json.dumps({"control": {
                 "capabilities": ["incarnation-id-v1", "exclusive-incarnation-lease-v1"],
                 "container_restart_policies": {"panel-a": "no"},
                 "access_logs": {"spool_batches": 0},
                 "telemetry_spool": {"spool_batches": 0},
             }})),
        )
    assert service.set_mode("require")["mode"] == "require"
    assert service.set_mode("enforce")["mode"] == "enforce"
    assert service.set_mode("observe")["mode"] == "observe"

    with store.connect() as db:
        db.execute(
            "UPDATE controller_zone_current SET payload_json=? WHERE zone_id='zone-a'",
            (json.dumps({"control": {"capabilities": ["incarnation-id-v1"]}}),),
        )
    with pytest.raises(IncarnationError) as blocked:
        service.set_mode("enforce")
    assert blocked.value.code == "incarnation_rollout_blocked"
    assert blocked.value.detail["preflight"]["blocker_count"] >= 1


def test_relay_without_containers_does_not_block_enforcement(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET role='relay' WHERE zone_id='zone-a'")
    service = IncarnationService(store)
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_A), now_ms=1_000_000)
    with store.connect() as db:
        db.execute(
            """INSERT INTO controller_zone_current
               (zone_id,collected_at_ms,status,observability_sampled_at_ms,
                observability_present,metering_present,metering_error,payload_json)
               VALUES (?,?,?,?,?,?,?,?)""",
            ("zone-a", 1_000_000, "connected", 1_000_000, 1, 1, None,
             json.dumps({"capabilities": [
                 "incarnation-id-v1", "exclusive-incarnation-lease-v1",
             ], "access_logs": {"spool_batches": 0},
                 "telemetry_spool": {"spool_batches": 0}})),
        )
    assert service.set_mode("require")["mode"] == "require"
    assert service.set_mode("enforce")["mode"] == "enforce"


def app_settings(tmp_path: Path) -> Settings:
    return Settings(
        root_uuid=ROOT_UUID, database_path=tmp_path / "api.sqlite3",
        scan_interval_seconds=0, panels=(), public_url="https://o3.example.test",
        controller_cidrs="127.0.0.1/32", telemetry_interval_seconds=3600,
        telemetry_retention_days=7, account_id="account1", account_secret="A" * 43,
    )


async def asgi_request(app, method: str, path: str, *, body=None, headers=None,
                       client=("198.51.100.4", 4000)):
    encoded = json.dumps(body).encode() if body is not None else b""
    request_headers = [
        (key.lower().encode(), value.encode()) for key, value in (headers or {}).items()
    ]
    if body is not None:
        request_headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "https", "path": path,
        "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": request_headers, "client": client,
        "server": ("o3.example.test", 443),
    }
    sent = False
    messages = []

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": encoded, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    await app(scope, receive, send)
    status = next(row["status"] for row in messages if row["type"] == "http.response.start")
    response_headers = next(row["headers"] for row in messages if row["type"] == "http.response.start")
    response_body = b"".join(
        row.get("body", b"") for row in messages if row["type"] == "http.response.body"
    )
    return status, response_headers, response_body


def api_request(app, method: str, path: str, **kwargs):
    return asyncio.run(asgi_request(app, method, path, **kwargs))


def login_cookie(app) -> str:
    status, headers, _ = api_request(app, "POST", "/auth/login", body={
        "account_id": "account1", "account_secret": "A" * 43,
    })
    assert status == 200
    cookie = SimpleCookie()
    cookie.load(next(value.decode() for key, value in headers if key == b"set-cookie"))
    return cookie["o3_session"].value


def test_root_apis_are_authenticated_and_preserve_cas(tmp_path: Path) -> None:
    app = create_app(app_settings(tmp_path))
    store = app.state.o3_store
    add_zone(store)
    service = app.state.o3_incarnations
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_A), now_ms=1_000_000)
    service.observe("zone-a", IncarnationIdentity("zone-a", BOOT_B), now_ms=1_001_000)
    base = f"/{ROOT_UUID}/api/v1"
    status, _, _ = api_request(app, "GET", base + "/settings/agent-incarnations")
    assert status == 401
    cookie = login_cookie(app)
    headers = {"cookie": f"o3_session={cookie}"}

    status, _, body = api_request(
        app, "GET", base + "/settings/agent-incarnations", headers=headers,
    )
    assert status == 200
    assert json.loads(body)["mode"] == "observe"
    status, _, body = api_request(
        app, "PUT", base + "/settings/agent-incarnations", headers=headers,
        body={"mode": "require"},
    )
    assert status == 409
    assert json.loads(body)["code"] == "incarnation_rollout_blocked"

    status, _, body = api_request(
        app, "GET", base + "/zones/zone-a/incarnations", headers=headers,
    )
    assert status == 200
    assert json.loads(body)["active_boot_id"] == BOOT_A

    status, _, body = api_request(
        app, "POST", base + f"/zones/zone-a/incarnations/{BOOT_B}/promote",
        headers=headers,
        body={"expected_active_boot_id": BOOT_A, "expected_generation": 0},
    )
    assert status == 409
    assert json.loads(body)["code"] == "incarnation_cas_conflict"

    status, _, body = api_request(
        app, "POST", base + f"/zones/zone-a/incarnations/{BOOT_B}/promote",
        headers=headers,
        body={"expected_active_boot_id": BOOT_A, "expected_generation": 1},
    )
    assert status == 200
    assert json.loads(body)["zone"]["active_boot_id"] == BOOT_B

    status, _, body = api_request(
        app, "POST", base + "/zones/zone-a/incarnation/release", headers=headers,
        body={"expected_active_boot_id": BOOT_B, "expected_generation": 2},
    )
    assert status == 200
    assert json.loads(body)["zone"]["active_boot_id"] is None


def test_heartbeat_claims_slot_and_conflict_cannot_move_zone(tmp_path: Path) -> None:
    app = create_app(app_settings(tmp_path))
    store = app.state.o3_store
    add_zone(store)
    with store.connect() as db:
        db.execute(
            "UPDATE o3_zones SET address=?,api_url=? WHERE zone_id='zone-a'",
            ("8.8.8.8", "http://8.8.8.8:63003"),
        )
    path = f"/{ROOT_UUID}/agent/heartbeat/zone-a"
    headers = {"authorization": "Bearer zone-secret"}
    first_payload = {
        "node_id": "zone-a", "version": "test", "role": "physical",
        "instance_id": "instance-a", "machine_id_hash": "machine-a",
        "boot_id": BOOT_A, "kernel_boot_id": "kernel-a",
        "management_port": 63003,
    }
    status, _, body = api_request(
        app, "POST", path, headers=headers, body=first_payload,
        client=("8.8.8.8", 4000),
    )
    assert status == 200
    response = json.loads(body)
    assert response["incarnation"]["claimed"] is True
    assert response["incarnation"]["lease_generation"] == 1

    second_payload = {
        **first_payload, "instance_id": "instance-b", "machine_id_hash": "machine-b",
        "boot_id": BOOT_B, "kernel_boot_id": "kernel-b",
    }
    status, _, body = api_request(
        app, "POST", path, headers=headers, body=second_payload,
        client=("8.8.4.4", 4000),
    )
    assert status == 200
    response = json.loads(body)
    assert response["status"] == "incarnation_conflict_observed"
    assert response["incarnation"]["active_boot_id"] == BOOT_A
    zone = store.zone_record("zone-a")
    assert zone["active_boot_id"] == BOOT_A
    assert zone["instance_id"] == "instance-a"
    assert zone["observed_ipv4"] == "8.8.8.8"
    status, _, body = api_request(app, "GET", f"/{ROOT_UUID}/api/v1/zones")
    assert status == 200
    public = json.loads(body)["zones"][0]
    assert public["active_boot_id"] == BOOT_A
    assert public["incarnation_state"] == "conflict"

    store.save_controller_setting("agent_incarnation_mode", "enforce")
    status, _, body = api_request(
        app, "POST", path, headers=headers, body=second_payload,
        client=("8.8.4.4", 4000),
    )
    assert status == 409
    rejected = json.loads(body)
    assert rejected["code"] == "incarnation_conflict"
    assert rejected["mode"] == "enforce"
    assert rejected["active_boot_id"] == BOOT_A
