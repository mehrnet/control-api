import asyncio
import io
import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from o3_controller.app import create_app
from o3_controller.config import Settings


ACCOUNT_ID = "6eryyky"
ACCOUNT_SECRET = "A" * 43


def request(*, headers: dict[str, str] | None = None) -> Request:
    raw_headers = [(key.lower().encode(), value.encode()) for key, value in (headers or {}).items()]
    return Request({
        "type": "http", "http_version": "1.1", "method": "GET", "scheme": "https",
        "path": "/", "raw_path": b"/", "query_string": b"", "headers": raw_headers,
        "client": ("127.0.0.1", 12345), "server": ("testserver", 443),
    })


def json_request(payload: dict, *, headers: dict[str, str]) -> Request:
    body = json.dumps(payload).encode()
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    raw_headers = [(key.lower().encode(), value.encode()) for key, value in headers.items()]
    return Request({
        "type": "http", "http_version": "1.1", "method": "POST",
        "scheme": "https", "path": "/", "raw_path": b"/",
        "query_string": b"", "headers": raw_headers,
        "client": ("127.0.0.1", 12345), "server": ("testserver", 443),
    }, receive)


class JSONResponse:
    def __init__(self, payload: dict):
        self.body = io.BytesIO(json.dumps(payload).encode())

    def __enter__(self):
        return self

    def read(self, *args):
        return self.body.read(*args)

    def __exit__(self, *_args):
        self.body.close()


def endpoint(app, path: str):
    return next(route.endpoint for route in app.routes if getattr(route, "path", None) == path)


def settings(tmp_path: Path) -> Settings:
    return Settings(
        root_uuid="00000000-0000-4000-8000-000000000099",
        database_path=tmp_path / "o3.sqlite3",
        scan_interval_seconds=0,
        panels=(),
        public_url="https://o3.example.test",
        controller_cidrs="127.0.0.1/32",
        telemetry_interval_seconds=3600,
        telemetry_retention_days=7,
        account_id=ACCOUNT_ID,
        account_secret=ACCOUNT_SECRET,
    )


def test_account_installer_uses_api_flags_and_does_not_embed_account_secret(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    install = endpoint(app, "/agent/install")
    script = install()
    assert "--auto-provision" in script
    assert "--role" in script
    assert "--api-url" in script
    assert "--api-token" in script
    assert "/agent/enroll" in script
    assert ACCOUNT_SECRET not in script


def test_enrollment_grant_is_single_use_and_auto_zone_stays_pending(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    enroll = endpoint(app, "/agent/enroll")
    enroll_request = request(headers={
        "Authorization": f"Bearer {ACCOUNT_ID}:{ACCOUNT_SECRET}",
        "X-O3-Role": "auto", "X-O3-Hostname": "fresh-node", "X-Forwarded-For": "8.8.8.8",
    })
    enrolled = enroll(enroll_request)
    assert ACCOUNT_SECRET not in enrolled
    zones = app.state.o3_store.zone_connections()
    assert len(zones) == 1
    assert zones[0]["role"] == "auto"
    assert zones[0]["role_mode"] == "auto"
    assert zones[0]["provision_state"] == "pending"
    assert zones[0]["address"] == "8.8.8.8"
    assert len(zones[0]["bedrock_id"]) == 26
    assert len(zones[0]["bedrock_secret"]) == 54
    assert "o3-bedrock.service" in enrolled
    assert "systemctl enable --now o3-bedrock.service" in enrolled
    assert enrolled.index("systemctl enable --now o3-bedrock.service") < enrolled.index('for file in install.sh')


def test_account_enrollment_reuses_unseen_zone_after_failed_install(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    enroll = endpoint(app, "/agent/enroll")
    enroll_request = request(headers={
        "Authorization": f"Bearer {ACCOUNT_ID}:{ACCOUNT_SECRET}",
        "X-O3-Role": "auto", "X-O3-Hostname": "retry-node",
        "X-Forwarded-For": "8.8.4.4",
    })
    first = enroll(enroll_request)
    second = enroll(enroll_request)
    assert first == second
    assert len(app.state.o3_store.zone_connections()) == 1


def test_heartbeat_migrates_only_the_agent_management_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "node-port-test", "name": "Port test", "role": "relay",
        "address": "8.8.8.8", "api_url": "http://8.8.8.8:30000",
        "api_token": "node-secret",
    })
    identity = {
        "machine_id_hash": "machine", "instance_id": "instance", "boot_id": "boot",
    }
    monkeypatch.setattr(
        "o3_controller.app.urllib.request.urlopen",
        lambda *_args, **_kwargs: JSONResponse({"node_id": "node-port-test", **identity}),
    )
    reconciles: list[str] = []
    monkeypatch.setattr(
        "o3_controller.app.reconcile_zone",
        lambda *_args, **_kwargs: reconciles.append("unexpected"),
    )
    heartbeat = endpoint(
        app, "/00000000-0000-4000-8000-000000000099/agent/heartbeat/{zone_id}",
    )
    response = asyncio.run(heartbeat("node-port-test", json_request(
        {**identity, "management_port": 63003},
        headers={
            "Authorization": "Bearer node-secret",
            "X-Forwarded-For": "8.8.8.8",
        },
    )))
    assert response["management_port"] == 63003
    assert store.zone_connection("node-port-test")["api_url"] == "http://8.8.8.8:63003"
    assert reconciles == []


def test_ipv6_heartbeat_keeps_the_last_verified_ipv4_endpoint(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "dual-stack-node", "name": "Dual stack", "role": "relay",
        "address": "8.8.4.4", "api_url": "http://8.8.4.4:63003",
        "api_token": "node-secret",
    })
    heartbeat = endpoint(
        app, "/00000000-0000-4000-8000-000000000099/agent/heartbeat/{zone_id}",
    )
    response = asyncio.run(heartbeat("dual-stack-node", json_request(
        {
            "machine_id_hash": "machine", "instance_id": "instance",
            "boot_id": "boot", "management_port": 63003,
        },
        headers={
            "Authorization": "Bearer node-secret",
            "X-Forwarded-For": "2001:4860:4860::8888",
        },
    )))
    assert response["ipv4"] == "8.8.4.4"
    assert store.zone_connection("dual-stack-node")["api_url"] == "http://8.8.4.4:63003"


def test_bootstrap_reconcile_is_a_durable_node_job(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_zone({
        "id": "queued-bootstrap", "name": "Queued bootstrap", "role": "relay",
        "address": "8.8.8.8", "api_url": "http://8.8.8.8:63003",
        "api_token": "node-secret",
    })
    monkeypatch.setattr(
        "o3_controller.app.reconcile_zone",
        lambda *_args, **_kwargs: pytest.fail("bootstrap endpoint must not reconcile inline"),
    )
    reconcile = endpoint(
        app, "/00000000-0000-4000-8000-000000000099/agent/reconcile/{zone_id}",
    )
    response = reconcile("queued-bootstrap")

    assert response["status"] == "accepted"
    job = store.reconciliation_job("zone:queued-bootstrap")
    assert job is not None
    assert job["kind"] == "zone.reconcile"
    assert job["status"] == "pending"
    assert job["payload"]["force_node_refresh"] is True


def test_agent_installer_preserves_an_existing_docker_runtime() -> None:
    script = Path("legacy/o3-agent/install/install.sh").read_text()
    assert "if ! command -v docker" in script
    assert "apt-cache policy docker-ce" in script
    assert "apt-get remove -y containerd.io" in script
    assert "O3_LISTEN=${O3_LISTEN:-0.0.0.0:63003}" in script


def test_agent_upgrade_migrates_the_management_port_safely() -> None:
    script = Path("legacy/o3-agent/install/upgrade.sh").read_text()
    assert "O3_TARGET_LISTEN" in script
    assert "old_listen" in script
    assert "O3_LISTEN=$old_listen" in script
    assert '"$reserved,63002,63003"' in script


def test_account_enrollment_rejects_bad_api_token(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    enroll = endpoint(app, "/agent/enroll")
    with pytest.raises(HTTPException) as error:
        enroll(request(headers={
            "Authorization": "Bearer wrong:token", "X-Forwarded-For": "8.8.8.8",
        }))
    assert error.value.status_code == 401


def test_auto_digit_allocator_respects_retired_unique_slots(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    for number in range(10):
        zone = store.upsert_zone({
            "id": f"old-{number}", "node_number": number, "name": f"Old {number}",
            "role": "physical", "address": f"192.0.2.{number + 1}",
            "api_url": f"http://192.0.2.{number + 1}:30000", "api_token": "token",
        })
        if number == 5:
            store.retire_zone(zone["zone_id"])
    assert store.next_free_node_number() == 5
    assert store.zone_record("old-5")["node_number"] is None


def test_auto_digit_claim_is_written_to_the_enrolled_zone(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    zone = store.upsert_zone({
        "id": "candidate", "node_number": None, "name": "Candidate", "role": "auto",
        "role_mode": "auto", "provision_state": "pending", "address": "192.0.2.44",
        "api_url": "http://192.0.2.44:30000", "api_token": "token",
    })
    assert store.claim_node_number(zone["zone_id"]) == 0
    assert store.zone_record(zone["zone_id"])["node_number"] == 0
