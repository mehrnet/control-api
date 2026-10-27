import asyncio
import json
import time
from http.cookies import SimpleCookie
from pathlib import Path

from o3_controller.app import _monitoring_edge_details, create_app
from o3_controller.client import PanelError
from o3_controller.config import Settings


ACCOUNT_ID = "7av4zn3"
ACCOUNT_SECRET = "A" * 43
ROOT_UUID = "00000000-0000-4000-8000-000000000123"


def settings(tmp_path: Path) -> Settings:
    return Settings(
        root_uuid=ROOT_UUID,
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


def observation_settings(tmp_path: Path) -> Settings:
    value = settings(tmp_path)
    return Settings(**{
        **value.__dict__,
        "observation_only": True,
    })


async def asgi_request(app, method: str, path: str, *, body: dict | bytes | None = None,
                       headers: dict[str, str] | None = None,
                       client: tuple[str, int] = ("198.51.100.20", 4242)):
    path, _, query = path.partition("?")
    encoded = (
        bytes(body) if isinstance(body, bytes)
        else json.dumps(body).encode() if body is not None else b""
    )
    raw_headers = [(key.lower().encode(), value.encode()) for key, value in (headers or {}).items()]
    if body is not None and not any(
        key.lower() == "content-type" for key in (headers or {})
    ):
        raw_headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "https", "path": path, "raw_path": path.encode(),
        "query_string": query.encode(), "root_path": "", "headers": raw_headers,
        "client": client, "server": ("o3.example.test", 443),
    }
    received = False
    messages = []

    async def receive():
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": encoded, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    await app(scope, receive, send)
    start = next(message for message in messages if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"") for message in messages if message["type"] == "http.response.body"
    )
    response_headers = [(key.decode(), value.decode()) for key, value in start["headers"]]
    return start["status"], response_headers, response_body


def request(app, method: str, path: str, **kwargs):
    return asyncio.run(asgi_request(app, method, path, **kwargs))


def header(headers, name: str) -> str | None:
    return next((value for key, value in headers if key.lower() == name.lower()), None)


def sign_in(app) -> str:
    status, headers, _ = request(app, "POST", "/auth/login", body={
        "account_id": ACCOUNT_ID, "account_secret": ACCOUNT_SECRET,
    })
    assert status == 200
    cookie = SimpleCookie()
    cookie.load(header(headers, "set-cookie") or "")
    return cookie["o3_session"].value


def root_authorization() -> dict[str, str]:
    return {"authorization": f"Bearer {ACCOUNT_ID}:{ACCOUNT_SECRET}"}


def test_observation_only_blocks_control_plane_writes_but_allows_reads(
        tmp_path: Path) -> None:
    app = create_app(observation_settings(tmp_path))
    status, _, body = request(
        app, "POST", f"/{ROOT_UUID}/api/v1/servers",
        body={"name": "must-not-exist"}, headers=root_authorization(),
    )
    assert status == 423
    assert json.loads(body)["mode"] == "observation-only"

    status, _, _ = request(
        app, "GET", f"/{ROOT_UUID}/api/v1/servers",
        headers=root_authorization(),
    )
    assert status == 200


def test_server_edits_queue_reconciliation_before_dns(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    server = {
        "id": "sv1", "name": "Server 1", "role": "physical",
        "address": "192.0.2.10", "node_number": 1,
    }
    status, _, body = request(
        app, "POST", f"/{ROOT_UUID}/api/v1/servers",
        body=server, headers=root_authorization(),
    )
    assert status == 200
    created = json.loads(body)
    assert created["reconcile_job"] == "zone:sv1"
    assert created["dns_job"] == "dns-provider:o3"

    store = app.state.o3_store
    dns_job = store.reconciliation_job("dns-provider:o3")
    assert dns_job["depends_on"] == ["zone:sv1"]
    reconcile = store.reconciliation_job("zone:sv1")
    assert reconcile["lane"] == "node"
    assert reconcile["payload"]["force_node_refresh"] is True

    status, _, body = request(
        app, "PUT", f"/{ROOT_UUID}/api/v1/servers/sv1",
        body={"address": "192.0.2.11"}, headers=root_authorization(),
    )
    assert status == 200
    changed = json.loads(body)
    assert changed["node_registrations"] == {"status": "queued"}
    reconcile = store.reconciliation_job("zone:sv1")
    assert reconcile["payload"]["force_node_refresh"] is True


def test_root_is_credential_free_api_metadata(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    status, headers, body = request(app, "GET", "/", headers={"accept": "text/html"})
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert payload == {
        "ok": True,
        "service": "control-api",
        "health": "/health",
        "frontend": "https://control.mehrnet.com",
    }
    assert ACCOUNT_SECRET.encode() not in body
    assert header(headers, "cache-control") == "no-store"

    for path in ("/login.html", "/assets/app.js", "/panels/example/"):
        status, _, body = request(app, "GET", path, headers={"accept": "text/html"})
        assert status == 404
        assert json.loads(body)["detail"] == "Not Found"


def test_control_frontend_cors_is_explicit_and_preflighted(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    status, headers, _ = request(app, "OPTIONS", "/app/api/v1/panels", headers={
        "origin": "https://control.mehrnet.com",
        "access-control-request-method": "GET",
        "access-control-request-headers": "authorization,content-type",
    })
    assert status == 200
    assert header(headers, "access-control-allow-origin") == "https://control.mehrnet.com"
    assert "GET" in (header(headers, "access-control-allow-methods") or "")
    assert "authorization" in (header(headers, "access-control-allow-headers") or "").lower()
    assert header(headers, "access-control-max-age") == "86400"

    status, headers, body = request(app, "GET", "/app/api/v1/panels", headers={
        "origin": "https://control.mehrnet.com",
        "authorization": "Bearer invalid:invalid",
    })
    assert status == 401
    assert json.loads(body)["detail"] == "authentication required"
    assert header(headers, "access-control-allow-origin") == "https://control.mehrnet.com"

    status, headers, _ = request(app, "GET", "/", headers={
        "origin": "https://untrusted.example",
    })
    assert status == 200
    assert header(headers, "access-control-allow-origin") is None


def test_panel_monitoring_resource_is_local_and_never_calls_panel_adapter(
        tmp_path: Path, monkeypatch) -> None:
    app = create_app(settings(tmp_path))
    app.state.o3_store.upsert_panel({
        "id": "panel-a", "name": "Panel A",
        "base_url": "https://unavailable-panel.example",
        "username": "admin", "password": "secret",
    })

    def unexpected_panel_client(_config):
        raise AssertionError("monitoring must not call the upstream panel")

    monkeypatch.setattr("o3_controller.app.panel_client", unexpected_panel_client)
    for path in (
        "/app/api/v1/panels/panel-a/monitoring?range=7d&compact=true",
        "/app/api/v1/panels/panel-a/resources/monitoring?range=7d&compact=true",
    ):
        status, _, body = request(
            app, "GET", path, headers=root_authorization(),
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["resource"] == "monitoring"
        assert payload["panel_id"] == "panel-a"
        assert payload["items"] == []
        assert payload["history"]["granularity"] == "hour"
        assert payload["history"]["start_ms"] < payload["history"]["end_ms"]


def test_panel_monitoring_history_scopes_configuration_and_validates_id(
        tmp_path: Path, monkeypatch) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_panel({
        "id": "panel-a", "name": "Panel A", "base_url": "https://panel.example",
        "username": "admin", "password": "secret",
    })
    observed = {}

    def scoped_history(**kwargs):
        observed.update(kwargs)
        return {"series": [], "vantage_series": [], "vantages": []}

    monkeypatch.setattr(store, "probe_subscription_history", scoped_history)
    status, _, body = request(
        app, "GET",
        "/app/api/v1/panels/panel-a/monitoring?range=30d&compact=false&config_id=config%2Fone",
        headers=root_authorization(),
    )
    assert status == 200
    assert json.loads(body)["items"] == []
    assert observed == {
        "range_ms": 30 * 86_400_000, "panel_id": "panel-a",
        "config_id": "config/one", "compact": False,
    }

    status, _, body = request(
        app, "GET",
        "/app/api/v1/panels/panel-a/monitoring?config_id=%20%20",
        headers=root_authorization(),
    )
    assert status == 400
    assert json.loads(body)["detail"] == "invalid configuration id"


def test_panel_monitoring_history_accepts_short_ranges_and_bulk_response(
        tmp_path: Path, monkeypatch) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_panel({
        "id": "panel-a", "name": "Panel A", "base_url": "https://panel.example",
        "username": "admin", "password": "secret",
    })
    observed = []

    def bulk_history(**kwargs):
        observed.append(kwargs)
        return {"series": [
            {"config_id": "config-a", "vantage_id": "m15", "points": []},
            {"config_id": "config-b", "vantage_id": "m15", "points": []},
        ], "vantage_series": [], "vantages": []}

    monkeypatch.setattr(store, "probe_subscription_history", bulk_history)
    expected = {
        "1h": 3_600_000, "3h": 3 * 3_600_000,
        "6h": 6 * 3_600_000, "12h": 12 * 3_600_000,
    }
    for range_name, range_ms in expected.items():
        status, _, body = request(
            app, "GET",
            f"/app/api/v1/panels/panel-a/monitoring?range={range_name}&compact=false",
            headers=root_authorization(),
        )
        assert status == 200
        assert {row["config_id"] for row in json.loads(body)["history"]["series"]} == {
            "config-a", "config-b",
        }
        assert observed[-1] == {
            "range_ms": range_ms, "panel_id": "panel-a",
            "config_id": None, "compact": False,
        }

    status, _, body = request(
        app, "GET", "/app/api/v1/panels/panel-a/monitoring?range=2h",
        headers=root_authorization(),
    )
    assert status == 400
    assert json.loads(body)["detail"] == (
        "range must be 1h, 3h, 6h, 12h, 24h, 7d, 30d, 90d, or 365d"
    )


def test_root_subscription_history_accepts_short_ranges_and_validation_text(
        tmp_path: Path, monkeypatch) -> None:
    app = create_app(settings(tmp_path))
    observed = []
    monkeypatch.setattr(
        app.state.o3_store, "probe_subscription_history",
        lambda **kwargs: observed.append(kwargs) or {"series": []},
    )
    for range_name in ("1h", "3h", "6h", "12h"):
        status, _, _ = request(
            app, "GET",
            f"/{ROOT_UUID}/api/v1/probe-observability/subscriptions/history?range={range_name}",
        )
        assert status == 200
    assert [row["range_ms"] for row in observed] == [
        3_600_000, 3 * 3_600_000, 6 * 3_600_000, 12 * 3_600_000,
    ]

    status, _, body = request(
        app, "GET",
        f"/{ROOT_UUID}/api/v1/probe-observability/subscriptions/history?range=2h",
    )
    assert status == 400
    assert json.loads(body)["detail"] == (
        "range must be 1h, 3h, 6h, 12h, 24h, 7d, 30d, 90d, or 365d"
    )


def test_monitoring_edge_details_prefers_advertised_relay_address_and_public_port() -> None:
    edge = _monitoring_edge_details({
        "relay_zone": "relay-a", "physical_zone": "server-a",
        "endpoint_port": 33118, "route_host": "route.example.test",
    }, {
        "relay-a": {
            "zone_id": "relay-a", "node_alias": "ce1g", "name": "Relay A",
            "observed_ipv4": "198.51.100.8", "advertised_ipv4": "198.51.100.9",
        },
        "server-a": {"zone_id": "server-a", "node_alias": "sv1"},
    })
    assert edge == {
        "zone_id": "relay-a", "alias": "ce1g",
        "domain": "n-ce1g.o3.w4r.app", "ipv4": "198.51.100.9", "port": 33118,
    }


def test_monitoring_edge_details_supports_direct_partial_and_ipv4_only() -> None:
    direct = _monitoring_edge_details({
        "physical_zone": "server-a", "public_port": 30101,
    }, {"server-a": {
        "zone_id": "server-a", "name": "Physical one",
        "advertised_ipv4": "203.0.113.9", "address": "2001:db8::9",
    }})
    assert direct == {
        "zone_id": "server-a", "alias": "Physical one", "domain": None,
        "ipv4": "203.0.113.9", "port": 30101,
    }
    partial = _monitoring_edge_details({
        "relay_zone": "missing", "endpoint_port": 443,
        "route_host": "edge.example.test",
    }, {})
    assert partial == {
        "zone_id": "missing", "alias": "missing", "domain": "edge.example.test",
        "ipv4": None, "port": 443,
    }
    ipv6_only = _monitoring_edge_details({
        "physical_zone": "v6", "endpoint_port": 443,
    }, {"v6": {"zone_id": "v6", "node_alias": "v6edge", "observed_ipv4": "2001:db8::2"}})
    assert ipv6_only["ipv4"] is None
    assert "2001:" not in json.dumps(ipv6_only)
    assert _monitoring_edge_details({}, {}) is None


def test_probe_vantages_require_individual_credentials_after_enrollment(
        tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    path = f"/{ROOT_UUID}/api/v1/probe/config"

    # Preserve a bounded migration path for the already-running reporter.
    status, _, _ = request(app, "GET", path)
    assert status == 200

    credentials = app.state.o3_store.create_probe_vantage(
        name="m15", vantage_id="m15", primary=True,
    )
    status, _, _ = request(app, "GET", path)
    assert status == 401
    status, _, _ = request(
        app, "GET", path, headers={"authorization": "Bearer m15:wrong"},
    )
    assert status == 401
    authorization = f"Bearer m15:{credentials['secret']}"
    status, _, body = request(
        app, "GET", path, headers={"authorization": authorization},
    )
    assert status == 200
    assert json.loads(body)["vantage"] == {
        "vantage_id": "m15", "name": "m15", "primary": True, "enabled": True,
    }

    report = {
        "vantage_id": "hamrah-aval", "checked_at_ms": int(time.time() * 1000),
        "results": [], "xray_results": [], "network": {},
    }
    status, _, _ = request(
        app, "POST", f"/{ROOT_UUID}/api/v1/reachability/report",
        body=report, headers={"authorization": authorization},
    )
    assert status == 403


def test_probe_vantage_secret_rotation_invalidates_the_previous_secret(
        tmp_path: Path) -> None:
    store = create_app(settings(tmp_path)).state.o3_store
    created = store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=False,
    )
    assert store.authenticate_probe_vantage("hamrah-aval", created["secret"])
    rotated = store.rotate_probe_vantage_secret("hamrah-aval")
    assert store.authenticate_probe_vantage("hamrah-aval", created["secret"]) is None
    assert store.authenticate_probe_vantage("hamrah-aval", rotated["secret"])


def test_probe_cycle_start_is_acknowledged_without_processing_evidence(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    credentials = app.state.o3_store.create_probe_vantage(
        name="Hamrah Aval", vantage_id="hamrah-aval", primary=True,
    )
    now = int(time.time() * 1000)
    report = {
        "vantage_id": "hamrah-aval", "checked_at_ms": now,
        "address_family": "ipv4", "network": {}, "results": [],
        "xray_results": [], "probe_contract_version": 3,
        "boot_id": "boot-a", "cycle_id": "boot-a:1",
        "cycle_sequence": 1, "cycle_state": "started",
        "cycle_started_wall_ms": now, "cycle_started_uptime_ms": 10_000,
        "reported_wall_ms": now, "reported_uptime_ms": 10_000,
    }
    status, _, body = request(
        app, "POST", f"/{ROOT_UUID}/api/v1/reachability/report", body=report,
        headers={
            "authorization": f"Bearer hamrah-aval:{credentials['secret']}"
        },
    )
    assert status == 200
    value = json.loads(body)
    assert value["accepted"] is True
    assert value["cycle_state"] == "started"
    assert value["evidence_processed"] is False
    assert app.state.o3_store.reachability("hamrah-aval") == {}


def test_panel_connection_test_checks_credentials(tmp_path: Path, monkeypatch) -> None:
    app = create_app(settings(tmp_path))
    app.state.o3_store.upsert_panel({
        "id": "panel-a", "name": "Panel A", "base_url": "https://panel.example",
        "username": "admin", "password": "secret",
    })

    class Client:
        def authenticate(self):
            return None

        def get(self, path):
            assert path == "/api/admin"
            return {"username": "admin"}

    monkeypatch.setattr("o3_controller.app.panel_client", lambda _config: Client())
    status, _, body = request(
        app, "POST", f"/{ROOT_UUID}/api/v1/panels/panel-a/test"
    )

    assert status == 200
    result = json.loads(body)
    assert result["ok"] is True
    assert result["credentials_valid"] is True
    assert result["latency_ms"] >= 0


def test_xui_mode_change_queues_backend_plan_after_zone_staging(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    zone = store.upsert_zone({
        "id": "sv1", "name": "Server 1", "role": "physical",
        "node_number": 1, "address": "192.0.2.10",
        "api_url": "http://192.0.2.10:63003", "api_token": "token",
    })
    store.upsert_panel({
        "id": "xui", "name": "3x-ui", "base_url": "https://panel.example",
        "username": "admin", "password": "secret", "panel_type": "xui",
        "external_target": "198.51.100.9", "external_slot": 0,
        "xui_node_mode": "native-canary", "xui_node_zone_ids": [zone["zone_id"]],
    })
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_panel_node_registrations
               (zone_id,panel_id,container_name,remote_node_id,remote_name,
                management_port,updated_at) VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
            ("sv1", "xui", "worker", "1", "O3 worker", 60001),
        )
        db.execute(
            """INSERT INTO controller_zone_current
               (zone_id,status,collected_at_ms,observability_present,metering_present,
                payload_json) VALUES (?,?,?,?,?,?)""",
            ("sv1", "connected", int(time.time() * 1000), 1, 0,
             json.dumps({"observability": {"panels": [{
                 "panel_id": "xui", "running": 1, "healthy": 1, "missing": 0,
             }]}})),
        )

    status, _, body = request(
        app, "PUT", f"/{ROOT_UUID}/api/v1/panels/xui",
        body={"xui_node_mode": "native", "xui_node_zone_ids": ["sv1"]},
    )

    assert status == 200
    result = json.loads(body)
    assert result["reconcile_jobs"] == ["zone:sv1"]
    assert result["route_job"] == "panel-inventory:xui"
    with store.connect() as db:
        route_job = db.execute(
            "SELECT depends_on_json FROM reconciliation_jobs WHERE work_key=?",
            ("panel-inventory:xui",),
        ).fetchone()
        zone_job = db.execute(
            "SELECT payload_json FROM reconciliation_jobs WHERE work_key=?",
            ("zone:sv1",),
        ).fetchone()
    assert json.loads(route_job["depends_on_json"]) == ["zone:sv1"]
    assert json.loads(zone_job["payload_json"])["force_node_refresh"] is False


def test_panel_connection_test_reports_auth_failure(tmp_path: Path, monkeypatch) -> None:
    app = create_app(settings(tmp_path))
    app.state.o3_store.upsert_panel({
        "id": "panel-a", "name": "Panel A", "base_url": "https://panel.example",
        "username": "admin", "password": "wrong",
    })

    class Client:
        def authenticate(self):
            raise PanelError("authentication failed")

    monkeypatch.setattr("o3_controller.app.panel_client", lambda _config: Client())
    status, _, body = request(
        app, "POST", f"/{ROOT_UUID}/api/v1/panels/panel-a/test"
    )

    assert status == 200
    result = json.loads(body)
    assert result["ok"] is False
    assert "authentication failed" in result["error"]


def test_local_authenticated_deployment_drain_controls_readiness(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    local = ("127.0.0.1", 43000)
    status, _, _ = request(
        app, "POST", "/internal/deployment/drain?enabled=true",
        client=local, headers={"x-o3-deploy-token": "wrong"},
    )
    assert status == 401

    status, _, body = request(
        app, "POST", "/internal/deployment/drain?enabled=true",
        client=local, headers={"x-o3-deploy-token": ACCOUNT_SECRET},
    )
    assert status == 200
    assert json.loads(body)["drained"] is True
    status, _, _ = request(app, "GET", "/")
    assert status == 503

    status, _, body = request(
        app, "POST", "/internal/deployment/drain?enabled=false",
        client=local, headers={"x-o3-deploy-token": ACCOUNT_SECRET},
    )
    assert status == 200
    assert json.loads(body)["draining"] is False


def test_login_issues_hardened_cookie_and_protects_app_alias(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    status, _, body = request(app, "GET", "/app/", headers={"accept": "text/html"})
    assert status == 401
    assert json.loads(body)["detail"] == "authentication required"

    status, headers, _ = request(app, "POST", "/auth/login", body={
        "account_id": ACCOUNT_ID, "account_secret": ACCOUNT_SECRET,
    })
    assert status == 200
    set_cookie = header(headers, "set-cookie") or ""
    assert "HttpOnly" in set_cookie
    assert "Secure" in set_cookie
    assert "SameSite=strict" in set_cookie
    cookie = SimpleCookie(); cookie.load(set_cookie)
    session = cookie["o3_session"].value

    status, _, body = request(
        app, "GET", "/app/", headers={"accept": "text/html", "cookie": f"o3_session={session}"}
    )
    assert status == 404
    assert json.loads(body)["detail"] == "Not Found"

    status, _, body = request(
        app, "GET", "/app/api/v1/panels", headers={"cookie": f"o3_session={session}"}
    )
    assert status == 200
    assert json.loads(body) == {"panels": []}


def test_root_session_exposes_admin_capability_and_protects_admin_apis(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    for path in (
        "/app/api/v1/admin/system",
        "/app/api/v1/admin/intent-divergence",
        "/app/api/v1/admin/runs",
        f"/{ROOT_UUID}/api/v1/admin/system",
        f"/{ROOT_UUID}/api/v1/admin/runs",
        f"/{ROOT_UUID}/api/v1/admin/telemetry",
        f"/{ROOT_UUID}/api/v1/telemetry",
    ):
        status, _, body = request(app, "GET", path)
        assert status == 401
        assert json.loads(body)["detail"] == "authentication required"

    session = sign_in(app)
    cookie = {"cookie": f"o3_session={session}"}
    status, _, body = request(app, "GET", "/auth/session", headers=cookie)
    assert status == 200
    assert json.loads(body) == {
        "authenticated": True,
        "account_id": ACCOUNT_ID,
        "role": "root",
        "capabilities": ["admin"],
    }

    for path in (
        "/app/api/v1/admin/system",
        "/app/api/v1/admin/intent-divergence",
        "/app/api/v1/admin/runs",
        f"/{ROOT_UUID}/api/v1/admin/system",
        "/app/api/v1/admin/telemetry?range=1h",
    ):
        status, _, _ = request(app, "GET", path, headers=cookie)
        assert status == 200


def test_radar_monitoring_sync_is_durably_queued_and_coalesced(
    tmp_path: Path,
) -> None:
    app = create_app(settings(tmp_path))
    session = sign_in(app)
    headers = {
        "cookie": f"o3_session={session}",
        "idempotency-key": "radar-sync-1",
    }

    status, _, body = request(
        app, "POST", "/app/api/v1/admin/radar-monitoring/sync",
        headers=headers, body={"dry_run": True},
    )
    assert status == 202
    first = json.loads(body)
    assert first["status"] == "accepted"
    assert first["job"]["kind"] == "radar-monitoring.sync"
    assert first["job"]["work_key"] == "radar-monitoring:sync:radar-sync-1"
    assert first["job"]["lane"] == "maintenance"
    assert first["job"]["exclusion_key"] == "radar-monitoring:sync"
    assert first["job"]["max_attempts"] == 3
    assert first["job"]["payload"]["dry_run"] is True

    status, _, body = request(
        app, "POST", "/app/api/v1/admin/radar-monitoring/sync",
        headers=headers, body={"dry_run": True},
    )
    assert status == 202
    second = json.loads(body)
    assert second["job"]["work_key"] == first["job"]["work_key"]

    status, _, body = request(
        app, "POST", "/app/api/v1/admin/radar-monitoring/sync",
        headers={**headers, "idempotency-key": "radar-sync-apply"},
        body={"dry_run": False},
    )
    assert status == 202
    applied = json.loads(body)
    assert applied["job"]["max_attempts"] == 1
    assert applied["job"]["payload"]["dry_run"] is False


def test_account_bearer_authenticates_session_and_app_alias(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    authorization = {"authorization": f"Bearer {ACCOUNT_ID}:{ACCOUNT_SECRET}"}

    status, _, body = request(app, "GET", "/auth/session", headers=authorization)
    assert status == 200
    assert json.loads(body) == {
        "authenticated": True,
        "account_id": ACCOUNT_ID,
        "role": "root",
        "capabilities": ["admin"],
    }

    status, _, body = request(
        app, "GET", "/app/", headers={**authorization, "accept": "text/html"},
    )
    assert status == 404
    assert json.loads(body)["detail"] == "Not Found"

    status, _, body = request(
        app, "GET", "/app/api/v1/panels", headers=authorization,
    )
    assert status == 200
    assert json.loads(body) == {"panels": []}


def test_current_root_account_exposes_authoritative_resources(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_panel({
        "id": "panel-a", "name": "Panel A", "panel_type": "managed",
        "base_url": "https://panel.example.test", "username": "admin",
        "password": "secret",
    })
    with store.connect() as db:
        now = "2026-10-21T00:00:00+00:00"
        db.execute(
            """INSERT INTO domain_providers
               (id,name,type,account_id,api_token,credential_digest,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            ("dns-a", "DNS A", "cloudflare", "cf-account", "token", "digest-a", now, now),
        )
        db.execute(
            """INSERT INTO server_providers
               (id,name,type,api_token,credential_digest,enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,1,?,?)""",
            ("server-a", "Servers A", "hetzner", "token", "digest-b", now, now),
        )

    status, headers, body = request(
        app, "GET", "/app/api/v1/account", headers=root_authorization(),
    )
    assert status == 200
    assert header(headers, "cache-control") == "no-store, private"
    payload = json.loads(body)
    assert payload["account"] == {
        "account_id": ACCOUNT_ID, "name": "Root", "role": "root",
        "enabled": True, "created_at": None, "updated_at": None,
        "last_login_at": None,
    }
    assert payload["capabilities"] == ["admin"]
    assert payload["panel_assignments"] == [{
        "panel_id": "panel-a", "name": "Panel A", "panel_type": "managed",
        "enabled": True, "access_level": "admin", "assigned_at": None,
        "exists": True,
    }]
    assert payload["resource_counts"] == {
        "panel_assignments": 1, "panels": 1,
        "domain_providers": 1, "server_providers": 1, "compute_accounts": 1,
    }
    for legacy_key in ("balance", "plan", "quota", "invoices", "subscription"):
        assert legacy_key not in payload


def test_current_scoped_account_preserves_access_and_unavailable_assignments(
        tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    for panel_id in ("fardad", "premium"):
        store.upsert_panel({
            "id": panel_id, "name": panel_id.title(), "panel_type": "managed",
            "base_url": f"https://{panel_id}.example.test",
            "username": "admin", "password": "secret",
        })
    status, _, body = request(
        app, "POST", "/app/api/v1/admin/accounts", headers=root_authorization(),
        body={"name": "Fardad Premium", "panel_ids": ["fardad", "premium"]},
    )
    assert status == 200
    created = json.loads(body)
    account_id = created["account"]["account_id"]
    with store.connect() as db:
        db.execute(
            "UPDATE control_account_panels SET access_level='read' "
            "WHERE account_id=? AND panel_id='premium'",
            (account_id,),
        )
        db.execute(
            "UPDATE panel_registry SET enabled=0 WHERE panel_id='premium'"
        )

    scoped = {"authorization": f"Bearer {created['token']}"}
    status, _, body = request(app, "GET", "/app/api/v1/account", headers=scoped)
    assert status == 200
    payload = json.loads(body)
    assert payload["account"]["account_id"] == account_id
    assert payload["account"]["name"] == "Fardad Premium"
    assert payload["account"]["role"] == "operator"
    assert payload["account"]["enabled"] is True
    assert payload["capabilities"] == ["flows", "flows:admin", "operations", "panels"]
    assert [(row["panel_id"], row["access_level"], row["enabled"])
            for row in payload["panel_assignments"]] == [
        ("fardad", "write", True), ("premium", "read", False),
    ]
    assert payload["resource_counts"] == {
        "panel_assignments": 2, "panels": 1,
        "domain_providers": 0, "server_providers": 0, "compute_accounts": 0,
    }


def test_current_account_requires_authentication_on_alias_and_direct_route(
        tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    for path in (
        "/app/api/v1/account",
        f"/{ROOT_UUID}/api/v1/account",
    ):
        status, _, body = request(app, "GET", path)
        assert status == 401
        assert json.loads(body)["detail"] == "authentication required"


def test_invalid_account_bearer_is_rejected_by_session_and_app_alias(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    invalid = {"authorization": f"Bearer {ACCOUNT_ID}:{'B' * 43}"}

    status, _, body = request(app, "GET", "/auth/session", headers=invalid)
    assert status == 200
    assert json.loads(body) == {
        "authenticated": False,
        "account_id": None,
        "role": None,
        "capabilities": [],
    }

    status, _, body = request(
        app, "GET", "/app/api/v1/panels", headers=invalid,
    )
    assert status == 401
    assert json.loads(body)["detail"] == "authentication required"

    status, _, _ = request(
        app, "GET", "/app/", headers={**invalid, "accept": "text/html"},
    )
    assert status == 401


def test_non_root_account_is_limited_to_assigned_panels(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    for panel_id in ("fardad", "premium", "sanly"):
        store.upsert_panel({
            "id": panel_id, "name": panel_id.title(),
            "base_url": f"https://{panel_id}.example.test",
            "username": "admin", "password": "secret",
        })
    root = {"authorization": f"Bearer {ACCOUNT_ID}:{ACCOUNT_SECRET}"}
    status, headers, body = request(
        app, "POST", "/app/api/v1/admin/accounts", headers=root,
        body={"name": "Fardad Premium", "panel_ids": ["fardad", "premium"]},
    )
    assert status == 200
    assert header(headers, "cache-control") == "no-store"
    created = json.loads(body)
    token = created["token"]
    account_id, account_secret = token.split(":", 1)
    assert len(account_id) == 8
    assert len(account_secret) == 43
    assert created["account"]["panel_ids"] == ["fardad", "premium"]
    with store.connect() as db:
        persisted = db.execute(
            "SELECT secret_hash FROM control_accounts WHERE account_id=?", (account_id,)
        ).fetchone()
    assert persisted["secret_hash"] != account_secret

    scoped = {"authorization": f"Bearer {token}"}
    status, _, body = request(app, "GET", "/auth/session", headers=scoped)
    assert status == 200
    assert json.loads(body) == {
        "authenticated": True, "account_id": account_id,
        "account_name": "Fardad Premium", "role": "operator",
        "capabilities": ["flows", "flows:admin", "operations", "panels"],
        "panel_ids": ["fardad", "premium"],
    }
    status, _, body = request(app, "GET", "/app/api/v1/panels", headers=scoped)
    assert status == 200
    assert {row["panel_id"] for row in json.loads(body)["panels"]} == {
        "fardad", "premium",
    }
    assert request(
        app, "GET", "/app/api/v1/panels/fardad/contract", headers=scoped,
    )[0] == 200
    assert request(
        app, "GET", "/app/api/v1/panels/sanly/contract", headers=scoped,
    )[0] == 403
    assert request(app, "GET", "/app/api/v1/admin/system", headers=scoped)[0] == 403
    assert request(
        app, "GET", "/app/api/v1/admin/intent-divergence", headers=scoped,
    )[0] == 403
    assert request(app, "POST", "/agent/enroll", headers=scoped)[0] == 401


def test_public_compatibility_routes_return_json_without_authentication(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    for path in ("/health", "/public/health", "/public/plans", "/public/panels"):
        status, headers, body = request(app, "GET", path)
        assert status in {200, 503}
        assert "application/json" in header(headers, "content-type")
        assert isinstance(json.loads(body), dict)
    status, _, body = request(app, "POST", "/public/discover/challenge")
    assert status == 404
    assert json.loads(body)["error"] == "unsupported_public_endpoint"


def test_general_overview_omits_root_only_controller_state(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    status, _, body = request(app, "GET", f"/{ROOT_UUID}/api/v1/overview")
    assert status == 200
    payload = json.loads(body)
    assert "controller_host" not in payload
    assert "operations" not in payload
    assert "workers" not in payload
    assert "queue" not in payload
    assert "database_bytes" not in payload
    assert "wal_bytes" not in payload


def test_invalid_or_tampered_credentials_never_open_account_alias(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    status, _, body = request(app, "POST", "/auth/login", body={
        "account_id": ACCOUNT_ID, "account_secret": "B" * 43,
    })
    assert status == 401
    assert ACCOUNT_SECRET.encode() not in body

    session = sign_in(app)
    status, _, _ = request(
        app, "GET", "/app/", headers={"accept": "text/html", "cookie": f"o3_session={session}x"}
    )
    assert status == 401

    # The UUID-scoped API remains, but it no longer has an HTML shell.
    status, _, body = request(app, "GET", f"/{ROOT_UUID}/", headers={"accept": "text/html"})
    assert status == 404
    assert json.loads(body)["detail"] == "Not Found"


def test_logout_invalidates_browser_cookie(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    session = sign_in(app)
    status, headers, body = request(
        app, "POST", "/auth/logout", headers={"cookie": f"o3_session={session}"}
    )
    assert status == 200
    assert json.loads(body)["authenticated"] is False
    set_cookie = header(headers, "set-cookie") or ""
    assert "o3_session=" in set_cookie and "Max-Age=0" in set_cookie


def test_certificate_inventory_requires_account_session_even_on_legacy_uuid(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    path = f"/{ROOT_UUID}/api/v1/panels/missing/certificates"
    status, _, body = request(app, "GET", path)
    assert status == 401
    assert json.loads(body)["detail"] == "authentication required"

    session = sign_in(app)
    status, _, body = request(
        app, "GET", "/app/api/v1/panels/missing/certificates",
        headers={"cookie": f"o3_session={session}"},
    )
    assert status == 404
    assert json.loads(body)["detail"] == "panel not found"


def test_route_plan_archive_and_rollback_require_account_session(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    legacy = f"/{ROOT_UUID}/api/v1/routing/plans"
    assert request(app, "GET", legacy)[0] == 401
    assert request(
        app, "POST", legacy + "/7/rollback", body={"confirm_plan_id": 7}
    )[0] == 401

    session = sign_in(app)
    headers = {"cookie": f"o3_session={session}"}
    status, _, body = request(app, "GET", "/app/api/v1/routing/plans", headers=headers)
    assert status == 200
    assert json.loads(body) == {
        "plans": [], "total": 0, "limit": 100, "offset": 0,
        "storage_bytes": 0, "snapshot_bytes": 0, "config_bytes": 0,
    }
    status, _, body = request(
        app, "POST", "/app/api/v1/routing/plans/7/rollback",
        headers=headers, body={"confirm_plan_id": 7},
    )
    assert status == 404
    assert json.loads(body)["detail"] == "route plan not found"


def test_zone_lifecycle_actions_are_guarded_and_durable(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    for number in (1, 2):
        store.upsert_zone({
            "id": f"sv{number}", "node_number": number,
            "name": f"Server {number}", "role": "physical",
            "address": f"192.0.2.{number}",
            "api_url": f"http://192.0.2.{number}:63003", "api_token": "token",
        })
    store.set_route_binding(9, "sv1")
    assert request(app, "POST", f"/{ROOT_UUID}/api/v1/zones/sv1/drain")[0] == 401

    session = sign_in(app)
    headers = {"cookie": f"o3_session={session}"}
    status, _, body = request(
        app, "POST", "/app/api/v1/servers/sv1/bedrock/exec",
        headers={**headers, "idempotency-key": "server-command-1"},
        body={"argv": ["systemctl", "is-active", "docker"]},
    )
    assert status == 202
    command = json.loads(body)["job"]
    assert command["kind"] == "server.command"
    assert command["max_attempts"] == 1
    assert command["exclusion_key"] == "server:sv1"
    status, _, body = request(
        app, "PUT",
        "/app/api/v1/servers/sv1/bedrock/file?path=/etc/example.conf&mode=0600",
        headers={
            **headers, "idempotency-key": "server-file-1",
            "content-type": "application/octet-stream",
        },
        body=b"private configuration",
    )
    assert status == 202
    file_job = json.loads(body)["job"]
    assert file_job["kind"] == "server.file-write"
    assert file_job["payload"]["size"] == len(b"private configuration")
    assert "private configuration" not in json.dumps(file_job)
    status, _, body = request(
        app, "POST", "/app/api/v1/zones/sv1/drain", headers=headers,
    )
    assert status == 200
    result = json.loads(body)
    assert result["zone"]["lifecycle_state"] == "draining"
    assert result["job"]["kind"] == "zone.drain"
    assert result["job"]["priority"] > 100
    assert "sv1" not in {row["zone_id"] for row in store.routable_zone_connections()}

    status, _, body = request(
        app, "DELETE", "/app/api/v1/zones/sv1?confirm=sv1", headers=headers,
    )
    assert status == 409
    assert "drain and retire" in json.loads(body)["detail"]

    store.set_zone_lifecycle("sv1", "drained")
    status, _, body = request(
        app, "POST", "/app/api/v1/zones/sv1/retire", headers=headers,
    )
    assert status == 409  # route9 remains until the drain worker moves it
    assert "active route dependencies" in json.loads(body)["detail"]

    store.set_zone_lifecycle("sv2", "draining")
    store.set_zone_lifecycle("sv2", "drained")
    store.set_zone_lifecycle("sv2", "retiring")
    store.set_zone_lifecycle("sv2", "retired")
    status, _, body = request(
        app, "DELETE", "/app/api/v1/servers/sv2?confirm=sv2", headers=headers,
    )
    assert status == 202
    deletion = json.loads(body)
    assert deletion["status"] == "accepted"
    assert deletion["job"]["kind"] == "zone.delete"
    assert deletion["job"]["exclusion_key"] == "server:sv2"
    # API acceptance cannot erase state before the leased worker runs.
    assert store.zone_record("sv2") is not None


def test_provider_credentials_require_session_and_explicit_reveal(tmp_path):
    app = create_app(settings(tmp_path))
    status, _, _ = request(app, 'GET', f'/{ROOT_UUID}/api/v1/domain-providers')
    assert status == 401
    session = sign_in(app)
    headers = {'cookie': f'o3_session={session}'}
    path = '/app/api/v1/domain-providers'
    status, _, body = request(app, 'POST', path, headers=headers, body={
        'name':'Main', 'account_id':'account', 'api_token':'secret-test-token'})
    assert status == 200
    assert b'secret-test-token' not in body
    pid = json.loads(body)['id']
    reveal = f'/{ROOT_UUID}/api/v1/domain-providers/{pid}/reveal-token'
    assert request(app, 'POST', reveal)[0] == 401
    status, response_headers, revealed = request(app, 'POST', reveal, headers={**headers, 'x-o3-reason': 'edit provider'})
    assert status == 200
    assert json.loads(revealed)['api_token'] == 'secret-test-token'
    assert header(response_headers, 'cache-control') == 'no-store, private'
    assert header(response_headers, 'pragma') == 'no-cache'
    status, _, body = request(app, 'GET', path, headers=headers)
    assert status == 200
    assert json.loads(body)['routing_integration'] == 'legacy'
    assert b'token_ciphertext' not in body


def test_domain_provider_discovery_and_record_mutations_are_queued(tmp_path):
    app = create_app(settings(tmp_path))
    session = sign_in(app)
    headers = {'cookie': f'o3_session={session}'}
    status, _, body = request(
        app, 'POST', '/app/api/v1/domain-providers', headers=headers,
        body={
            'name': 'DNS project', 'account_id': 'cloudflare-account',
            'api_token': 'cloudflare-secret-token',
        },
    )
    assert status == 200
    provider_id = json.loads(body)['id']

    status, _, body = request(
        app, 'POST', f'/app/api/v1/domain-providers/{provider_id}/discover',
        headers={**headers, 'idempotency-key': 'discover-1'}, body={},
    )
    assert status == 202
    discovery = json.loads(body)['job']
    assert discovery['kind'] == 'domain-provider.discover'
    assert discovery['lane'] == 'maintenance'
    assert discovery['exclusion_key'] == f'domain-provider:{provider_id}'

    with app.state.o3_store.connect() as db:
        db.execute(
            '''INSERT INTO provider_domains
               (provider_id,zone_id,name,status,present,discovered_at)
               VALUES (?,?,?,?,1,?)''',
            (provider_id, 'zone-a', 'example.test', 'active',
             '2026-10-27T00:00:00+00:00'),
        )

    record_path = (
        f'/app/api/v1/domain-providers/{provider_id}'
        '/domains/zone-a/records'
    )
    status, _, body = request(
        app, 'POST', record_path,
        headers={**headers, 'idempotency-key': 'record-create-1'},
        body={
            'type': 'a', 'name': 'edge.example.test',
            'content': '203.0.113.10', 'ttl': 60,
        },
    )
    assert status == 202
    created = json.loads(body)
    assert created['job']['kind'] == 'domain-provider.record-create'
    assert created['job']['lane'] == 'edge'
    assert created['job']['max_attempts'] == 1
    assert created['job']['payload']['data']['type'] == 'A'

    duplicate_status, _, duplicate_body = request(
        app, 'POST', record_path,
        headers={**headers, 'idempotency-key': 'record-create-1'},
        body={
            'type': 'a', 'name': 'edge.example.test',
            'content': '203.0.113.10', 'ttl': 60,
        },
    )
    assert duplicate_status == 202
    duplicate = json.loads(duplicate_body)
    assert duplicate['duplicate'] is True
    assert duplicate['operation_id'] == created['operation_id']

    status, _, body = request(
        app, 'PATCH', record_path + '/record-a',
        headers={**headers, 'idempotency-key': 'record-update-1'},
        body={'content': '203.0.113.20'},
    )
    assert status == 202
    assert json.loads(body)['job']['kind'] == 'domain-provider.record-update'

    status, _, body = request(
        app, 'DELETE', record_path + '/record-a',
        headers={**headers, 'idempotency-key': 'record-delete-1'},
    )
    assert status == 202
    assert json.loads(body)['job']['kind'] == 'domain-provider.record-delete'


def test_panel_credentials_are_root_only_explicit_and_never_listed(tmp_path):
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_panel({
        "id": "panel-a", "name": "Panel A",
        "base_url": "https://panel.example.test", "username": "operator",
        "password": "panel-password", "api_token": "panel-api-token",
        "proxy_url": "socks5://proxy-user:proxy-pass@proxy.example:1080",
        "monitored_subscription_url": "https://sub.example.test/token",
    })
    root = root_authorization()
    list_path = "/app/api/v1/panels"
    status, _, body = request(app, "GET", list_path, headers=root)
    assert status == 200
    assert b"panel-password" not in body
    assert b"panel-api-token" not in body
    assert b"proxy-pass" not in body
    assert b"sub.example.test/token" not in body

    reveal = "/app/api/v1/panels/panel-a/reveal-credentials"
    assert request(app, "POST", reveal)[0] == 401
    status, response_headers, body = request(app, "POST", reveal, headers={**root, "x-o3-reason": "edit panel"})
    assert status == 200
    assert header(response_headers, "cache-control") == "no-store, private"
    assert header(response_headers, "pragma") == "no-cache"
    assert json.loads(body) == {
        "username": "operator", "password": "panel-password",
        "api_token": "panel-api-token",
        "proxy_url": "socks5://proxy-user:proxy-pass@proxy.example:1080",
        "monitored_subscription_url": "https://sub.example.test/token",
    }

    status, _, created = request(
        app, "POST", "/app/api/v1/admin/accounts", headers=root,
        body={"name": "Panel operator", "panel_ids": ["panel-a"]},
    )
    assert status == 200
    scoped = {"authorization": f"Bearer {json.loads(created)['token']}"}
    assert request(app, "POST", reveal, headers=scoped)[0] == 403


def test_monitoring_view_templates_are_panel_and_account_scoped(tmp_path):
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_panel({
        "id": "panel-a", "name": "Panel A",
        "base_url": "https://panel.example.test",
        "username": "operator", "password": "secret",
    })
    root = root_authorization()
    path = "/app/api/v1/panels/panel-a/monitoring-template"

    assert request(app, "GET", path)[0] == 401
    status, headers, body = request(app, "GET", path, headers=root)
    assert status == 200
    assert header(headers, "cache-control") == "no-store"
    assert json.loads(body)["customized"] is False
    assert json.loads(body)["format"] == "card-v0"
    assert json.loads(body)["template"] == ""

    root_template = {
        "html": '<article class="config">{name} {latency_ms}</article>',
        "css": ".config { color: lime; }",
    }
    status, _, body = request(app, "PUT", path, headers=root, body=root_template)
    assert status == 200
    assert json.loads(body)["html"] == root_template["html"]
    legacy = json.loads(request(app, "GET", path, headers=root)[2])
    assert legacy["customized"] is True
    assert legacy["format"] == "card-v0"

    document = (
        "<!doctype html><html><body><main>{{#items}}"
        "<b>{{name}}</b>{{/items}}</main></body></html>"
    )
    status, _, body = request(
        app, "PUT", path, headers=root,
        body={"format": "document-v1", "template": document},
    )
    assert status == 200
    upgraded = json.loads(body)
    assert upgraded["format"] == "document-v1"
    assert upgraded["template"] == document
    assert upgraded["html"] == ""
    assert upgraded["css"] == ""
    assert request(app, "PUT", path, headers=root, body=root_template)[0] == 409

    status, _, shared = request(
        app, "POST", "/app/api/v1/panels/panel-a/monitoring-share", headers=root,
    )
    assert status == 200
    share = json.loads(shared)
    assert share["png_url"].endswith(".png")
    assert request(app, "GET", share["png_url"].split(".test")[-1] + "?width=319")[0] == 422
    assert request(app, "GET", share["png_url"].split(".test")[-1] + "?height=2161")[0] == 422
    public_html = request(app, "GET", share["html_url"].split(".test")[-1])
    assert public_html[0] == 200, public_html[2]

    status, _, _ = request(
        app, "DELETE", "/app/api/v1/panels/panel-a/monitoring-share", headers=root,
    )
    assert status == 200
    assert request(app, "GET", share["html_url"].split(".test")[-1])[0] == 404

    status, _, created = request(
        app, "POST", "/app/api/v1/admin/accounts", headers=root,
        body={"name": "Panel operator", "panel_ids": ["panel-a"]},
    )
    assert status == 200
    scoped = {"authorization": f"Bearer {json.loads(created)['token']}"}
    assert json.loads(request(app, "GET", path, headers=scoped)[2])["customized"] is False
    status, _, body = request(
        app, "PUT", path, headers=scoped,
        body={"format": "document-v1", "template": document.replace("<b>", "<strong>").replace("</b>", "</strong>")},
    )
    assert status == 200
    assert json.loads(body)["format"] == "document-v1"
    assert "<strong>" in json.loads(body)["template"]
    assert json.loads(request(app, "GET", path, headers=root)[2])["template"] == document

    status, _, body = request(app, "DELETE", path, headers=scoped)
    assert status == 200
    assert json.loads(body)["customized"] is False
    assert request(
        app, "PUT", path, headers=root,
        body={
            "format": "document-v1",
            "template": "<html><body>{{#items}}<script>alert(1)</script>{{/items}}</body></html>",
        },
    )[0] == 400
    assert request(
        app, "PUT", path, headers=root,
        body={
            "format": "document-v1",
            "template": '<html><body>{{#items}}<b onclick="bad()">{{name}}</b>{{/items}}</body></html>',
        },
    )[0] == 400

    # Direct secret-prefix bearer access must enforce the same panel scope as
    # the account-facing alias middleware.
    store.upsert_panel({
        "id": "panel-b", "name": "Panel B", "base_url": "https://b.example.test",
        "username": "operator", "password": "secret",
    })
    assert request(
        app, "GET", f"/{ROOT_UUID}/api/v1/panels/panel-b/monitoring", headers=scoped,
    )[0] == 403


def test_compute_provider_credentials_require_session_and_explicit_reveal(tmp_path):
    app = create_app(settings(tmp_path))
    path = '/app/api/v1/compute-providers'
    assert request(app, 'GET', f'/{ROOT_UUID}/api/v1/compute-providers')[0] == 401
    session = sign_in(app)
    headers = {'cookie': f'o3_session={session}'}
    status, _, body = request(app, 'POST', path, headers=headers, body={
        'name': 'Hetzner project', 'type': 'hetzner', 'api_token': 'server-provider-secret'})
    assert status == 200
    assert b'server-provider-secret' not in body
    provider_id = json.loads(body)['id']
    reveal = f'/app/api/v1/compute-providers/{provider_id}/reveal-token'
    assert request(app, 'POST', reveal)[0] == 401
    status, response_headers, body = request(app, 'POST', reveal, headers={**headers, 'x-o3-reason': 'edit provider'})
    assert status == 200
    assert json.loads(body)['api_token'] == 'server-provider-secret'
    assert header(response_headers, 'cache-control') == 'no-store, private'
    assert header(response_headers, 'pragma') == 'no-cache'
    status, _, body = request(app, 'GET', path, headers=headers)
    assert status == 200
    assert b'server-provider-secret' not in body
    # Existing automations using the former namespace remain supported.
    assert request(app, 'GET', '/app/api/v1/server-providers', headers=headers)[0] == 200


def test_compute_provider_control_routes_require_account_session(tmp_path):
    app = create_app(settings(tmp_path))
    routes = (
        ("POST", "/app/api/v1/compute-providers/test-connection"),
        ("GET", "/app/api/v1/compute-providers/provider/catalog"),
        ("GET", "/app/api/v1/compute-providers/provider/resources/servers"),
        ("POST", "/app/api/v1/compute-providers/provider/actions/server.reboot"),
    )
    for method, path in routes:
        assert request(app, method, path, body={} if method == "POST" else None)[0] == 401


def test_notification_tests_and_replays_are_queued(tmp_path):
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    store.upsert_panel({
        "id": "notify-panel", "name": "Notify panel",
        "base_url": "https://panel.example.test", "username": "operator",
        "password": "secret",
    })
    destination = store.save_notification_destination("notify-panel", {
        "provider": "telegram", "event_type": "subscription.version.updated",
        "label": "Operators", "recipient": "-1001234567890",
        "secret": "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE",
        "template": "{new_version}", "enabled": True, "config": {},
    })
    private_destination = store.notification_destination(
        "notify-panel", destination["id"], include_secret=True,
    )
    delivery = store.record_notification_delivery(
        private_destination, "subscription.version.updated", "success",
        {"new_version": "1.2.3"}, provider_message_id=10,
    )
    session = sign_in(app)
    headers = {
        "cookie": f"o3_session={session}",
        "idempotency-key": "notification-test-1",
    }
    test_path = (
        "/app/api/v1/panels/notify-panel/notifications/"
        f"{destination['id']}/test"
    )
    status, _, body = request(app, "POST", test_path, headers=headers)
    assert status == 202
    accepted = json.loads(body)
    assert accepted["job"]["kind"] == "notification.test"
    assert accepted["job"]["lane"] == "maintenance"
    assert accepted["job"]["max_attempts"] == 1

    duplicate_status, _, duplicate_body = request(
        app, "POST", test_path, headers=headers,
    )
    assert duplicate_status == 202
    duplicate = json.loads(duplicate_body)
    assert duplicate["duplicate"] is True
    assert duplicate["operation_id"] == accepted["operation_id"]

    replay_path = (
        "/app/api/v1/panels/notify-panel/notifications/deliveries/"
        f"{delivery['id']}/replay"
    )
    status, _, body = request(
        app, "POST", replay_path,
        headers={
            "cookie": f"o3_session={session}",
            "idempotency-key": "notification-replay-1",
        },
    )
    assert status == 202
    replay = json.loads(body)
    assert replay["job"]["kind"] == "notification.replay"
    assert replay["job"]["max_attempts"] == 1


def test_compute_provider_sync_and_actions_are_queued(tmp_path):
    app = create_app(settings(tmp_path))
    session = sign_in(app)
    headers = {'cookie': f'o3_session={session}'}
    status, _, body = request(
        app, 'POST', '/app/api/v1/compute-providers', headers=headers,
        body={
            'name': 'Queued Hetzner', 'type': 'hetzner',
            'api_token': 'queued-provider-secret',
        },
    )
    assert status == 200
    provider_id = json.loads(body)['id']

    status, _, body = request(
        app, 'POST', f'/app/api/v1/compute-providers/{provider_id}/sync',
        headers={**headers, 'idempotency-key': 'sync-1'}, body={},
    )
    assert status == 202
    sync_job = json.loads(body)['job']
    assert sync_job['kind'] == 'compute.provider-sync'
    assert sync_job['lane'] == 'maintenance'
    assert sync_job['exclusion_key'] == f'compute-provider:{provider_id}'

    status, _, body = request(
        app, 'POST',
        f'/app/api/v1/compute-providers/{provider_id}/actions/server.reboot',
        headers={**headers, 'idempotency-key': 'reboot-1'},
        body={'server_id': 'server-a', 'reason': 'operator test'},
    )
    assert status == 202
    accepted = json.loads(body)
    assert accepted['status'] == 'accepted'
    assert accepted['job']['kind'] == 'compute.provider-action'
    assert accepted['job']['lane'] == 'recovery'
    assert accepted['job']['payload']['action'] == 'server.reboot'
    assert accepted['job']['payload']['data']['server_id'] == 'server-a'

    duplicate_status, _, duplicate_body = request(
        app, 'POST',
        f'/app/api/v1/compute-providers/{provider_id}/actions/server.reboot',
        headers={**headers, 'idempotency-key': 'reboot-1'},
        body={'server_id': 'server-a', 'reason': 'operator test'},
    )
    assert duplicate_status == 202
    duplicate = json.loads(duplicate_body)
    assert duplicate['duplicate'] is True
    assert duplicate['operation_id'] == accepted['operation_id']

    status, _, body = request(
        app, 'POST',
        f'/app/api/v1/compute-providers/{provider_id}/ip-recovery/floating',
        headers={**headers, 'idempotency-key': 'floating-1'},
        body={
            'server_id': 'server-a', 'preferred_locations': ['hel1'],
            'apply_netplan': False,
        },
    )
    assert status == 202
    floating = json.loads(body)
    assert floating['pending'] is True
    assert floating['job']['kind'] == 'compute.floating-ip-recovery'
    assert floating['job']['exclusion_key'] == f'compute-provider:{provider_id}'
    assert floating['job']['max_attempts'] == 1

    status, _, body = request(
        app, 'POST',
        f'/app/api/v1/compute-providers/{provider_id}/ip-recovery/native',
        headers={**headers, 'idempotency-key': 'native-1'},
        body={'server_id': 'server-a', 'dry_run': True},
    )
    assert status == 202
    native = json.loads(body)
    assert native['pending'] is True
    assert native['job']['kind'] == 'compute.native-ip-recovery'
    assert native['job']['exclusion_key'] == f'compute-provider:{provider_id}'
    assert native['job']['max_attempts'] == 1


def test_panel_actions_are_accepted_as_idempotent_durable_jobs(tmp_path):
    app = create_app(settings(tmp_path))
    app.state.o3_store.upsert_panel({
        "id": "kovira", "name": "Kovira", "panel_type": "xui",
        "base_url": "https://panel.example.test", "username": "admin",
        "password": "secret", "external_target": "203.0.113.10",
        "external_slot": 1,
    })
    session = sign_in(app)
    headers = {
        "cookie": f"o3_session={session}",
        "idempotency-key": "disable-user-request-1",
    }
    path = "/app/api/v1/panels/kovira/actions"
    payload = {
        "resource": "users", "action": "disable",
        "ids": ["customer@example.test"], "params": {},
    }
    status, _, body = request(app, "POST", path, headers=headers, body=payload)
    assert status == 202
    accepted = json.loads(body)
    assert accepted["status"] == "accepted"
    assert accepted["work_key"] == "panel-action:kovira:disable-user-request-1"

    jobs = app.state.o3_store.reconciliation_jobs(limit=20)
    job = next(row for row in jobs if row["work_key"] == accepted["work_key"])
    assert job["kind"] == "panel.action"
    assert job["lane"] == "panel"
    assert job["exclusion_key"] == "panel:kovira"
    assert job["payload"]["ids"] == ["customer@example.test"]

    # A transport retry with the same key coalesces instead of executing the
    # upstream mutation twice.
    status, _, retry_body = request(app, "POST", path, headers=headers, body=payload)
    assert status == 202
    assert json.loads(retry_body)["work_key"] == accepted["work_key"]
    matching = [
        row for row in app.state.o3_store.reconciliation_jobs(limit=20)
        if row["work_key"] == accepted["work_key"]
    ]
    assert len(matching) == 1


def test_panel_reality_updates_are_serialized_durable_jobs(tmp_path):
    app = create_app(settings(tmp_path))
    app.state.o3_store.upsert_panel({
        "id": "premium", "name": "Premium", "panel_type": "managed",
        "base_url": "https://panel.example.test", "username": "admin",
        "password": "secret",
    })
    session = sign_in(app)
    headers = {
        "cookie": f"o3_session={session}",
        "idempotency-key": "reality-change-1",
    }
    payload = {
        "destination": "play.google.com",
        "server_name": "play.google.com",
        "tags": ["reality-de"],
    }
    path = "/app/api/v1/panels/premium/reality"
    status, _, body = request(app, "PUT", path, headers=headers, body=payload)
    assert status == 202
    accepted = json.loads(body)
    job = accepted["job"]
    assert job["kind"] == "panel.reality"
    assert job["lane"] == "recovery"
    assert job["max_attempts"] == 1
    assert job["exclusion_key"] == "panel-mutation:premium"

    status, _, retry_body = request(
        app, "PUT", path, headers=headers, body=payload,
    )
    assert status == 202
    assert json.loads(retry_body)["job"]["work_key"] == job["work_key"]


def test_flows_catalog_and_storage_are_account_scoped(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    for panel_id in ("panel-a", "panel-b"):
        store.upsert_panel({
            "id": panel_id, "name": panel_id.title(),
            "base_url": f"https://{panel_id}.example.test",
            "username": "admin", "password": "secret",
        })
    tokens = []
    for panel_id in ("panel-a", "panel-b"):
        status, _, body = request(
            app, "POST", "/app/api/v1/admin/accounts",
            headers=root_authorization(),
            body={"name": panel_id.title(), "panel_ids": [panel_id]},
        )
        assert status == 200
        tokens.append(json.loads(body)["token"])

    account_a = {"authorization": f"Bearer {tokens[0]}"}
    status, _, body = request(
        app, "GET", "/app/api/v1/flow-modules", headers=account_a,
    )
    assert status == 200
    catalog = json.loads(body)
    assert {row["id"] for row in catalog["modules"]} == {
        "core", "operations", "panels",
    }
    assert [row["id"] for row in catalog["connections"]] == ["panel:panel-a"]

    definition = {
        "name": "Read panel inventory",
        "trigger": {"module": "core", "operation": "manual", "config": {}},
        "steps": [{
            "id": "inventory", "module": "panels",
            "operation": "inventory.read", "connection_id": "panel:panel-a",
            "depends_on": [], "config": {},
        }],
    }
    status, _, body = request(
        app, "POST", "/app/api/v1/flows", headers=account_a,
        body={"definition": definition},
    )
    assert status == 201
    created = json.loads(body)
    assert created["account_id"] == tokens[0].split(":", 1)[0]

    account_b = {"authorization": f"Bearer {tokens[1]}"}
    status, _, body = request(
        app, "GET", f"/app/api/v1/flows/{created['flow_id']}",
        headers=account_b,
    )
    assert status == 404
    assert json.loads(body)["detail"] == "flow not found"
