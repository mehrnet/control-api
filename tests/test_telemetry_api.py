from pathlib import Path
import base64
import hashlib
import hmac
import time

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from o3_controller.app import create_app
from o3_controller.config import Settings


ACCOUNT_ID = "telemetry-root"
ACCOUNT_SECRET = "T" * 43


def settings(tmp_path: Path) -> Settings:
    return Settings(
        root_uuid="00000000-0000-4000-8000-000000000003",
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


def root_request() -> Request:
    payload = f"{ACCOUNT_ID}.{int(time.time()) + 3600}".encode()
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode()
    signature = hmac.new(
        ACCOUNT_SECRET.encode(), encoded.encode(), hashlib.sha256
    ).hexdigest()
    cookie = f"o3_session={encoded}.{signature}".encode()
    return Request({
        "type": "http", "method": "GET", "path": "/", "headers": [(b"cookie", cookie)],
    })


def test_telemetry_api_validates_range_and_returns_metadata(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    path = "/00000000-0000-4000-8000-000000000003/api/v1/admin/telemetry"
    endpoint = next(route.endpoint for route in app.routes if getattr(route, "path", None) == path)

    response = endpoint(root_request(), range="1h")
    assert response["bucket_seconds"] == 30
    assert response["retention_days"] == 7

    with pytest.raises(HTTPException) as error:
        endpoint(root_request(), range="2h")
    assert error.value.status_code == 400
    assert "1h, 6h, 24h, 7d" in error.value.detail


def test_live_traffic_api_declares_window_and_direction(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    path = "/00000000-0000-4000-8000-000000000003/api/v1/traffic/live"
    endpoint = next(route.endpoint for route in app.routes if getattr(route, "path", None) == path)

    response = endpoint()

    assert response["sample_seconds"] == 3600
    assert response["samples"] == []
    assert response["direction"] == {
        "rx": "client_to_backend_upload",
        "tx": "backend_to_client_download",
    }


def test_compact_total_traffic_returns_zone_aggregates_without_raw_meter_rows(tmp_path: Path) -> None:
    app = create_app(settings(tmp_path))
    store = app.state.o3_store
    path = "/00000000-0000-4000-8000-000000000003/api/v1/traffic"
    endpoint = next(route.endpoint for route in app.routes if getattr(route, "path", None) == path)

    def sample(rx: int, tx: int, *, meter: str, panel: str, backend: str, edge: bool) -> dict:
        return {
            "counter_epoch": "epoch",
            "counters": [{
                "meter_id": meter,
                "panel_id": panel,
                "backend_id": backend,
                "backend_ip": "192.0.2.10",
                "scope": "hop",
                "edge_accounted": edge,
                "public_port": 31512,
                "inbound_id": "12",
                "protocol": "tcp",
                "client_to_backend_bytes": rx,
                "backend_to_client_bytes": tx,
                "client_to_backend_packets": rx // 10,
                "backend_to_client_packets": tx // 10,
            }],
        }

    for zone, meter, edge in (("relay1", "edge-a", True), ("sv1", "hop-a", False)):
        store.ingest_traffic(zone, sample(100, 200, meter=meter, panel="premium", backend="node-a", edge=edge), 1)
        store.ingest_traffic(zone, sample(130, 260, meter=meter, panel="premium", backend="node-a", edge=edge), 2)

    response = endpoint(range="total", panel_id=None, compact=True)

    assert "totals" not in response
    assert "series" not in response
    assert [row["zone_id"] for row in response["zones"]] == ["relay1", "sv1"]
    assert all(row["rx_bytes"] == 30 and row["tx_bytes"] == 60 for row in response["zones"])
    assert all(row["meter_count"] == 1 for row in response["zones"])
    assert all(row["panel_ids"] == ["premium"] and row["backend_ids"] == ["node-a"] for row in response["zones"])
