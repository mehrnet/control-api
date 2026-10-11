import asyncio
import sqlite3
from pathlib import Path

import pytest

from o3_controller.app import create_app
from o3_controller.config import Settings
from o3_controller.store import Store


ROOT_UUID = "00000000-0000-4000-8000-000000000123"


async def post(app, path: str) -> tuple[int, bytes]:
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "https", "path": path,
        "raw_path": path.encode(), "query_string": b"", "root_path": "",
        "headers": [], "client": ("127.0.0.1", 1), "server": ("test", 443),
    }
    received = False
    messages = []

    async def receive():
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    await app(scope, receive, send)
    start = next(message for message in messages if message["type"] == "http.response.start")
    body = b"".join(
        message.get("body", b"") for message in messages
        if message["type"] == "http.response.body"
    )
    return start["status"], body


def test_scan_initialization_failure_does_not_leak_process_lock(
    tmp_path: Path, monkeypatch,
) -> None:
    settings = Settings(
        root_uuid=ROOT_UUID,
        database_path=tmp_path / "o3.sqlite3",
        scan_interval_seconds=0,
        panels=(),
        public_url="https://o3.example.test",
        controller_cidrs="127.0.0.1/32",
        telemetry_interval_seconds=3600,
    )
    original = Store.begin_scan
    attempts = 0

    def fail_once(self: Store) -> int:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise sqlite3.OperationalError("database is busy")
        return original(self)

    monkeypatch.setattr(Store, "begin_scan", fail_once)
    app = create_app(settings)
    path = f"/{ROOT_UUID}/api/v1/scan"

    async def run() -> tuple[int, bytes]:
        with pytest.raises(sqlite3.OperationalError, match="database is busy"):
            await post(app, path)
        return await post(app, path)

    status, body = asyncio.run(run())
    assert status == 200
    assert b'"scan_id":1' in body


def test_targeted_scan_seeds_unaffected_panels_from_latest_generation(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    first = store.begin_scan()
    with store.connect() as db:
        for panel_id in ("aex", "premium"):
            db.execute(
                "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                (first, panel_id, panel_id, "ok", "{}", None),
            )
    store.finish_scan(first, "ok")

    targeted = store.begin_scan()
    assert store.seed_scan_from_latest(targeted, exclude_panel_id="aex") == first
    with store.connect() as db:
        db.execute(
            "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
            (targeted, "aex", "aex", "ok", "{}", None),
        )
    store.finish_scan(targeted, "ok")

    with store.connect() as db:
        panels = {
            row[0] for row in db.execute(
                "SELECT panel_id FROM panel_snapshots WHERE scan_id=?", (targeted,)
            )
        }
        false_removal = db.execute(
            """SELECT 1 FROM changes
               WHERE scan_id=? AND panel_id='premium' AND action='removed'""",
            (targeted,),
        ).fetchone()
    assert panels == {"aex", "premium"}
    assert false_removal is None
