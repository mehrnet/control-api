from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor

from o3_controller.store import Store


def test_operation_journal_tracks_stages_and_redacts_secrets(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    operation_id = store.start_operation(
        "subscription.version.bump", trigger="operator", panel_id="aex"
    )
    store.record_operation_event(
        operation_id, "notification.send", "Sending announcement",
        details={"recipient": "-1001", "api_token": "secret-value"},
    )
    store.finish_operation(
        operation_id, "succeeded", result={"version": "6.0"}
    )

    operation = store.operations()[0]
    assert operation["id"] == operation_id
    assert operation["status"] == "succeeded"
    assert operation["duration_ms"] is not None
    assert operation["result"] == {"version": "6.0"}
    assert [event["stage"] for event in operation["events"]] == [
        "requested", "notification.send", "complete",
    ]
    assert operation["events"][1]["details"]["api_token"] == "<redacted>"


def test_operation_journal_filters_by_indexed_panel_id(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    wanted = store.start_operation("panel.scan", panel_id="panel-a")
    store.start_operation("panel.scan", panel_id="panel-b")

    operations = store.operations(panel_id="panel-a")

    assert [operation["id"] for operation in operations] == [wanted]
    assert operations[0]["panel_id"] == "panel-a"


def test_operation_detail_returns_only_requested_timeline(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    wanted = store.start_operation("route.reconcile", panel_id="panel-a")
    store.record_operation_event(
        wanted, "verify", "Candidate passed", details={"zone": "sv2"},
    )
    store.start_operation("panel.scan", panel_id="panel-b")

    operation = store.operation(wanted)

    assert operation is not None
    assert operation["id"] == wanted
    assert [event["stage"] for event in operation["events"]] == [
        "requested", "verify",
    ]
    assert operation["events"][1]["details"] == {"zone": "sv2"}
    assert store.operation("op-missing") is None


def test_operation_event_sequence_is_atomic_across_writers(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    operation_id = store.start_operation("concurrent", trigger="test")

    def write(index: int) -> None:
        store.record_operation_event(
            operation_id, f"step-{index}", f"Concurrent event {index}",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, range(32)))

    operation = store.operation(operation_id)
    sequences = [event["sequence"] for event in operation["events"]]
    assert sequences == list(range(1, 34))


def test_interrupted_operations_are_visible_after_restart(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    operation_id = store.start_operation("inventory.scan", trigger="operator")

    assert store.recover_interrupted_operations() == 1
    operation = store.operations()[0]
    assert operation["id"] == operation_id
    assert operation["status"] == "interrupted"
    assert operation["events"][-1]["stage"] == "interrupted"


def test_operation_retention_preserves_recent_and_running_work(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    old = store.start_operation("old", trigger="test")
    store.finish_operation(old, "succeeded")
    running = store.start_operation("running", trigger="test")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    with store.connect() as db:
        db.execute(
            "UPDATE controller_operations SET requested_at=? WHERE id IN (?,?)",
            (cutoff, old, running),
        )

    assert store.prune_operations(retention_days=30, keep_latest=100) == 0
    # keep_latest is deliberately a floor, so create enough newer operations
    # to allow the old terminal entry to age out without risking a tiny journal.
    for index in range(101):
        item = store.start_operation(f"new-{index}", trigger="test")
        store.finish_operation(item, "succeeded")
    assert store.prune_operations(retention_days=30, keep_latest=100) == 1
    ids = {item["id"] for item in store.operations(limit=500)}
    assert old not in ids
    assert running in ids
