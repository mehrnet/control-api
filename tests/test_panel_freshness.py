from o3_controller.store import Store


def add_panel(store: Store, panel_id: str = "panel-a") -> None:
    store.upsert_panel({
        "id": panel_id, "name": panel_id,
        "base_url": f"https://{panel_id}.example.test",
    })


def test_panel_inventory_head_preserves_last_good_across_failure(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    requested = store.request_panel_inventory("panel-a")
    assert requested["state"] == "queued"
    assert requested["desired_generation"] == 1

    running = store.start_panel_inventory("panel-a")
    assert running["state"] == "fetching"
    completed = store.complete_panel_inventory(
        "panel-a", 42, content_hash="content-1", routing_hash="routing-1",
        next_due_seconds=300,
    )
    assert completed["state"] == "idle"
    assert completed["published_generation"] == 1
    assert completed["source_scan_id"] == 42

    failed = store.fail_panel_inventory("panel-a", "upstream unavailable")
    assert failed["state"] == "failed"
    assert failed["content_hash"] == "content-1"
    assert failed["routing_hash"] == "routing-1"
    assert failed["last_good_at"] == completed["last_good_at"]
    assert failed["consecutive_failures"] == 1


def test_dirty_signal_arriving_during_fetch_remains_queued_after_publish(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.request_panel_inventory("panel-a")
    running = store.start_panel_inventory("panel-a")
    assert running["observed_generation"] == 1
    store.request_panel_inventory("panel-a")

    completed = store.complete_panel_inventory(
        "panel-a", 7, content_hash="content", routing_hash="routing",
        next_due_seconds=300,
    )

    assert completed["desired_generation"] == 2
    assert completed["published_generation"] == 1
    assert completed["state"] == "queued"


def test_due_panel_inventory_keeps_panels_independent(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_panel(store, "panel-a")
    add_panel(store, "panel-b")
    assert {row["panel_id"] for row in store.due_panel_inventories()} == {
        "panel-a", "panel-b",
    }

    store.request_panel_inventory("panel-a")
    store.start_panel_inventory("panel-a")
    store.complete_panel_inventory(
        "panel-a", 1, content_hash="content", routing_hash="routing",
        next_due_seconds=300,
    )
    assert [row["panel_id"] for row in store.due_panel_inventories()] == ["panel-b"]

    failed = store.fail_panel_inventory("panel-b", "offline")
    with store.connect() as db:
        db.execute(
            "UPDATE panel_inventory_heads SET next_due_at_ms=0 WHERE panel_id='panel-b'"
        )
    due = store.due_panel_inventories()
    assert due[0]["panel_id"] == "panel-b"
    assert due[0]["last_error"] == "offline"
    assert failed["consecutive_failures"] == 1


def test_terminal_scan_owner_does_not_strand_fetching_head(tmp_path):
    from datetime import datetime, timezone
    store=Store(tmp_path/'store.sqlite')
    add_panel(store)
    store.request_panel_inventory('panel-a')
    store.enqueue_reconciliation('panel-scan:panel-a','panel.scan',scope_type='panel',scope_id='panel-a',
        trigger='test',payload={'panel_id':'panel-a'})
    store.start_panel_inventory('panel-a')
    assert store.due_panel_inventories()==[]  # Pending/running work owns the fetch.
    with store.connect() as db:
        db.execute("UPDATE reconciliation_jobs SET status='dead',finished_at=? WHERE work_key=?",
                   (datetime.now(timezone.utc).isoformat(),'panel-scan:panel-a'))
    assert [r['panel_id'] for r in store.due_panel_inventories()]==['panel-a']
    store.start_panel_inventory('panel-a')  # A newer independently started fetch is not the dead run.
    assert store.due_panel_inventories()==[]
