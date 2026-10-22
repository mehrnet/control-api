from datetime import datetime, timedelta, timezone

from o3_controller.store import Store


def test_storage_accounting_is_cached_and_tracks_retention(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.save_zone_telemetry([{
        "zone_id": "sv1", "collected_at_ms": 1000, "sampled_at_ms": 900,
        "online": 1, "cpu_percent": 10,
    }])

    refreshed = store.refresh_storage_accounting()
    telemetry = next(
        row for row in refreshed["tables"]
        if row["database_name"] == "main"
        and row["table_name"] == "zone_telemetry_samples"
    )
    assert telemetry["row_count"] == 1
    assert telemetry["oldest_value"] == "1000"
    assert refreshed["files"]["main"]["database_bytes"] > 0

    store.record_storage_retention({"main.zone_telemetry_samples": 3})
    cached = store.storage_accounting()
    telemetry = next(
        row for row in cached["tables"]
        if row["table_name"] == "zone_telemetry_samples"
    )
    assert telemetry["retention_deleted_last"] == 3
    assert telemetry["retention_deleted_total"] == 3


def test_inventory_pruning_removes_associated_changes(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    with store.connect() as db:
        scan_id = db.execute(
            "INSERT INTO scans(started_at,finished_at,status) VALUES (?,?,?)",
            (old, old, "ok"),
        ).lastrowid
        db.execute(
            """INSERT INTO changes
               (scan_id,kind,action,panel_id,resource_id,created_at)
               VALUES (?,'host','changed','panel','host',?)""",
            (scan_id, old),
        )

    result = store.prune_inventory(detailed_hours=72, archive_days=30)
    assert result == {"scans": 1, "inventory_rows": 1}
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM changes").fetchone()[0] == 0


def test_event_journal_retention_is_bounded(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with store.connect() as db:
        for index in range(105):
            db.execute(
                """INSERT INTO notification_delivery_logs
                   (panel_id,provider,recipient,event_type,status,event_payload,created_at)
                   VALUES ('panel','telegram','chat','event','sent','{}',?)""",
                (old,),
            )
            db.execute(
                """INSERT INTO certificate_events
                   (panel_id,domain,generation,action,status,created_at)
                   VALUES ('panel',?,1,'renew','active',?)""",
                (f"{index}.example.test", old),
            )

    result = store.prune_event_journals(
        notification_days=30, certificate_days=90,
        keep_latest=100, batch_size=1000,
    )
    assert result == {
        "notification_delivery_logs": 5,
        "certificate_events": 5,
        "panel_evidence_events": 0,
    }
