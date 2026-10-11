from datetime import datetime, timedelta, timezone
from pathlib import Path

from o3_controller.store import Store


def sample(zone: str, at: int, *, online: int = 1, cpu: float | None = 20,
           memory: int | None = 50, total: int | None = 100) -> dict:
    return {
        "zone_id": zone, "collected_at_ms": at, "sampled_at_ms": at - 100,
        "online": online, "cpu_percent": cpu, "memory_used_bytes": memory,
        "memory_total_bytes": total, "rx_bytes_total": 1, "tx_bytes_total": 2,
        "rx_bytes_per_second": cpu, "tx_bytes_per_second": cpu,
        "interface": "eth0",
    }


def test_telemetry_schema_batch_insert_and_null_rows(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.save_zone_telemetry([
        sample("sv1", 30_000),
        sample("sv2", 30_000, online=0, cpu=None, memory=None, total=None),
    ])

    assert store.telemetry_sample_count() == 2
    rows = store.zone_telemetry(0, 30)
    offline = next(row for row in rows if row["zone_id"] == "sv2")
    assert offline["online_count"] == 0
    assert offline["cpu_percent"] is None
    assert offline["memory_percent"] is None


def test_downsampling_and_pruning_boundary(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.save_zone_telemetry([
        sample("sv1", 30_000, cpu=20),
        sample("sv1", 40_000, cpu=40),
        sample("sv1", 60_000, cpu=90),
    ])

    rows = store.zone_telemetry(0, 30)
    assert len(rows) == 2
    assert rows[0]["cpu_percent"] == 30
    assert rows[0]["cpu_max"] == 40
    assert store.prune_zone_telemetry(40_000) == 1
    assert store.telemetry_sample_count() == 2


def test_removed_zone_history_survives_until_retention(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    store.save_zone_telemetry([sample("retired", 30_000)])

    assert store.zone_telemetry(0, 30)[0]["zone_id"] == "retired"


def test_inventory_retention_keeps_recent_and_one_daily_archive(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    now = datetime.now(timezone.utc)
    old_day = (now - timedelta(days=5)).replace(hour=10, minute=0, second=0, microsecond=0)
    with store.connect() as db:
        for moment in (old_day, old_day + timedelta(hours=1),
                       old_day + timedelta(hours=2), now - timedelta(hours=2)):
            stamp = moment.isoformat()
            scan_id = db.execute(
                "INSERT INTO scans(started_at,finished_at,status) VALUES (?,?,?)",
                (stamp, stamp, "ok"),
            ).lastrowid
            db.execute(
                "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                (scan_id, "panel", "Panel", "ok", "{}", None),
            )
    result = store.prune_inventory(detailed_hours=72, archive_days=30)
    assert result == {"scans": 2, "inventory_rows": 2}
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM scans").fetchone()[0] == 2
