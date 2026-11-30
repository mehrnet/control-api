"""Lossless per-host deltas with a complete host list at each retained scan."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


FIELDS = ("remark", "address", "port", "inbound_tag", "payload")
WRITE_DELTAS_SETTING = "inventory_host_deltas"


def initialize(db: Any, *, postgres: bool) -> None:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS host_inventory_streams (
            panel_id TEXT NOT NULL, stream_id BIGINT NOT NULL,
            tip_scan_id BIGINT NOT NULL, PRIMARY KEY (panel_id,stream_id)
        );
        CREATE TABLE IF NOT EXISTS host_inventory_refs (
            scan_id BIGINT NOT NULL, panel_id TEXT NOT NULL, stream_id BIGINT NOT NULL,
            version_scan_id BIGINT NOT NULL, PRIMARY KEY (scan_id,panel_id)
        );
        CREATE INDEX IF NOT EXISTS host_inventory_refs_by_panel
            ON host_inventory_refs(panel_id,scan_id DESC);
        CREATE INDEX IF NOT EXISTS host_inventory_refs_by_version
            ON host_inventory_refs(panel_id,stream_id,version_scan_id);
        CREATE TABLE IF NOT EXISTS host_inventory_revisions (
            panel_id TEXT NOT NULL, stream_id BIGINT NOT NULL, host_id TEXT NOT NULL,
            first_scan_id BIGINT NOT NULL, next_scan_id BIGINT,
            remark TEXT, address TEXT, port BIGINT, inbound_tag TEXT, payload TEXT NOT NULL,
            PRIMARY KEY (panel_id,stream_id,host_id,first_scan_id)
        );
        CREATE INDEX IF NOT EXISTS host_inventory_revisions_by_version
            ON host_inventory_revisions(panel_id,stream_id,first_scan_id);
        CREATE UNIQUE INDEX IF NOT EXISTS host_inventory_open_revisions
            ON host_inventory_revisions(panel_id,stream_id,host_id) WHERE next_scan_id IS NULL;
    """)
    if postgres:
        if db.execute("""
            SELECT 1 FROM information_schema.views
            WHERE table_schema=current_schema() AND table_name='inventory_hosts'
        """).fetchone():
            return
        create = "CREATE VIEW"
    else:
        create = "CREATE VIEW IF NOT EXISTS"
    db.execute(f"""{create} inventory_hosts AS
        SELECT h.scan_id,h.panel_id,h.host_id,h.remark,h.address,h.port,h.inbound_tag,h.payload
        FROM hosts h WHERE NOT EXISTS (
            SELECT 1 FROM host_inventory_refs ref
            WHERE ref.scan_id=h.scan_id AND ref.panel_id=h.panel_id
        )
        UNION ALL
        SELECT ref.scan_id,r.panel_id,r.host_id,r.remark,r.address,r.port,r.inbound_tag,r.payload
        FROM host_inventory_refs ref JOIN host_inventory_revisions r
          ON r.panel_id=ref.panel_id AND r.stream_id=ref.stream_id
         AND r.first_scan_id<=ref.version_scan_id
         AND (r.next_scan_id IS NULL OR r.next_scan_id>ref.version_scan_id)
    """)


def serialize_writes(db: Any, *, postgres: bool) -> None:
    if postgres:
        db.execute("SELECT pg_advisory_xact_lock(hashtext('o3-inventory-publication'))")
    else:
        db.execute("BEGIN IMMEDIATE")


def writes_deltas(db: Any, *, postgres: bool) -> bool:
    if not postgres:
        return True
    # During a blue/green rollout, old readers still need the physical table.
    row = db.execute(
        "SELECT value_json FROM controller_settings WHERE setting_key=?",
        (WRITE_DELTAS_SETTING,),
    ).fetchone()
    return bool(row and row[0] == "true")


def latest_scan(db: Any, panel_id: str) -> int | None:
    # Avoid reconstructing history for a max() over the compatibility view.
    return db.execute("""
        SELECT max(scan_id) FROM (
            SELECT max(scan_id) AS scan_id FROM hosts WHERE panel_id=?
            UNION ALL
            SELECT max(scan_id) AS scan_id FROM host_inventory_refs WHERE panel_id=?
        ) sources
    """, (panel_id, panel_id)).fetchone()[0]


def previous_scan(db: Any, scan_id: int) -> int | None:
    row = db.execute("""
        SELECT id FROM scans WHERE id<? AND finished_at IS NOT NULL
          AND status IN ('ok','degraded','partial') ORDER BY id DESC LIMIT 1
    """, (scan_id,)).fetchone()
    return int(row[0]) if row else None


def _row_values(row: Any) -> tuple[Any, ...]:
    return tuple(row[field] for field in FIELDS)


def save(db: Any, scan_id: int, panel_id: str,
         hosts: dict[str, tuple[Any, ...]], parent_scan_id: int | None) -> None:
    """Advance an interval for each changed host and share unchanged intervals."""
    ref = db.execute("""
        SELECT stream_id,version_scan_id FROM host_inventory_refs
        WHERE scan_id=? AND panel_id=?
    """, (parent_scan_id, panel_id)).fetchone()
    existing = db.execute("""
        SELECT 1 FROM host_inventory_refs WHERE scan_id=? AND panel_id=?
    """, (scan_id, panel_id)).fetchone()
    if existing:
        current = {row["host_id"]: _row_values(row) for row in db.execute("""
            SELECT * FROM inventory_hosts WHERE scan_id=? AND panel_id=?
        """, (scan_id, panel_id))}
        if current != hosts:
            raise ValueError("cannot rewrite an inventory host version")
        return

    before = {}
    if ref:
        before = {row["host_id"]: _row_values(row) for row in db.execute("""
            SELECT * FROM inventory_hosts WHERE scan_id=? AND panel_id=?
        """, (parent_scan_id, panel_id))}
    stream_id, version_scan_id = scan_id, scan_id
    if ref and before == hosts:
        stream_id, version_scan_id = ref["stream_id"], ref["version_scan_id"]
    else:
        tip = db.execute("""
            SELECT tip_scan_id FROM host_inventory_streams WHERE panel_id=? AND stream_id=?
        """, (panel_id, ref["stream_id"])).fetchone() if ref else None
        if tip and tip[0] < scan_id:
            stream_id = ref["stream_id"]
            if tip[0] != ref["version_scan_id"]:
                # Failed or superseded scans can advance the physical tip.
                # Diff against it when appending, leaving the parent intact.
                before = {row["host_id"]: _row_values(row) for row in db.execute("""
                    SELECT * FROM host_inventory_revisions
                    WHERE panel_id=? AND stream_id=? AND next_scan_id IS NULL
                """, (panel_id, stream_id))}
            closed = [(scan_id, panel_id, stream_id, key) for key, values in before.items()
                      if hosts.get(key) != values]
            if closed:
                db.executemany("""
                    UPDATE host_inventory_revisions SET next_scan_id=?
                    WHERE panel_id=? AND stream_id=? AND host_id=? AND next_scan_id IS NULL
                """, closed)
            db.execute("""
                UPDATE host_inventory_streams SET tip_scan_id=? WHERE panel_id=? AND stream_id=?
            """, (scan_id, panel_id, stream_id))
        else:
            # Older legacy scans can be converted after the live stream starts.
            before = {}
            db.execute("""
                INSERT INTO host_inventory_streams(panel_id,stream_id,tip_scan_id) VALUES (?,?,?)
            """, (panel_id, stream_id, scan_id))
        additions = [(panel_id, stream_id, key, scan_id, *values) for key, values in hosts.items()
                     if before.get(key) != values]
        if additions:
            db.executemany("""
                INSERT INTO host_inventory_revisions
                  (panel_id,stream_id,host_id,first_scan_id,remark,address,port,inbound_tag,payload)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, additions)
    db.execute("""
        INSERT INTO host_inventory_refs(scan_id,panel_id,stream_id,version_scan_id) VALUES (?,?,?,?)
    """, (scan_id, panel_id, stream_id, version_scan_id))


def ensure_legacy_refs(db: Any, scan_id: int) -> None:
    # Only the first new scan after an upgrade needs to read every legacy host.
    # Materialize missing baselines once and share the resulting references.
    panels: dict[str, dict[str, tuple[Any, ...]]] = defaultdict(dict)
    for row in db.execute("""
        SELECT h.* FROM hosts h WHERE h.scan_id=? AND NOT EXISTS (
            SELECT 1 FROM host_inventory_refs r WHERE r.scan_id=h.scan_id AND r.panel_id=h.panel_id
        )
    """, (scan_id,)):
        panels[row["panel_id"]][row["host_id"]] = _row_values(row)
    for panel_id, hosts in panels.items():
        save(db, scan_id, panel_id, hosts, None)


def carry(db: Any, scan_id: int, parent_scan_id: int, exclude_panel_id: str | None) -> None:
    ensure_legacy_refs(db, parent_scan_id)
    statement = """
        INSERT INTO host_inventory_refs(scan_id,panel_id,stream_id,version_scan_id)
        SELECT ?,panel_id,stream_id,version_scan_id FROM host_inventory_refs
        WHERE scan_id=?
    """
    if exclude_panel_id is None:
        db.execute(statement, (scan_id, parent_scan_id))
    else:
        db.execute(statement + " AND panel_id<>?", (scan_id, parent_scan_id, exclude_panel_id))


def prune(db: Any, scans: list[int]) -> int:
    placeholders = ",".join("?" for _ in scans)
    streams = db.execute(f"""
        SELECT DISTINCT panel_id,stream_id FROM host_inventory_refs WHERE scan_id IN ({placeholders})
    """, scans).fetchall()
    removed = db.execute(f"""
        DELETE FROM host_inventory_refs WHERE scan_id IN ({placeholders})
    """, scans).rowcount
    for stream in streams:
        scope = (stream["panel_id"], stream["stream_id"])
        removed += db.execute("""
            DELETE FROM host_inventory_revisions WHERE panel_id=? AND stream_id=? AND NOT EXISTS (
                SELECT 1 FROM host_inventory_refs ref
                WHERE ref.panel_id=host_inventory_revisions.panel_id
                  AND ref.stream_id=host_inventory_revisions.stream_id
                  AND ref.version_scan_id>=host_inventory_revisions.first_scan_id
                  AND (host_inventory_revisions.next_scan_id IS NULL
                       OR ref.version_scan_id<host_inventory_revisions.next_scan_id)
            )
        """, scope).rowcount
        db.execute("""
            DELETE FROM host_inventory_streams WHERE panel_id=? AND stream_id=?
              AND NOT EXISTS (SELECT 1 FROM host_inventory_refs ref
                              WHERE ref.panel_id=host_inventory_streams.panel_id
                                AND ref.stream_id=host_inventory_streams.stream_id)
        """, scope)
    return removed


def convert_legacy(db: Any, scan_id: int) -> int:
    """Convert one legacy generation and verify it before removing its raw rows."""
    expected: dict[str, dict[str, tuple[Any, ...]]] = defaultdict(dict)
    for row in db.execute("SELECT * FROM hosts WHERE scan_id=?", (scan_id,)):
        expected[row["panel_id"]][row["host_id"]] = _row_values(row)
    if not expected:
        return 0
    parent = previous_scan(db, scan_id)
    for panel, hosts in expected.items():
        save(db, scan_id, panel, hosts, parent)
        restored = {row["host_id"]: _row_values(row) for row in db.execute("""
            SELECT * FROM inventory_hosts WHERE scan_id=? AND panel_id=?
        """, (scan_id, panel))}
        if restored != hosts:
            raise RuntimeError(f"host reconstruction mismatch for scan {scan_id} panel {panel}")
    return db.execute("DELETE FROM hosts WHERE scan_id=?", (scan_id,)).rowcount
