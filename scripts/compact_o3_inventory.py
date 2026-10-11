#!/usr/bin/env python3
"""Remove historical full resource payloads while preserving O3 inventory history."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Any


def load(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def dump(value: dict[str, Any]) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def compact_inbound(value: dict[str, Any]) -> dict[str, Any]:
    stream = value.get("streamSettings")
    if not isinstance(stream, dict):
        stream = {}
    return {
        "panel_number": value.get("panel_number"),
        "inbound_number": value.get("inbound_number"),
        "tag": value.get("tag"),
        "listen": value.get("listen"),
        "port": value.get("port"),
        "protocol": value.get("protocol"),
        "streamSettings": {
            "network": stream.get("network"),
            "security": stream.get("security"),
        },
    }


def compact_panel(value: dict[str, Any]) -> dict[str, Any]:
    nodes = value.get("nodes")
    if isinstance(nodes, dict):
        nodes = nodes.get("nodes")
    cores = value.get("cores")
    if isinstance(cores, dict):
        cores = cores.get("cores")
    hosts = value.get("hosts")
    existing_counts = value.get("counts") if isinstance(value.get("counts"), dict) else {}
    return {
        "panel_number": value.get("panel_number"),
        "panel": value.get("panel") if isinstance(value.get("panel"), dict) else {},
        "panel_probe": value.get("panel_probe") if isinstance(value.get("panel_probe"), dict) else {},
        "errors": value.get("errors") if isinstance(value.get("errors"), list) else [],
        "counts": {
            "nodes": len(nodes) if isinstance(nodes, list) else existing_counts.get("nodes", 0),
            "cores": len(cores) if isinstance(cores, list) else existing_counts.get("cores", 0),
            "hosts": len(hosts) if isinstance(hosts, list) else existing_counts.get("hosts", 0),
        },
    }


def update_payloads(db: sqlite3.Connection) -> dict[str, int]:
    counts = {"panel_snapshots": 0, "inbounds": 0, "changes": 0}
    for rowid, raw in db.execute("SELECT rowid,payload FROM panel_snapshots"):
        compact = dump(compact_panel(load(raw)))
        if compact != raw:
            db.execute("UPDATE panel_snapshots SET payload=? WHERE rowid=?", (compact, rowid))
            counts["panel_snapshots"] += 1

    for rowid, raw in db.execute("SELECT rowid,payload FROM inbounds"):
        compact = dump(compact_inbound(load(raw)))
        if compact != raw:
            db.execute("UPDATE inbounds SET payload=? WHERE rowid=?", (compact, rowid))
            counts["inbounds"] += 1

    rows = db.execute(
        "SELECT id,kind,before_payload,after_payload FROM changes "
        "WHERE kind IN ('panel','inbound')"
    )
    for change_id, kind, before, after in rows:
        transform = compact_panel if kind == "panel" else compact_inbound
        new_before = dump(transform(load(before))) if before else None
        new_after = dump(transform(load(after))) if after else None
        if new_before != before or new_after != after:
            db.execute(
                "UPDATE changes SET before_payload=?,after_payload=? WHERE id=?",
                (new_before, new_after, change_id),
            )
            counts["changes"] += 1
    db.commit()
    return counts


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    db = sqlite3.connect(args.database)
    db.execute("PRAGMA busy_timeout=30000")
    before = args.database.stat().st_size
    counts = update_payloads(db)
    ok = db.execute("PRAGMA quick_check").fetchone()[0]
    db.close()
    print(json.dumps({"database_bytes": before, "updated": counts, "quick_check": ok}))


if __name__ == "__main__":
    main()
