"""Import exclusive shared-node minutes into the existing Ozone wallet meter."""

import json
import sys

from o3_controller.config import load_settings
from o3_controller.store import Store

ZONE = "node-f12aa9dd"
EPOCH = "shared-o3-fleet-xray-user-counters-v1"
# The DE4 pilot remains live while the fleet is introduced. Its importer uses
# ZONE in the shared receipt tables; give this source a distinct namespace so
# its per-panel cutovers and minute receipts cannot collide with the pilot.
LEDGER_ZONE = "shared-o3-fleet-v1"


def check_exclusive(db, cutover, listeners):
    if not listeners or any(type(port) is not int or not 1 <= port <= 65535 for port in listeners):
        raise ValueError("shared-node listener ports are missing or invalid")
    placeholders = ",".join("?" for _ in listeners)
    if db.execute(f"""
        SELECT 1 FROM traffic_meter_raw WHERE edge_accounted=1
        AND public_port IN ({placeholders}) AND collected_at_ms>=? LIMIT 1
    """, (*sorted(listeners), cutover)).fetchone():
        raise ValueError("overlapping legacy traffic on shared listener ports")


def import_usage(store, starts, rows):
    if not starts or any(
        type(start) is not int or start <= 0 or start % 60 for start in starts.values()
    ):
        raise ValueError("each selected panel must have a UTC minute cutover")
    cutover = min(starts.values()) * 1000
    policy = store.controller_setting("customer_usage_billing", {})
    if not policy.get("enabled"):
        raise ValueError("canonical Ozone usage billing is disabled")
    accepted = 0
    with store.connect() as db:
        if store.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext('cdn-metering-panel-totals'))")
        else:
            db.execute("BEGIN IMMEDIATE")
        shared_config = store.controller_setting("shared_o3_node", {})
        if not shared_config.get("enabled"):
            raise ValueError("shared O3 runtime is disabled")
        listeners = {
            int(item["host_port"]) for item in shared_config.get("inbounds", [])
            if isinstance(item, dict) and item.get("host_port") is not None
        }
        check_exclusive(db, cutover, listeners)
        db.execute("""CREATE TABLE IF NOT EXISTS shared_o3_cutovers (
            zone_id TEXT NOT NULL, panel_id TEXT NOT NULL, start_ms BIGINT NOT NULL,
            PRIMARY KEY(zone_id,panel_id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS shared_o3_minutes (
            zone_id TEXT NOT NULL, panel_id TEXT NOT NULL, minute BIGINT NOT NULL,
            up BIGINT NOT NULL, down BIGINT NOT NULL, PRIMARY KEY(zone_id,panel_id,minute))""")
        for name, start in sorted(starts.items()):
            panel = str(name)
            owner = db.execute("""
                SELECT 1 FROM customer_billing_panels p JOIN customer_billing_profiles c
                ON p.account_id=c.account_id WHERE p.panel_id=? AND c.enabled=1
            """, (panel,)).fetchone()
            if not owner or panel in policy.get("paused_panel_ids", []):
                raise ValueError("shared panel has no active Ozone billing owner")
            db.execute("INSERT INTO shared_o3_cutovers VALUES (?,?,?) ON CONFLICT DO NOTHING",
                       (LEDGER_ZONE, panel, start * 1000))
            fence = db.execute("SELECT start_ms FROM shared_o3_cutovers WHERE zone_id=? AND panel_id=?",
                               (LEDGER_ZONE, panel)).fetchone()
            if fence["start_ms"] != start * 1000:
                raise ValueError("cutover is immutable")
        for row in rows:
            accepted += apply_minute(store, db, starts[row["panel"]], row)
    return accepted


def apply_minute(store, db, start, row):
    name, minute, up, down = (row[field] for field in ("panel", "minute", "up", "down"))
    panel = str(name)
    if (any(type(n) is not int for n in (minute, up, down)) or minute < start or minute % 60
            or min(up, down) < 0 or not (up or down)):
        raise ValueError("invalid shared usage minute")
    previous = db.execute("SELECT up,down FROM shared_o3_minutes WHERE zone_id=? AND panel_id=? AND minute=?",
                          (LEDGER_ZONE, panel, minute)).fetchone()
    if previous:
        if (previous["up"], previous["down"]) != (up, down):
            raise ValueError("imported usage differs from receipt")
        return 0
    meter = f"shared-o3-fleet-v1:{panel}"
    state = db.execute("SELECT * FROM traffic_meter_state WHERE zone_id=? AND meter_id=?",
                       (ZONE, meter)).fetchone()
    sample_ms = (minute + 60) * 1000 - 1
    if state and (state["counter_epoch"] != EPOCH or state["last_seen_ms"] >= sample_ms):
        raise ValueError("out-of-order shared meter or unexpected epoch")
    counter = {
        "meter_id": meter, "panel_id": panel, "backend_id": "o3-shared-fleet",
        "scope": "shared-xray", "inbound_id": "shared-inbounds", "edge_accounted": True,
        "client_to_backend_bytes": 0, "backend_to_client_bytes": 0,
    }
    payload = {"counter_epoch": EPOCH, "counters": [counter]}
    if not state:
        store.ingest_traffic(ZONE, payload, start * 1000 - 1, db)
    counter["client_to_backend_bytes"] = (state["rx_bytes"] if state else 0) + up
    counter["backend_to_client_bytes"] = (state["tx_bytes"] if state else 0) + down
    if store.ingest_traffic(ZONE, payload, sample_ms, db) != 1:
        raise ValueError("canonical meter rejected shared receipt")
    db.execute("INSERT INTO shared_o3_minutes VALUES (?,?,?,?,?)", (LEDGER_ZONE, panel, minute, up, down))
    return 1


def main():
    payload = json.load(sys.stdin)
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    print(json.dumps({"accepted": import_usage(store, payload["starts"], payload["rows"])}))


if __name__ == "__main__":
    main()
