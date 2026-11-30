"""Ensure fleet receipts can coexist with the live DE4 pilot."""

import sqlite3
import unittest

import canonical_usage as usage


class Store:
    def __init__(self):
        self.calls = []

    def ingest_traffic(self, zone, payload, timestamp, db):
        self.calls.append((zone, timestamp))
        return 1


class FleetReceiptTests(unittest.TestCase):
    def test_fleet_and_pilot_minutes_do_not_share_a_receipt_key(self):
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE shared_o3_minutes (zone_id TEXT, panel_id TEXT, minute INTEGER, up INTEGER, down INTEGER, PRIMARY KEY(zone_id,panel_id,minute))")
        db.execute("CREATE TABLE traffic_meter_state (zone_id TEXT, meter_id TEXT, counter_epoch TEXT, last_seen_ms INTEGER, rx_bytes INTEGER, tx_bytes INTEGER)")
        minute = 1_800_000_000
        db.execute("INSERT INTO shared_o3_minutes VALUES (?,?,?,?,?)", (usage.ZONE, "n9ne", minute, 3, 5))
        store = Store()
        row = {"panel": "n9ne", "minute": minute, "up": 7, "down": 11}
        self.assertEqual(usage.apply_minute(store, db, minute, row), 1)
        self.assertEqual(usage.apply_minute(store, db, minute, row), 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM shared_o3_minutes").fetchone()[0], 2)
        self.assertEqual(len(store.calls), 2)


if __name__ == "__main__":
    unittest.main()
