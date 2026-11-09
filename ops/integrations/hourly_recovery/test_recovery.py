from pathlib import Path
import tempfile
import unittest

from o3_controller.store import Store
from apply import apply_entry, initialize
from model import HOUR, allocate, shortfall


class RecoveryTests(unittest.TestCase):
    def test_hour_skew_cannot_overbill_whole_window(self):
        self.assertEqual(shortfall({0: 100, 1: 90}, {0: 90, 1: 100}), {0: 0, 1: 0})
        result = shortfall({0: 100, 1: 100}, {0: 50, 1: 120})
        self.assertEqual(sum(result.values()), 30)
        self.assertEqual(result[0], 30)

    def test_directions_never_add_bytes(self):
        self.assertEqual(sum(allocate(101, 40, 80)), 101)
        with self.assertRaises(ValueError): allocate(121, 40, 80)

    def test_replay_is_once_and_live_timestamp_stays_fresh(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(Path(root) / 'test.sqlite3')
            initialize(store)
            # Establish a fresh real meter, independent of the historical hour.
            value = {'meter_id': 'real', 'panel_id': 'aex', 'edge_accounted': True,
                     'client_to_backend_bytes': 0, 'backend_to_client_bytes': 0}
            store.ingest_traffic('zone', {'counter_epoch': 'real', 'counters': [value]}, 4*HOUR)
            value['backend_to_client_bytes'] = 100
            store.ingest_traffic('zone', {'counter_epoch': 'real', 'counters': [value]}, 4*HOUR+30000)
            entry = {'panel_id': 'aex', 'zone_id': 'zone', 'hour_ms': HOUR,
                     'source_up': 100, 'source_down': 300, 'recorded_bytes': 0,
                     'add_bytes': 400, 'node_ids': ['123']}
            self.assertEqual(apply_entry(store, entry, 'sealed-evidence'), 400)
            self.assertEqual(apply_entry(store, entry, 'sealed-evidence'), 0)
            with store.connect() as db:
                total = db.execute("SELECT * FROM panel_traffic_totals WHERE panel_id='aex'").fetchone()
                self.assertEqual(total['rx_bytes']+total['tx_bytes'], 500)
                self.assertEqual(total['last_seen_ms'], 4*HOUR+30000)
                row = db.execute("SELECT sum(rx_bytes+tx_bytes) AS bytes FROM traffic_meter_5m WHERE bucket_ms>=? AND bucket_ms<?", (HOUR,2*HOUR)).fetchone()
                self.assertEqual(row['bytes'],400)
            with self.assertRaisesRegex(ValueError,'different source'):
                apply_entry(store,entry,'changed-evidence')

    def test_changed_hour_refuses_correction(self):
        with tempfile.TemporaryDirectory() as root:
            store=Store(Path(root)/'test.sqlite3');initialize(store)
            entry={'panel_id':'aex','zone_id':'zone','hour_ms':HOUR,'source_up':1,
                   'source_down':1,'recorded_bytes':1,'add_bytes':1,'node_ids':['123']}
            with self.assertRaisesRegex(ValueError,'changed since planning'):
                apply_entry(store,entry,'evidence')


if __name__ == '__main__': unittest.main()
