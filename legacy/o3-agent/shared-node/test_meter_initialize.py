"""Opening an existing ledger must leave the next sample transaction usable."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import controller_meter


class MeterInitializationTests(unittest.TestCase):
    def test_prior_quota_receipts_do_not_leave_transaction_open(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            controller_meter, "DB", Path(directory) / "ledger.db"
        ):
            db = controller_meter.open_ledger()
            db.execute("INSERT INTO quota_outbox(id,panel,user_id,observed_at_ms,bytes) VALUES (?,?,?,?,?)",
                       ("receipt", "panel", "api-panel-1", 1000, 7))
            db.commit()
            db.close()
            db = controller_meter.open_ledger()
            try:
                self.assertFalse(db.in_transaction)
                result = controller_meter.collect_snapshot(db, {
                    "node_id": "node", "epoch": "epoch", "observed_at_ms": 2000,
                    "panels": {"panel": {"users": {}}},
                })
                self.assertEqual(result, {"panel": 0})
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
