"""Fleet identities must resolve only within their owning panel."""

import unittest
from time import time_ns

from sqlalchemy import BigInteger, Column, MetaData, String, Table, create_engine, select
from sqlalchemy.orm import Session

from panel_quota import SCALE, apply, metadata, reset_review


class FleetQuotaTests(unittest.TestCase):
    def test_deleted_user_does_not_block_other_usage_and_is_held_once(self):
        engine = create_engine("sqlite://")
        schema = MetaData()
        users = Table("users", schema, Column("id", BigInteger, primary_key=True),
                      Column("username", String), Column("note", String),
                      Column("admin_id", BigInteger), Column("used_traffic", BigInteger))
        admins = Table("admins", schema, Column("id", BigInteger, primary_key=True),
                       Column("usage", BigInteger))
        schema.create_all(engine)
        metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(users.insert().values(id=42, username="alice", used_traffic=0))
        now = time_ns() // 1_000_000
        rows = [{"id": f"{i:064x}", "user_id": f"api-panel-{uid}", "observed_at_ms": now,
                 "interval_start_ms": now - 1, "bytes": amount}
                for i, uid, amount in [(1, 41, 5), (2, 42, 7)]]
        config = {"source": "panel", "allow_panel_identities": True,
                  "coefficient_millionths": SCALE, "admin_usage": "usage"}
        with Session(engine) as db, db.begin():
            result = apply(db, rows, config, users, admins)
            self.assertEqual((result["applied_bytes"], result["reset_review_bytes"]), (7, 5))
        with Session(engine) as db, db.begin():
            result = apply(db, rows, config, users, admins)
            self.assertEqual((result["applied_bytes"], result["reset_review_bytes"]), (0, 0))
            self.assertEqual(db.scalar(select(users.c.used_traffic)), 7)
            self.assertEqual(len(db.execute(select(reset_review)).all()), 1)
        engine.dispose()

    def test_large_batch_and_replay_are_accounted_once(self):
        engine = create_engine("sqlite://")
        schema = MetaData()
        users = Table("users", schema, Column("id", BigInteger, primary_key=True),
                      Column("username", String), Column("note", String),
                      Column("admin_id", BigInteger), Column("used_traffic", BigInteger))
        admins = Table("admins", schema, Column("id", BigInteger, primary_key=True),
                       Column("usage", BigInteger))
        schema.create_all(engine)
        metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(users.insert().values(id=42, username="alice", used_traffic=0))
        now = time_ns() // 1_000_000
        rows = [{"id": f"{i:064x}", "user_id": "api-panel-42", "observed_at_ms": now,
                 "interval_start_ms": now - 1, "bytes": 7} for i in range(1000)]
        config = {"source": "panel", "allow_panel_identities": True,
                  "coefficient_millionths": SCALE, "admin_usage": "usage"}
        with Session(engine) as db, db.begin():
            self.assertEqual(apply(db, rows, config, users, admins)["applied_bytes"], 7000)
        with Session(engine) as db, db.begin():
            self.assertEqual(apply(db, rows, config, users, admins)["applied_bytes"], 0)
            self.assertEqual(db.scalar(select(users.c.used_traffic)), 7000)
        engine.dispose()

    def test_panel_identity_is_idempotent_and_wrong_panel_rejected(self):
        engine = create_engine("sqlite://")
        schema = MetaData()
        users = Table("users", schema, Column("id", BigInteger, primary_key=True),
                      Column("username", String), Column("note", String),
                      Column("admin_id", BigInteger), Column("used_traffic", BigInteger))
        admins = Table("admins", schema, Column("id", BigInteger, primary_key=True),
                       Column("usage", BigInteger))
        schema.create_all(engine)
        metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(users.insert().values(id=42, username="alice", used_traffic=0))
        now = time_ns() // 1_000_000
        row = {"id": "a" * 64, "user_id": "api-panel-42", "observed_at_ms": now,
               "interval_start_ms": now - 1, "bytes": 7}
        config = {"source": "panel", "allow_panel_identities": True,
                  "coefficient_millionths": SCALE, "admin_usage": "usage"}
        with Session(engine) as db, db.begin():
            self.assertEqual(apply(db, [row], config, users, admins)["applied_bytes"], 7)
        with Session(engine) as db, db.begin():
            self.assertEqual(apply(db, [row], config, users, admins)["applied_bytes"], 0)
            self.assertEqual(db.scalar(select(users.c.used_traffic)), 7)
        older = {**row, "id": "c" * 64, "observed_at_ms": now - 2,
                 "interval_start_ms": now - 3, "bytes": 5}
        with Session(engine) as db, db.begin():
            self.assertEqual(apply(db, [older], config, users, admins)["applied_bytes"], 5)
            self.assertEqual(db.scalar(select(users.c.used_traffic)), 12)
        row["id"] = "b" * 64
        row["user_id"] = "api-other-42"
        with Session(engine) as db, db.begin(), self.assertRaises(ValueError):
            apply(db, [row], config, users, admins)
        engine.dispose()


if __name__ == "__main__":
    unittest.main()
