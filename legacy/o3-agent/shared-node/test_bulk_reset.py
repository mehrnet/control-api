"""Check both commit orders for a quota delivery racing a bulk reset."""

import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import time_ns

from sqlalchemy import BigInteger, Column, MetaData, String, Table, create_engine, select
from sqlalchemy.orm import Session

from bulk_reset import record_bulk_reset
from panel_quota import NOTE, SCALE, USERNAME, apply, metadata, reset_review


class BulkResetRace(unittest.TestCase):
    def test_commit_orders(self):
        for first in ("reset", "delivery"):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as directory:
                self.run_race(Path(directory) / "panel.db", first)

    def run_race(self, path, first):
        engine = create_engine(f"sqlite:///{path}")
        schema = MetaData()
        users = Table("users", schema, Column("id", BigInteger, primary_key=True),
                      Column("username", String), Column("note", String),
                      Column("admin_id", BigInteger), Column("used_traffic", BigInteger))
        admins = Table("admins", schema, Column("id", BigInteger, primary_key=True),
                       Column("usage", BigInteger))
        schema.create_all(engine)
        metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(users.insert().values(id=1, username=USERNAME, note=NOTE, used_traffic=3))
        now = time_ns() // 1_000_000
        row = dict(id="f" * 64, user_id="u", observed_at_ms=now, interval_start_ms=now-10, bytes=7)
        config = dict(identity="u", db_user_id=1, coefficient_millionths=SCALE, admin_usage="usage")
        contender = threading.Event()

        def execute(action, db):
            if action == "reset":
                db.execute(users.update().where(users.c.id == 1).values(used_traffic=0))
                record_bulk_reset(db, [1])
            else:
                apply(db, [row], config, users, admins)

        def second():
            with Session(engine) as db, db.begin():
                contender.set()
                execute("delivery" if first == "reset" else "reset", db)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with Session(engine) as db, db.begin():
                execute(first, db)
                result = pool.submit(second)
                self.assertTrue(contender.wait(5))
            result.result(timeout=10)
        with Session(engine) as db, db.begin():
            self.assertEqual(apply(db, [row], config, users, admins)["applied_bytes"], 0)
            self.assertEqual(db.scalar(select(users.c.used_traffic)), 0)
            self.assertEqual(db.scalar(select(reset_review.c.bytes)), 7 if first == "reset" else None)
        engine.dispose()


if __name__ == "__main__":
    unittest.main()
