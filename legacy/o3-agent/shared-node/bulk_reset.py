"""Shared O3 quota watermark written within the panel's bulk-reset transaction."""

from time import time_ns

from sqlalchemy import BigInteger, Column, MetaData, Table

watermarks = Table(
    "o3_shared_bulk_reset", MetaData(),
    Column("user_id", BigInteger, primary_key=True),
    Column("reset_at_ms", BigInteger, nullable=False),
)


def record_bulk_reset(db, user_ids):
    # The caller holds the updated user rows until the native reset commits.
    reset_at = (time_ns() + 999_999) // 1_000_000
    for start in range(0, len(user_ids), 500):
        ids = user_ids[start:start + 500]
        db.execute(watermarks.delete().where(watermarks.c.user_id.in_(ids)))
        db.execute(watermarks.insert(), [{"user_id": uid, "reset_at_ms": reset_at} for uid in ids])
