"""Apply one shared O3 quota batch inside the owning panel's database."""

import asyncio
import hashlib
import json
import re
import sys
from collections import defaultdict
from datetime import timezone

from sqlalchemy import BigInteger, Column, MetaData, String, Table, func, select, update
from sqlalchemy.exc import IntegrityError

NOTE = "DE4 shared O3 pilot (synthetic)"
USERNAME = "o3sharedpilot"
SCALE = 1_000_000
MAX_BATCH = 1000

metadata = MetaData()
bulk_resets = Table(
    "o3_shared_bulk_reset", metadata,
    Column("user_id", BigInteger, primary_key=True),
    Column("reset_at_ms", BigInteger, nullable=False),
)
receipts = Table(
    "o3_shared_quota_receipts", metadata,
    Column("id", String(64), primary_key=True),
    Column("digest", String(64), nullable=False),
)
progress = Table(
    "o3_shared_quota_progress", metadata,
    Column("identity", String(128), primary_key=True),
    Column("carry", BigInteger, nullable=False),
    Column("observed_at_ms", BigInteger, nullable=False),
)
reset_review = Table(
    "o3_shared_quota_reset_review", metadata,
    Column("id", String(64), primary_key=True),
    Column("identity", String(128), nullable=False),
    Column("reset_at_ms", BigInteger, nullable=False),
    Column("interval_start_ms", BigInteger),
    Column("observed_at_ms", BigInteger, nullable=False),
    Column("bytes", BigInteger, nullable=False),
)


def validate(rows, identities):
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_BATCH:
        raise ValueError("invalid batch size")
    keys = set()
    for row in rows:
        if (set(row) - {"interval_start_ms"} != {"id", "user_id", "observed_at_ms", "bytes"}
                or row["user_id"] not in identities):
            raise ValueError("event outside panel enrollment")
        key = row["id"]
        if not re.fullmatch(r"[a-f0-9]{64}", key) or key in keys:
            raise ValueError("invalid or duplicate receipt ID")
        if type(row["bytes"]) is not int or not 0 < row["bytes"] <= 10**11:
            raise ValueError("invalid usage delta")
        if type(row["observed_at_ms"]) is not int or not 0 < row["observed_at_ms"] < 2**53:
            raise ValueError("invalid observation time")
        start = row.get("interval_start_ms")
        if start is not None and (type(start) is not int or not 0 < start < row["observed_at_ms"]):
            raise ValueError("invalid observation interval")
        keys.add(key)


def apply(db, rows, config, users, admins, resets=None):
    pins = dict(config.get("enrolled_users", {}))
    canary = config.get("identity")
    if canary:
        pins[canary] = {"db_user_id": config["db_user_id"], "username": USERNAME}
    if config.get("allow_panel_identities"):
        prefix = "api-" + config["source"] + "-"
        for row in rows:
            identity = row.get("user_id", "")
            if not identity.startswith(prefix) or not identity[len(prefix):].isdigit():
                raise ValueError("invalid panel database identity")
            db_id = int(identity[len(prefix):])
            if db_id <= 0:
                raise ValueError("invalid panel database identity")
            pins.setdefault(identity, {"db_user_id": db_id})
    if len({pin["db_user_id"] for pin in pins.values()}) != len(pins):
        raise ValueError("multiple identities mapped to one database user")
    coefficient = config["coefficient_millionths"]
    if type(coefficient) is not int or not 0 < coefficient <= 10 * SCALE:
        raise ValueError("invalid quota coefficient")
    validate(rows, pins)
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["user_id"]].append(row)
    if db.bind.dialect.name == "sqlite":
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
    total = held = 0
    for identity in sorted(grouped, key=lambda key: pins[key]["db_user_id"]):
        pin = pins[identity]
        query = select(users.c.id, users.c.admin_id).where(users.c.id == pin["db_user_id"])
        if "username" in pin:
            query = query.where(users.c.username == pin["username"])
        if identity == canary:
            query = query.where(users.c.note == NOTE)
        user = db.execute(query.with_for_update()).one_or_none()
        applied, reviewed = apply_user(db, grouped[identity], identity, user, config, users, admins, resets)
        total += applied
        held += reviewed
    return {"ids": [row["id"] for row in rows], "applied_bytes": total, "reset_review_bytes": held}


def apply_user(db, rows, identity, user, config, users, admins, resets):
    coefficient = config["coefficient_millionths"]
    if user is None:
        # A user can be deleted after traffic was observed. Preserve these
        # receipts for review, instead of blocking every other user's quota.
        known = dict(db.execute(select(receipts.c.id, receipts.c.digest).where(
            receipts.c.id.in_([row["id"] for row in rows])
        )).all())
        entries = []
        held = 0
        for row in rows:
            digest = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
            if row["id"] in known:
                if known[row["id"]] != digest:
                    raise ValueError("receipt replay payload differs")
                continue
            db.execute(reset_review.insert().values(
                id=row["id"], identity=identity, reset_at_ms=0,
                interval_start_ms=row.get("interval_start_ms"),
                observed_at_ms=row["observed_at_ms"], bytes=row["bytes"],
            ))
            held += row["bytes"]
            entries.append({"id": row["id"], "digest": digest})
        if entries:
            db.execute(receipts.insert(), entries)
        return 0, held
    prior = db.execute(select(progress).where(progress.c.identity == identity)).mappings().one_or_none()
    carry = prior["carry"] if prior else 0
    observed = prior["observed_at_ms"] if prior else 0
    latest_reset = db.execute(select(func.max(resets.c.reset_at)).where(
        resets.c.user_id == user.id,
    )).scalar_one() if resets is not None else None
    reset_at = int(latest_reset.replace(tzinfo=latest_reset.tzinfo or timezone.utc).timestamp() * 1000
                   ) if latest_reset else 0
    bulk_reset_at = db.execute(select(bulk_resets.c.reset_at_ms).where(
        bulk_resets.c.user_id == user.id,
    ).with_for_update()).scalar_one_or_none()
    reset_at = max(reset_at, bulk_reset_at or 0)
    if reset_at > observed:
        carry = 0
    known = dict(db.execute(select(receipts.c.id, receipts.c.digest).where(
        receipts.c.id.in_([row["id"] for row in rows])
    )).all())
    total = 0
    held = 0
    entries = []
    for row in sorted(rows, key=lambda row: (row["observed_at_ms"], row["id"])):
        digest = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        if row["id"] in known:
            if known[row["id"]] != digest:
                raise ValueError("receipt replay payload differs")
            continue
        # Independent nodes can deliver their receipts in either order. Receipt
        # IDs make replays idempotent; the reset interval check below decides
        # whether a delayed delta belongs to the current quota period.
        observed = max(observed, row["observed_at_ms"])
        start = row.get("interval_start_ms")
        if reset_at and (start is None or start < reset_at):
            db.execute(reset_review.insert().values(
                id=row["id"], identity=identity, reset_at_ms=reset_at, interval_start_ms=start,
                observed_at_ms=observed, bytes=row["bytes"],
            ))
            held += row["bytes"]
        else:
            delta, carry = divmod(row["bytes"] * coefficient + carry, SCALE)
            total += delta
        entries.append({"id": row["id"], "digest": digest})
    if entries:
        db.execute(receipts.insert(), entries)
        values = {"carry": carry, "observed_at_ms": observed}
        if prior:
            db.execute(progress.update().where(progress.c.identity == identity).values(**values))
        else:
            db.execute(progress.insert().values(identity=identity, **values))
    if total:
        db.execute(update(users).where(users.c.id == user.id).values(
            used_traffic=func.coalesce(users.c.used_traffic, 0) + total,
        ))
        if user.admin_id is not None:
            admin_usage = admins.c[config["admin_usage"]]
            db.execute(update(admins).where(admins.c.id == user.admin_id).values({
                admin_usage: func.coalesce(admin_usage, 0) + total,
            }))
    return total, held


def sync_apply(rows, config):
    from app.db.base import SessionLocal
    from app.db.models import Admin, User, UserUsageResetLogs

    with SessionLocal.begin() as session:
        return apply(session, rows, config, User.__table__, Admin.__table__, UserUsageResetLogs.__table__)


async def async_apply(rows, config):
    from app.db.base import SessionLocal, engine
    from app.db.models import Admin, User, UserUsageResetLogs

    try:
        async with SessionLocal.begin() as session:
            return await session.run_sync(
                apply, rows, config, User.__table__, Admin.__table__, UserUsageResetLogs.__table__,
            )
    finally:
        await engine.dispose()


def main():
    # This config comes from the fixed receiver command, never the caller.
    config = json.loads(sys.argv[1])
    if sys.argv[2:] == ["--initialize"]:
        from app.db.base import engine
        from app.db.models import Admin, User, UserUsageResetLogs

        if config.get("admin_usage") and config["admin_usage"] not in Admin.__table__.c:
            raise ValueError("configured admin usage column is absent")
        if UserUsageResetLogs.__table__.c.get("reset_at") is None:
            raise ValueError("quota reset watermark is unsupported")

        def initialize(connection):
            metadata.create_all(connection)
            users = User.__table__
            return connection.execute(select(users.c.id).where(
                users.c.username == USERNAME, users.c.note == NOTE,
            )).scalar_one()

        async def initialize_async():
            try:
                async with engine.begin() as connection:
                    return await connection.run_sync(initialize)
            finally:
                await engine.dispose()

        if config["platform"] == "marzyar":
            with engine.begin() as connection:
                user_id = initialize(connection)
        else:
            user_id = asyncio.run(initialize_async())
        print(json.dumps({"db_user_id": user_id}))
        return
    rows = json.load(sys.stdin)
    run = sync_apply if config["platform"] == "marzyar" else lambda rows, config: asyncio.run(
        async_apply(rows, config)
    )
    try:
        result = run(rows, config)
    except IntegrityError:
        # Another delivery may have won. Read and verify the durable receipts.
        result = run(rows, config)
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
