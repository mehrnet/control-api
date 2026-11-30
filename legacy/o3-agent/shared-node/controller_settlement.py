"""Finalize closed-minute usage in the pilot's shadow ledger."""

MICRO_USD_PER_TB = 1_750_000
BYTES_PER_TB = 10**12


def initialize(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS minute_receipts (
            panel TEXT NOT NULL, minute INTEGER NOT NULL,
            up INTEGER NOT NULL, down INTEGER NOT NULL,
            rate_micro_usd INTEGER NOT NULL, charge_micro_usd INTEGER NOT NULL,
            carry INTEGER NOT NULL, PRIMARY KEY (panel, minute)
        )
    """)


def finalize(db, before):
    """Return finalized receipt count. Caller holds the node ledger lock."""
    with db:
        pending = db.execute("""
            SELECT u.panel, u.minute, u.up, u.down FROM minute_usage u
            WHERE u.minute < ? AND NOT EXISTS (
                SELECT 1 FROM minute_receipts r WHERE r.panel=u.panel AND r.minute=u.minute
            )
            ORDER BY u.panel, u.minute
        """, (before,)).fetchall()
        for panel, minute, up, down in pending:
            previous = db.execute("""
                SELECT minute, carry FROM minute_receipts
                WHERE panel=? ORDER BY minute DESC LIMIT 1
            """, (panel,)).fetchone()
            if previous and minute <= previous[0]:
                raise ValueError("cannot finalize a minute earlier than an existing receipt")
            charge, carry = divmod(
                (up + down) * MICRO_USD_PER_TB + (previous[1] if previous else 0),
                BYTES_PER_TB,
            )
            db.execute("INSERT INTO minute_receipts VALUES (?, ?, ?, ?, ?, ?, ?)", (
                panel, minute, up, down, MICRO_USD_PER_TB, charge, carry,
            ))
    return len(pending)
