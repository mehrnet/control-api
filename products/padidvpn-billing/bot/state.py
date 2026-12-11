"""PadidVPN billing-state database (PostgreSQL).

The bot and the billing API share the PadidVPN billing database. Telegram
transport state stays in the bot's own transport database.
"""
import atexit
import os
import sys

sys.path.insert(0, "/opt/padidvpn/billing")

from padidvpn_billing.postgres_compat import PostgresConnection, create_pool

DATABASE_URL = (
    os.environ.get("PADIDVPN_DATABASE_URL")
    or os.environ.get("O3_DATABASE_URL")
    or ""
).strip()
if not DATABASE_URL:
    raise RuntimeError("PADIDVPN_DATABASE_URL or O3_DATABASE_URL is required")

_pool = create_pool(DATABASE_URL)
atexit.register(_pool.close)


def connect() -> PostgresConnection:
    return PostgresConnection(_pool)
