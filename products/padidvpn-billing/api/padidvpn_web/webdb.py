"""Read-only access to the PadidVPN web accounts database (PostgreSQL)."""
import atexit
import os
import sys

sys.path.insert(0, "/opt/padidvpn/billing")

from padidvpn_billing.postgres_compat import PostgresConnection, create_pool

URL = (os.environ.get("PADIDVPN_WEB_DATABASE_URL") or "").strip()
if not URL:
    raise RuntimeError("PADIDVPN_WEB_DATABASE_URL is required")

_pool = create_pool(URL)
atexit.register(_pool.close)


def connect():
    return PostgresConnection(_pool)
