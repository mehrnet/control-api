"""Storage selection shared by standalone reconciliation tools."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

from .postgres_compat import PostgresConnection, create_pool
from .store import Store


def open_controller_store(path: str, *, autocommit: bool = False,
                          read_only: bool = False,
                          initialize_schema: bool = True) -> tuple[Any, Any]:
    """Open authoritative PostgreSQL, with SQLite only as a legacy fallback."""
    database_url = os.getenv("O3_STORAGE_DATABASE_URL", "").strip()
    database_path = Path(path)
    if not database_url and not database_path.is_file():
        raise RuntimeError(
            "controller storage is unavailable: O3_STORAGE_DATABASE_URL is unset "
            "and the SQLite database does not exist"
        )
    if database_url:
        if read_only:
            # Render helpers run frequently and concurrently. Constructing a
            # full Store here reruns schema migrations, takes the global
            # schema advisory lock, and archives route snapshots before a
            # read-only query can begin. The controller process owns schema
            # lifecycle; helpers only need a pooled SQL connection.
            pool = create_pool(database_url)
            connection = PostgresConnection(pool, autocommit=autocommit)
            return None, connection
        store = Store(
            database_path, database_url=database_url,
            initialize_schema=initialize_schema,
        )
        return store, store.connect(autocommit=autocommit)
    connection = sqlite3.connect(
        database_path, isolation_level=None if autocommit else "",
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=30000")
    return None, connection
