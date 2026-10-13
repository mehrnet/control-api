"""Storage selection shared by standalone reconciliation tools."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

from .store import Store


def open_controller_store(path: str, *, autocommit: bool = False) -> tuple[Any, Any]:
    """Open authoritative PostgreSQL, with SQLite only as a legacy fallback."""
    database_url = os.getenv("O3_STORAGE_DATABASE_URL", "").strip()
    database_path = Path(path)
    if not database_url and not database_path.is_file():
        raise RuntimeError(
            "controller storage is unavailable: O3_STORAGE_DATABASE_URL is unset "
            "and the SQLite database does not exist"
        )
    if database_url:
        store = Store(database_path, database_url=database_url)
        return store, store.connect(autocommit=autocommit)
    connection = sqlite3.connect(
        database_path, isolation_level=None if autocommit else "",
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=30000")
    return None, connection
