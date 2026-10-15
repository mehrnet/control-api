"""Stable, non-semantic public identifiers used by browser routes."""
from __future__ import annotations

import secrets
from typing import Any

ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
PUBLIC_ID_LENGTH = 6


def new_public_id() -> str:
    value = secrets.randbelow(36 ** PUBLIC_ID_LENGTH)
    result = ""
    for _ in range(PUBLIC_ID_LENGTH):
        value, remainder = divmod(value, 36)
        result = ALPHABET[remainder] + result
    return result


def allocate_public_id(db: Any, table: str, *, column: str = "short_id") -> str:
    if not table.replace("_", "").isalnum() or not column.replace("_", "").isalnum():
        raise ValueError("unsafe public ID table or column")
    for _ in range(128):
        candidate = new_public_id()
        if not db.execute(f"SELECT 1 FROM {table} WHERE {column}=?", (candidate,)).fetchone():
            return candidate
    raise RuntimeError(f"could not allocate a unique public ID for {table}")


def ensure_public_ids(db: Any, table: str, primary_key: str, *, column: str = "short_id") -> None:
    names = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
    if column not in names:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    rows = db.execute(
        f"SELECT {primary_key} FROM {table} WHERE {column} IS NULL OR {column}=''"
    ).fetchall()
    for row in rows:
        db.execute(
            f"UPDATE {table} SET {column}=? WHERE {primary_key}=?",
            (allocate_public_id(db, table, column=column), row[primary_key]),
        )
    db.execute(
        f"CREATE UNIQUE INDEX IF NOT EXISTS {table}_{column}_unique ON {table}({column})"
    )
