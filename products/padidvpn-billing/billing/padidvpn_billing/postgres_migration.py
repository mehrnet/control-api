"""Utilities for an explicit, verified SQLite to PostgreSQL cutover.

The controller still treats migration as an operator action.  Nothing in this
module changes the live database merely because a PostgreSQL DSN exists.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Iterable, Sequence
from decimal import Decimal
from typing import Any


_AUTOINCREMENT = re.compile(
    r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b", re.IGNORECASE
)
_WITHOUT_ROWID = re.compile(r"\s+WITHOUT\s+ROWID\s*$", re.IGNORECASE)


def quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def postgres_ddl(sqlite_ddl: str) -> str:
    """Translate the deliberately portable subset used by O3's schema."""
    statement = sqlite_ddl.strip().rstrip(";")
    statement = _AUTOINCREMENT.sub("BIGSERIAL PRIMARY KEY", statement)
    # SQLite INTEGER is signed 64-bit and REAL is IEEE-754 double precision.
    # PostgreSQL's similarly named types are only int32 and float32.
    statement = re.sub(r"\bINTEGER\b", "BIGINT", statement, flags=re.IGNORECASE)
    statement = re.sub(r"\bREAL\b", "DOUBLE PRECISION", statement, flags=re.IGNORECASE)
    statement = _WITHOUT_ROWID.sub("", statement)
    # PostgreSQL partial indexes require a boolean expression.  O3 stores
    # booleans as integer values for wire/backward compatibility.
    return statement


def sqlite_schema(connection: sqlite3.Connection) -> tuple[list[tuple[str, str]], list[str]]:
    tables = [
        (str(name), postgres_ddl(str(sql)))
        for name, sql in connection.execute(
            """SELECT name,sql FROM sqlite_master
               WHERE type='table' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
               ORDER BY rowid"""
        )
    ]
    indexes = [
        postgres_ddl(str(sql))
        for (sql,) in connection.execute(
            """SELECT sql FROM sqlite_master
               WHERE type='index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
               ORDER BY rowid"""
        )
    ]
    return tables, indexes


def table_columns(connection: sqlite3.Connection, table: str) -> list[str]:
    return [str(row[1]) for row in connection.execute(
        f"PRAGMA table_info({quote_identifier(table)})"
    )]


def canonical_row(values: Sequence[Any]) -> bytes:
    """Stable cross-engine row representation used by migration verification."""
    fields: list[bytes] = []
    for value in values:
        if value is None:
            encoded = b"N"
        elif isinstance(value, bool):
            encoded = b"I" + (b"1" if value else b"0")
        elif isinstance(value, int):
            encoded = b"I" + str(value).encode()
        elif isinstance(value, (float, Decimal)):
            encoded = b"F" + str(value).encode()
        elif isinstance(value, bytes):
            encoded = b"B" + value.hex().encode()
        else:
            encoded = b"S" + str(value).encode("utf-8", "surrogatepass")
        fields.append(str(len(encoded)).encode() + b":" + encoded)
    return b"|".join(fields) + b"\n"


def rows_digest(rows: Iterable[Sequence[Any]]) -> tuple[int, str]:
    count = 0
    digest = hashlib.sha256()
    for row in rows:
        digest.update(canonical_row(row))
        count += 1
    return count, digest.hexdigest()


def rows_multiset_digest(rows: Iterable[Sequence[Any]]) -> tuple[int, str]:
    """Return an order-independent digest without sorting a whole table.

    A migration must not rely on SQLite and PostgreSQL returning rows in the
    same physical order. Sorting every column made verification of the large
    telemetry tables spill gigabytes of temporary data. Combining two
    independent 256-bit accumulators preserves duplicate rows and lets both
    databases be verified with one streaming scan.
    """
    count = 0
    xor_value = 0
    sum_value = 0
    modulus = 1 << 256
    for row in rows:
        value = int.from_bytes(hashlib.sha256(canonical_row(row)).digest(), "big")
        xor_value ^= value
        sum_value = (sum_value + value) % modulus
        count += 1
    return count, f"{xor_value:064x}{sum_value:064x}"
