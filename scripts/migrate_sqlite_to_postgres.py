#!/usr/bin/env python3
"""Atomically copy and verify an O3 SQLite database in PostgreSQL.

The destination schema must be empty unless --replace is supplied.  The whole
copy runs in one PostgreSQL transaction, so a failed migration leaves no
partially populated O3 schema.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg

from o3_controller.postgres_migration import (
    quote_identifier,
    rows_digest,
    sqlite_schema,
    table_columns,
)


def destination_tables(connection: psycopg.Connection[Any], schema: str) -> set[str]:
    rows = connection.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema=%s",
        (schema,),
    ).fetchall()
    return {str(row[0]) for row in rows}


def ordered_rows_sql(table: str, columns: list[str]) -> str:
    selected = ",".join(quote_identifier(column) for column in columns)
    # All values are normalized to text by the verifier. Ordering every column
    # makes hashes deterministic even for tables without a primary key.
    order = ",".join(quote_identifier(column) for column in columns)
    return f"SELECT {selected} FROM {quote_identifier(table)} ORDER BY {order}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("sqlite", type=Path)
    parser.add_argument("postgres_dsn", nargs="?", default=os.getenv("O3_DATABASE_URL"))
    parser.add_argument("--schema", default="public")
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--batch-size", type=int, default=2_000)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if not args.postgres_dsn:
        raise SystemExit("postgres_dsn or O3_DATABASE_URL is required")
    if not args.sqlite.is_file():
        raise SystemExit(f"SQLite database does not exist: {args.sqlite}")
    if not args.schema.replace("_", "").isalnum():
        raise SystemExit("schema must contain only letters, digits, and underscores")

    source = sqlite3.connect(f"file:{args.sqlite}?mode=ro", uri=True)
    source.execute("PRAGMA query_only=ON")
    quick_check = str(source.execute("PRAGMA quick_check").fetchone()[0])
    if quick_check != "ok":
        raise SystemExit(f"SQLite integrity check failed: {quick_check}")
    tables, indexes = sqlite_schema(source)
    report: dict[str, Any] = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "source": str(args.sqlite.resolve()),
        "schema": args.schema,
        "sqlite_integrity": quick_check,
        "tables": {},
    }

    schema_ident = quote_identifier(args.schema)
    with psycopg.connect(args.postgres_dsn, autocommit=False) as target:
        # Prevent two operators from migrating into the same database at once.
        target.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"o3-migrate:{args.schema}",))
        existing = destination_tables(target, args.schema)
        if existing and not args.replace:
            raise SystemExit(
                f"destination schema is not empty ({len(existing)} tables); use --replace"
            )
        if args.replace:
            target.execute(f"DROP SCHEMA IF EXISTS {schema_ident} CASCADE")
        target.execute(f"CREATE SCHEMA IF NOT EXISTS {schema_ident}")
        target.execute(f"SET LOCAL search_path TO {schema_ident}")

        for _name, ddl in tables:
            target.execute(ddl)

        for table, _ddl in tables:
            columns = table_columns(source, table)
            names = ",".join(quote_identifier(column) for column in columns)
            placeholders = ",".join("%s" for _ in columns)
            insert = f"INSERT INTO {quote_identifier(table)} ({names}) VALUES ({placeholders})"
            cursor = source.execute(f"SELECT {names} FROM {quote_identifier(table)}")
            copied = 0
            with target.cursor() as writer:
                while batch := cursor.fetchmany(max(1, args.batch_size)):
                    writer.executemany(insert, batch)
                    copied += len(batch)

            source_count, source_hash = rows_digest(
                source.execute(ordered_rows_sql(table, columns))
            )
            target_count, target_hash = rows_digest(
                target.execute(ordered_rows_sql(table, columns))
            )
            if copied != source_count or (source_count, source_hash) != (target_count, target_hash):
                raise RuntimeError(
                    f"verification failed for {table}: "
                    f"source={source_count}/{source_hash} target={target_count}/{target_hash}"
                )
            report["tables"][table] = {"rows": copied, "sha256": source_hash}

        for ddl in indexes:
            target.execute(ddl)

        # BIGSERIAL sequences are not advanced by explicit id insertion.
        serial_rows = target.execute(
            """SELECT table_name,column_name
               FROM information_schema.columns
               WHERE table_schema=%s AND column_default LIKE 'nextval(%%'""",
            (args.schema,),
        ).fetchall()
        for table, column in serial_rows:
            table_ref = f"{schema_ident}.{quote_identifier(str(table))}"
            column_ident = quote_identifier(str(column))
            target.execute(
                "SELECT setval(pg_get_serial_sequence(%s,%s), "
                f"COALESCE((SELECT MAX({column_ident}) FROM {table_ref}),1), "
                f"EXISTS(SELECT 1 FROM {table_ref}))",
                (f"{args.schema}.{table}", str(column)),
            )

    source.close()
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    report["status"] = "verified"
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded)
        args.report.chmod(0o600)
    print(encoded, end="")


if __name__ == "__main__":
    main()
