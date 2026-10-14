"""Small DB-API compatibility layer used during the PostgreSQL cutover.

The O3 store predates the PostgreSQL backend and intentionally uses a narrow
SQLite SQL subset.  Keeping the translation at the connection boundary lets
the store retain one set of well-tested queries while PostgreSQL becomes the
authoritative runtime database.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import psycopg
    from psycopg_pool import ConnectionPool


_SERIAL_TABLES = {
    "scans", "changes", "notification_destinations",
    "notification_delivery_logs", "controller_operation_events",
    "certificate_events", "o3_zone_identity_events", "probe_runs",
    "probe_vantage_reports", "route_plans", "traffic_meter_anomalies",
    "access_log_gaps", "o3_node_incarnation_events",
}

_REPLACE_KEYS = {
    "zone_telemetry_samples": ("zone_id", "collected_at_ms"),
    "probe_results": ("run_id", "source_zone", "target_zone"),
    "panel_snapshots": ("scan_id", "panel_id"),
    "nodes": ("scan_id", "panel_id", "node_id"),
    "egress_outbounds": ("scan_id", "panel_id", "core_id", "outbound_tag"),
    "egress_targets": (
        "scan_id", "panel_id", "core_id", "outbound_tag", "target_index",
    ),
    "inbound_egress_bindings": ("scan_id", "panel_id", "core_id", "inbound_tag"),
    "inbounds": ("scan_id", "panel_id", "core_id", "tag"),
    "hosts": ("scan_id", "panel_id", "host_id"),
    "o3_panel_node_registrations": ("zone_id", "panel_id", "container_name"),
}

_TABLE_COLUMNS = {
    "probe_results": (
        "run_id", "source_zone", "target_zone", "sent", "received", "loss_pct",
        "min_ms", "average_ms", "median_ms", "p95_ms", "max_ms", "error",
    ),
    "panel_snapshots": ("scan_id", "panel_id", "name", "status", "payload", "error"),
    "nodes": (
        "scan_id", "panel_id", "node_id", "name", "address", "port", "status", "payload",
    ),
    "egress_outbounds": (
        "scan_id", "panel_id", "core_id", "outbound_tag", "protocol", "kind",
    ),
    "egress_targets": (
        "scan_id", "panel_id", "core_id", "outbound_tag", "target_index",
        "address", "port", "network",
    ),
    "inbound_egress_bindings": (
        "scan_id", "panel_id", "core_id", "inbound_tag", "resolution",
        "primary_outbound_tag", "candidate_outbound_tags", "reason",
    ),
    "inbounds": (
        "scan_id", "panel_id", "core_id", "core_name", "tag", "listen", "port",
        "protocol", "network", "security", "payload",
    ),
    "hosts": (
        "scan_id", "panel_id", "host_id", "remark", "address", "port", "inbound_tag", "payload",
    ),
}


class CompatRow(Mapping[str, Any]):
    """A row supporting both SQLite-style numeric and named indexing."""

    def __init__(self, columns: tuple[str, ...], values: tuple[Any, ...]):
        self._columns = columns
        self._values = values
        self._index = {name: index for index, name in enumerate(columns)}

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return self._values[self._index[key]]

    def __iter__(self) -> Iterator[str]:
        return iter(self._columns)

    def __len__(self) -> int:
        return len(self._columns)

    def keys(self) -> tuple[str, ...]:
        return self._columns


def _qmarks(sql: str) -> str:
    output: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(sql):
        char = sql[index]
        if quote:
            output.append("%%" if char == "%" else char)
            if char == quote:
                if index + 1 < len(sql) and sql[index + 1] == quote:
                    output.append(sql[index + 1])
                    index += 1
                else:
                    quote = None
        elif char in {"'", '"'}:
            quote = char
            output.append(char)
        elif char == "?":
            output.append("%s")
        elif char == "%":
            # Statements entering this adapter use SQLite's qmark style, so
            # any pre-existing percent sign is SQL text rather than a Psycopg
            # placeholder. Escape LIKE patterns and modulo operators before
            # introducing our own ``%s`` placeholders above.
            output.append("%%")
        else:
            output.append(char)
        index += 1
    return "".join(output)


def _replace_upsert(sql: str) -> str:
    match = re.search(
        r"INSERT\s+OR\s+REPLACE\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?",
        sql, re.IGNORECASE | re.DOTALL,
    )
    if not match:
        return sql
    table = match.group(1)
    keys = _REPLACE_KEYS.get(table)
    if not keys:
        raise RuntimeError(f"PostgreSQL replacement keys are not defined for {table}")
    if match.group(2):
        columns = tuple(value.strip().strip('"') for value in match.group(2).split(','))
    else:
        columns = _TABLE_COLUMNS[table]
    updates = [column for column in columns if column not in keys]
    statement = sql[:match.start()] + re.sub(
        r"INSERT\s+OR\s+REPLACE", "INSERT", sql[match.start():], count=1,
        flags=re.IGNORECASE,
    )
    conflict = ",".join(keys)
    if updates:
        assignments = ",".join(f'{column}=EXCLUDED.{column}' for column in updates)
        statement = statement.rstrip().rstrip(";") + f" ON CONFLICT ({conflict}) DO UPDATE SET {assignments}"
    else:
        statement = statement.rstrip().rstrip(";") + f" ON CONFLICT ({conflict}) DO NOTHING"
    return statement


def translate_sql(sql: str) -> tuple[str, bool]:
    statement = sql.strip()
    if statement.upper() == "BEGIN IMMEDIATE":
        # SQLite's immediate transaction is used by the job claimer as a
        # cross-process writer mutex. A transaction-scoped advisory lock keeps
        # the same guarantee for active/standby PostgreSQL workers.
        return "SELECT pg_advisory_xact_lock(hashtext('o3-store-immediate'))", False
    table_info = re.fullmatch(r"PRAGMA\s+table_info\(([^)]+)\)", statement,
                              flags=re.IGNORECASE)
    if table_info:
        table = table_info.group(1).strip().strip('"')
        return (
            "SELECT ordinal_position-1 AS cid,column_name AS name,data_type AS type,"
            "CASE WHEN is_nullable='NO' THEN 1 ELSE 0 END AS notnull,"
            "column_default AS dflt_value,0 AS pk FROM information_schema.columns "
            "WHERE table_schema=current_schema() AND table_name=%s ORDER BY ordinal_position",
            False,
        )
    statement = _replace_upsert(statement)
    ignored = bool(re.search(r"INSERT\s+OR\s+IGNORE", statement, re.IGNORECASE))
    if ignored:
        statement = re.sub(r"INSERT\s+OR\s+IGNORE", "INSERT", statement, count=1,
                           flags=re.IGNORECASE)
        statement = statement.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"

    # Bounded deletes use SQLite's hidden rowid. PostgreSQL's ctid provides
    # the same safe, transaction-local purpose for these maintenance batches.
    statement = re.sub(r"\browid\b", "ctid", statement, flags=re.IGNORECASE)
    statement = statement.replace(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='container_ip_allocations'",
        "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() "
        "AND table_name='container_ip_allocations'",
    )
    statement = re.sub(
        r"json_extract\((before_payload|after_payload),'\$\.core_config_id'\)",
        r"(\1::jsonb ->> 'core_config_id')", statement,
    )
    statement = statement.replace(" IS NOT ", " IS DISTINCT FROM ")
    statement = re.sub(
        r"CAST\(host_id\s+AS\s+INTEGER\)",
        "CASE WHEN host_id ~ '^[0-9]+$' THEN host_id::bigint ELSE 0 END",
        statement, flags=re.IGNORECASE,
    )

    # SQLite exposes scalar min/max under the aggregate names. These are the
    # scalar forms used by O3's UPSERT and scheduling statements.
    replacements = {
        "min(first_seen_ms,excluded.first_seen_ms)": "LEAST(first_seen_ms,excluded.first_seen_ms)",
        "max(last_seen_ms,excluded.last_seen_ms)": "GREATEST(last_seen_ms,excluded.last_seen_ms)",
        "min(access_log_hourly_dest.first_seen_ms,excluded.first_seen_ms)": "LEAST(access_log_hourly_dest.first_seen_ms,excluded.first_seen_ms)",
        "max(access_log_hourly_dest.last_seen_ms,excluded.last_seen_ms)": "GREATEST(access_log_hourly_dest.last_seen_ms,excluded.last_seen_ms)",
        "max(last_sequence,excluded.last_sequence)": "GREATEST(last_sequence,excluded.last_sequence)",
        "max(priority,?)": "GREATEST(priority,?)",
        "max(1,coalesce(sample_count,1))": "GREATEST(1,coalesce(sample_count,1))",
        "min(h.first_seen_ms,l.first_seen_ms)": "LEAST(h.first_seen_ms,l.first_seen_ms)",
    }
    for old, new in replacements.items():
        statement = statement.replace(old, new)

    # SQLite's scalar min/max accept multiple arguments, while PostgreSQL
    # reserves min/max for aggregates. O3 uses the two-argument scalar form
    # in UPSERT accumulators; translate every such excluded-row comparison
    # instead of maintaining a fragile per-table list.
    statement = re.sub(
        r"\bmin\(([^(),]+),\s*(excluded\.[^)]+)\)",
        r"LEAST(\1,\2)", statement, flags=re.IGNORECASE,
    )
    statement = re.sub(
        r"\bmax\(([^(),]+),\s*(excluded\.[^)]+)\)",
        r"GREATEST(\1,\2)", statement, flags=re.IGNORECASE,
    )

    returning = False
    insert = re.match(r"INSERT\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)", statement, re.IGNORECASE)
    if insert and insert.group(1) in _SERIAL_TABLES and " RETURNING " not in statement.upper():
        statement = statement.rstrip().rstrip(";") + " RETURNING id"
        returning = True
    return _qmarks(statement), returning


class PostgresCursor:
    def __init__(self, cursor: Any, *, lastrowid: int | None = None):
        self._cursor = cursor
        self.lastrowid = lastrowid

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    def _row(self, values: tuple[Any, ...] | None) -> CompatRow | None:
        if values is None:
            return None
        columns = tuple(item.name for item in (self._cursor.description or ()))
        return CompatRow(columns, tuple(values))

    def fetchone(self) -> CompatRow | None:
        return self._row(self._cursor.fetchone())

    def fetchall(self) -> list[CompatRow]:
        return [self._row(row) for row in self._cursor.fetchall()]  # type: ignore[misc]

    def __iter__(self) -> Iterator[CompatRow]:
        for row in self._cursor:
            wrapped = self._row(row)
            if wrapped is not None:
                yield wrapped


class PostgresConnection:
    def __init__(self, pool: "ConnectionPool[Any]", *, autocommit: bool = False):
        self._pool = pool
        self._connection = pool.getconn(timeout=5)
        self._autocommit = autocommit
        self._connection.autocommit = autocommit
        self._closed = False

    def __enter__(self) -> "PostgresConnection":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        self.close()

    def execute(self, sql: str, parameters: Any = None) -> PostgresCursor:
        pragma_table = re.fullmatch(r"\s*PRAGMA\s+table_info\(([^)]+)\)\s*", sql,
                                    flags=re.IGNORECASE)
        statement, returning = translate_sql(sql)
        if not statement:
            cursor = self._connection.cursor()
            return PostgresCursor(cursor)
        bound = (pragma_table.group(1).strip().strip('"'),) if pragma_table else (parameters or ())
        cursor = self._connection.execute(statement, bound)
        lastrowid = None
        if returning:
            row = cursor.fetchone()
            lastrowid = int(row[0]) if row else None
        return PostgresCursor(cursor, lastrowid=lastrowid)

    def executemany(self, sql: str, parameters: Any) -> PostgresCursor:
        statement, returning = translate_sql(sql)
        if returning:
            raise RuntimeError("executemany cannot be used with a generated RETURNING clause")
        cursor = self._connection.cursor()
        cursor.executemany(statement, parameters)
        return PostgresCursor(cursor)

    def executescript(self, sql: str) -> None:
        from .postgres_migration import postgres_ddl
        # O3 schema scripts do not contain procedural bodies or semicolons in
        # string literals; a bounded split keeps this adapter intentionally
        # small and reviewable.
        for item in sql.split(";"):
            statement = item.strip()
            if not statement or statement.upper().startswith("PRAGMA "):
                continue
            self._connection.execute(postgres_ddl(statement))

    def commit(self) -> None:
        self._connection.commit()

    def rollback(self) -> None:
        self._connection.rollback()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if not self._autocommit:
                self._connection.rollback()
            if self._autocommit:
                self._connection.autocommit = False
            self._pool.putconn(self._connection)


def create_pool(dsn: str) -> "ConnectionPool[Any]":
    from psycopg_pool import ConnectionPool
    return ConnectionPool(
        conninfo=dsn,
        min_size=1,
        max_size=12,
        timeout=5,
        kwargs={"autocommit": False, "connect_timeout": 5},
        open=True,
        name="o3-store",
    )
