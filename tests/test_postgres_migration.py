import sqlite3

from o3_controller.postgres_migration import (
    postgres_ddl,
    rows_digest,
    rows_multiset_digest,
    sqlite_schema,
)


def test_postgres_ddl_translates_sqlite_storage_extensions():
    source = (
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "timestamp_ms INTEGER, ratio REAL, value TEXT) WITHOUT ROWID"
    )
    assert postgres_ddl(source) == (
        "CREATE TABLE events (id BIGSERIAL PRIMARY KEY, timestamp_ms BIGINT, "
        "ratio DOUBLE PRECISION, value TEXT)"
    )


def test_schema_excludes_sqlite_internal_objects():
    connection = sqlite3.connect(":memory:")
    connection.executescript("""
      CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT);
      CREATE INDEX events_value ON events(value);
    """)
    tables, indexes = sqlite_schema(connection)
    assert [name for name, _ddl in tables] == ["events"]
    assert len(indexes) == 1
    assert "BIGSERIAL PRIMARY KEY" in tables[0][1]


def test_rows_digest_is_stable_and_type_aware():
    first = rows_digest([(1, "23", None), (b"x", "", 4.5)])
    second = rows_digest([(1, "23", None), (b"x", "", 4.5)])
    changed = rows_digest([("1", "23", None), (b"x", "", 4.5)])
    assert first == second
    assert changed != first


def test_rows_multiset_digest_is_order_independent_and_duplicate_aware():
    first = rows_multiset_digest([(1, "a"), (2, "b"), (1, "a")])
    reordered = rows_multiset_digest([(1, "a"), (1, "a"), (2, "b")])
    without_duplicate = rows_multiset_digest([(1, "a"), (2, "b")])
    assert first == reordered
    assert first != without_duplicate
