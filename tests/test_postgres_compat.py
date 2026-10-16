from o3_controller.postgres_compat import CompatRow, translate_sql
from o3_controller.store import PANEL_REGISTRY_MIGRATIONS, Store


def test_qmark_translation_preserves_quoted_question_marks():
    sql, returning = translate_sql("SELECT '?' AS literal,value FROM things WHERE id=?")
    assert sql == "SELECT '?' AS literal,value FROM things WHERE id=%s"
    assert returning is False


def test_qmark_translation_escapes_literal_percent_signs_for_psycopg():
    sql, returning = translate_sql(
        "SELECT * FROM routes WHERE name NOT LIKE 'external:%' "
        "AND id=? AND port % 10=0"
    )
    assert sql == (
        "SELECT * FROM routes WHERE name NOT LIKE 'external:%%' "
        "AND id=%s AND port %% 10=0"
    )
    assert returning is False


def test_ignore_translation_uses_postgres_conflict_clause():
    sql, returning = translate_sql(
        "INSERT OR IGNORE INTO o3_cells(cell_id,name) VALUES (?,?)"
    )
    assert sql == "INSERT INTO o3_cells(cell_id,name) VALUES (%s,%s) ON CONFLICT DO NOTHING"
    assert returning is False


def test_replace_translation_updates_non_key_columns():
    sql, returning = translate_sql(
        "INSERT OR REPLACE INTO panel_snapshots VALUES (?,?,?,?,?,?)"
    )
    assert sql.startswith("INSERT INTO panel_snapshots VALUES (%s,%s,%s,%s,%s,%s)")
    assert "ON CONFLICT (scan_id,panel_id) DO UPDATE SET" in sql
    assert "payload=EXCLUDED.payload" in sql
    assert returning is False


def test_serial_insert_returns_id():
    sql, returning = translate_sql(
        "INSERT INTO scans(started_at,status) VALUES (?,?)"
    )
    assert sql.endswith("RETURNING id")
    assert returning is True


def test_probe_vantage_insert_returns_generated_report_id():
    sql, returning = translate_sql(
        "INSERT INTO probe_vantage_reports(vantage_id,checked_at_ms) VALUES (?,?)"
    )
    assert sql.endswith("RETURNING id")
    assert returning is True


def test_hop_counter_upsert_keeps_an_explicit_conflict_target():
    sql, returning = translate_sql(
        "INSERT INTO access_log_hop_5s(bucket_ms,zone_id) VALUES (?,?) "
        "ON CONFLICT(bucket_ms,zone_id) DO UPDATE SET "
        "connection_count=access_log_hop_5s.connection_count+excluded.connection_count,"
        "first_seen_ms=min(access_log_hop_5s.first_seen_ms,excluded.first_seen_ms)"
    )
    assert "ON CONFLICT(bucket_ms,zone_id) DO UPDATE" in sql
    assert "access_log_hop_5s.connection_count+excluded.connection_count" in sql
    assert "LEAST(access_log_hop_5s.first_seen_ms,excluded.first_seen_ms)" in sql
    assert returning is False


def test_bounded_rowid_delete_uses_ctid():
    sql, _ = translate_sql(
        "DELETE FROM traffic_meter_raw WHERE rowid IN "
        "(SELECT rowid FROM traffic_meter_raw WHERE collected_at_ms < ? LIMIT ?)"
    )
    assert "ctid IN (SELECT ctid" in sql


def test_scalar_upsert_min_max_use_postgres_functions():
    sql, _ = translate_sql(
        "INSERT INTO counters(id,first_seen_ms,last_seen_ms) VALUES (?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET "
        "first_seen_ms=min(counters.first_seen_ms,excluded.first_seen_ms),"
        "last_seen_ms=max(counters.last_seen_ms,excluded.last_seen_ms)"
    )
    assert "LEAST(counters.first_seen_ms,excluded.first_seen_ms)" in sql
    assert "GREATEST(counters.last_seen_ms,excluded.last_seen_ms)" in sql
    assert "min(" not in sql.lower()
    assert "max(" not in sql.lower()


def test_compat_row_supports_numeric_named_and_dict_access():
    row = CompatRow(("id", "name"), (7, "zone"))
    assert row[0] == 7
    assert row["name"] == "zone"
    assert dict(row) == {"id": 7, "name": "zone"}


def test_postgres_hop_connection_uses_authoritative_pool():
    store = Store.__new__(Store)
    store.is_postgres = True
    sentinel = object()
    store.connect = lambda: sentinel
    assert store.connect_hop() is sentinel


def test_postgres_schema_initialization_uses_transaction_advisory_lock():
    store = Store.__new__(Store)
    store.is_postgres = True
    statements = []

    class Connection:
        def execute(self, statement):
            statements.append(statement)

    store._serialize_schema_init(Connection())

    assert statements == [
        "SELECT pg_advisory_xact_lock(hashtext('o3-schema-init'))"
    ]


def test_sqlite_schema_initialization_does_not_request_postgres_lock():
    store = Store.__new__(Store)
    store.is_postgres = False

    class Connection:
        def execute(self, _statement):
            raise AssertionError("SQLite must not request a PostgreSQL advisory lock")

    store._serialize_schema_init(Connection())


def test_postgres_column_introspection_avoids_noop_exclusive_ddl():
    statements = []

    class Cursor:
        def fetchone(self):
            return (1,)

    class Connection:
        def execute(self, statement, parameters):
            statements.append((statement, parameters))
            return Cursor()

    exists = Store._postgres_column_exists(
        Connection(), "o3_zones", "lifecycle_state"
    )

    assert exists is True
    assert statements[0][1] == ("o3_zones", "lifecycle_state")
    assert "information_schema.columns" in statements[0][0]


def test_panel_registry_migrations_include_native_xui_mode():
    assert PANEL_REGISTRY_MIGRATIONS["xui_node_mode"] == (
        "TEXT NOT NULL DEFAULT 'external'"
    )
