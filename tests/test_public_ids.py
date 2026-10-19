import inspect
import re

from o3_controller.config import PanelConfig
from o3_controller.providers import ProviderRegistry
from o3_controller.public_ids import allocate_public_id, ensure_public_ids, new_public_id
from o3_controller.server_providers import ServerProviderRegistry
from o3_controller.store import RECONCILIATION_JOB_MIGRATIONS, Store


def test_public_id_format_and_collision_retry(monkeypatch, tmp_path):
    assert re.fullmatch(r"[0-9a-z]{6}", new_public_id())
    store = Store(tmp_path / "ids.sqlite3")
    with store.connect() as db:
        db.execute("CREATE TABLE samples (id TEXT PRIMARY KEY, short_id TEXT)")
        db.execute("INSERT INTO samples VALUES ('one','000001')")
        values = iter((1, 2))
        monkeypatch.setattr("o3_controller.public_ids.secrets.randbelow", lambda _: next(values))
        assert allocate_public_id(db, "samples") == "000002"


def test_short_ids_backfill_once_and_are_public(tmp_path):
    store = Store(tmp_path / "backfill.sqlite3")
    store.sync_panels((PanelConfig(id="panel", name="Panel", base_url="http://panel"),))
    domains = ProviderRegistry(store)
    servers = ServerProviderRegistry(store)
    domain = domains.create({"name": "DNS", "account_id": "a", "api_token": "t"})
    server = servers.create({"name": "Cloud", "type": "hetzner", "api_token": "t"})
    panel = store.panel_registry()[0]
    ids = (panel["short_id"], domain["short_id"], server["short_id"])
    assert all(re.fullmatch(r"[0-9a-z]{6}", value) for value in ids)

    # Re-opening every registry runs migrations again without changing IDs.
    ProviderRegistry(store)
    ServerProviderRegistry(store)
    assert store.panel_registry()[0]["short_id"] == ids[0]
    assert domains.list()[0]["short_id"] == ids[1]
    assert servers.list()[0]["short_id"] == ids[2]


def test_existing_table_is_backfilled_and_indexed(tmp_path):
    store = Store(tmp_path / "legacy.sqlite3")
    with store.connect() as db:
        db.execute("CREATE TABLE legacy_resources (id TEXT PRIMARY KEY)")
        db.executemany("INSERT INTO legacy_resources(id) VALUES (?)", [("a",), ("b",)])
        ensure_public_ids(db, "legacy_resources", "id")
        first = dict(db.execute("SELECT id,short_id FROM legacy_resources WHERE id='a'").fetchone())
        ensure_public_ids(db, "legacy_resources", "id")
        second = dict(db.execute("SELECT id,short_id FROM legacy_resources WHERE id='a'").fetchone())
        assert first == second
        assert len({row[0] for row in db.execute("SELECT short_id FROM legacy_resources")}) == 2


def test_postgres_init_path_runs_panel_public_id_migration():
    source = inspect.getsource(Store.init)
    migration = source.index('ensure_public_ids(db, "panel_registry", "panel_id")')
    assert migration < source.index("\n            return")


def test_postgres_init_path_runs_reconciliation_job_migrations():
    source = inspect.getsource(Store.init)
    migration = source.index("RECONCILIATION_JOB_MIGRATIONS.items()")
    assert migration < source.index("\n            return")
    assert RECONCILIATION_JOB_MIGRATIONS["lane"] == (
        "TEXT NOT NULL DEFAULT 'maintenance'"
    )


def test_postgres_init_migrates_edge_candidate_eligibility_before_return():
    source = inspect.getsource(Store.init)
    migration = source.index('db, "o3_zones", "edge_enabled"')
    add_column = source.index("ADD COLUMN edge_enabled INTEGER NOT NULL DEFAULT 1")
    postgres_return = source.index("\n            return")
    assert migration < add_column < postgres_return
