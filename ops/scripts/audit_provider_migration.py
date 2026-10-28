"""Exercise provider import using only a temporary copy of legacy panel data.

Runs inside the controller environment. Never modifies the production DB or DNS.
The temporary directory is discarded on exit.
"""
import importlib.util
import json
import sqlite3
import tempfile
from pathlib import Path

from o3_controller.config import PanelConfig
from o3_controller.store import Store

spec = importlib.util.spec_from_file_location('o3_controller.provider_audit', '/tmp/o3-provider-migration-audit.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with sqlite3.connect('file:/app/data/o3.sqlite3?mode=ro', uri=True) as source:
    source.row_factory = sqlite3.Row
    rows = [dict(r) for r in source.execute('''SELECT panel_id,name,base_url,dns_provider,dns_account_id,dns_api_token
        FROM panel_registry WHERE deleted=0''')]
with tempfile.TemporaryDirectory(prefix='o3-provider-audit-') as directory:
    store = Store(Path(directory)/'audit.sqlite3')
    store.sync_panels(tuple(PanelConfig(id=r['panel_id'],name=r['name'],base_url=r['base_url']) for r in rows))
    with store.connect() as db:
        for row in rows:
            db.execute('UPDATE panel_registry SET dns_provider=?,dns_account_id=?,dns_api_token=? WHERE panel_id=?',
                (row['dns_provider'],row['dns_account_id'],row['dns_api_token'],row['panel_id']))
    registry = module.ProviderRegistry(store)
    before = {r['panel_id']:store.panel_dns_connection(r['panel_id']) for r in rows}
    preview = registry.migrate_legacy()
    applied = registry.migrate_legacy(apply=True)
    again = registry.migrate_legacy(apply=True)
    assert again['panels'] == []
    assert before == {r['panel_id']:store.panel_dns_connection(r['panel_id']) for r in rows}
    print(json.dumps({'dry_run':preview,'simulation':applied,'idempotent':True,
        'connections':len(registry.list()),'legacy_unchanged':True,'production_modified':False}))
