#!/usr/bin/env python3
"""Apply operator-provided registry display labels only; never mutate panels."""
import json
from datetime import datetime, timezone
from pathlib import Path
from o3_controller.config import load_settings
from o3_controller.store import Store

LABELS = {
    'aex': 'AEX-CDN',
    'aedark-tun': 'AEX-TUN',
    'fardad': 'FRD-PLUS',
    'premium': 'FRD-PREMIUM',
    'kovira': 'KOVIRA',
    'n9ne': 'N9NE',
    'sanly': 'SANLY',
    'sanly-iramyusho': 'SANLY-TUN',
}


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    backup = config.database_path.parent / 'panel-labels-20261109'
    backup.mkdir(mode=0o700, exist_ok=True)
    changes = []
    with store.connect() as db:
        if store.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
        ownership_before = [dict(r) for r in db.execute(
            'SELECT * FROM customer_billing_panels ORDER BY panel_id')]
        for pid, name in LABELS.items():
            row = db.execute('SELECT * FROM panel_registry WHERE panel_id=?' +
                             (' FOR UPDATE' if store.is_postgres else ''), (pid,)).fetchone()
            if row is None or row['deleted']:
                raise ValueError('missing active registry panel: ' + pid)
            original = dict(row)
            path = backup / (pid + '-registry-before.json')
            if not path.exists():
                path.write_text(json.dumps(original, default=str))
                path.chmod(0o600)
            if original['name'] != name:
                db.execute('UPDATE panel_registry SET name=? WHERE panel_id=?', (name, pid))
            after = dict(db.execute('SELECT * FROM panel_registry WHERE panel_id=?', (pid,)).fetchone())
            expected = {**original, 'name': name}
            assert after == expected, 'non-label registry mutation detected'
            changes.append({'panel_id': pid, 'old_name': original['name'], 'new_name': name})
        assert ownership_before == [dict(r) for r in db.execute(
            'SELECT * FROM customer_billing_panels ORDER BY panel_id')]
    for change in changes:
        store.record_audit_event(actor_id='root', actor_role='root', action='panel.display-name.rename',
            resource_type='panel', resource_id=change['panel_id'],
            reason='Operator supplied customer panel display labels; IDs, ownership, routes and billing unchanged',
            details=change)
    report = {'changed_at': datetime.now(timezone.utc).isoformat(), 'labels': changes,
              'only_registry_names_changed': True, 'ownership_preserved': True}
    (backup / 'result.json').write_text(json.dumps(report))
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    main()
