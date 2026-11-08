#!/usr/bin/env python3
"""Add existing Kovira accounts to operator-selected local and owned worker inbounds."""
import gzip
import json
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store

TARGETS = {20, 23, 26, 1016, 1024, 1031, 1038}


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    client = panel_client(replace(store.panel_config('kovira'), timeout_seconds=180))
    accounts = client.get('/panel/api/clients/list')
    rows, _ = client._inventory()
    by_id = {int(r['id']): r for r in rows}
    assert all(i in by_id and not by_id[i].get('nodeId') for i in TARGETS)
    emails = {a['email'] for a in accounts if a.get('email')}
    assert len(emails) == len(accounts)
    with store.connect() as db:
        owned = {str(r['remote_node_id']) for r in db.execute(
            'SELECT remote_node_id FROM o3_panel_node_registrations WHERE panel_id=?', ('kovira',))}
    identities = {(int(by_id[i]['port']), by_id[i]['protocol']) for i in TARGETS}
    targets = [r for r in rows if int(r['id']) in TARGETS or (
        str(r.get('nodeId')) in owned and
        (int(r['port']), r['protocol']) in identities)]
    backup = Path('/app/data/kovira-memberships-before-20261108.json.gz')
    if not backup.exists():
        with gzip.open(backup, 'wt') as out:
            json.dump({'accounts': accounts, 'inbounds': rows}, out)
        backup.chmod(0o600)
    grouped = defaultdict(list)
    for row in targets:
        actual = {a.get('email') for a in client._xui_clients(row)}
        missing = tuple(sorted(emails - actual))
        if missing:
            grouped[missing].append(int(row['id']))
    for missing, inbound_ids in grouped.items():
        for start in range(0, len(missing), 50):
            result = client._post('/panel/api/clients/bulkAttach', {
                'emails': list(missing[start:start + 50]), 'inboundIds': inbound_ids})
            if isinstance(result, dict) and result.get('errors'):
                raise RuntimeError('bulkAttach reported per-account errors')
            print(json.dumps({'attached_batch': len(missing[start:start + 50]),
                              'inbounds': inbound_ids}), flush=True)
    after, _ = client._inventory()
    verified = []
    for row in after:
        if row['id'] not in {r['id'] for r in targets}:
            continue
        actual = {a.get('email') for a in client._xui_clients(row)}
        assert emails <= actual, 'membership missing on inbound ' + str(row['id'])
        verified.append(row['id'])
    current = {a['email']: a for a in client.get('/panel/api/clients/list')}
    protected = ('uuid', 'password', 'subId', 'enable', 'totalGB', 'expiryTime', 'limitIp', 'limitHwid')
    for old in accounts:
        assert all(current[old['email']].get(k) == old.get(k) for k in protected)
    report = {'accounts': len(accounts), 'local_inbounds': sorted(TARGETS),
              'verified_inbounds': sorted(verified), 'credentials_and_limits_preserved': True,
              'old_memberships_retained': True}
    store.record_audit_event(actor_id='root', actor_role='root',
        action='panel.clients.memberships.migrate', resource_type='panel', resource_id='kovira',
        reason='Operator requested migration of all existing accounts to Mirzabot inbound set', details=report)
    print(json.dumps(report), flush=True)


if __name__ == '__main__':
    main()
