#!/usr/bin/env python3
"""Order existing CDN hosts without changing addresses or transport settings.

Run inside the configured controller environment. Marzban core ordering uses its
normal core-config API, which automatically restarts connected Xray workers.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
from dataclasses import replace
from pathlib import Path

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store

REGIONS = {'CH': 'switzerland', 'FI': 'finland', 'DE': 'germany',
           'NL': 'netherlands', 'FR': 'france', 'US': 'united_states'}
COUNTRY_TAGS = ('bcdn-nl', 'bcdn-fr', 'bcdn-us')


def snapshot(path: Path, value: object) -> None:
    if not path.exists():
        path.write_text(json.dumps(value, ensure_ascii=False))
        path.chmod(0o600)


def apply(store: Store, panel_id: str, countries: list[str], root: Path, *, live: bool) -> dict:
    if not re.fullmatch(r'[a-z0-9_-]+', panel_id) or len(countries) != 6 or set(countries) != set(REGIONS):
        raise ValueError('expected a panel ID and each of CH/FI/DE/NL/FR/US exactly once')
    state = store.controller_setting('bcdn_public_hosts')
    addresses = [v['address'] for country in countries
                 for v in sorted(state[REGIONS[country]]['panels'][panel_id]['variants'],
                                 key=lambda v: v['index'])]
    if len(addresses) != 24 or len(set(addresses)) != 24:
        raise ValueError('expected 24 distinct managed hosts')
    client = panel_client(replace(store.panel_config(panel_id), timeout_seconds=180))
    hosts = client.get('/api/hosts')
    result = {'panel': panel_id, 'country_order': countries, 'hosts': 24, 'applied': live}
    if isinstance(hosts, dict):
        core = client.get('/api/core/config')
        reordered = copy.deepcopy(core)
        rows = reordered['inbounds']
        selected = {row['tag']: row for row in rows if row['tag'] in COUNTRY_TAGS}
        if set(selected) != set(COUNTRY_TAGS) or sum(row['tag'] in COUNTRY_TAGS for row in rows) != 3:
            raise ValueError('expected exactly three country inbounds')
        rows[:] = [row for row in rows if row['tag'] not in COUNTRY_TAGS]
        position = next(i + 1 for i, row in enumerate(rows) if row['tag'] == 'bcdn-direct')
        rows[position:position] = [selected[tag] for tag in COUNTRY_TAGS]
        assert {r['tag']: r for r in core['inbounds']} == {r['tag']: r for r in rows}
        direct = hosts['bcdn-direct']
        direct_addresses = [address for address in addresses
                            if any(h.get('address') == address for h in direct)]
        if len(direct_addresses) != 12:
            raise ValueError('expected twelve direct-country hosts')
        by_address = {h['address']: h for h in direct if h.get('address') in direct_addresses}
        iterator = iter([by_address[address] for address in direct_addresses])
        ordered_hosts = copy.deepcopy(hosts)
        ordered_hosts['bcdn-direct'] = [next(iterator) if h.get('address') in by_address else h
                                       for h in direct]
        result['core_reload_needed'] = core != reordered
        if live:
            snapshot(root / (panel_id + '-core-before.json'), core)
            snapshot(root / (panel_id + '-hosts-before.json'), hosts)
            if core != reordered:
                client.put_json('/api/core/config', reordered, timeout_seconds=180)
            if hosts != ordered_hosts:
                client.put_json('/api/hosts', ordered_hosts, timeout_seconds=180)
            assert client.get('/api/core/config') == reordered
            actual = client.get('/api/hosts')
            assert [h['address'] for h in actual['bcdn-direct']
                    if h.get('address') in by_address] == direct_addresses
            keys = list(actual)
            index = keys.index('bcdn-direct')
            assert keys[index + 1:index + 4] == list(COUNTRY_TAGS)
    else:
        managed = {address: h for h in hosts for address in h.get('address', [])
                   if address in addresses}
        if set(managed) != set(addresses) or len({h['id'] for h in managed.values()}) != 24:
            raise ValueError('managed host identities are missing or duplicated')
        ids = {h['id'] for h in managed.values()}
        occupied = {int(h.get('priority') or 0) for h in hosts if h['id'] not in ids}
        priority = min(int(h.get('priority') or 0) for h in managed.values())
        changes = []
        for address in addresses:
            while priority in occupied:
                priority += 1
            old = managed[address]
            if int(old.get('priority') or 0) != priority:
                value = copy.deepcopy(old)
                value['priority'] = priority
                changes.append((str(old['id']), value))
            priority += 1
        result['priority_updates'] = len(changes)
        if live:
            snapshot(root / (panel_id + '-hosts-before.json'), hosts)
            for host_id, value in changes:
                client.update_host(host_id, value)
            after = client.get('/api/hosts')
            ordered = sorted((h for h in after if h['id'] in ids),
                             key=lambda h: int(h.get('priority') or 0))
            assert [next(a for a in h['address'] if a in managed) for h in ordered] == addresses
            protected = ('address', 'remark', 'inbound_tag', 'port', 'sni', 'host',
                         'path', 'security', 'transport_settings', 'is_disabled')
            for h in ordered:
                old = next(row for row in managed.values() if row['id'] == h['id'])
                assert all(h.get(key) == old.get(key) for key in protected)
    if live:
        orders = store.controller_setting('bcdn_host_order', {})
        orders[panel_id] = countries
        store.save_controller_setting('bcdn_host_order', orders)
        store.record_audit_event(actor_id='root', actor_role='root',
            action='panel.bcdn-country.order', resource_type='panel', resource_id=panel_id,
            reason='Operator requested country grouping with variants 1–4 retained within each country',
            details=result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--orders', type=Path, required=True)
    parser.add_argument('--backup-dir', type=Path, required=True)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    args.backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for panel_id, countries in json.loads(args.orders.read_text()).items():
        print(json.dumps(apply(store, panel_id, countries, args.backup_dir, live=args.apply)), flush=True)


if __name__ == '__main__':
    main()
