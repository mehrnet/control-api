#!/usr/bin/env python3
"""Stage the operator-requested UK expansion without changing customer routing.

Run in the controller environment. --apply persists only a preparation manifest
and audit event; it never updates panels, DNS, subscriptions or desired material.
"""
import argparse
import copy
import json

from o3_controller.config import load_settings
from o3_controller.store import Store

KEY = 'bcdn_uk_preparation'


def prepare(store):
    ingress = store.controller_setting('bcdn_ingress', {})
    routes = ingress.get('routes', [])
    direct = [r for r in routes if r.get('path', '').rstrip('/').split('/')[-1] == r.get('public_id')]
    if not direct or len({r['panel_id'] for r in direct}) != len(direct):
        raise ValueError('missing or duplicated direct panel routes')
    prepared = []
    for route in direct:
        us = next((r for r in routes if r.get('panel_id') == route['panel_id'] and r.get('country') == 'us'), None)
        if not us:
            raise ValueError('US route missing for ' + route['panel_id'])
        port = int(route['port']) + 400
        path = route['path'] + 'uk/'
        conflicts = [r for r in routes if int(r['port']) == port or r['path'] == path]
        if conflicts:
            raise ValueError('UK route already exists; inspect before staging')
        prepared.append({**copy.deepcopy(route), 'country': 'uk', 'tag': 'bcdn-uk',
                         'port': port, 'path': path, 'insert_after_tag': 'bcdn-us',
                         'hosts_insert_after_country': 'us', 'host_variants': 4})
    return {'status': 'prepared_not_published', 'exit_ipv4': '45.43.75.127',
            'routing_table': 4104, 'socket_mark': 0x3e0004,
            'source_subnet': '10.204.4.0/24', 'routes': prepared,
            'customer_routes_changed': False, 'dns_published': False,
            'next_steps': ['Enable UK path/compiler support',
                           'Add panel-owned listeners and source-bound UK routing',
                           'Verify authenticated Xray paths before publishing',
                           'Allocate four unique CDN IPv4 records and matching panel hosts',
                           'Insert UK inbounds/hosts immediately after US preserving all existing labels']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    value = prepare(store)
    if args.apply:
        store.save_controller_setting(KEY, value)
        store.record_audit_event(actor_id='root', actor_role='root', action='egress.uk.prepare',
            resource_type='controller', resource_id=KEY,
            reason='Prepare UK country after US; no public hosts or customer route mutations', details=value)
    print(json.dumps(value))
