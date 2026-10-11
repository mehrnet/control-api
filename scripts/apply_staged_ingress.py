"""Verify staged forwarding, then apply DNS-only ingress changes."""
import json
from pathlib import Path
from o3_controller.store import Store
from o3_controller.management import ManagedHostService
from o3_controller.reconcile import _agent_request
from o3_controller.dns import DNSPreviewService, normalize_name

store = Store(Path('/app/data/o3.sqlite3'))
plan = store.routing_overview()
managed = {(r['panel_id'],str(r['host_id'])):r for r in store.managed_hosts()}
preview = DNSPreviewService(store).preview(int(plan['plan']['id']))
for row in preview['records']:
    key = (row['panel_id'],str(row['host_id']))
    if key not in managed:
        continue
    address = managed[key]['managed_payload']['address']
    names = address if isinstance(address,list) else str(address).split(',')
    assert normalize_name(row['public_name']) in [normalize_name(s) for s in names], 'hostname change refused'
for row in plan['assignments']:
    key = (row['panel_id'],str(row['host_id']))
    if key in managed:
        assert int(row['public_port']) == int(managed[key]['managed_payload']['port']), 'port change refused'

def verify(assignments):
    for zid in sorted({r['relay_zone'] for r in assignments}):
        assert zid not in ('sv4','sv10')
        zone = store.zone_connection(zid)
        observed = _agent_request(zone,'/v1/observability')
        routes = {r['public_port']:r for r in observed['routes']}
        for row in assignments:
            if row['relay_zone'] == zid:
                actual = routes[row['public_port']]
                assert actual['protocol'] == 'both'
                assert actual['panel_id'] == row['panel_id']
                assert actual['inbound_id'] == f"{row['inbound_number']:02d}"
        print(json.dumps({'verified_before_dns':zid}),flush=True)

print(json.dumps(ManagedHostService(store, prepare_routes=verify).reconcile_diversity()),flush=True)
