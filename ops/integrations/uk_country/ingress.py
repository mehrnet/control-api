"""Apply UK nginx material only, preserving registrations and container specs."""
import json
from common import config, store, ZONES, backup, audit
from o3_controller.bcdn_ingress import country_route, render
from o3_controller.maintenance_lease import server_maintenance
from o3_controller import reconcile

state=store.controller_setting('bcdn_ingress');backup('ingress-before',state)
routes=list(state['routes'])
for base in list(routes):
    if base['path'].count('/')!=3:continue
    uk=country_route(base,'uk')
    existing=[r for r in routes if r['path']==uk['path']]
    assert not existing or existing==[uk]
    if not existing:routes.append(uk)
render([{**r,'ipv4':'172.31.0.10'} for r in routes])
store.save_controller_setting('bcdn_ingress',{**state,'routes':routes})
for zid in ZONES:
    with server_maintenance(store,zid):
        for attempt in range(5):
            reconcile.ensure_fleet_manifest_current(config,store)
            try:
                result=reconcile.reconcile_zone(config,store,zid,register_nodes=False,material_containers=('o3-bcdn-ingress',))
                break
            except RuntimeError as exc:
                if 'fleet manifest does not match the latest inventory scan' not in str(exc) or attempt==4:raise
    audit('ingress',zid,result)
    print(json.dumps({'zone':zid,'result':result}),flush=True)
