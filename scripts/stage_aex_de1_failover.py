import copy
import json
import time
from pathlib import Path
from collections import Counter
from o3_controller.store import Store
from o3_controller.reconcile import _agent_request

store=Store(Path('/app/data/o3.sqlite3'))
plan=store.routing_overview()
row=next(r for r in plan['assignments'] if r['panel_id']=='aex' and r['inbound_tag']=='de1')
old=store.zone_connection(row['relay_zone'])
new=store.zone_connection('node-169a38bc')
route=next(r for r in _agent_request(old,'/v1/observability')['routes'] if r['public_port']==row['public_port'])
path=Path('/app/data/desired')/new['zone_id']/'desired.json'
state=json.loads(path.read_text())
status=_agent_request(new,'/v1/status')
assert status['generation']==state['generation'] and not status.get('reconciling')
assert not any(r['public_port']==route['public_port'] for r in state['routes']), 'already staged'
backup=path.with_name('desired.before-aex-de1-'+str(time.time_ns())+'.json')
backup.write_bytes(path.read_bytes());backup.chmod(0o600)
state['routes'].append(route)
state['generation']=time.time_ns()
_agent_request(new,'/v1/state','PUT',state)
for _ in range(60):
    status=_agent_request(new,'/v1/status')
    if status.get('generation')==state['generation'] and not status.get('reconciling'):
        break
    time.sleep(1)
assert status.get('generation')==state['generation'] and not status.get('last_error')
path.write_text(json.dumps(state,indent=2));path.chmod(0o600)
row['relay_zone']=new['zone_id'];row['route_host']='n-'+new['node_alias']+'.o3.w4r.app'
row['latency_ms']=None;row['loss_pct']=None
summary=copy.deepcopy(plan['plan']['summary'])
summary['manual_reason']='AEX DE1 authenticated Reality test failure; staged alternative ingress'
summary['relay_distribution']=dict(Counter(r['relay_zone'] for r in plan['assignments']))
pid=store.save_route_plan(plan['plan']['probe_run_id'],plan['plan']['scan_id'],plan['assignments'],summary)
print(json.dumps({'plan':pid,'staged_port':route['public_port'],'ingress':new['address']}),flush=True)
