"""Apply the full sweep with cross-zone dependency and live-host revalidation."""
import sys
sys.path.insert(0,'/app/data/uk-country-tools')
from common import store,client
from o3_controller.client import XUIClient
from o3_controller.dns import CloudflareClient
from pathlib import Path
import json,time
root=Path('/app/data/o3-dns-full-sweep-20261109')
planpath=root/'plan.json'
assert time.time()-planpath.stat().st_mtime<1800,'fresh plan required'
plan=json.loads(planpath.read_text())
beforehosts=json.loads((root/'hosts-before.json').read_text())
for pid,expected in beforehosts.items():
 p=client(pid);actual=p._inventory() if isinstance(p,XUIClient) else p.get('/api/hosts')
 # 3x-ui statistics may advance; compare host configuration only.
 assert (actual[1] if isinstance(p,XUIClient) else actual)==(expected[1] if isinstance(p,XUIClient) else expected),pid+' hosts changed after planning'
connections={};current={};refs=set()
for z in plan:
 c=store.panel_dns_connection(z['panel_id'])
 cf=CloudflareClient(c['dns_account_id'],c['dns_api_token'],proxy_url=c.get('proxy_url') or '')
 records=cf.list_records(z['zone_id']);connections[z['zone_id']]=cf;current[z['zone_id']]=records
 refs.update(r['content'].lower().rstrip('.') for r in records if r['type'] in ['CNAME','MX','NS'])
reports=[]
for z in plan:
 if not z['delete']:continue
 records=current[z['zone_id']];by_id={r['id']:r for r in records};deletes=[]
 for r in z['delete']:
  actual=by_id.get(r['id'])
  if actual is None:continue
  assert all(actual[k]==r[k] for k in ['name','type','content'])
  assert r['name'].lower().rstrip('.') not in refs,'new cross-zone dependency'
  deletes.append({'id':r['id']})
 cf=connections[z['zone_id']]
 if deletes:cf.batch_records(z['zone_id'],deletes=deletes)
 after=cf.list_records(z['zone_id']);deleted={r['id'] for r in deletes};aftermap={r['id']:r for r in after}
 assert not deleted.intersection(aftermap)
 for rid,r in by_id.items():
  if rid in deleted:continue
  assert rid in aftermap and all(aftermap[rid].get(k)==r.get(k) for k in ['name','type','content','ttl','proxied'])
 report={'zone':z['zone'],'deleted':len(deletes),'names':[r['name'] for r in z['delete']],'retained_records_unchanged':True}
 reports.append(report)
 store.record_audit_event(actor_id='root',actor_role='root',action='dns.stale-alias.full-sweep',resource_type='dns_zone',resource_id=z['zone_id'],reason='Operator requested all remaining stale O3 aliases; all nine panels and cross-zone DNS dependencies verified',details=report)
 print(json.dumps(report),flush=True)
result={'zones_checked':len(plan),'panels_checked':len(beforehosts),'removed':sum(r['deleted'] for r in reports),'changes':reports}
p=root/'results.json';p.write_text(json.dumps(result));p.chmod(0o600)
print(json.dumps(result),flush=True)
