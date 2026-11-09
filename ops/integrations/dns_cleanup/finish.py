"""Verify live panel records survived, then retire the four root-domain aliases."""
import sys
sys.path.insert(0,'/app/data/uk-country-tools')
from common import store,client
from o3_controller.client import XUIClient
from o3_controller.zone_dns import ZoneDNSManager
from pathlib import Path
import json,copy
root=Path('/app/data/o3-dns-cleanup-20261109')
state=store.controller_setting('bcdn_public_hosts')
new=state['united_kingdom']['panels']['sanly'];old=json.loads((root/'sanly-uk-before.json').read_text())
for pid in ['aex','premium','fardad','n9ne','sanly','kovira','netping']:
 p=client(pid)
 actual=p._inventory()[1] if isinstance(p,XUIClient) else p.get('/api/hosts')
 before=json.loads((root/(pid+'-live-hosts.json')).read_text())
 if pid=='sanly':
  clean=copy.deepcopy(actual)
  for oldv,v in zip(old['variants'],new['variants']):
   h=next(h for h in clean if str(h['id'])==str(v['host_id']));h['address']=[oldv['address']]
  assert {h['id']:h for h in clean}=={h['id']:h for h in before},'Sanly changed beyond UK hostnames'
 else:assert actual==before,pid+' panel hosts changed unexpectedly'
 print(pid,'live host preservation verified',flush=True)
cf=ZoneDNSManager(store)._client()
records=cf.list_records(old['dns_zone_id'])
p=root/'root-zone-before-fallback-removal.json';p.write_text(json.dumps(records));p.chmod(0o600)
# Exact metadata IDs and targets only; never remove central UK records.
remove=[]
for v in old['variants']:
 assert v['address'].endswith('.bcdn.w4r.app') and v['address'] not in [n['address'] for n in new['variants']]
 found=[r for r in records if r['id']==v['dns_record_id']]
 if found:
  r=found[0];assert r['name']==v['address'] and r['type']=='CNAME' and r['content']==v['target']
  assert not any(x['type']=='CNAME' and x['content'].rstrip('.')==r['name'] for x in records)
  remove.append({'id':r['id']})
if remove:cf.batch_records(old['dns_zone_id'],deletes=remove)
after=cf.list_records(old['dns_zone_id'])
assert not any(r['name'] in [v['address'] for v in old['variants']] for r in after)
store.record_audit_event(actor_id='root',actor_role='root',action='dns.uk.remove-temporary-fallback',resource_type='panel',resource_id='sanly',reason='Sanly UK customer-domain subscription verified; retire temporary root aliases',details={'deleted':len(remove),'old_names':[v['address'] for v in old['variants']],'new_names':[v['address'] for v in new['variants']]})
results=json.loads((root/'results.json').read_text())
print(json.dumps({'preserved_aliases_deleted':sum(r['deleted'] for r in results),'temporary_aliases_deleted':len(remove),'sanly_domain':new['variants'][0]['address'].split('.',1)[1],'all_live_hosts_verified':True}))
