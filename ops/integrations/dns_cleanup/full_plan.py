import sys;sys.path.insert(0,'/app/data/uk-country-tools')
from common import store,client
from o3_controller.dns import CloudflareClient
from o3_controller.client import XUIClient
from pathlib import Path
import json,re,copy
root=Path('/app/data/o3-dns-full-sweep-20261109');root.mkdir(mode=0o700,exist_ok=True)
oldroot=Path('/app/data/o3-dns-cleanup-20261109')
prior=json.loads((oldroot/'plan.json').read_text());protect=set();snapshots={};clients={};historical=set();host_snapshots={}
def names(obj):
 if isinstance(obj,dict):
  for v in obj.values():names(v)
 elif isinstance(obj,list):
  for v in obj:names(v)
 elif isinstance(obj,str):protect.update(s.lower().rstrip('.') for s in re.findall(r'(?<![\w-])(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,}(?![\w-])',obj))
names(store.controller_setting('bcdn_public_hosts'));names(store.controller_setting('bcdn_ingress'));names(store.routing_overview())
for h in store.managed_hosts():names(h.get('managed_payload'));names(h.get('dns_snapshots'))
with store.connect() as db:
 for table in ['panel_registry','o3_zones','o3_panel_node_registrations']:
  for row in db.execute('SELECT * FROM '+table):names(dict(row))
for pid in ['aex','premium','fardad','n9ne','sanly','kovira','netping','aedark-tun','sanly-iramyusho']:
 p=client(pid)
 hosts=p._inventory() if isinstance(p,XUIClient) else p.get('/api/hosts')
 names(hosts);host_snapshots[pid]=hosts
 if not isinstance(p,XUIClient):
  if isinstance(hosts,dict):names(p.get('/api/core/config'))
  else:
   for core in (store.panel_config(pid).managed_core_ids or {'fardad':['1'],'n9ne':['1'],'sanly':['62']}.get(pid,[])):names(p.get('/api/core/'+str(core)))
 c=store.panel_dns_connection(pid)
 if not c or not c.get('dns_api_token'):continue
 cf=CloudflareClient(c['dns_account_id'],c['dns_api_token'],proxy_url=c.get('proxy_url') or '')
 for z in cf.list_zones():
  if z['id'] not in snapshots:
   records=cf.list_records(z['id']);snapshots[z['id']]={'zone':z['name'],'panel_id':pid,'zone_id':z['id'],'records':records};clients[z['id']]=cf
# Evidence from previously backed-up exact O3 aliases, not merely a short name.
for f in oldroot.glob('*-records-before.json'):
 for r in json.loads(f.read_text()):
  if r['type']=='CNAME' and (r['content'].endswith('.o3.w4r.app') or (r['content'].endswith('.bcdn.w4r.app') and (r.get('comment') or '').startswith('O3'))):historical.add((r['id'],r['name'],r['content']))
for z in snapshots.values():
 p=root/(z['zone_id']+'-before.json');p.write_text(json.dumps(z));p.chmod(0o600)
# Cross-zone DNS dependencies must be considered, including records left by users.
references={r['content'].lower().rstrip('.') for z in snapshots.values() for r in z['records'] if r['type'] in ['CNAME','MX','NS']}
plan=[];kept=[]
for zid,z in snapshots.items():
 candidates=[]
 for r in z['records']:
  name=r['name'].lower().rstrip('.');target=r['content'].lower().rstrip('.')
  owned=r['type']=='CNAME' and (target.endswith('.o3.w4r.app') or (target.endswith('.bcdn.w4r.app') and (r.get('comment') or '').startswith('O3')))
  if not owned:continue
  reason='live_host_or_controller_reference' if name in protect else 'dns_dependency' if name in references else 'no_historical_evidence' if (r['id'],r['name'],r['content']) not in historical else None
  if reason:kept.append({'zone':z['zone'],'name':name,'reason':reason});continue
  candidates.append(r)
 plan.append({'zone':z['zone'],'zone_id':zid,'panel_id':z['panel_id'],'delete':candidates,'record_count':len(z['records'])})
p=root/'plan.json';p.write_text(json.dumps(plan));p.chmod(0o600)
p=root/'retained.json';p.write_text(json.dumps(kept));p.chmod(0o600)
p=root/'hosts-before.json';p.write_text(json.dumps(host_snapshots));p.chmod(0o600)
print(json.dumps({'zones_checked':len(snapshots),'panels_checked':list(host_snapshots),'deletions':[{'zone':z['zone'],'names':[r['name'] for r in z['delete']]} for z in plan if z['delete']],'retained':len(kept)}),flush=True)
