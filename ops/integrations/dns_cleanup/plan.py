import sys;sys.path.insert(0,'/app/data/uk-country-tools')
from common import *
from o3_controller.dns import CloudflareClient
from o3_controller.client import XUIClient
from pathlib import Path
import re,json
root=Path('/app/data/o3-dns-cleanup-20261109');root.mkdir(mode=0o700,exist_ok=True)
state=store.controller_setting('bcdn_public_hosts');protect=set();historic=set();zones={}
def names(obj,out):
 if isinstance(obj,dict):
  for v in obj.values():names(v,out)
 elif isinstance(obj,list):
  for v in obj:names(v,out)
 elif isinstance(obj,str):
  out.update(x.lower().rstrip('.') for x in re.findall(r'(?<![\w-])(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,}(?![\w-])',obj))
names(state,protect)
names(store.routing_overview(),protect)
for managed in store.managed_hosts():
 names(managed.get('managed_payload'),protect)
 names(managed.get('dns_snapshots'),protect)
for pid in ['aex','premium','fardad','n9ne','sanly','kovira','netping']:
 p=client(pid)
 if isinstance(p,XUIClient):
  ins,hosts=p._inventory();names(hosts,protect);names(ins,protect)
 else:
  hosts=p.get('/api/hosts');names(hosts,protect)
  if isinstance(hosts,dict):names(p.get('/api/core/config'),protect)
  else:
   for core in (store.panel_config(pid).managed_core_ids or {'fardad':['1'],'n9ne':['1'],'sanly':['62']}.get(pid,[])):
    names(p.get('/api/core/'+str(core)),protect)
 backup=root/(pid+'-live-hosts.json');backup.write_text(json.dumps(hosts));backup.chmod(0o600)
 c=store.panel_dns_connection(pid);cf=CloudflareClient(c['dns_account_id'],c['dns_api_token'],proxy_url=c.get('proxy_url') or '')
 # Include all zones available through these panel connections: renamed domains can
 # still hold retained O3 records. No record is eligible without O3 provenance.
 for z in cf.list_zones():
  if z['id'] not in zones:zones[z['id']]={'panel_id':pid,'name':z['name']}
with store.connect() as db:
 for row in db.execute("SELECT details_json FROM controller_audit_events WHERE action LIKE '%rotat%' OR action LIKE '%alias%' OR action LIKE '%dns%'"):
  try:names(json.loads(row['details_json']),historic)
  except (TypeError,ValueError):pass
for f in Path('/app/data').rglob('*.json'):
 if root in f.parents or f.stat().st_size>8_000_000:continue
 if any(x in str(f).lower() for x in ['before','rotation','rotate','dns','alias']):
  try:names(json.loads(f.read_text()),historic)
  except (OSError,ValueError):pass
report=[]
for zid,z in zones.items():
 c=store.panel_dns_connection(z['panel_id']);cf=CloudflareClient(c['dns_account_id'],c['dns_api_token'],proxy_url=c.get('proxy_url') or '')
 records=cf.list_records(zid)
 # Protect names used as DNS targets anywhere in the zone, including non-O3 records.
 references={r['content'].lower().rstrip('.') for r in records if r['type'] in ['CNAME','MX','NS','SRV']}
 candidates=[]
 for r in records:
  name=r['name'].lower().rstrip('.');target=r['content'].lower().rstrip('.');comment=(r.get('comment') or '').lower()
  owned=r['type']=='CNAME' and (target.endswith('.o3.w4r.app') or (target.endswith('.bcdn.w4r.app') and comment.startswith('o3')))
  if not owned or name in protect or name in references or name.endswith('.o3.w4r.app') or name not in historic:continue
  candidates.append({'id':r['id'],'name':name,'type':r['type'],'content':r['content'],'comment':r.get('comment'),'provenance':'o3_target_and_historical_snapshot' if name in historic else 'o3_target_unreferenced','historical_evidence':name in historic})
 p=root/(zid+'-records-before.json');p.write_text(json.dumps(records));p.chmod(0o600)
 item={**z,'zone_id':zid,'before_count':len(records),'delete':candidates};report.append(item)
 print(json.dumps({'zone':z['name'],'count':len(records),'candidates':len(candidates),'historical_evidence':sum(r['historical_evidence'] for r in candidates),'names':[r['name'] for r in candidates]}),flush=True)
path=root/'plan.json';path.write_text(json.dumps(report));path.chmod(0o600)
(root/'protected-names.json').write_text(json.dumps(sorted(protect)))
