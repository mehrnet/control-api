import copy,json,collections
from datetime import datetime,timezone
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller.zone_dns import ZoneDNSManager
IPS=['78.46.156.89','78.46.92.118','37.19.203.178','79.127.134.229','79.127.237.104','203.57.82.99']
COUNTRIES=['germany','finland','switzerland','netherlands','france','united_states','united_kingdom']
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);state=s.controller_setting('bcdn_public_hosts');p=panel_client(s.panel_config('netping'));hosts=p.get('/api/hosts');cf=ZoneDNSManager(s)._client();z=next(z for z in cf.list_zones() if z['name']=='w4r.app');allrecords=cf.list_records(z['id']);records={r['name']:r for r in allrecords}
variants=[v for country in COUNTRIES for v in state[country]['variants']];assert len(variants)==28 and len({v['address'] for v in variants})==28
for v in variants:
 r=records[v['address']];assert r['type']=='A' and not r.get('proxied') and r['content']==v['ipv4']
counts=collections.Counter();targets={}
for v in variants:
 if v['ipv4'] in IPS:targets[v['address']]=v['ipv4'];counts[v['ipv4']]+=1
for v in variants:
 if v['address'] not in targets:
  ip=min(IPS,key=lambda x:(counts[x],IPS.index(x)));targets[v['address']]=ip;counts[ip]+=1
assert set(targets.values())==set(IPS) and max(counts.values())-min(counts.values())<=1
updated=copy.deepcopy(hosts);expected_codes={'BASE','PLOW','PWIDE','U256K','KA15','MUX1','MUX4','REUSE32'};mapped=collections.Counter()
for tag,rows in updated.items():
 for h in rows:
  front,code=h['remark'].rsplit(' | ',1);short=front.split()[-1];name=short+'.bcdn.w4r.app'
  assert name in targets and code in expected_codes
  h['address']=targets[name];mapped[(name,code)]+=1
assert len(mapped)==224 and all(n==1 for n in mapped.values())
root=c.database_path.parent/('bcdn-six-ips-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'));root.mkdir(mode=0o700)
for name,obj in [('before',{'records':allrecords,'state':state,'hosts':hosts}),('plan',{'targets':targets})]:
 f=root/(name+'.json');f.write_text(json.dumps(obj));f.chmod(0o600)
assert s.controller_setting('bcdn_public_hosts')==state
fresh={r['name']:r for r in cf.list_records(z['id'])}
for name in targets:assert fresh[name]==records[name]
changes=[{'id':records[name]['id'],'content':ip} for name,ip in targets.items() if records[name]['content']!=ip]
if changes:cf.batch_records(z['id'],patches=changes)
actual={r['name']:r for r in cf.list_records(z['id'])}
assert all(actual[k]['content']==v and actual[k]['type']=='A' and not actual[k].get('proxied') for k,v in targets.items())
new=copy.deepcopy(state)
def walk(x):
 if isinstance(x,list):
  for a in x:walk(a)
 elif isinstance(x,dict):
  target=x.get('target') or x.get('address')
  if target in targets:x['ipv4']=targets[target]
  for a in list(x.values()):walk(a)
  if x.get('variants') and 'ipv4' in x:x['ipv4']=x['variants'][0].get('ipv4',x['ipv4'])
walk(new)
for group in new.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('netping')
 if not e:continue
 for v in e['variants']:v['address']=targets[v['target']]
 e['address']=e['variants'][0]['address']
assert s.controller_setting('bcdn_public_hosts')==state
p.put_json('/api/hosts',updated,timeout_seconds=180);assert p.get('/api/hosts')==updated
s.save_controller_setting('bcdn_public_hosts',new)
profiles=s.controller_setting('netping_debug_profiles');profiles['address']=targets['de1.bcdn.w4r.app'];s.save_controller_setting('netping_debug_profiles',profiles)
u=p.get('/api/user/debug');assert len(u['links'])==224
from urllib.parse import urlsplit,unquote
for link in u['links']:
 q=urlsplit(link);name=unquote(q.fragment).split(' | ')[0].split()[-1]+'.bcdn.w4r.app';assert q.hostname==targets[name]
s.record_audit_event(actor_id='root',actor_role='root',action='dns.cdn.six-ip-pool',resource_type='dns_zone',resource_id=z['id'],reason='Operator selected six shared CDN IPs',details={'records':len(targets),'changed':len(changes),'netping_hosts':224,'evidence':str(root)})
print(json.dumps({'verified_records':28,'changed':len(changes),'pool_distribution':counts,'netping_exports_verified':len(u['links']),'evidence':str(root)}))
