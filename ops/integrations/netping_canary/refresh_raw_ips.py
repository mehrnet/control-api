"""Refresh Netping raw-IP configs and debug clones from live shared CDN records."""
import copy,json,re
from datetime import datetime,timezone
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller.zone_dns import ZoneDNSManager
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('netping'));before=p.get('/api/hosts');after=copy.deepcopy(before)
state=s.controller_setting('bcdn_public_hosts');cf=ZoneDNSManager(s)._client();z=next(z for z in cf.list_zones() if z['name']=='w4r.app');records={r['name']:r for r in cf.list_records(z['id'])}
lookup={}
for group in state.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('netping')
 if not e:continue
 for v in e['variants']:
  record=records[v['target']];assert record['type']=='A' and not record.get('proxied')
  lookup[v['address']]=(record['content'],v)
assert len(lookup)==28
root=c.database_path.parent/('netping-raw-refresh-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'));root.mkdir(mode=0o700)
for name,value in [('hosts-before',before),('state-before',state)]:
 f=root/(name+'.json');f.write_text(json.dumps(value));f.chmod(0o600)
changed=0;debug=0
for tag,hosts in after.items():
 for h in hosts:
  old=h['address'];new,v=lookup[old]
  changed+=old!=new;debug+='[NP:' in h['remark'];h['address']=new
  h['remark']=re.sub(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)',new,h['remark'])
  if '[NP:' not in h['remark']:v.update(address=new,ipv4=new,remark=h['remark'])
for group in state.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('netping')
 if e:e.update(address=e['variants'][0]['address'],ipv4=e['variants'][0]['ipv4'],remark=e['variants'][0]['remark'])
assert s.controller_setting('bcdn_public_hosts')==json.loads((root/'state-before.json').read_text())
p.put_json('/api/hosts',after,timeout_seconds=180);assert p.get('/api/hosts')==after
s.save_controller_setting('bcdn_public_hosts',state)
profiles=s.controller_setting('netping_debug_profiles');profiles['address']=lookup[profiles['address']][0];s.save_controller_setting('netping_debug_profiles',profiles)
for tag,rows in after.items():
 for old,new in zip(before[tag],rows):assert {k:v for k,v in old.items() if k not in ['address','remark']}=={k:v for k,v in new.items() if k not in ['address','remark']}
s.record_audit_event(actor_id='root',actor_role='root',action='panel.canary.raw-ip-refresh',resource_type='panel',resource_id='netping',reason='Operator requested latest ranked Bunny scan IPs for all panels and Netping debug hosts',details={'hosts':sum(map(len,after.values())),'changed':changed,'debug':debug})
print(json.dumps({'verified_hosts':sum(map(len,after.values())),'changed_addresses':changed,'debug_hosts':debug,'debug_ip':profiles['address'],'evidence':str(root)}))
