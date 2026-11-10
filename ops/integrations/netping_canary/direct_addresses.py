import json
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller.zone_dns import ZoneDNSManager
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('netping'));p.authenticate()
h=p.get('/api/hosts');state=s.controller_setting('bcdn_public_hosts');mapping={}
for group in state.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('netping')
 if e:
  for v in e.get('variants',[]):mapping[v['address']]=v.get('target')

from pathlib import Path
root=c.database_path.parent/'netping-direct-bcdn-20261110';root.mkdir(mode=0o700,exist_ok=True)
for name,data in [('hosts',h),('state',state)]:
 f=root/(name+'.json')
 if not f.exists():f.write_text(json.dumps(data));f.chmod(0o600)
cf=ZoneDNSManager(s)._client();z=next(z for z in cf.list_zones() if z['name']=='w4r.app');records=cf.list_records(z['id']);byname={r['name']:r for r in records}
for entries in h.values():
 for host in entries:
  assert mapping.get(host['address'])
  host['address']=mapping[host['address']]
p.put_json('/api/hosts',h,timeout_seconds=120);assert p.get('/api/hosts')==h
for group in state.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('netping')
 if not e:continue
 for v in e['variants']:
  v['address']=mapping[v['address']];v['dns_record_id']=byname[v['address']]['id']
 e.update(address=e['variants'][0]['address'],dns_record_id=e['variants'][0]['dns_record_id'],dns_zone_id=z['id'],dns_provider='controller')
 e.pop('dns_fallback_reason',None)
s.save_controller_setting('bcdn_public_hosts',state)
print(json.dumps({'direct_hosts':sum(map(len,h.values()))}))
