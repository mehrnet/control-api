"""Use central Cloudflare A-record IPs as Netping config addresses only."""
import copy,json
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller.zone_dns import ZoneDNSManager
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
p=panel_client(s.panel_config('netping'));p.authenticate();before=p.get('/api/hosts');after=copy.deepcopy(before)
state=s.controller_setting('bcdn_public_hosts');cf=ZoneDNSManager(s)._client();z=next(z for z in cf.list_zones() if z['name']=='w4r.app');records={r['name']:r for r in cf.list_records(z['id'])}
root=c.database_path.parent/'netping-raw-ips-20261110';root.mkdir(mode=0o700,exist_ok=True)
for name,value in [('hosts-before',before),('state-before',state)]:
 f=root/(name+'.json')
 if not f.exists():f.write_text(json.dumps(value));f.chmod(0o600)
changes={}
for tag,hosts in after.items():
 assert tag.startswith('bcdn-')
 for h in hosts:
  record=records[h['address']];assert record['type']=='A' and not record.get('proxied')
  changes[h['address']]=record['content'];h['address']=record['content']
assert len(changes)==28 and len(set(changes.values()))==28
p.put_json('/api/hosts',after,timeout_seconds=120);assert p.get('/api/hosts')==after
for group in state.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('netping')
 if not e:continue
 for v in e['variants']:
  old=v['address'];v.update(address=changes[old],ipv4=changes[old],target=old)
 e['address']=e['variants'][0]['address'];e['address_mode']='raw_ipv4'
s.save_controller_setting('bcdn_public_hosts',state)
v=s.controller_setting('netping_canary');v.update(config_address_mode='raw_ipv4',direct_cdn_addresses=False);s.save_controller_setting('netping_canary',v)
s.record_audit_event(actor_id='root',actor_role='root',action='panel.canary.raw-ips',resource_type='panel',resource_id='netping',reason='Operator requested raw CDN IPs as config addresses; preserve SNI and HTTP Host',details={'hosts':28})
for tag,rows in after.items():
 for old,new in zip(before[tag],rows):
  assert {k:v for k,v in old.items() if k!='address'}=={k:v for k,v in new.items() if k!='address'}
print(json.dumps({'updated_hosts':28,'unique_ips':28,'panel_url':s.panel_config('netping').base_url,'sni_host_path_preserved':True}))
