import copy,json,time
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('netping'))
for attempt in range(18):
 try:
  core=p.get('/api/core/config');hosts=p.get('/api/hosts');break
 except Exception:
  if attempt==17:raise
  time.sleep(5)
root=c.database_path.parent/'netping-debug-profiles-20261110';root.mkdir(mode=0o700,exist_ok=True)
for name,data in [('core-before',core),('hosts-before',hosts)]:
 f=root/(name+'.json')
 if not f.exists():f.write_text(json.dumps(data));f.chmod(0o600)
for i in core['inbounds']:
 if i['tag'].startswith('bcdn-'):i['streamSettings']['xhttpSettings']['xPaddingBytes']='1-1000'
p.put_json('/api/core/config',core,timeout_seconds=180);assert p.get('/api/core/config')==core
base=next(h for h in hosts['bcdn-direct'] if h['address']=='84.17.59.115')
profiles={'BASE':'P50-250 U1M I30 K25 Mdefault Rdefault','PLOW':'P1-100 U1M I30 K25 Mdefault Rdefault','PWIDE':'P100-1000 U1M I30 K25 Mdefault Rdefault','U256K':'P50-250 U256K I30 K25 Mdefault Rdefault','KA15':'P50-250 U1M I30 K15 Mdefault Rdefault','MUX1':'P50-250 U1M I30 K25 M1 Rdefault','MUX4':'P50-250 U1M I30 K25 M4 Rdefault','REUSE32':'P50-250 U1M I30 K25 Mdefault R32'}
assert not any('[NP:' in h['remark'] for rows in hosts.values() for h in rows)
for key,label in profiles.items():
 h=copy.deepcopy(base);h['remark']=f'[NP:{key}] DE | XHTTP packet-up POST h2 | '+h['address']+' | '+h['sni']+' | '+label
 hosts['bcdn-direct'].append(h)
p.put_json('/api/hosts',hosts,timeout_seconds=120);assert p.get('/api/hosts')==hosts
s.save_controller_setting('netping_debug_profiles',{'server_padding':'1-1000','profiles':profiles,'address':base['address'],'sni':base['sni'],'path':base['path']})
s.record_audit_event(actor_id='root',actor_role='root',action='panel.canary.debug-profiles',resource_type='panel',resource_id='netping',reason='Operator requested per-host explicit transport parameters with relaxed shared inbound padding',details={'debug_hosts':8,'total_hosts':sum(map(len,hosts.values())),'padding':'1-1000'})
print(json.dumps({'debug_hosts':8,'total_hosts':sum(map(len,hosts.values())),'inbound_padding':'1-1000'}))
