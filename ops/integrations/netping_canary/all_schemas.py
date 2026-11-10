import copy,json
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('netping'));before=p.get('/api/hosts');after={}
codes=['BASE','PLOW','PWIDE','U256K','KA15','MUX1','MUX4','REUSE32']
for tag,rows in before.items():
 bases=[h for h in rows if h['remark'].endswith(' | BASE')];after[tag]=[]
 for base in bases:
  prefix=base['remark'].rsplit(' | ',1)[0]
  for code in codes:
   h=copy.deepcopy(base);h['remark']=prefix+' | '+code;after[tag].append(h)
assert sum(len(rows)//8 for rows in after.values())==28
assert sum(map(len,after.values()))==224
root=c.database_path.parent/'netping-debug-profiles-20261110';f=root/'hosts-before-all-schemas.json'
if not f.exists():f.write_text(json.dumps(before));f.chmod(0o600)
p.put_json('/api/hosts',after,timeout_seconds=180);assert p.get('/api/hosts')==after
u=p.get('/api/user/debug')
from urllib.parse import urlsplit,unquote
from collections import Counter
counts=Counter()
for link in u['links']:
 label=unquote(urlsplit(link).fragment);code=label.rsplit(' | ',1)[-1];assert code in codes
 raw=next(q.split('=',1)[1] for q in urlsplit(link).query.split('&') if q.startswith('extra='));assert '+' not in raw
 extra=json.loads(unquote(raw));assert extra['uplinkHTTPMethod']=='POST'
 expected={'PLOW':('xPaddingBytes','1-100'),'PWIDE':('xPaddingBytes','100-1000'),'U256K':('scMaxEachPostBytes',256000)}
 if code in expected:k,v=expected[code];assert extra[k]==v
 if code=='KA15':assert extra['xmux']['hKeepAlivePeriod']==15
 if code in ['MUX1','MUX4']:assert extra['xmux']['maxConcurrency']==int(code[-1])
 if code=='REUSE32':assert extra['xmux']['hMaxRequestTimes']==32
 counts[code]+=1
assert len(u['links'])==224 and all(counts[k]==28 for k in codes),counts
setting=s.controller_setting('netping_debug_profiles');setting.update(layout='all_schemas_per_endpoint',endpoints=28,total_hosts=224,codes=codes);s.save_controller_setting('netping_debug_profiles',setting)
s.record_audit_event(actor_id='root',actor_role='root',action='panel.canary.all-schemas',resource_type='panel',resource_id='netping',reason='Operator requested all eight schemas on every IP',details={'endpoints':28,'hosts':224})
print(json.dumps({'verified_exported_configs':224,'counts':dict(counts)},ensure_ascii=False))
