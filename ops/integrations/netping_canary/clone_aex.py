"""Clone AEX managed CDN baseline into Netping with panel-local identities."""
import copy,json
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
a=panel_client(s.panel_config('aex'));p=panel_client(s.panel_config('netping'));source=a.get('/api/core/config');old=p.get('/api/core/config');hosts=p.get('/api/hosts');ah=a.get('/api/hosts')
root=c.database_path.parent/'netping-aex-baseline-20261110'
for name,data in [('hosts-before-clone',hosts),('core-before-clone',old)]:
 f=root/(name+'.json')
 if not f.exists():f.write_text(json.dumps(data));f.chmod(0o600)
state=s.controller_setting('bcdn_public_hosts');amap={}
for group in state.values():
 if not isinstance(group,dict):continue
 e=group.get('panels',{}).get('aex')
 if e:
  for v in e['variants']:amap[v['address']]=v['target']
def adapt(v):
 if isinstance(v,dict):return {k:adapt(x) for k,x in v.items()}
 if isinstance(v,list):return [adapt(x) for x in v]
 if isinstance(v,int) and v in [48001,48101,48201,48301,48401]:return v+3
 if isinstance(v,str):
  v=v.replace('/p/u2qvbj/','/p/l03swy/')
  for n in [48001,48101,48201,48301,48401]:v=v.replace('in-'+str(n)+'-tcp','in-'+str(n+3)+'-tcp')
  if v.startswith('10.204.') and v.endswith('.1'):v=v[:-1]+'4'
 return v
new={k:adapt(copy.deepcopy(source[k])) for k in ['log','policy']}
new['inbounds']=[adapt(copy.deepcopy(i)) for i in source['inbounds'] if i['tag'].startswith('bcdn-')]
for i in new['inbounds']:i['settings']['clients']=[]
new['outbounds']=[adapt(copy.deepcopy(o)) for o in source['outbounds'] if o['tag'] in ['direct','block'] or o['tag'].startswith('o3-egress-')]
new['routing']=copy.deepcopy(source['routing']);new['routing']['rules']=[adapt(r) for r in source['routing']['rules'] if r.get('ruleTag','').startswith('o3-bcdn-') or r.get('outboundTag')=='block']
assert len(new['inbounds'])==5 and len(new['outbounds'])==6
# The API template omits runtime clients; let the panel inject its own users.
for i in new['inbounds']:i['settings'].pop('clients',None)
for tag,entries in hosts.items():
 sources=ah[tag]
 for h in entries:
  target=next(v['target'] for g in state.values() if isinstance(g,dict) for v in g.get('panels',{}).get('netping',{}).get('variants',[]) if v['address']==h['address'])
  match=next(x for x in sources if amap[x['address']]==target)
  for k in ['sni','host','security','alpn','fingerprint','allowinsecure','path']:
   if k in match:h[k]=adapt(match[k])
  import re
  h['remark']=re.sub(r'bc[1-6]\.(?:yfuhvgh|qerovix)\.ir',h['sni'],h['remark'])
  for g in state.values():
   if not isinstance(g,dict):continue
   e=g.get('panels',{}).get('netping')
   if not e:continue
   for v in e['variants']:
    if v['address']==h['address']:v.update(sni=h['sni'],host=h['host'],remark=h['remark'])
   if e['address']==h['address']:e['remark']=h['remark']
p.put_json('/api/core/config',new,timeout_seconds=180);assert p.get('/api/core/config')==new
p.put_json('/api/hosts',hosts,timeout_seconds=120);assert p.get('/api/hosts')==hosts
s.save_controller_setting('bcdn_public_hosts',state)
s.record_audit_event(actor_id='root',actor_role='root',action='panel.canary.clone-aex',resource_type='panel',resource_id='netping',reason='Operator requested working AEX managed CDN baseline',details={'inbounds':5,'hosts':28,'preserved':'Netping paths ports raw IPs and users'})
print(json.dumps({'aex_cdn_baseline_applied':True,'inbounds':5,'hosts':28}))
