import json,re,copy
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('netping'));before=p.get('/api/hosts');after=copy.deepcopy(before);state=s.controller_setting('bcdn_public_hosts')
flags={'germany':'🇩🇪','finland':'🇫🇮','switzerland':'🇨🇭','netherlands':'🇳🇱','france':'🇫🇷','united_states':'🇺🇸','united_kingdom':'🇬🇧'}
lookup={}
for country,group in state.items():
 if not isinstance(group,dict):continue
 for v in group.get('panels',{}).get('netping',{}).get('variants',[]):lookup[(v['address'],v['sni'])]=(flags[country],v)
root=c.database_path.parent/'netping-debug-profiles-20261110';f=root/'hosts-before-simple-labels.json'
if not f.exists():f.write_text(json.dumps(before));f.chmod(0o600)
for tag,rows in after.items():
 for h in rows:
  m=re.search(r'\[NP:([A-Z0-9]+)\]',h['remark']);code=m.group(1) if m else 'BASE'
  flag,v=lookup[(h['address'],h['sni'])]
  # Keep the machine profile marker as the concise code; exporter uses it.
  h['remark']=f"{flag} {h['address']}:{h['port']} | {code}"
  if not m:v['remark']=h['remark']
for tag, rows in after.items():
 unique=[]
 for h in rows:
  if h not in unique:unique.append(h)
 after[tag]=unique
for group in state.values():
 if isinstance(group,dict):
  e=group.get('panels',{}).get('netping')
  if e:e['remark']=e['variants'][0]['remark']
p.put_json('/api/hosts',after,timeout_seconds=120);assert p.get('/api/hosts')==after
s.save_controller_setting('bcdn_public_hosts',state)
print(json.dumps({'hosts':sum(map(len,after.values())),'examples':[h['remark'] for h in after['bcdn-direct'][:1]+after['bcdn-direct'][-8:]]},ensure_ascii=False))
