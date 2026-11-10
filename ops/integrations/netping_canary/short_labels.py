import copy,json,re
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('netping'));before=p.get('/api/hosts');after=copy.deepcopy(before);state=s.controller_setting('bcdn_public_hosts');lookup={}
for group in state.values():
 if not isinstance(group,dict):continue
 for v in group.get('panels',{}).get('netping',{}).get('variants',[]):lookup[(v['address'],v['sni'])]=v
for tag,rows in after.items():
 for h in rows:
  v=lookup[(h['address'],h['sni'])];short=v['target'].split('.')[0]
  old=h['remark'];h['remark']=re.sub(r'(?:\d{1,3}\.){3}\d{1,3}:\d+',short,old)
  assert h['remark']!=old
  if h['remark'].endswith(' | BASE'):v['remark']=h['remark']
for group in state.values():
 if isinstance(group,dict):
  e=group.get('panels',{}).get('netping')
  if e:e['remark']=e['variants'][0]['remark']
f=c.database_path.parent/'netping-debug-profiles-20261110'/'hosts-before-short-labels.json'
if not f.exists():f.write_text(json.dumps(before));f.chmod(0o600)
p.put_json('/api/hosts',after,timeout_seconds=120);assert p.get('/api/hosts')==after
s.save_controller_setting('bcdn_public_hosts',state)
print(json.dumps({'hosts':sum(map(len,after.values())),'examples':[h['remark'] for h in after['bcdn-direct'][:2]+after['bcdn-direct'][-2:]],'connection_addresses_changed':False},ensure_ascii=False))
