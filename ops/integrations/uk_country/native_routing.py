from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller.bcdn_country import configure
from o3_controller.maintenance_lease import server_maintenance
from pathlib import Path
from dataclasses import replace
import json,urllib.request,urllib.parse,socket
orig=socket.getaddrinfo;socket.getaddrinfo=lambda h,p,family=0,type=0,proto=0,flags=0:orig(h,p,socket.AF_INET,type,proto,flags)
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);pc=s.panel_config('kovira');root=Path('/app/data/bcdn-uk-publication-20261109')
route=next(r for r in s.controller_setting('bcdn_ingress')['routes'] if r['panel_id']=='kovira' and r['path'].count('/')==3)
def apply(client,label):
 client.authenticate();doc=client._post('/panel/api/xray/',{});doc=json.loads(doc) if isinstance(doc,str) else doc
 backup=root/(label+'-country-template-before.json')
 if not backup.exists():backup.write_text(json.dumps(doc));backup.chmod(0o600)
 template=doc['xraySetting'];template=json.loads(template) if isinstance(template,str) else template
 new=configure(template,route,8,include_inbounds=False)
 if new!=template:
  request=urllib.request.Request(client._url('/panel/api/xray/update'),data=urllib.parse.urlencode({'xraySetting':json.dumps(new),'outboundTestUrl':doc.get('outboundTestUrl') or 'https://www.google.com/generate_204'}).encode(),headers={'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':client.csrf_token,'User-Agent':'O3-Controller/1.0'},method='POST')
  with client.opener.open(request,timeout=120) as response:answer=json.load(response)
  assert answer.get('success'),answer.get('msg')
 actual=client.get('/panel/api/server/getConfigJson');actual=json.loads(actual) if isinstance(actual,str) else actual
 for country in ['uk']:
  assert any(o.get('tag')=='o3-egress-'+country and o.get('sendThrough')==next(out['sendThrough'] for out in new['outbounds'] if out.get('tag')=='o3-egress-'+country) for o in actual.get('outbounds',[]))
 print(json.dumps({'target':label,'country_outbounds_saved':True}),flush=True)
apply(panel_client(pc),'kovira-master')
for zid in ['node-336f98ac','node-a39c8476','node-a39c8482','node-702d70dc','node-229145eb','node-0b5be3f9']:
 with server_maintenance(s,zid):
  reg=next(r for r in json.loads((c.database_path.parent/'desired'/zid/'registrations.json').read_text()) if r['panel_id']=='kovira');w=reg['worker']
  client=panel_client(replace(pc,base_url=w['scheme']+'://'+w['address']+':'+str(w['port'])+w['base_path'],username=w['username'],password=w['password'],api_token='',timeout_seconds=120))
  apply(client,zid)
 s.record_audit_event(actor_id='root',actor_role='root',action='panel.uk.native-routing',resource_type='panel_node',resource_id='kovira:'+zid,reason='Persist explicit country egress rules for canonical native worker inbound tags',details={'countries':['uk'],'source_index':8})
