from pathlib import Path
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller.bcdn_ingress import country_route,inbound
import json,socket,time
original=socket.getaddrinfo;socket.getaddrinfo=lambda h,p,family=0,type=0,proto=0,flags=0:original(h,p,socket.AF_INET,type,proto,flags)
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);p=panel_client(s.panel_config('kovira'))
root=Path('/app/data/bcdn-uk-publication-20261109');root.mkdir(mode=0o700,exist_ok=True)
route=next(r for r in s.controller_setting('bcdn_ingress')['routes'] if r['panel_id']=='kovira' and r['path'].count('/')==3)
ins,_=p._inventory();backup=root/'kovira-inbounds-before.json'
if not backup.exists():backup.write_text(json.dumps(ins));backup.chmod(0o600)
source=next(i for i in ins if int(i.get('port') or 0)==route['port'] and not i.get('nodeId'));settings=json.loads(source['settings']) if isinstance(source['settings'],str) else source['settings'];emails=sorted({i['email'] for i in settings['clients'] if i.get('email')})
with s.connect() as db:regs=[dict(r) for r in db.execute("select distinct r.remote_node_id from o3_panel_node_registrations r join o3_zones z on z.zone_id=r.zone_id where r.panel_id='kovira' and z.enabled=1 and z.lifecycle_state='active' and z.role='physical'").fetchall()]
assert len(regs)==6
for country in ['uk']:
 row=country_route(route,country);ib=inbound(row['port'],row['path']);created=[]
 for nodeid in [0]+[int(r['remote_node_id']) for r in regs]:
  found=[i for i in ins if int(i.get('port') or 0)==row['port'] and int(i.get('nodeId') or 0)==nodeid];assert len(found)<=1
  if found:continue
  body={'remark':row['tag'] if nodeid else '', 'enable':True,'port':row['port'],'protocol':'vless','listen':'0.0.0.0','settings':json.dumps(ib['settings']),'streamSettings':json.dumps(ib['streamSettings']),'sniffing':'{}','excludeFromSub':True,'tag':''}
  if nodeid:body['nodeId']=nodeid
  p._post('/panel/api/inbounds/add',body);created.append(nodeid)
 ins,_=p._inventory();targets=[i for i in ins if int(i.get('port') or 0)==row['port']];assert len(targets)==7
 master=next(i for i in targets if not i.get('nodeId'));assert master['tag']==f'in-{row["port"]}-tcp'
 for target in targets:
  if target.get('nodeId'):assert target['tag']=='n'+str(target['nodeId'])+'-'+master['tag']
 existing=json.loads(master['settings']) if isinstance(master['settings'],str) else master['settings'];attached={x.get('email') for x in existing.get('clients',[])};missing=[e for e in emails if e not in attached]
 for offset in range(0,len(missing),100):p._post('/panel/api/clients/bulkAttach',{'emails':missing[offset:offset+100],'inboundIds':[master['id']]})
 print(json.dumps({'country':country,'port':row['port'],'inbounds':len(targets),'source_clients_added':len(missing),'native_client_sync':'background sidecar','hosts_published':False}),flush=True)
s.record_audit_event(actor_id='root',actor_role='root',action='panel.uk.native-stage',resource_type='panel',resource_id='kovira',reason='Create private country source/native inbounds with canonical ID-based client synchronization and hidden subscriptions',details={'source_clients':len(emails),'native_nodes':[int(r['remote_node_id']) for r in regs]})
