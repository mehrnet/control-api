from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller import bedrock
from o3_controller.maintenance_lease import server_maintenance
from o3_controller.reconcile import _agent_request
from pathlib import Path
import json,base64,time
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
root=Path('/app/data/bcdn-uk-publication-20261109');journal=root/'pg-uk-apply-journal.json';seen=json.loads(journal.read_text()) if journal.exists() else {}
rows=[r for r in s.controller_setting('bcdn_ingress')['routes'] if r['panel_id'] in ['fardad','n9ne','sanly'] and r['path'].count('/')==3]
for zid in ['node-336f98ac','node-a39c8476','node-a39c8482','node-702d70dc','node-229145eb','node-0b5be3f9']:
 with server_maintenance(s,zid):
  for row in rows:
   pid=row['panel_id'];key=zid+':'+pid
   code='''import subprocess,json,socket,time
name=NAME;ports=PORTS
info=json.loads(subprocess.check_output(['docker','inspect',name],text=True))[0];ip=info['NetworkSettings']['Networks']['o3-data']['IPAddress']
stable=0
for attempt in range(60):
 try:
  for port in ports:
   with socket.create_connection((ip,port),timeout=1):pass
  stable+=1
  if stable>=3:print('STABLE_ALL_COUNTRY_LISTENERS');break
 except OSError:stable=0
 time.sleep(1)
else:raise RuntimeError('country listener stability gate failed')
'''.replace('NAME',repr(row['container'])).replace('PORTS',repr([row['port']]+[row['port']+100*n for n in [1,2,3,4]]))
   probe=bedrock.execute(s.zone_connection(zid),{'argv':['python3','-c',code.replace('range(60)','range(3)')],'timeout_seconds':12})
   if probe['exit_code']!=0 and key not in seen:
    with s.connect() as db:reg=db.execute('select remote_node_id from o3_panel_node_registrations where zone_id=? and panel_id=? and container_name=?',(zid,pid,row['container'])).fetchone()
    assert reg
    seen[key]={'requested_at':time.time(),'node_id':str(reg['remote_node_id'])};journal.write_text(json.dumps(seen));journal.chmod(0o600)
    try:
     panel_client(s.panel_config(pid)).request_json('/api/node/'+str(reg['remote_node_id'])+'/reconnect','POST',{})
    except Exception as exc:
     # Uncertain response: verify listeners before deciding; never reconnect twice.
     seen[key]['request_error']=type(exc).__name__;journal.write_text(json.dumps(seen))
   result=bedrock.execute(s.zone_connection(zid),{'argv':['python3','-c',code],'timeout_seconds':90});assert result['exit_code']==0,base64.b64decode(result['stderr_base64']).decode()[-500:]
   status=_agent_request(s.zone_connection(zid),'/v1/status?verify_runtime=1',timeout=30);assert status['runtime_healthy'] and status['data_plane_complete'],status.get('last_error')
   seen.setdefault(key,{})['verified_at']=time.time();journal.write_text(json.dumps(seen))
   s.record_audit_event(actor_id='root',actor_role='root',action='panel.uk.apply',resource_type='panel_node',resource_id=key,reason='One ID-based reconnect after private country core configuration; consecutive listener samples and existing runtime verified',details={'ports':[row['port']+100*n for n in [1,2,3,4]],'all_runtime_healthy':True})
   print(json.dumps({'zone':zid,'panel':pid,'country_listeners_stable':True,'existing_runtime_healthy':True}),flush=True)
