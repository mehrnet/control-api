import json,copy
from datetime import datetime,timezone
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
profile={'scMaxEachPostBytes':1000000,'scMaxConcurrentPosts':100,'scMinPostsIntervalMs':30,'xPaddingBytes':'50-250','noGRPCHeader':False,'xmux':{'hKeepAlivePeriod':25}}
root=c.database_path.parent/('xhttp-explicit-baseline-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'));root.mkdir(mode=0o700)
for pid,cid in [('aex','live'),('premium','live'),('fardad','1'),('n9ne','1'),('sanly','62')]:
 p=panel_client(s.panel_config(pid));payload=p.get('/api/core/config') if cid=='live' else p.get('/api/core/'+cid);core=payload if cid=='live' else payload['config'];new=copy.deepcopy(core);count=0
 f=root/(pid+'-before.json');f.write_text(json.dumps(payload));f.chmod(0o600)
 for i in new['inbounds']:
  if not i.get('tag','').startswith('bcdn-'):continue
  st=i.get('streamSettings',{});assert st.get('network')=='xhttp'
  x=st['xhttpSettings'];x.update(copy.deepcopy(profile))
  if 'extra' in x:
   encoded=isinstance(x['extra'],str);extra=json.loads(x['extra']) if encoded else x['extra'];extra.update(copy.deepcopy(profile));x['extra']=json.dumps(extra,separators=(',',':')) if encoded else extra
  count+=1
 assert count==5
 if new!=core:
  if cid=='live':p.put_json('/api/core/config',new,timeout_seconds=180)
  else:
   body={k:payload.get(k) for k in ['name','type','exclude_inbound_tags','fallbacks_inbound_tags']};body['config']=new;p.request_json('/api/core/'+cid+'?restart_nodes=false','PUT',body)
   with s.connect() as db:regs=[dict(r) for r in db.execute('SELECT remote_node_id,zone_id FROM o3_panel_node_registrations WHERE panel_id=?',(pid,))];active={r['zone_id'] for r in db.execute("SELECT zone_id FROM o3_zones WHERE enabled=1 AND lifecycle_state='active' AND role='physical'")}
   for reg in regs:
    if reg['zone_id'] in active:p.request_json('/api/node/'+str(reg['remote_node_id'])+'/reconnect','POST',{})
 actual=p.get('/api/core/config') if cid=='live' else p.get('/api/core/'+cid)['config'];assert actual==new
 print(json.dumps({'panel':pid,'verified_inbounds':count,'changed':new!=core,'evidence':str(root)}),flush=True)
