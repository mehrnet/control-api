#!/usr/bin/env python3
"""Preview or repair sniffing only on explicitly registered 3x-ui copies."""
import argparse,importlib.util,json
from contextlib import nullcontext
from pathlib import Path
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.maintenance_lease import server_maintenance
from o3_controller.worker_sniffing import ensure_owned_inbound,protected_sniffing
class OwnedInboundSession:
    """Scope the shared policy helper's inventory readback to this owned ID."""
    def __init__(self, session, inbound_id):
        self.session, self.inbound_id = session, int(inbound_id)

    def call(self, path, method="GET", value=None):
        if path == "/panel/api/inbounds/list":
            return [self.session.call(f"/panel/api/inbounds/get/{self.inbound_id}")]
        return self.session.call(path, method, value)


p=argparse.ArgumentParser(description=__doc__);p.add_argument('--server',required=True);p.add_argument('--panel',required=True);p.add_argument('--apply',action='store_true');a=p.parse_args()
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
import o3_controller
root=Path(o3_controller.__file__).resolve().parent.parent/'o3-agent/tools/register_nodes.py'
spec=importlib.util.spec_from_file_location('registration_tool',root);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with server_maintenance(s,a.server) if a.apply else nullcontext():
 with s.connect() as db:
  records=db.execute('select remote_node_id,container_name from o3_panel_node_registrations where zone_id=? and panel_id=?',(a.server,a.panel)).fetchall()
 if len(records)!=1:raise RuntimeError('ambiguous ownership')
 remote=int(records[0]['remote_node_id'])
 registrations=json.loads((Path('/app/data/desired')/a.server/'registrations.json').read_text())
 reg=next(x for x in registrations if x['panel_id']==a.panel and x['container']==records[0]['container_name'])
 w=reg['worker'];pc=s.panel_config(a.panel)
 master=m.XUISession(pc.base_url,pc.username or '',pc.password or '',pc.api_token or '')
 worker=m.XUISession(f"{w['scheme']}://{w['address']}:{int(w['port'])}"+w['base_path'],w['username'],w['password'])
 master.login();worker.login()
 copies=[x for x in master.call('/panel/api/inbounds/list') if int(x.get('nodeId') or 0)==remote]
 identities={(int(x['port']),x['protocol']) for x in copies}
 if not identities:raise RuntimeError('no owned replicas')
 local=[x for x in worker.call('/panel/api/inbounds/list') if (int(x['port']),x['protocol']) in identities]
 if len(local)!=len(copies):raise RuntimeError('owned replica/worker counts differ')
 for label,session,items in [('master-owned',master,copies),('worker',worker,local)]:
  changed=0
  for item in items:
   old=item.get('sniffing') or {};old=json.loads(old) if isinstance(old,str) else old
   if old!=protected_sniffing(old):
    changed+=1
    if a.apply:
     print(json.dumps({"server":a.server,"scope":label,"inbound_id":item["id"],"transition":"updating"}),flush=True)
     ensure_owned_inbound(OwnedInboundSession(session,item["id"]),item,m.XUI_INBOUND_CREATE_FIELDS)
     print(json.dumps({"server":a.server,"scope":label,"inbound_id":item["id"],"transition":"verified"}),flush=True)
  print(json.dumps({'server':a.server,'scope':label,'owned_inbounds':len(items),'needs_update':changed,'applied':a.apply}),flush=True)
