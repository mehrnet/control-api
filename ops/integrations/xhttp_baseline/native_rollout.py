import json,base64
from pathlib import Path
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
from o3_controller import bedrock
from dataclasses import replace
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
code=Path('/tmp/native-xhttp-explicit.py').read_text()
with s.connect() as db:
 ids={r['zone_id'] for r in db.execute("SELECT zone_id FROM o3_zones WHERE enabled=1 AND lifecycle_state='active' AND role='physical'")};regs=[dict(r) for r in db.execute("SELECT zone_id,remote_node_id FROM o3_panel_node_registrations WHERE panel_id='kovira'") if r['zone_id'] in ids]
print('MASTER_NODE_IDS',json.dumps([int(r['remote_node_id']) for r in regs]),flush=True)
for r in regs:
 reply=bedrock.execute(s.zone_connection(r['zone_id']),{'argv':['python3','-c',code,'worker'],'timeout_seconds':45});assert reply['exit_code']==0,base64.b64decode(reply['stderr_base64']).decode()[-400:]
 w=next(x for x in json.loads((c.database_path.parent/'desired'/r['zone_id']/'registrations.json').read_text()) if x['panel_id']=='kovira')['worker'];pc=s.panel_config('kovira');p=panel_client(replace(pc,base_url=w['scheme']+'://'+w['address']+':'+str(w['port'])+w['base_path'],username=w['username'],password=w['password'],api_token='',timeout_seconds=90));p.authenticate();p._post('/panel/api/server/restartXrayService',{})
 print(r['zone_id'],base64.b64decode(reply['stdout_base64']).decode(),flush=True)
