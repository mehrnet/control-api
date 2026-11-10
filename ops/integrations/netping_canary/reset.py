"""Remove Netping legacy workloads and users, retaining current O3 CDN infrastructure."""
import copy,json,time
from pathlib import Path
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.client import panel_client
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
p=panel_client(s.panel_config('netping'));p.authenticate()
root=c.database_path.parent/'netping-reset-20261110';root.mkdir(mode=0o700,exist_ok=True)
def backup(name,data):
 path=root/(name+'.json')
 if not path.exists():path.write_text(json.dumps(data));path.chmod(0o600)
core=p.get('/api/core/config');hosts=p.get('/api/hosts');nodes=p.get('/api/nodes')
users=p.get('/api/users?limit=1000');assert users['total']==len(users['users'])
for name,data in [('core',core),('hosts',hosts),('nodes',nodes),('users',users)]:backup(name,data)
with s.connect() as db:
 active={r['zone_id'] for r in db.execute("SELECT zone_id FROM o3_zones WHERE enabled=1 AND lifecycle_state='active' AND role='physical'")}
keep_nodes=[n for n in nodes if any(n['name'].startswith('o3-'+z+'-') for z in active)]
assert len(keep_nodes)==6
new=copy.deepcopy(core)
new['inbounds']=[i for i in core['inbounds'] if i['tag'].startswith('bcdn-')]
assert len(new['inbounds'])==5
old_tags={i['tag'] for i in core['inbounds']} - {i['tag'] for i in new['inbounds']}
new['outbounds']=[o for o in core['outbounds'] if not o.get('tag','').startswith('OUTBOUND_')]
new['routing']['rules']=[r for r in core['routing']['rules'] if not old_tags.intersection(r.get('inboundTag',[])) and not r.get('outboundTag','').startswith('OUTBOUND_')]
newhosts={k:v for k,v in hosts.items() if k.startswith('bcdn-')}
# Delete all old users, including the temporary account created in the previous step.
for u in users['users']:p.delete('/api/user/'+u['username'])
assert p.get('/api/users?limit=1')['total']==0
print(json.dumps({'deleted_users':len(users['users'])}),flush=True)
for n in nodes:
 if n not in keep_nodes:p.delete('/api/node/'+str(n['id']))
p.put_json('/api/core/config',new,timeout_seconds=180)
p.put_json('/api/hosts',newhosts,timeout_seconds=180)
assert p.get('/api/core/config')==new
assert p.get('/api/hosts')==newhosts
assert {n['id'] for n in p.get('/api/nodes')}=={n['id'] for n in keep_nodes}
with s.connect() as db:db.execute("UPDATE panel_registry SET monitored_subscription_url=NULL WHERE panel_id='netping'")
s.save_controller_setting('netping_canary',{'enabled':True,'panel_id':'netping','domain':'1c3.ir','purpose':'Clean O3 XHTTP canary panel','users_reset':True})
s.record_audit_event(actor_id='root',actor_role='root',action='panel.canary.reset',resource_type='panel',resource_id='netping',reason='Operator requested complete removal of old Netping users and legacy configurations',details={'deleted_users':len(users['users']),'deleted_inbounds':len(old_tags),'deleted_nodes':len(nodes)-len(keep_nodes),'retained_hosts':sum(map(len,newhosts.values()))})
print(json.dumps({'legacy_inbounds_removed':len(old_tags),'legacy_outbounds_removed':len(core['outbounds'])-len(new['outbounds']),'legacy_nodes_removed':len(nodes)-len(keep_nodes),'cdn_inbounds':len(new['inbounds']),'cdn_hosts':sum(map(len,newhosts.values())),'managed_nodes':len(keep_nodes),'users':0}),flush=True)
