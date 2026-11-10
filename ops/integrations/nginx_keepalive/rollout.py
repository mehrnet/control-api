"""Apply only nginx material, preserving worker containers and registrations."""
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import re
import sys
import time
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.bcdn_ingress import render
from o3_controller.maintenance_lease import server_maintenance
from o3_controller import bedrock, reconcile

config=load_settings();store=Store(config.database_path,database_url=config.database_url,initialize_schema=False)
root=config.database_path.parent/'nginx-keepalive-20261110';root.mkdir(mode=0o700,exist_ok=True)
with store.connect() as db:
    zones=[r['zone_id'] for r in db.execute("SELECT zone_id FROM o3_zones WHERE enabled=1 AND lifecycle_state='active' AND role='physical'")]
# Canary on 41n5, then sequential physical-server rollout.
zones.sort(key=lambda z:(z!='node-a39c8476',z))
if len(sys.argv)>1:zones=[z for z in zones if z==sys.argv[1]]
if not zones:raise ValueError('no selected physical servers')

def remote(zid,code):
    result=bedrock.execute(store.zone_connection(zid),{'argv':['python3','-c',code],'timeout_seconds':45})
    if result['exit_code']:raise RuntimeError(base64.b64decode(result['stderr_base64']).decode()[-500:])
    return json.loads(base64.b64decode(result['stdout_base64']))

probe='''import subprocess,json,os
names=json.loads(NAMES)
result={}
for name in names:
 i=json.loads(subprocess.check_output(['docker','inspect',name],text=True))[0]
 result[name]={'started':i['State']['StartedAt'],'running':i['State']['Running'],'pid':i['State']['Pid']}
print(json.dumps(result))
'''
with ExitStack() as leases:
    for zid in zones:leases.enter_context(server_maintenance(store,zid))
    for zid in zones:
        desired_file=config.database_path.parent/'desired'/zid/'desired.json'
        before=json.loads(desired_file.read_text())
        old=next(m for m in before['materials'] if m['container']=='o3-bcdn-ingress' and m['path']=='nginx.conf')
        old_text=base64.b64decode(old['content_base64']).decode()
        routes=[{'path':p,'ipv4':ip,'port':int(port)} for p,ip,port in re.findall(
            r'location \^~ (\S+) \{\s+proxy_pass http://([0-9.]+):(\d+);',old_text)]
        if not routes:
            # Completed servers can be independently verified instead of reapplied.
            if 'keepalive 16;' in old_text:
                print(json.dumps({'server':zid,'status':'already-applied'}),flush=True);continue
            raise ValueError('unrecognized nginx route material')
        candidate=render(routes)
        path=root/(zid+'-before.json')
        if not path.exists():path.write_text(json.dumps(before));path.chmod(0o600)
        names=[c['name'] for c in before['containers']]
        snapshot=remote(zid,'NAMES='+repr(json.dumps(names))+'\n'+probe)
        # nginx -t validates the exact candidate without replacing the live file.
        preflight='''import pathlib,subprocess,json
p=pathlib.Path('/var/lib/o3/o3-bcdn-ingress/nginx.keepalive-candidate.conf')
p.write_text(TEXT)
r=subprocess.run(['docker','exec','o3-bcdn-ingress','nginx','-t','-c','/var/lib/o3-node/nginx.keepalive-candidate.conf'],capture_output=True,text=True)
p.unlink()
if r.returncode:raise RuntimeError(r.stderr[-500:])
print(json.dumps({'validated':True}))
'''
        remote(zid,'TEXT='+repr(candidate)+'\n'+preflight)
        for attempt in range(5):
            reconcile.ensure_fleet_manifest_current(config,store)
            try:
                result=reconcile.reconcile_zone(config,store,zid,register_nodes=False,material_containers=('o3-bcdn-ingress',))
                break
            except RuntimeError as exc:
                if 'fleet manifest does not match the latest inventory scan' not in str(exc) or attempt==4:raise
        actual=json.loads(desired_file.read_text())
        applied=next(m for m in actual['materials'] if m['container']=='o3-bcdn-ingress' and m['path']=='nginx.conf')
        if base64.b64decode(applied['content_base64']).decode()!=candidate:raise RuntimeError('compiled candidate mismatch')
        for _ in range(3):
            time.sleep(3)
            after=remote(zid,'NAMES='+repr(json.dumps(names))+'\n'+probe)
            if after!=snapshot:raise RuntimeError('a container restarted or changed during material-only deployment')
        check='''import subprocess,json,pathlib
actual=pathlib.Path('/var/lib/o3/o3-bcdn-ingress/nginx.conf').read_text()
if actual!=TEXT:raise ValueError('live nginx material mismatch')
i=json.loads(subprocess.check_output(['docker','inspect','o3-bcdn-ingress'],text=True))[0]
pid=str(i['State']['Pid'])
out=subprocess.check_output(['nsenter','-t',pid,'-n','ss','-Hlnt'],text=True)
if not any(':8080 ' in line for line in out.splitlines()):raise ValueError('nginx listener missing')
print(json.dumps({'upstreams':actual.count('  upstream '),'listener':True}))
'''
        verified=remote(zid,'TEXT='+repr(candidate)+'\n'+check)
        receipt={'result':result,'verified':verified,'containers_unchanged':True}
        p=root/(zid+'-verified.json');p.write_text(json.dumps(receipt));p.chmod(0o600)
        store.record_audit_event(actor_id='root',actor_role='root',action='server.nginx.keepalive',resource_type='server',resource_id=zid,
            reason='Operator requested explicit upstream keepalive; material-only graceful nginx reload',details=verified)
        print(json.dumps({'server':zid,**verified,'containers_unchanged':True}),flush=True)
