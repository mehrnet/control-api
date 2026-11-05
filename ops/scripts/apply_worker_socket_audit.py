#!/usr/bin/env python3
"""Admit one explicit registered worker upgrade, verify listeners, roll back on failure."""
import argparse
import copy
import json
from pathlib import Path
import time

from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.worker_socket_audit import apply_profiles, KEY
from o3_controller.maintenance_lease import server_maintenance
from o3_controller.reconcile import desired_state_fingerprint, _agent_request, _apply_agent_state, _wait_for_agent_convergence, _wait_for_agent_idle
from ops.scripts.apply_worker_protocol_policy import private_json


def verify_capture_source(zone, name, selected):
    if selected.get('environment',{}).get('O3_SOCKET_AUDIT_SINK') != 'raw-v1':
        return
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        current=_agent_request(zone,'/v1/status',timeout=10)
        if name+':socket-audit' in current.get('access_logs',{}).get('independent_sources',[]):
            return
        time.sleep(2)
    raise RuntimeError('private socket source was not discovered; capture is not verified')


def record_verified_state(store, server, desired, status):
    # Record receiver proof without asserting that panel registrations changed
    # or were re-verified. Otherwise a logging-only generation appears as drift
    # to the ordinary reconciler and can trigger unnecessary remote work.
    if int(desired.get('plan_id') or 0)>0 and status.get('state_hash'):
        store.mark_zone_plan_current(server,int(desired['plan_id']),int(desired['generation']),
            desired_hash=desired_state_fingerprint(desired),agent_hash=status['state_hash'],verified=True)


def apply(store, server, name, staged, apply_now):
    zone=store.zone_connection(server)
    if zone is None or zone['role']!='physical':raise RuntimeError('enabled physical server required')
    with store.connect() as db:
        if not db.execute('SELECT 1 FROM o3_panel_node_registrations WHERE zone_id=? AND container_name=?',(server,name)).fetchone():
            raise RuntimeError('worker is not an O3-owned panel registration')
    path=store.path.parent/'desired'/server/'desired.json'
    original=json.loads(path.read_text());status=_agent_request(zone,'/v1/status?verify_runtime=1',timeout=30)
    if any(p.get('sink_version')==1 for p in staged['profiles'].values()) and 'xray-private-socket-source-v1' not in status.get('capabilities',[]):
        raise RuntimeError('upgrade the agent raw file source capability before capture activation')
    if status.get('reconciling') or not status.get('runtime_healthy') or not status.get('data_plane_complete'):
        raise RuntimeError('baseline is not idle and healthy')
    original['generation']=int(status['generation'])
    preview=_agent_request(zone,'/v1/plan','POST',original,timeout=30)
    if preview.get('hash')!=status['state_hash'] or preview.get('containers') or preview.get('repair'):
        raise RuntimeError('rendered and receiver baseline differ')
    desired=copy.deepcopy(original)
    selected=[c for c in desired['containers'] if c['name']==name]
    if len(selected)!=1 or name not in staged['workers']:raise RuntimeError('explicit staged worker required')
    apply_profiles(selected,staged['profiles'],replace_existing=True)
    if selected[0]==next(c for c in original['containers'] if c['name']==name):
        record_verified_state(store,server,original,status)
        verify_capture_source(zone,name,selected[0])
        print(json.dumps({'status':'already_applied','server':server,'container':name}),flush=True);return
    desired['generation']=max(time.time_ns(),int(status['generation'])+1)
    preview=_agent_request(zone,'/v1/plan','POST',desired,timeout=30)
    if not preview.get('containers') or any(a.get('target')!=name or a.get('kind') not in ('replace-container','start-container') for a in preview['containers']):
        raise RuntimeError('candidate changes more than the selected worker')
    if desired['routes']!=original['routes']:raise RuntimeError('socket capture must not change forwarding')
    print(json.dumps({'status':'preview','server':server,'container':name,'actions':preview['containers']}),flush=True)
    if not apply_now:return
    private_json(path.with_name('socket-audit-before-'+str(status['generation'])+'.json'),original)
    private_json(path,desired)
    try:
        _apply_agent_state(zone,desired,path)
        verified=_wait_for_agent_convergence(zone,desired['generation'],desired.get('plan_id',0),timeout=150)
    except Exception:
        receiver=_wait_for_agent_idle(zone,timeout=60)
        original['generation']=max(time.time_ns(),int(receiver['generation'])+1)
        private_json(path,original)
        _apply_agent_state(zone,original,path)
        _wait_for_agent_convergence(zone,original['generation'],original.get('plan_id',0),timeout=150)
        print(json.dumps({'status':'rolled_back','server':server,'container':name}),flush=True)
        raise
    record_verified_state(store,server,desired,verified)
    # A capture outage must pause rollout without restarting a healthy proxy.
    # Only listener/runtime convergence failures above justify service rollback.
    try:
        verify_capture_source(zone,name,selected[0])
    except Exception:
        store.record_audit_event(actor_id='operator',actor_role='root',action='worker.socket-audit.capture-pending',
            resource_type='server',resource_id=server,reason='Listeners stable; private capture source not verified; rollout paused',
            details={'container':name})
        print(json.dumps({'status':'capture_pending','server':server,'container':name,'runtime_healthy':True}),flush=True)
        raise
    store.record_audit_event(actor_id='operator',actor_role='root',action='worker.socket-audit.enabled',
        resource_type='server',resource_id=server,reason='Version-matched metadata capture; listener stability verified',
        details={'container':name,'version':selected[0]['environment']['O3_SOCKET_AUDIT_VERSION']})
    print(json.dumps({'status':'verified','server':server,'container':name}),flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--server',required=True);p.add_argument('--container',required=True)
    p.add_argument('--assets',type=Path,required=True);p.add_argument('--apply',action='store_true')
    a=p.parse_args();c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
    with server_maintenance(s,a.server):apply(s,a.server,a.container,json.loads(a.assets.read_text()),a.apply)

if __name__=='__main__':main()
