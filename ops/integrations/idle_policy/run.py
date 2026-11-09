#!/usr/bin/env python3
"""Persist the O3 resilience profile and apply once to existing O3 registrations."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request

from o3_controller import bedrock
from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.maintenance_lease import server_maintenance
from o3_controller.store import Store
from policy import updated, values, report, SECONDS, PROFILE, SOCKOPT, HANDSHAKE, H_KEEP_ALIVE

config = load_settings()
store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
root = config.database_path.parent / PROFILE
root.mkdir(mode=0o700, exist_ok=True)
journal_path = root / 'journal.json'
journal = json.loads(journal_path.read_text()) if journal_path.exists() else {}
journal_lock = threading.Lock()
original_lookup = socket.getaddrinfo
socket.getaddrinfo = lambda h,p,family=0,type=0,proto=0,flags=0: original_lookup(h,p,socket.AF_INET,type,proto,flags)


def save(name, value):
    path = root / (name + '.json')
    path.write_text(json.dumps(value)); path.chmod(0o600)


def backup(name, value):
    if not (root / (name + '.json')).exists(): save(name, value)


def request_once(key, action):
    with journal_lock:
        if key in journal:
            return
        journal[key] = {'requested_at': datetime.now(timezone.utc).isoformat()}
        save('journal', journal)
    try:
        action()
        outcome = {'returned': True}
    except Exception as error:
        outcome = {'error': str(error)[:300]}
    with journal_lock:
        journal[key].update(outcome)
        save('journal', journal)


def client(pid):
    return panel_client(replace(store.panel_config(pid), timeout_seconds=90))


with store.connect() as db:
    zones = [dict(r) for r in db.execute("SELECT * FROM o3_zones WHERE enabled=1 AND lifecycle_state='active' AND role='physical'")]
    enabled_panels = {r['panel_id'] for r in db.execute('SELECT panel_id FROM panel_registry WHERE enabled=1 AND o3_enabled=1 AND deleted=0')}
    registrations = [dict(r) for r in db.execute('SELECT * FROM o3_panel_node_registrations')
                     if r['zone_id'] in {z['zone_id'] for z in zones} and r['panel_id'] in enabled_panels]
by_zone = {z['zone_id']: sorted({r['container_name'] for r in registrations if r['zone_id']==z['zone_id']}) for z in zones}
probe_source = (Path(__file__).parent / 'policy.py').read_text() + '\n' + (Path(__file__).parent / 'probe.py').read_text()
required_ports = {}
for zid,names in by_zone.items():
    desired=json.loads((config.database_path.parent/'desired'/zid/'desired.json').read_text())
    for name in names:
        container=next(c for c in desired['containers'] if c['name']==name)
        ports={int(r['destination_port']) for r in desired['routes'] if r.get('destination_ip')==container['ipv4'] and r.get('protocol','tcp') in ['tcp','both']}
        ports.update(int(r['port']) for r in store.controller_setting('bcdn_ingress')['routes'] if r['container']==name)
        required_ports[(zid,name)]=ports


def probe(zid, names):
    code = probe_source + '\nmain(' + repr(names) + ')\n'
    reply = bedrock.execute(store.zone_connection(zid), {'argv': ['python3', '-c', code], 'timeout_seconds': 30})
    if reply['exit_code']:
        raise RuntimeError(base64.b64decode(reply['stderr_base64']).decode()[-600:])
    return json.loads(base64.b64decode(reply['stdout_base64']))


def snapshot():
    with ThreadPoolExecutor(max_workers=6) as pool:
        return dict(pool.map(lambda z: (z, probe(z, by_zone[z])), by_zone))


def stable(names, before, *, require_restart=True):
    consecutive = 0
    latest = None
    for attempt in range(45):
        latest = snapshot()
        good = True
        for zid, workers in latest.items():
            for name in names:
                if name not in workers: continue
                current = workers[name]; previous = before[zid][name]
                good &= (current['running'] and len(current['xray_pids'])==1
                         and (set(previous['ports']) & required_ports[(zid,name)]).issubset(current['ports']))
                if require_restart:
                    good &= set(current['xray_pids']) != set(previous['xray_pids'])
                for policy in current.get('runtime_policies',[]):
                    good &= not policy['errors']
                if name.endswith('-xui'):
                    good &= not current['policy']['errors']
        consecutive = consecutive + 1 if good else 0
        if consecutive >= 3: return latest
        time.sleep(1)
    save('failed-verification', latest)
    raise RuntimeError('new process and listener stability gate failed')


def native_read(p):
    # Preserve the panel client's authentication and retry contract.
    from http.client import IncompleteRead
    from o3_controller.client import PanelError
    try:return p._post_read('/panel/api/xray/', {})
    except PanelError as error:
        cause=error.__cause__
        if not isinstance(cause,IncompleteRead):raise
        doc=json.loads(cause.partial)  # Reject truncated JSON despite broken framing.
        return p._unwrap(doc,'read native Xray template')


def native_update(p, label):
    p.authenticate()
    doc = native_read(p)
    if isinstance(doc, str): doc=json.loads(doc)
    core = doc['xraySetting']; core=json.loads(core) if isinstance(core,str) else core
    backup(label+'-before', doc)
    new = updated(core)
    if new != core:
        def mutate():
            req = urllib.request.Request(p._url('/panel/api/xray/update'),
                data=urllib.parse.urlencode({'xraySetting':json.dumps(new),
                    'outboundTestUrl':doc.get('outboundTestUrl') or 'https://www.google.com/generate_204'}).encode(),
                headers={'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':p.csrf_token,
                         'User-Agent':'O3-Controller/1.0'}, method='POST')
            with p.opener.open(req, timeout=90) as response:
                answer=json.load(response)
            if not answer.get('success'): raise RuntimeError('native template update rejected')
        request_once('template:'+label, mutate)
    actual=native_read(p)
    if isinstance(actual,str):actual=json.loads(actual)
    actual=actual['xraySetting'];actual=json.loads(actual) if isinstance(actual,str) else actual
    if actual != new:raise RuntimeError(label+': persisted template verification failed')
    return core != new


def main():
    phase = sys.argv[1] if len(sys.argv)>1 else 'all'
    if phase == 'inventory':
        result=snapshot();save('baseline',result)
        print(json.dumps({'servers':len(zones),'workers':sum(len(v) for v in by_zone.values()),
                          'panels':sorted(enabled_panels),'healthy':all(len(w['xray_pids'])==1 for v in result.values() for w in v.values())}))
        return
    baseline=json.loads((root/'baseline.json').read_text())
    panels=['netping'] if phase=='canary' else ['netping','aex','premium','fardad','n9ne','sanly','kovira']
    with ExitStack() as leases:
        for z in zones:leases.enter_context(server_maintenance(store,z['zone_id']))
        for pid in panels:
            if journal.get('verified:'+pid):continue
            before=baseline
            names=sorted({r['container_name'] for r in registrations if r['panel_id']==pid})
            p=client(pid)
            if pid in ('netping','aex','premium'):
                core=p.get('/api/core/config');backup(pid+'-core-before',core);new=updated(core)
                if core!=new:request_once('core:'+pid, lambda:p.put_json('/api/core/config',new,timeout_seconds=180))
                if p.get('/api/core/config') != new:raise RuntimeError(pid+': saved core mismatch')
                # A pre-existing orphan cannot inherit the new panel policy.
                for zid in by_zone:
                    for name in names:
                        if len(baseline[zid][name]['xray_pids']) <= 1:
                            continue
                        def repair(zid=zid,name=name):
                            reply=bedrock.execute(store.zone_connection(zid),
                                {'argv':['docker','restart','--time','15',name],'timeout_seconds':60})
                            if reply['exit_code']:
                                raise RuntimeError('bounded orphan cleanup failed')
                        request_once('orphan-cleanup:'+zid+':'+name,repair)
                stable(names,before,require_restart=core!=new)
            elif pid in ('fardad','n9ne','sanly'):
                ids=sorted({re.search(r'-c([0-9]+)$',name)[1] for name in names})
                for core_id in ids:
                    payload=p.get('/api/core/'+core_id);backup(pid+'-core-'+core_id+'-before',payload)
                    new=updated(payload['config'])
                    if payload['config']!=new:
                        body={k:payload.get(k) for k in ['name','type','exclude_inbound_tags','fallbacks_inbound_tags']};body['config']=new
                        request_once('core:'+pid+':'+core_id, lambda:p.request_json('/api/core/'+core_id+'?restart_nodes=false','PUT',body))
                    if p.get('/api/core/'+core_id)['config']!=new:raise RuntimeError(pid+': saved core mismatch')
                # One reconnect for each stable existing O3 node ID; no registration updates.
                def reconnect(reg):
                    key='reconnect:'+pid+':'+str(reg['remote_node_id'])
                    request_once(key,lambda:p.request_json('/api/node/'+str(reg['remote_node_id'])+'/reconnect','POST',{}))
                with ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(reconnect,[r for r in registrations if r['panel_id']==pid]))
                stable(names,before)
            else:
                native_update(p,'kovira-master')
                for zid in by_zone:
                    transport_source=(Path(__file__).parent/'policy.py').read_text()+'\n'+(Path(__file__).parent/'native_streams.py').read_text()
                    transport_reply=bedrock.execute(store.zone_connection(zid),
                        {'argv':['python3','-c',transport_source,'worker'],'timeout_seconds':45})
                    if transport_reply['exit_code']:
                        raise RuntimeError('native worker transport staging failed: '+base64.b64decode(transport_reply['stderr_base64']).decode()[-400:])
                    rows=json.loads((config.database_path.parent/'desired'/zid/'registrations.json').read_text())
                    registration=next(r for r in rows if r['panel_id']=='kovira')
                    w=registration['worker'];pc=store.panel_config(pid)
                    worker=panel_client(replace(pc,base_url=w['scheme']+'://'+w['address']+':'+str(w['port'])+w['base_path'],
                        username=w['username'],password=w['password'],api_token='',timeout_seconds=90))
                    native_update(worker,'kovira-'+zid)
                    state=probe(zid,['o3-p8-kovira-xui'])['o3-p8-kovira-xui']
                    applied=(state.get('policy') and not state['policy']['errors']
                             and state['xray_pids']!=baseline[zid]['o3-p8-kovira-xui']['xray_pids'])
                    if not applied:
                        request_once('restart:kovira:'+zid, lambda:worker._post('/panel/api/server/restartXrayService',{}))
                stable(names,before)
            journal['verified:'+pid]={'at':datetime.now(timezone.utc).isoformat(),'connIdle':SECONDS,'handshake':HANDSHAKE,'sockopt':SOCKOPT,'hKeepAlivePeriod':H_KEEP_ALIVE}
            save('journal',journal)
            store.record_audit_event(actor_id='root',actor_role='root',action='panel.resilience-policy.apply',
                resource_type='panel',resource_id=pid,reason='Operator requested 3600s idle, 30s handshake, 90s TCP keepalive, 180000ms TCP user timeout and 25s client H2 keepalive; restarts authorized',
                details={'connIdle':SECONDS,'handshake':HANDSHAKE,'sockopt':SOCKOPT,'hKeepAlivePeriod':H_KEEP_ALIVE,'containers':names,'stable_servers':len(zones)})
            print(json.dumps({'panel':pid,'connIdle':SECONDS,'verified_workers':len(names)*len(zones)}),flush=True)
        final=snapshot();save('verified-runtime',final)
        checked={r['container_name'] for r in registrations if r['panel_id'] in panels}
        if not all(len(w['xray_pids'])==1 for workers in final.values() for name,w in workers.items() if name in checked):
            raise RuntimeError('final Xray process check failed')
        print(json.dumps({'phase':phase,'all_xray_processes_healthy':True}),flush=True)


if __name__=='__main__':main()
