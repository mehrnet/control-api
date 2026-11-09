#!/usr/bin/env python3
"""Read-back verification independent of the mutation journal."""
from concurrent.futures import ThreadPoolExecutor
import json
from run import client, snapshot, SECONDS, native_read
from policy import report


def check(panel):
    pid, core = panel
    p = client(pid)
    if core == 'xui':
        p.authenticate()
        doc=native_read(p)
        if isinstance(doc,str):doc=json.loads(doc)
        config=doc['xraySetting']
        if isinstance(config,str):config=json.loads(config)
    else:
        payload=p.get('/api/core/config' if core=='live' else '/api/core/'+core)
        config=payload if core=='live' else payload['config']
    policy=report(config)
    if policy['errors']:
        raise RuntimeError(pid+': idle policy read-back mismatch')
    return {'panel':pid,'core':core,'profile':policy}


panels=[('netping','live'),('aex','live'),('premium','live'),('fardad','1'),('n9ne','1'),('sanly','62'),('kovira','xui')]
with ThreadPoolExecutor(max_workers=7) as pool:
    result=list(pool.map(check,panels))
workers=snapshot()
for group in workers.values():
    for name,state in group.items():
        if not state['running'] or len(state['xray_pids'])!=1:
            raise RuntimeError(name+': Xray runtime is not singular and running')
        for policy in state.get('runtime_policies',[]):
            if policy['errors']:
                raise RuntimeError(name+': applied idle policy mismatch')
        if name.endswith('-xui') and state['policy']['errors']:
            raise RuntimeError(name+': native generated policy mismatch')
print(json.dumps({'panels':result,'servers':len(workers),'workers':sum(len(g) for g in workers.values()),
                  'runtime_healthy':True,'duplicate_xray_processes':False}),flush=True)
