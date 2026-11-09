#!/usr/bin/env python3
"""Read-back verification independent of the mutation journal."""
from concurrent.futures import ThreadPoolExecutor
import json
from run import client, snapshot, SECONDS
from policy import values


def check(panel):
    pid, core = panel
    p = client(pid)
    if core == 'xui':
        p.authenticate()
        doc=p._post_read('/panel/api/xray/',{})
        if isinstance(doc,str):doc=json.loads(doc)
        config=doc['xraySetting']
        if isinstance(config,str):config=json.loads(config)
    else:
        payload=p.get('/api/core/config' if core=='live' else '/api/core/'+core)
        config=payload if core=='live' else payload['config']
    policy=values(config)
    if not policy or any(v!=SECONDS for v in policy.values()):
        raise RuntimeError(pid+': idle policy read-back mismatch')
    return {'panel':pid,'core':core,'connIdle':policy}


panels=[('netping','live'),('aex','live'),('premium','live'),('fardad','1'),('n9ne','1'),('sanly','62'),('kovira','xui')]
with ThreadPoolExecutor(max_workers=7) as pool:
    result=list(pool.map(check,panels))
workers=snapshot()
for group in workers.values():
    for name,state in group.items():
        if not state['running'] or len(state['xray_pids'])!=1:
            raise RuntimeError(name+': Xray runtime is not singular and running')
        for policy in state.get('runtime_policies',[]):
            if not policy or any(v!=SECONDS for v in policy.values()):
                raise RuntimeError(name+': applied idle policy mismatch')
        if name.endswith('-xui') and any(v!=SECONDS for v in state['policy'].values()):
            raise RuntimeError(name+': native generated policy mismatch')
print(json.dumps({'panels':result,'servers':len(workers),'workers':sum(len(g) for g in workers.values()),
                  'runtime_healthy':True,'duplicate_xray_processes':False}),flush=True)
