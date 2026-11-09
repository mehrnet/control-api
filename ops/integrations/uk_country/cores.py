"""Add UK to existing O3 cores; no unrelated registration reconciliation."""
import copy
import json
from common import PANELS, client, store, root, backup, route, audit
from o3_controller.bcdn_country import configure


def ordered(core):
    value=copy.deepcopy(core)
    uk=next(i for i in value['inbounds'] if i['tag']=='bcdn-uk')
    value['inbounds'].remove(uk)
    at=next(i for i,row in enumerate(value['inbounds']) if row['tag']=='bcdn-fr')
    value['inbounds'].insert(at,uk)
    return value


for pid,core_id,index in PANELS:
    p=client(pid)
    marz=core_id=='live'
    payload=p.get('/api/core/config' if marz else '/api/core/'+core_id)
    old=payload if marz else payload['config']
    backup(pid+'-core-before',payload)
    new=ordered(configure(old,route(pid),index))
    assert {i['tag']:i for i in new['inbounds'] if i['tag']!='bcdn-uk'}=={i['tag']:i for i in old['inbounds'] if i['tag']!='bcdn-uk'}
    if new!=old:
        if marz:
            p.put_json('/api/core/config',new,timeout_seconds=180)
        else:
            body={k:payload.get(k) for k in ['name','type','exclude_inbound_tags','fallbacks_inbound_tags']}
            body['config']=new
            p.request_json('/api/core/'+core_id+'?restart_nodes=false','PUT',body)
    actual=p.get('/api/core/config' if marz else '/api/core/'+core_id)
    assert (actual if marz else actual['config'])==new
    if marz:
        hosts=p.get('/api/hosts');backup(pid+'-hosts-before',hosts)
        if 'bcdn-uk' not in hosts:
            hosts['bcdn-uk']=[{'remark':'UK (staged)','address':'127.0.0.1','is_disabled':True}]
            p.put_json('/api/hosts',hosts,timeout_seconds=180)
    else:
        groups=p.get('/api/groups')['groups'];backup(pid+'-groups-before',groups)
        for group in groups:
            tags=group.get('inbound_tags',[])
            if group.get('is_disabled') or 'bcdn-uk' in tags or 'bcdn-us' not in tags: continue
            updated=list(tags);updated.insert(updated.index('bcdn-fr') if 'bcdn-fr' in updated else len(updated),'bcdn-uk')
            p.request_json('/api/group/'+str(group['id']),'PUT',{'name':group['name'],'inbound_tags':updated,'is_disabled':group['is_disabled']})
    audit('core-stage',pid,{'core_id':core_id,'port':route(pid)['port']+400,'before':'bcdn-fr'})
    print(json.dumps({'panel':pid,'uk_core_staged':True,'before':'bcdn-fr'}),flush=True)
