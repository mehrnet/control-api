"""Publish UK labels in each panel's established style and insert before France."""
import copy
import json
import time
from common import store, root, backup, client, audit
from o3_controller.client import XUIClient

SUP=['¹','²','³','⁴']
PREMIUM=['🇬🇧 انگلیس | چای عصرانه ☕️','🇬🇧 انگلیس | بیگ بن 🕰','🇬🇧 انگلیس | کوکی کره ای 🍪','🇬🇧 انگلیس | کیک ویکتوریا 🍰']


def label(pid, index):
    if pid=='premium': return PREMIUM[index-1]
    title={'aex':'🇬🇧 | 𝕌ℕ𝕀𝕋𝔼𝔻 𝕂𝕀ℕ𝔾𝔻𝕆𝕄', 'n9ne':'🇬🇧 | انگلیس',
           'fardad':'🇬🇧 انگلیس','kovira':'🇬🇧 انگلیس'}.get(pid,'🇬🇧 United Kingdom')
    return title+SUP[index-1]


evidence=root/'private-path-results.json'
assert evidence.exists() and time.time()-evidence.stat().st_mtime<3600, 'fresh authenticated path evidence required'
checks=json.loads(evidence.read_text())
assert len(checks)==6 and all(r['exit']==0 and json.loads(r['output'])['passed']==14 for r in checks)
state=store.controller_setting('bcdn_public_hosts')
for pid,entry in state['united_kingdom']['panels'].items():
    p=client(pid);xui=isinstance(p,XUIClient)
    before=p._inventory() if xui else p.get('/api/hosts');backup(pid+'-publication-before',before)
    source=state['united_states']['panels'][pid]['variants'][0]['address']
    if xui:
        ins,groups=before
        template=next(h for h in groups if source+':443' in h.get('hosts',[]))
        inbound=next(i for i in ins if int(i.get('port') or 0)==48408 and not i.get('nodeId'))
    elif isinstance(before,dict):template=next(h for h in before['bcdn-us'] if h.get('address')==source)
    else:template=next(h for h in before if source in h.get('address',[]))
    for n,v in enumerate(entry['variants'],1):
        address=v['address'];remark=label(pid,n);v['remark']=remark
        if xui:
            old=next((h for h in groups if address+':443' in h.get('hosts',[])),None)
            h=copy.deepcopy(old or template)
            h.update(remark=remark,hosts=[address+':443'],inboundIds=[inbound['id']],sni=v['sni'],hostHeader=v['sni'],path=entry['path'],port=443,isDisabled=False,isHidden=False)
            if old:p._post('/panel/api/hosts/update/'+old['groupId'],h)
            else:
                h.pop('groupId',None);h.pop('id',None);p._post('/panel/api/hosts/add',h)
        elif isinstance(before,dict):
            entries=before.setdefault('bcdn-uk',[])
            old=next((h for h in entries if h.get('address')==address),None)
            h=copy.deepcopy(old or template)
            h.update(address=address,remark=remark,sni=v['sni'],host=v['sni'],path=entry['path'],port=443,is_disabled=False)
            entries[:]=[h0 for h0 in entries if h0.get('address') not in ['127.0.0.1','{SERVER_IP}',address]]+[h]
        else:
            old=next((h for h in before if address in h.get('address',[])),None)
            h=copy.deepcopy(old or template)
            h.update(address=[address],remark=remark,sni=[v['sni']],host=[v['sni']],path=entry['path'],inbound_tag='bcdn-uk',port=443,is_disabled=False)
            if old:p.update_host(str(old['id']),h)
            else:
                h.pop('id',None);h['priority']=10000+n;p.request_json('/api/host/','POST',h)
    if xui:
        ins,groups=p._inventory()
        source_ib=next(i for i in ins if i['id']==inbound['id'])
        if source_ib.get('excludeFromSub') or source_ib.get('remark'):
            body={k:v for k,v in source_ib.items() if k not in ['clientStats','up','down','total','allTime','lastTrafficResetTime']}
            body.update(excludeFromSub=False,remark='')
            for field in ['settings','streamSettings','sniffing','allocate']:
                if field in body and not isinstance(body[field],str):body[field]=json.dumps(body[field])
            p._post('/panel/api/inbounds/update/'+str(source_ib['id']),body)
        uk_addresses={v['address']+':443' for v in entry['variants']}
        new={h['hosts'][0]:h for h in groups if any(a in uk_addresses for a in h.get('hosts',[]))}
        assert len(new)==4
        france={v['address']+':443' for v in state['france']['panels'][pid]['variants']}
        ordered=sorted(groups,key=lambda h:h.get('sortOrder',0))
        ordered=[h for h in ordered if h not in new.values()]
        at=next(i for i,h in enumerate(ordered) if france.intersection(h.get('hosts',[])))
        ordered[at:at]=[new[v['address']+':443'] for v in entry['variants']]
        p._post('/panel/api/hosts/reorder',{'ids':[h['groupId'] for h in ordered]})
        # This dedicated endpoint cannot overwrite clients while sorting.
        sources=[i for i in ins if not i.get('nodeId') and int(i.get('port') or 0) in [48008,48108,48208,48308,48408]]
        sources.sort(key=lambda i:i.get('subSortIndex',0))
        uk=next(i for i in sources if int(i['port'])==48408);sources.remove(uk)
        at=next(i for i,row in enumerate(sources) if int(row['port'])==48208);sources.insert(at,uk)
        for index,row in enumerate(sources,1):p._post('/panel/api/inbounds/'+str(row['id'])+'/subSortIndex',{'subSortIndex':index*10})
        after=p.get('/panel/api/hosts/list')
        for v in entry['variants']:
            h=next(h for h in after if v['address']+':443' in h.get('hosts',[]))
            assert h['remark']==v['remark'] and h['inboundIds']==[inbound['id']] and h['path']==entry['path']
            v['host_id']=h['groupId']
        ordered=sorted(after,key=lambda h:h.get('sortOrder',0))
        uk_indices=[i for i,h in enumerate(ordered) if uk_addresses.intersection(h.get('hosts',[]))]
        fr_indices=[i for i,h in enumerate(ordered) if france.intersection(h.get('hosts',[]))]
        assert max(uk_indices)+1==min(fr_indices)
    elif isinstance(before,dict):
        p.put_json('/api/hosts',before,timeout_seconds=180)
        after=p.get('/api/hosts');keys=list(after)
        assert keys.index('bcdn-uk')+1==keys.index('bcdn-fr'),keys
        for v in entry['variants']:
            h=next(h for h in after['bcdn-uk'] if h.get('address')==v['address'])
            assert h['remark']==v['remark'] and h['path']==entry['path'] and not h.get('is_disabled')
            v['host_id']='bcdn-uk'
    else:
        after=p.get('/api/hosts')
        all_addresses={v['address'] for value in state.values() if isinstance(value,dict) for v in value.get('panels',{}).get(pid,{}).get('variants',[])}
        managed=[h for h in after if all_addresses.intersection(h.get('address',[]))]
        uk_addresses={v['address'] for v in entry['variants']}
        france={v['address'] for v in state['france']['panels'][pid]['variants']}
        ordered=sorted(managed,key=lambda h:int(h.get('priority') or 0))
        uk_hosts={h['address'][0]:h for h in ordered if uk_addresses.intersection(h.get('address',[]))}
        ordered=[h for h in ordered if not uk_addresses.intersection(h.get('address',[]))]
        at=next(i for i,h in enumerate(ordered) if france.intersection(h.get('address',[])))
        ordered[at:at]=[uk_hosts[v['address']] for v in entry['variants']]
        ids={h['id'] for h in managed};occupied={int(h.get('priority') or 0) for h in after if h['id'] not in ids}
        priority=min(int(h.get('priority') or 0) for h in managed)
        for h in ordered:
            while priority in occupied:priority+=1
            if int(h.get('priority') or 0)!=priority:
                value=copy.deepcopy(h);value['priority']=priority;p.update_host(str(h['id']),value)
            priority+=1
        actual=p.get('/api/hosts')
        for v in entry['variants']:
            h=next(h for h in actual if v['address'] in h.get('address',[]))
            assert h['remark']==v['remark'] and h['inbound_tag']=='bcdn-uk' and h['path']==entry['path'] and not h.get('is_disabled')
            v['host_id']=h['id']
        indices=sorted([h for h in actual if h['id'] in ids],key=lambda h:h.get('priority',0))
        assert [h['id'] for h in indices]==[h['id'] for h in ordered]
    entry.update(published=True,host_id=entry['variants'][0]['host_id'],remark=entry['variants'][0]['remark'])
    store.save_controller_setting('bcdn_public_hosts',state)
    audit('publish',pid,{'variants':entry['variants'],'before_country':'fr'})
    print(json.dumps({'panel':pid,'hosts_published':4,'before':'FR'}),flush=True)
