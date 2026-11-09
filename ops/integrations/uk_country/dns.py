"""Allocate four unused ranked CDN IPs; preserve all existing DNS identities."""
import json
import secrets
import ipaddress
from common import store, root, backup, route, audit
from o3_controller.zone_dns import ZoneDNSManager
from o3_controller.dns import CloudflareClient, CloudflareError

state=store.controller_setting('bcdn_public_hosts')
cf=ZoneDNSManager(store)._client()
zone=next(z for z in cf.list_zones() if z['name']=='w4r.app')
records=cf.list_records(zone['id']);backup('central-dns-before',records)
existing={r['content'] for r in records if r['type']=='A' and '.bcdn.' in r['name'] and not r['name'].startswith('uk')}
ranked=[]
for line in (root/'IPS.MCI.txt').read_text().splitlines():
    value=line.strip()
    if not value: continue
    ipaddress.IPv4Address(value)
    if value not in existing and value not in ranked: ranked.append(value)
if len(ranked)<4: raise ValueError('four distinct unused CDN addresses required')
uk=state.setdefault('united_kingdom',{'port':443,'panels':{},'variants':[
    {'index':n,'address':f'uk{n}.bcdn.w4r.app','ipv4':ip} for n,ip in enumerate(ranked[:4],1)]})
assert len(uk['variants'])==4 and len({v['ipv4'] for v in uk['variants']})==4
assert not {v['ipv4'] for v in uk['variants']}.intersection(existing)
uk.update(address=uk['variants'][0]['address'],ipv4=uk['variants'][0]['ipv4'])
store.save_controller_setting('bcdn_public_hosts',state)
for v in uk['variants']:
    found=[r for r in records if r['name']==v['address']]
    if found:
        assert len(found)==1 and found[0]['type']=='A' and found[0]['content']==v['ipv4'] and not found[0].get('proxied')
    else:
        cf.batch_records(zone['id'],posts=[{'type':'A','name':v['address'],'content':v['ipv4'],'ttl':60,'proxied':False,'comment':'O3 Bunny UK ranked unique address'}])
verified=cf.list_records(zone['id'])
for v in uk['variants']:
    assert len([r for r in verified if r['name']==v['address'] and r['type']=='A' and r['content']==v['ipv4'] and not r.get('proxied')])==1
for pid,source in state['united_states']['panels'].items():
    connection=store.panel_dns_connection(pid)
    pc=CloudflareClient(connection['dns_account_id'],connection['dns_api_token'],proxy_url=connection.get('proxy_url') or '')
    zid=source['dns_zone_id'];records=pc.list_records(zid);backup(pid+'-dns-before',records)
    if uk['panels'].get(pid,{}).get('dns_provider')=='controller':
        pc=cf;zid=zone['id'];records=pc.list_records(zid)
    used={r['name'] for r in records};domain='bcdn.w4r.app' if pc is cf else source['address'].split('.',1)[1]
    entry=uk['panels'].setdefault(pid,{'panel_id':pid,'path':route(pid)['path']+'uk/','dns_zone_id':zid,'variants':[],'published':False})
    for central in uk['variants']:
        n=central['index']
        if len(entry['variants'])<n:
            for _ in range(100):
                address=secrets.token_hex(2)+'.'+domain
                if address not in used:used.add(address);break
            else:raise RuntimeError('no unique four-character alias available')
            origin=source['variants'][n-1]['sni']
            entry['variants'].append({'index':n,'address':address,'target':central['address'],'ipv4':central['ipv4'],'sni':origin,'host':origin})
    store.save_controller_setting('bcdn_public_hosts',state)
    posts=[]
    for v in entry['variants']:
        found=[r for r in records if r['name']==v['address']]
        if found:assert len(found)==1 and found[0]['type']=='CNAME' and found[0]['content']==v['target']
        else:posts.append({'type':'CNAME','name':v['address'],'content':v['target'],'ttl':60,'proxied':False,'comment':'O3 UK country variant'})
    if posts:
        try:pc.batch_records(zid,posts=posts)
        except CloudflareError as exc:
            cause=exc.__cause__
            detail=json.loads(cause.read()) if hasattr(cause,'read') else {}
            if pid!='sanly' or not any(e.get('code')==81045 for e in detail.get('errors',[])):raise
            # Preserve the full customer zone; use root-owned opaque aliases.
            assert not entry.get('published') and not any(v.get('dns_record_id') for v in entry['variants'])
            pc=cf;zid=zone['id'];records=pc.list_records(zid);used={r['name'] for r in records}
            for v in entry['variants']:
                for _ in range(100):
                    address=secrets.token_hex(2)+'.bcdn.w4r.app'
                    if address not in used:used.add(address);break
                else:raise RuntimeError('no unique fallback hostname')
                v['address']=address
            entry.update(dns_zone_id=zid,dns_provider='controller',dns_fallback_reason='customer_zone_record_quota')
            store.save_controller_setting('bcdn_public_hosts',state)
            pc.batch_records(zid,posts=[{'type':'CNAME','name':v['address'],'content':v['target'],'ttl':60,'proxied':False,'comment':'O3 Sanly UK quota fallback'} for v in entry['variants']])
    actual=pc.list_records(zid)
    for v in entry['variants']:
        row=next(r for r in actual if r['name']==v['address'])
        assert row['type']=='CNAME' and row['content']==v['target'] and not row.get('proxied')
        v['dns_record_id']=row['id']
    entry.update(address=entry['variants'][0]['address'],dns_record_id=entry['variants'][0]['dns_record_id'])
    store.save_controller_setting('bcdn_public_hosts',state)
    audit('dns',pid,{'variants':entry['variants']})
    print(json.dumps({'panel':pid,'aliases_verified':4}),flush=True)
print(json.dumps({'uk_addresses':uk['variants']}),flush=True)
