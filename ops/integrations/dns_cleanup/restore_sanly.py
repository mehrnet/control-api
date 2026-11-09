"""Move Sanly UK aliases from the temporary root domain back to its own zone."""
import sys
sys.path.insert(0,'/app/data/uk-country-tools')
from common import store,client
from o3_controller.dns import CloudflareClient
from pathlib import Path
import json,secrets,copy,base64,urllib.parse
root=Path('/app/data/o3-dns-cleanup-20261109')
state=store.controller_setting('bcdn_public_hosts');entry=state['united_kingdom']['panels']['sanly']
p=client('sanly');hosts=p.get('/api/hosts')
before=root/'sanly-hosts-before.json'
if not before.exists():before.write_text(json.dumps(hosts));before.chmod(0o600)
meta=root/'sanly-uk-before.json'
if not meta.exists():meta.write_text(json.dumps(entry));meta.chmod(0o600)
old=json.loads(meta.read_text())
c=store.panel_dns_connection('sanly');cf=CloudflareClient(c['dns_account_id'],c['dns_api_token'],proxy_url=c.get('proxy_url') or '')
source=state['germany']['panels']['sanly'];zid=source['dns_zone_id'];domain=source['address'].split('.',1)[1]
records=cf.list_records(zid);used={r['name'] for r in records}
planfile=root/'sanly-uk-new.json'
if planfile.exists():new=json.loads(planfile.read_text())
else:
 new=copy.deepcopy(entry);new.update(dns_zone_id=zid,dns_provider='panel')
 new.pop('dns_fallback_reason',None)
 for v in new['variants']:
  for _ in range(100):
   address=secrets.token_hex(2)+'.'+domain
   if address not in used:used.add(address);break
  else:raise RuntimeError('alias allocation exhausted')
  v['address']=address;v.pop('dns_record_id',None)
 planfile.write_text(json.dumps(new));planfile.chmod(0o600)
posts=[]
for v in new['variants']:
 found=[r for r in records if r['name']==v['address']]
 if found:assert len(found)==1 and found[0]['type']=='CNAME' and found[0]['content']==v['target']
 else:posts.append({'type':'CNAME','name':v['address'],'content':v['target'],'ttl':60,'proxied':False,'comment':'O3 UK country variant'})
if posts:cf.batch_records(zid,posts=posts)
after=cf.list_records(zid)
for v in new['variants']:
 r=next(r for r in after if r['name']==v['address']);assert r['type']=='CNAME' and r['content']==v['target'] and not r.get('proxied');v['dns_record_id']=r['id']
for oldv,v in zip(old['variants'],new['variants']):
 h=next(h for h in hosts if str(h['id'])==str(v['host_id']))
 assert h['inbound_tag']=='bcdn-uk' and h['address'] in [[oldv['address']],[v['address']]]
 if h['address']!=[v['address']]:
  payload=copy.deepcopy(h);payload['address']=[v['address']];p.update_host(str(h['id']),payload)
new.update(address=new['variants'][0]['address'],dns_record_id=new['variants'][0]['dns_record_id'])
state['united_kingdom']['panels']['sanly']=new;store.save_controller_setting('bcdn_public_hosts',state)
actual=p.get('/api/hosts')
for v in new['variants']:
 h=next(h for h in actual if str(h['id'])==str(v['host_id']));assert h['address']==[v['address']] and h['remark']==v['remark']
p.authenticate()
with store.connect() as db:url=db.execute("SELECT monitored_subscription_url FROM panel_registry WHERE panel_id='sanly'").fetchone()['monitored_subscription_url']
with (getattr(p,'opener',None) or p._opener).open(url,timeout=120) as r:raw=r.read().decode()
if 'vless://' not in raw:raw=base64.b64decode(raw+'===').decode()
addresses=[urllib.parse.urlsplit(line).hostname for line in raw.splitlines() if line.startswith('vless://')]
assert all(v['address'] in addresses for v in new['variants'])
assert not any(v['address'] in addresses for v in old['variants'])
store.record_audit_event(actor_id='root',actor_role='root',action='panel.uk.restore-customer-domain',resource_type='panel',resource_id='sanly',reason='Freed retained DNS quota; move UK hosts from root fallback aliases to original customer domain',details={'old':old['variants'],'new':new['variants'],'only_host_addresses_changed':True})
print(json.dumps({'panel':'sanly','domain':domain,'new_addresses':[v['address'] for v in new['variants']],'subscription_verified':True}))
