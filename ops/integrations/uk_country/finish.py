"""Persist verified publication and retire only the temporary canary identity."""
import json
from datetime import datetime,timezone
from common import store, root, client, audit

results=json.loads((root/'publication-results.json').read_text())
assert len(results)==7 and all(r['uk_hosts']==4 and r['existing_hosts_preserved'] for r in results)
checks=json.loads((root/'private-path-results.json').read_text())
assert len(checks)==6 and all(r['exit']==0 and json.loads(r['output'])['passed']==14 for r in checks)
state=store.controller_setting('bcdn_public_hosts')
orders=store.controller_setting('bcdn_host_order',{})
for pid,countries in orders.items():
    if pid not in state['united_kingdom']['panels']:continue
    countries=[c for c in countries if c!='UK']
    countries.insert(countries.index('FR'),'UK');orders[pid]=countries
store.save_controller_setting('bcdn_host_order',orders)
value=store.controller_setting('bcdn_uk_preparation',{})
value.update(status='published',dns_published=True,customer_routes_changed=True,
             published_at=datetime.now(timezone.utc).isoformat(),inbound_and_host_position='immediately_before_fr',
             host_count=28,authenticated_uk_and_us_checks=84,central_variants=state['united_kingdom']['variants'])
value.pop('next_steps',None)
for row in value.get('routes',[]):
    row.pop('insert_after_tag',None);row.pop('hosts_insert_after_country',None)
    row.update(insert_before_tag='bcdn-fr',hosts_insert_before_country='fr')
store.save_controller_setting('bcdn_uk_preparation',value)
user=json.loads((root/'netping-canary.json').read_text())
client('netping').request_json('/api/user/'+user['username'],'DELETE')
(root/'netping-canary.json').unlink()
(root/'test-fixtures.json').unlink()
audit('complete','all',{'hosts':28,'position':'before_fr','checks':84,'temporary_user_deleted':True,
                       'sanly_dns_provider':state['united_kingdom']['panels']['sanly'].get('dns_provider')})
p=client('kovira');ins,_=p._inventory()
source=next(i for i in ins if int(i.get('port') or 0)==48408 and not i.get('nodeId'))
print(json.dumps({'published':True,'hosts':28,'private_checks':84,'kovira_source_inbound_id':source['id'],'canary_deleted':True}))
