"""Delete only the backed-up O3 records selected by the read-only plan."""
import sys
sys.path.insert(0,'/app/data/uk-country-tools')
from common import store
from o3_controller.dns import CloudflareClient
from pathlib import Path
import json
root=Path('/app/data/o3-dns-cleanup-20261109')
plan=json.loads((root/'plan.json').read_text())
# Route infrastructure is not a preserved customer subscription alias.
for zone in plan:zone['delete']=[r for r in zone['delete'] if r.get('historical_evidence') and not r['name'].endswith('.o3.w4r.app')]
protected=set(json.loads((root/'protected-names.json').read_text()))
reports=[]
for zone in plan:
 if not zone['delete']:continue
 c=store.panel_dns_connection(zone['panel_id']);cf=CloudflareClient(c['dns_account_id'],c['dns_api_token'],proxy_url=c.get('proxy_url') or '')
 current={r['id']:r for r in cf.list_records(zone['zone_id'])}
 deletes=[]
 for record in zone['delete']:
  assert record['name'] not in protected
  live=current.get(record['id'])
  if not live:continue
  assert all(live[k]==record[k] for k in ['name','type','content']), 'record changed since planning'
  assert not any(r['type'] in ['CNAME','MX','NS'] and r['content'].lower().rstrip('.')==record['name'] for r in current.values()), 'record gained a DNS dependency'
  deletes.append({'id':record['id']})
 if deletes:cf.batch_records(zone['zone_id'],deletes=deletes)
 after=cf.list_records(zone['zone_id']);ids={r['id'] for r in after}
 assert not any(r['id'] in ids for r in zone['delete'])
 # Prove every retained record still has exactly the same DNS identity/settings.
 removed={r['id'] for r in deletes}
 by_id={r['id']:r for r in after}
 for rid,record in current.items():
  if rid in removed:continue
  assert rid in by_id
  for field in ['name','type','content','proxied','ttl']:
   assert by_id[rid].get(field)==record.get(field)
 report={'zone':zone['name'],'deleted':len(deletes),'remaining':len(after),'retained_records_unchanged':True}
 reports.append(report)
 store.record_audit_event(actor_id='root',actor_role='root',action='dns.preserved-o3.cleanup',resource_type='dns_zone',resource_id=zone['zone_id'],reason='Operator requested removal of retained O3 fallback aliases to free Cloudflare quota; live hosts and dependencies protected',details={**report,'deleted_records':zone['delete']})
 print(json.dumps(report),flush=True)
p=root/'results.json';p.write_text(json.dumps(reports));p.chmod(0o600)
