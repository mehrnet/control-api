from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.zone_dns import ZoneDNSManager
from pathlib import Path
import json
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False);cf=ZoneDNSManager(s)._client()
z=next(z for z in cf.list_zones() if z['name']=='1c3.ir');r=cf.records(z['id'],'panel.1c3.ir');assert len(r)==1 and r[0]['type']=='A' and r[0]['content']=='195.234.126.201'
p=c.database_path.parent/'netping-canary-20261110'/'panel-dns-before-proxy.json'
if not p.exists():p.write_text(json.dumps(r));p.chmod(0o600)
x=cf.update_record(z['id'],r[0]['id'],{'type':'A','name':r[0]['name'],'content':r[0]['content'],'ttl':1,'proxied':True})
assert cf.records(z['id'],'panel.1c3.ir')[0]['proxied']
print('Enabled Cloudflare proxy only for panel.1c3.ir; CDN config hostnames unchanged')
