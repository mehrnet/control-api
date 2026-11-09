"""Load private subscription credentials without printing them; one test user."""
import base64
import json
import time
import urllib.parse
from common import config, store, root, client, route

rows=[]
for pid in ['aex','premium','fardad','n9ne','sanly','kovira','netping']:
    p=client(pid)
    if pid=='netping':
        path=root/'netping-canary.json'
        if not path.exists():
            user=p.request_json('/api/user','POST',{'username':'o3_uk_20261109_canary','proxies':{'vless':{}},
                'inbounds':{'vless':['bcdn-direct','bcdn-nl','bcdn-uk','bcdn-fr','bcdn-us']},'data_limit':104857600,'expire':int(time.time())+7200})
            path.write_text(json.dumps(user));path.chmod(0o600)
        user=json.loads(path.read_text())
        p.request_json('/api/user/'+user['username'],'PUT',{'proxies':user['proxies'],
            'inbounds':{'vless':['bcdn-direct','bcdn-nl','bcdn-uk','bcdn-fr','bcdn-us']}})
        uuid=user['proxies']['vless']['id']
    else:
        p.authenticate()
        with store.connect() as db:
            url=db.execute('SELECT monitored_subscription_url FROM panel_registry WHERE panel_id=?',(pid,)).fetchone()['monitored_subscription_url']
        with (getattr(p,'opener',None) or p._opener).open(url,timeout=120) as response:raw=response.read().decode()
        if 'vless://' not in raw:raw=base64.b64decode(raw+'===').decode()
        links=[urllib.parse.urlsplit(line) for line in raw.splitlines() if line.startswith('vless://')]
        matches=[l for l in links if urllib.parse.parse_qs(l.query).get('path',[''])[0]==route(pid)['path']+'us/']
        assert matches,pid+' has no compatible US subscription identity'
        uuid=matches[0].username
    rows.append({'panel':pid,'uuid':uuid,'path':route(pid)['path']})
    print(json.dumps({'panel':pid,'test_identity_loaded':True}),flush=True)
path=root/'test-fixtures.json';path.write_text(json.dumps(rows));path.chmod(0o600)
