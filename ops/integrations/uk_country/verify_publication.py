"""Read back live subscriptions, labels and UK-before-FR; retain evidence."""
import base64
import json
import urllib.parse
from common import store, root, client, audit
from o3_controller.client import XUIClient

state=store.controller_setting('bcdn_public_hosts');results=[]
for pid,entry in state['united_kingdom']['panels'].items():
    p=client(pid);p.authenticate()
    if pid=='netping':
        user=json.loads((root/'netping-canary.json').read_text());url=user['subscription_url']
        if url.startswith('/'):url=p.config.base_url.rstrip('/')+url
    else:
        with store.connect() as db:url=db.execute('SELECT monitored_subscription_url FROM panel_registry WHERE panel_id=?',(pid,)).fetchone()['monitored_subscription_url']
    with (getattr(p,'opener',None) or p._opener).open(url,timeout=120) as response:raw=response.read().decode()
    if 'vless://' not in raw:raw=base64.b64decode(raw+'===').decode()
    links=[urllib.parse.urlsplit(line) for line in raw.splitlines() if line.startswith('vless://')]
    addresses=[l.hostname for l in links]
    expected=[v['address'] for v in entry['variants']]
    assert all(addresses.count(a)==1 for a in expected),(pid,'UK subscription hosts missing/duplicated')
    uk_links=[l for l in links if urllib.parse.parse_qs(l.query).get('path')==[entry['path']]]
    assert len(uk_links)==4 and {l.hostname for l in uk_links}==set(expected),(pid,'unexpected UK subscription entry')
    uk_indices=[addresses.index(a) for a in expected]
    france=[v['address'] for v in state['france']['panels'][pid]['variants']]
    assert all(a in addresses for a in france),(pid,'FR hosts missing')
    fr_indices=[addresses.index(a) for a in france]
    assert max(uk_indices)+1==min(fr_indices),(pid,'UK is not immediately before FR')
    for variant in entry['variants']:
        link=next(l for l in links if l.hostname==variant['address']);q=urllib.parse.parse_qs(link.query)
        assert q.get('path')==[entry['path']] and q.get('sni')==[variant['sni']]
        assert q.get('host')==[variant['host']] and link.port==443
        assert urllib.parse.unquote(link.fragment).strip()==variant['remark'],(pid,'wrong UK label')
    before=json.loads((root/(pid+'-publication-before.json')).read_text())
    if isinstance(p,XUIClient):
        old=before[1];actual=p.get('/panel/api/hosts/list');by_id={h['groupId']:h for h in actual}
        for h in old:
            assert all(by_id[h['groupId']].get(k)==v for k,v in h.items() if k!='sortOrder'),(pid,'existing host changed')
    else:
        actual=p.get('/api/hosts')
        if isinstance(before,dict):
            for tag,hosts in before.items():
                if tag!='bcdn-uk':assert actual[tag]==hosts,(pid,tag,'existing labels/settings changed')
        else:
            by_id={h['id']:h for h in actual}
            for h in before:
                assert all(by_id[h['id']].get(k)==v for k,v in h.items() if k!='priority'),(pid,'existing host changed')
    result={'panel':pid,'uk_hosts':4,'uk_before_fr':True,'existing_hosts_preserved':True,'labels_and_transport_verified':True}
    results.append(result);audit('verified-publication',pid,result)
    print(json.dumps(result),flush=True)
path=root/'publication-results.json';path.write_text(json.dumps(results));path.chmod(0o600)
