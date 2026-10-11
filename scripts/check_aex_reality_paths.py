"""Read-only authenticated end-to-end probes through current subscription hosts."""
import concurrent.futures
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

command = '''from pathlib import Path
import json
from o3_controller.store import Store
from o3_controller.client import panel_client
s=Store(Path('/app/data/o3.sqlite3'))
c=panel_client(s.panel_config('aex'));c.authenticate()
zones={z['zone_id']:z for z in s.zone_connections()}
mapping={str(r['public_port']):zones[r['relay_zone']].get('observed_ipv4') or zones[r['relay_zone']]['address'] for r in s.routing_overview()['assignments'] if r['panel_id']=='aex'}
print(json.dumps({'links':c.get('/api/user/test')['links'],'mapping':mapping}))
'''
raw = subprocess.run(['ssh','root@195.234.126.201','docker exec -i o3-controller python'],
    input=command,text=True,capture_output=True,check=True,timeout=60)
data = json.loads(raw.stdout)
links = data['links']
config = {'log':{'loglevel':'warning'},'inbounds':[],'outbounds':[], 'routing':{'rules':[]}}
tests = []
for link in links:
    u=urllib.parse.urlsplit(link)
    q={k:v[0] for k,v in urllib.parse.parse_qs(u.query).items()}
    if u.scheme not in ('vless','ss') or (u.scheme == 'vless' and q.get('security') != 'reality'):
        continue
    if u.port is None or not 30001 <= u.port <= 39999:
        continue
    index=len(tests); tag=f'test{index}'; port=19501+index
    config['inbounds'].append({'tag':tag,'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth'}})
    address=data['mapping'][str(u.port)] if '--fresh-ip' in sys.argv else u.hostname
    if u.scheme == 'vless':
        reality={'serverName':q['sni'],'fingerprint':q.get('fp','chrome'),
                 'publicKey':q['pbk'],'shortId':q.get('sid','')}
        outbound={'tag':tag,'protocol':'vless','settings':{'vnext':[
            {'address':address,'port':u.port,'users':[{'id':u.username,'encryption':'none','flow':q.get('flow','')}]}]},
            'streamSettings':{'network':'tcp','security':'reality','realitySettings':reality}}
    else:
        encoded=urllib.parse.unquote(u.username)
        method,password=base64.urlsafe_b64decode(encoded+'='*(-len(encoded)%4)).decode().split(':',1)
        outbound={'tag':tag,'protocol':'shadowsocks','settings':{'servers':[
            {'address':address,'port':u.port,'method':method,'password':password}]}}
    config['outbounds'].append(outbound)
    config['routing']['rules'].append({'type':'field','inboundTag':[tag],'outboundTag':tag})
    tests.append((u.hostname,u.port,port,q.get('flow',''),u.scheme))
assert tests, 'no Reality test links'
with tempfile.TemporaryDirectory(prefix='o3-reality-check-') as folder:
    path=folder+'/client.json'
    with open(path,'w') as f:
        json.dump(config,f)
    os.chmod(path,0o600)
    with open(folder+'/xray.log','w+') as log:
        proc=subprocess.Popen(['/tmp/o3-xray-test.INJqQW/xray','run','-c',path],stdout=log,stderr=log)
        try:
            time.sleep(1)
            assert proc.poll() is None,'Xray failed to start'
            def test(row):
                host,public,local,flow,protocol=row
                result=subprocess.run(['curl','--noproxy','','--proxy',f'socks5h://127.0.0.1:{local}',
                    '-sS','--max-time','15','-o','/dev/null','-w','%{http_code} %{time_total}',
                    'https://www.gstatic.com/generate_204'],capture_output=True,text=True)
                return {'host':host,'port':public,'protocol':protocol,'flow':flow,'result':result.stdout,'error':result.stderr.strip()}
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                for result in pool.map(test,tests):
                    print(json.dumps(result),flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
