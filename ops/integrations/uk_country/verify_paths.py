from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller import bedrock
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json,base64
c=load_settings();s=Store(c.database_path,database_url=c.database_url,initialize_schema=False)
fixtures=json.loads(Path('/app/data/bcdn-uk-publication-20261109/test-fixtures.json').read_text())
code='''import json,subprocess,pathlib,time
rows=ROWS
root=pathlib.Path('/root/o3-uk-canary');root.mkdir(mode=0o700,exist_ok=True)
info=json.loads(subprocess.check_output(['docker','inspect','o3-p4-netping'],text=True))[0]
nginx=json.loads(subprocess.check_output(['docker','inspect','o3-bcdn-ingress'],text=True))[0]['NetworkSettings']['Networks']['o3-data']['IPAddress']
mounts={m['Destination']:m['Source'] for m in info['Mounts']};core=mounts.get('/usr/local/lib/o3/xray-real') or mounts['/usr/local/bin/xray']
results=[]
for row in rows:
 config={'log':{'loglevel':'warning'},'inbounds':[],'outbounds':[],'routing':{'rules':[]}}
 for n,country in enumerate(['uk','us'],1):
  config['inbounds'].append({'tag':country,'listen':'127.0.0.1','port':19810+n,'protocol':'socks','settings':{'auth':'noauth'}})
  config['outbounds'].append({'tag':country,'protocol':'vless','settings':{'vnext':[{'address':nginx,'port':8080,'users':[{'id':row['uuid'],'encryption':'none'}]}]},'streamSettings':{'network':'xhttp','security':'none','xhttpSettings':{'path':row['path']+country+'/','mode':'packet-up','uplinkHTTPMethod':'GET','xPaddingBytes':'50-250'}}})
  config['routing']['rules'].append({'type':'field','inboundTag':[country],'outboundTag':country})
 p=root/'client.json';p.write_text(json.dumps(config));p.chmod(0o600)
 try:
  subprocess.run(['docker','run','-d','--name','o3-uk-canary-client','--network','host','--read-only','--cap-drop','ALL','--memory','128m','--cpus','0.25','-v',core+':/audit/xray:ro','-v',str(p)+':/audit/client.json:ro','--entrypoint','/audit/xray',info['Config']['Image'],'run','-c','/audit/client.json'],check=True,capture_output=True)
  time.sleep(.8)
  for n,(country,expected) in enumerate([('uk','45.43.75.127'),('us','136.148.77.191')],1):
   r=subprocess.run(['curl','-4','-sS','--max-time','15','--socks5-hostname','127.0.0.1:'+str(19810+n),'https://api.ipify.org'],capture_output=True,text=True)
   result={'panel':row['panel'],'country':country,'passed':r.returncode==0 and r.stdout==expected,'actual':r.stdout,'error':r.stderr};results.append(result)
 finally:
  subprocess.run(['docker','rm','-f','o3-uk-canary-client'],capture_output=True)
  p.unlink(missing_ok=True)
print(json.dumps({'checked':len(results),'passed':sum(r['passed'] for r in results),'failures':[r for r in results if not r['passed']]}))
'''.replace('ROWS',repr(fixtures))
ids=['node-336f98ac','node-a39c8476','node-a39c8482','node-702d70dc','node-229145eb','node-0b5be3f9']
def check(zid):
 r=bedrock.execute(s.zone_connection(zid),{'argv':['python3','-c',code],'timeout_seconds':240})
 out=base64.b64decode(r['stdout_base64']).decode();err=base64.b64decode(r['stderr_base64']).decode()
 value={'zone':zid,'exit':r['exit_code'],'output':out,'error':err[-1000:]};print(json.dumps(value),flush=True);return value
with ThreadPoolExecutor(max_workers=6) as pool:results=list(pool.map(check,ids))
root=Path('/app/data/bcdn-uk-publication-20261109');(root/'private-path-results.json').write_text(json.dumps(results))
assert all(r['exit']==0 and json.loads(r['output'])['passed']==14 for r in results)
