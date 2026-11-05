#!/usr/bin/env python3
"""Validate host artifacts against the actual core version of each O3 worker."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root=Path('/var/lib/o3/bin')
assets=json.loads(Path(sys.argv[1]).read_text())
state=json.loads(Path('/var/lib/o3-agent/applied.json').read_text())
profiles={};workers={}
for item in state.get('containers',[]):
    if not item['name'].startswith('o3-p'):continue
    if item.get('environment',{}).get('O3_PROTOCOL_POLICY')!='bittorrent-v2':
        raise RuntimeError('O3 worker is missing protocol launcher')
    text=subprocess.check_output(['docker','exec',item['name'],'/usr/local/lib/o3/xray-real','version'],text=True)
    match=re.search(r'Xray (26\.3\.27|26\.10\.10)\b',text)
    if not match:raise RuntimeError('unreviewed core version for '+item['name'])
    version=match[1];asset=assets[version];source=Path(asset['source'])
    if source.parent!=root or not source.name.endswith(asset['sha256']):raise RuntimeError('invalid artifact path')
    if hashlib.sha256(source.read_bytes()).hexdigest()!=asset['sha256']:raise RuntimeError('staged core checksum mismatch')
    source.chmod(0o755)
    result=subprocess.check_output([str(source),'version'],text=True)
    if not re.search(r'Xray '+re.escape(version)+r'\b',result):raise RuntimeError('candidate version mismatch')
    # Validate the actual active policy config inside an isolated copy of the
    # same image; do not restart or modify the running worker during staging.
    processes=subprocess.check_output(['docker','top',item['name'],'-eo','pid,args'],text=True)
    config=None;asset_environment={}
    for line in processes.splitlines()[1:]:
        if 'xray-real' not in line:continue
        process_root=Path('/proc/'+line.split()[0])
        runtime_environment=dict(pair.split('=',1) for pair in (process_root/'environ').read_text().split('\0') if '=' in pair)
        asset_environment={key:runtime_environment[key] for key in ('XRAY_LOCATION_ASSET',) if key in runtime_environment}
        for fd in (process_root/'fd').glob('*'):
            try:
                if 'o3-xray-policy' in str(fd.resolve()):config=fd.read_bytes();break
            except OSError:continue
    if config is None:raise RuntimeError('cannot find active protected core config for '+item['name'])
    with tempfile.TemporaryDirectory(prefix='o3-audit-core-test-') as temporary:
        config_path=Path(temporary)/'config.json';config_path.write_bytes(config);config_path.chmod(0o600)
        command=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
                 '--pids-limit','64','--memory','256m','--cpus','0.5']
        for key,value in asset_environment.items():command+=['-e',key+'='+value]
        for mount in item.get('mounts',[]):
            command+=['--mount','type=bind,source='+mount['source']+',target='+mount['target']+',readonly']
        command+=['--mount','type=bind,source='+str(source)+',target=/o3-audit-core,readonly',
                  '--mount','type=bind,source='+str(config_path)+',target=/o3-audit-config.json,readonly',
                  '--entrypoint','/o3-audit-core',item['image'],'run','-test','-c','/o3-audit-config.json']
        checked=subprocess.run(command,capture_output=True,timeout=90)
        if checked.returncode:
            error=Path('/root/o3-audit-config-test-error.log');error.write_bytes(checked.stdout+checked.stderr);error.chmod(0o600)
            raise RuntimeError('candidate config validation failed; inspect private host diagnostic for '+item['name'])
    if asset.get('sink_version') == 1:
        if Path(item['name']).name != item['name']:
            raise RuntimeError('unsafe worker sink name')
        sink=Path('/var/lib/o3-agent/socket-raw')/item['name']
        if sink.is_symlink():raise RuntimeError('private socket directory must not be a symlink')
        sink.mkdir(mode=0o700,parents=True,exist_ok=True);sink.chmod(0o700)
        descriptor=os.open(sink/'events.jsonl',os.O_CREAT|os.O_APPEND|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.fchmod(descriptor,0o600);os.close(descriptor)
        write_check=subprocess.run(['docker','run','--rm','--network','none','--read-only',
            '--cap-drop','ALL','--memory','64m','--pids-limit','32',
            '--mount','type=bind,source='+str(sink)+',target=/run/o3-socket-audit',
            '--entrypoint','/bin/sh',item['image'],'-c',
            'touch /run/o3-socket-audit/.admission && rm /run/o3-socket-audit/.admission'],capture_output=True,timeout=30)
        if write_check.returncode:
            raise RuntimeError('worker image cannot write its private socket capture directory')
    if item['image'] in profiles and profiles[item['image']]!=asset:raise RuntimeError('one image has conflicting core versions')
    profiles[item['image']]=asset;workers[item['name']]=dict(version=version,image=item['image'])
print(json.dumps(dict(profiles=profiles,workers=workers)))
