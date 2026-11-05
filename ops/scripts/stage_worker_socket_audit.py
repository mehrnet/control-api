#!/usr/bin/env python3
"""Validate host artifacts against the actual core version of each O3 worker."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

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
    if item['image'] in profiles and profiles[item['image']]!=asset:raise RuntimeError('one image has conflicting core versions')
    profiles[item['image']]=asset;workers[item['name']]=dict(version=version,image=item['image'])
print(json.dumps(dict(profiles=profiles,workers=workers)))
