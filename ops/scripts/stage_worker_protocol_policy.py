#!/usr/bin/env python3
"""Retain original Xray binaries on an O3 server before installing the launcher."""
import hashlib
import json
import pathlib
import subprocess

root = pathlib.Path('/var/lib/o3/bin')
root.mkdir(parents=True, exist_ok=True)
rows = [json.loads(line) for line in subprocess.check_output(
    ['docker', 'ps', '--format', '{{json .}}']).decode().splitlines()]
seen = set()
for row in rows:
    name, image = row['Names'], row['Image']
    if not name.startswith('o3-p'):
        continue
    if 'marzban-node' in image:
        kind, binary = 'marzban', '/usr/local/bin/xray'
    elif 'pasarguard/node' in image:
        kind, binary = 'pasarguard', '/usr/local/bin/xray'
    elif '3x-ui' in image:
        kind, binary = 'xui', '/app/bin/xray-linux-amd64'
    else:
        raise RuntimeError('unrecognized O3 image ' + image)
    if kind in seen:
        continue
    target = root / ('xray-real-' + kind + '-v1')
    if not target.exists():
        subprocess.run(['docker', 'cp', name + ':' + binary, str(target)],
                       check=True, stdout=subprocess.DEVNULL)
        target.chmod(0o755)
    if target.stat().st_size < 5_000_000:
        raise RuntimeError('invalid real Xray binary')
    seen.add(kind)
    print(kind, hashlib.sha256(target.read_bytes()).hexdigest(), flush=True)
