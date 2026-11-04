#!/usr/bin/env python3
"""Stage immutable original Xray binaries from the exact running O3 images."""
import hashlib
import json
import pathlib
import subprocess
import tempfile

root = pathlib.Path('/var/lib/o3/bin')
root.mkdir(parents=True, exist_ok=True)
rows = json.loads(subprocess.check_output(['docker', 'inspect', *subprocess.check_output(
    ['docker','ps','-q'],text=True).split()]))
manifest = {}
for row in rows:
    name = row['Name'].lstrip('/')
    if not name.startswith('o3-p'):
        continue
    image, image_id = row['Config']['Image'], row['Image']
    if 'marzban-node' in image:
        kind, binary = 'marzban', '/usr/local/bin/xray'
    elif 'pasarguard/node' in image:
        kind, binary = 'pasarguard', '/usr/local/bin/xray'
    elif '3x-ui' in image:
        kind, binary = 'xui', '/app/bin/xray-linux-amd64'
    else:
        env = dict(v.split('=',1) for v in row['Config'].get('Env',[]) if '=' in v)
        image = env.get('O3_PROTOCOL_POLICY_IMAGE_REF',image)
        if 'marzban-node' in image:kind,binary='marzban','/usr/local/bin/xray'
        elif 'pasarguard/node' in image:kind,binary='pasarguard','/usr/local/bin/xray'
        elif '3x-ui' in image:kind,binary='xui','/app/bin/xray-linux-amd64'
        else:raise RuntimeError('unknown O3 worker image')
    target = root / ('xray-real-' + kind + '-' + image_id.split(':')[-1][:16])
    if not target.exists():
        env = dict(v.split('=',1) for v in row['Config'].get('Env',[]) if '=' in v)
        source = '/usr/local/lib/o3/xray-real' if env.get('O3_PROTOCOL_POLICY') else binary
        temporary = target.with_suffix('.staging')
        subprocess.run(['docker','cp',name+':'+source,str(temporary)],check=True,stdout=subprocess.DEVNULL)
        if temporary.stat().st_size<5_000_000 or temporary.open('rb').read(4)!=b'\x7fELF':
            raise RuntimeError('invalid original Xray binary')
        temporary.chmod(0o755);temporary.replace(target)
    manifest[name] = dict(image_ref=image,image_id=image_id,binary=binary,real_path=str(target),
                          sha256=hashlib.sha256(target.read_bytes()).hexdigest())
print(json.dumps(manifest),flush=True)
