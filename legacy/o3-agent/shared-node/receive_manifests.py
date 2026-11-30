"""Install validated, panel-scoped public subscription manifests."""
import fcntl
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path('/opt/o3-shared-quota/fleet-exporter')
PANELS = ('aex', 'fardad', 'kovira-lite', 'n9ne', 'netping', 'netping-hybrid', 'sanly')
LIMIT = 8 * 1024 * 1024


def validate(value):
    if not isinstance(value, dict) or set(value) != set(PANELS):
        raise ValueError('invalid panel set')
    for panel, manifest in value.items():
        if not isinstance(manifest, dict) or manifest.get('panel_id') != panel:
            raise ValueError('manifest panel mismatch')
        listeners = manifest.get('listeners')
        if not isinstance(listeners, list) or not listeners or len(listeners) > 2000:
            raise ValueError('invalid listeners')
        seen = set()
        for listener in listeners:
            if not isinstance(listener, dict) or listener.get('protocol') not in ('vless', 'shadowsocks'):
                raise ValueError('invalid listener')
            key = listener.get('id'); address = listener.get('address'); port = listener.get('port')
            if not isinstance(key, str) or not key or key in seen:
                raise ValueError('invalid listener identity')
            if not isinstance(address, str) or not address or any(c in address for c in '/?#@ '):
                raise ValueError('invalid listener address')
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('invalid listener port')
            seen.add(key)
    return value


def main():
    if os.environ.get('SSH_ORIGINAL_COMMAND') != 'o3-shared-manifests':
        raise ValueError('invalid command')
    raw = sys.stdin.buffer.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('manifest payload is too large')
    manifests = validate(json.loads(raw))
    updated = []
    with (ROOT / 'manifest-receiver.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for panel in PANELS:
            target = (Path('/var/lib/panels/netping/o3_shared_public.json') if panel == 'netping'
                      else ROOT / 'manifests' / (panel + '.json'))
            content = (json.dumps(manifests[panel], ensure_ascii=False, separators=(',', ':')) + '\n').encode()
            if hashlib.sha256(target.read_bytes()).digest() == hashlib.sha256(content).digest():
                continue
            # Bind-mounted files must keep their inode for running panel containers.
            with target.open('r+b') as out:
                out.write(content); out.truncate(); out.flush(); os.fsync(out.fileno())
            updated.append(panel)
    print(json.dumps({'panels': list(PANELS), 'updated': updated}))


if __name__ == '__main__':
    main()
