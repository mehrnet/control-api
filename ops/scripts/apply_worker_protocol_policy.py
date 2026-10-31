#!/usr/bin/env python3
"""Preview/install staged policy assets on explicitly selected, registered O3 workers."""
from __future__ import annotations

import argparse
import copy
import json
import os
import tempfile
import time
from pathlib import Path

from o3_controller.reconcile import _agent_request
from o3_controller.store import Store


def private_json(path: Path, value: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix='.protocol-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--container', action='append', default=[])
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    store = Store(Path('/tmp/o3.sqlite'), database_url=os.environ['O3_DATABASE_URL'],
                  initialize_schema=False)
    path = Path('/app/data/desired') / args.server / 'desired.json'
    original = json.loads(path.read_text())
    desired = copy.deepcopy(original)
    connection = store.zone_connection(args.server)
    status = _agent_request(connection, '/v1/status', timeout=20)
    if status.get('reconciling'):
        raise RuntimeError('receiver busy')
    if int(original['generation']) != int(status['generation']):
        raise RuntimeError('generation mismatch')
    with store.connect() as db:
        owned = {r['container_name'] for r in db.execute(
            'select container_name from o3_panel_node_registrations where zone_id=?',
            (args.server,))}
    changed = []
    for container in desired['containers']:
        name = container['name']
        if not name.startswith('o3-p') or (args.container and name not in args.container):
            continue
        if name not in owned:
            raise RuntimeError('worker has no O3 ownership registration')
        image = container['image']
        if 'marzban-node' in image:
            kind, binary = 'marzban', '/usr/local/bin/xray'
        elif 'pasarguard/node' in image:
            kind, binary = 'pasarguard', '/usr/local/bin/xray'
        elif '3x-ui' in image:
            kind, binary = 'xui', '/app/bin/xray-linux-amd64'
        else:
            raise RuntimeError('unknown O3 image ' + image)
        if container.get('environment', {}).get('O3_PROTOCOL_POLICY') == 'bittorrent-v1':
            continue
        real = '/usr/local/lib/o3/xray-real'
        container['mounts'] = [m for m in container.get('mounts', [])
                               if m['target'] not in (binary, real)]
        container['mounts'] += [
            {'source': '/var/lib/o3/bin/xray-policy-v1', 'target': binary, 'read_only': True},
            {'source': f'/var/lib/o3/bin/xray-real-{kind}-v1', 'target': real, 'read_only': True},
        ]
        container.setdefault('environment', {})['O3_PROTOCOL_POLICY'] = 'bittorrent-v1'
        changed.append(name)
    if not changed:
        print('ALREADY_APPLIED', args.server)
        return
    desired['generation'] = time.time_ns()
    preview = _agent_request(connection, '/v1/plan', 'POST', desired, timeout=30)
    if any(a.get('target') not in changed or a.get('kind') not in
           ('replace-container', 'start-container') for a in preview.get('containers', [])):
        raise RuntimeError('unexpected container action')
    print('PREVIEW', args.server, preview.get('containers'), flush=True)
    if not args.apply:
        return
    private_json(path.with_name(f'protocol-before-{original["generation"]}.json'), original)
    # Keep the admitted intent recoverable when the HTTP response is interrupted.
    private_json(path, desired)
    try:
        result = _agent_request(connection, '/v1/state', 'PUT', desired, timeout=300)
        print('ACCEPTED', args.server, changed, result.get('status'), flush=True)
    except Exception:
        receiver = _agent_request(connection, '/v1/status', timeout=20)
        if int(receiver['generation']) == int(original['generation']):
            private_json(path, original)
        raise


if __name__ == '__main__':
    main()
