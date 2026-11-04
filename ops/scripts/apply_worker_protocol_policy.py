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

from o3_controller.reconcile import _agent_request, _apply_agent_state, _wait_for_agent_convergence, _wait_for_agent_idle
from o3_controller.maintenance_lease import server_maintenance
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


def permits_verified_edge_format_warning(baseline, status, acknowledged):
    """Admit only the verified legacy diagnostic; never other runtime drift."""
    return bool(
        acknowledged
        and baseline.get('repair_reasons') == ['edge-accounting-state-missing-or-stale']
        and all(status.get(key) is True for key in
                ('service_health', 'data_plane_health', 'data_plane_complete'))
    )


def apply_policy(args, store) -> None:
    path = Path('/app/data/desired') / args.server / 'desired.json'
    original = json.loads((Path(args.running_snapshot) if args.running_snapshot else path).read_text())
    assets = json.loads(path.with_name("protocol-assets.json").read_text())
    connection = store.zone_connection(args.server)
    status = _agent_request(connection, '/v1/status?verify_runtime=1', timeout=30)
    if status.get('reconciling'):
        raise RuntimeError('receiver busy')
    # Builders can refresh the file's generation without changing its content.
    # Ask the receiver to prove exact content equivalence before taking a snapshot.
    original['generation'] = int(status['generation'])
    baseline = _agent_request(connection, '/v1/plan', 'POST', original, timeout=30)
    expected_idle_accounting = (
        baseline.get('repair_reasons') == ['edge-accounting-state-missing-or-stale']
        and not any(route.get('edge_accounted') for route in original.get('routes',[]))
    )
    acknowledged_format_warning = permits_verified_edge_format_warning(
        baseline, status, getattr(args, 'acknowledge_edge_schema_format_warning', False))
    if (baseline.get('hash') != status.get('state_hash') or baseline.get('containers')
            or (baseline.get('repair') and not (expected_idle_accounting or acknowledged_format_warning))):
        raise RuntimeError('rendered baseline differs from the healthy running state')
    if expected_idle_accounting:
        print('BASELINE_WARNING', args.server, 'unused accounting table has no counted routes', flush=True)
    if acknowledged_format_warning:
        print('BASELINE_WARNING', args.server, 'operator verified decimal-63 observational schema; billing meter is separate', flush=True)
    desired = copy.deepcopy(original)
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
        if container.get('environment', {}).get('O3_PROTOCOL_POLICY') == 'bittorrent-v2':
            continue
        image = container.get('environment', {}).get('O3_PROTOCOL_POLICY_IMAGE_REF',container['image'])
        staged = assets[name]
        if staged['image_ref'] != image:
            raise RuntimeError('staged image does not match desired worker')
        binary = staged['binary']
        container['image'] = staged['image_id']
        real = '/usr/local/lib/o3/xray-real'
        container['mounts'] = [m for m in container.get('mounts', [])
                               if m['target'] not in (binary, real)]
        container['mounts'] += [
            {'source': '/var/lib/o3/bin/xray-policy-v2', 'target': binary, 'read_only': True},
            {'source': staged['real_path'], 'target': real, 'read_only': True},
        ]
        container.setdefault('environment', {})['O3_PROTOCOL_POLICY'] = 'bittorrent-v2'
        container['environment']['O3_PROTOCOL_POLICY_IMAGE_REF'] = image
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
        result, _ = _apply_agent_state(connection, desired, path)
        _wait_for_agent_convergence(connection, expected_generation=desired['generation'], expected_plan_id=desired.get('plan_id',0), timeout=120)
        print('VERIFIED', args.server, changed, result.get('status'), flush=True)
    except Exception:
        receiver = _wait_for_agent_idle(connection, timeout=60)
        if int(receiver['generation']) == int(original['generation']) and receiver.get('service_health'):
            private_json(path, original)
        else:
            rollback = copy.deepcopy(original)
            rollback['generation'] = max(time.time_ns(), int(receiver['generation'])+1)
            private_json(path, rollback)
            _agent_request(connection, '/v1/state', 'PUT', rollback, timeout=180)
            _wait_for_agent_convergence(connection, expected_generation=rollback['generation'],
                                       expected_plan_id=rollback.get('plan_id',0), timeout=120)
            print('ROLLED_BACK', args.server, flush=True)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server',required=True)
    parser.add_argument('--container',action='append',default=[])
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--sequential',action='store_true',help='Keep one server lease while applying selected workers individually')
    parser.add_argument('--running-snapshot',help='Private receiver snapshot; receiver hash must still match')
    parser.add_argument('--acknowledge-edge-schema-format-warning', action='store_true',
                        help='Only after live nft JSON confirms mask 63, expected tuple types and a separate healthy billing meter')
    args=parser.parse_args()
    if args.sequential and not args.container:
        parser.error('--sequential requires explicit --container selections')
    store=Store(Path('/tmp/o3.sqlite'),database_url=os.environ['O3_DATABASE_URL'],initialize_schema=False)
    with server_maintenance(store,args.server):
        if args.sequential:
            for index, name in enumerate(args.container):
                step = copy.copy(args)
                step.container = [name]
                step.running_snapshot = args.running_snapshot if index == 0 else None
                apply_policy(step, store)
        else:
            apply_policy(args,store)


if __name__ == '__main__':
    main()
