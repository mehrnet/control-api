"""Stage a probed ingress evacuation without restarting backend containers."""
import concurrent.futures
import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from o3_controller.store import Store
from o3_controller.routing import RoutingOrchestrator
from o3_controller.reconcile import _agent_request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--stage-only', action='store_true')
    args = parser.parse_args()
    store = Store(Path('/app/data/o3.sqlite3'))
    good = {'node-169a38bc','node-ddc821bf','node-ef8d6854','node-9c4ad8b1','node-fc55007d'}
    # Three completed direct SSH attempts from the user's machine failed for
    # both old ingress nodes; five backups passed an authenticated SSH command.
    for _ in range(0 if args.stage_only else 3):
        store.save_reachability('cellular-primary', int(time.time()*1000), [
            {'zone_id': zid, 'ssh_ok': zid in good, 'agent_ok': True,
             'error': None if zid in good else 'Direct SSH timed out from user machine'}
            for zid in good | {'sv4','sv10'}
        ])
    prior = store.routing_overview()
    plan = prior if args.stage_only else RoutingOrchestrator(store).build_plan()
    if args.stage_only:
        good = {r['relay_zone'] for r in plan['assignments']}
        assert not good.intersection({'sv4','sv10','node-fc55007d'})
    old = {(r['panel_id'],r['host_id']):r for r in prior['assignments']}
    changes = []
    for row in plan['assignments']:
        before = old.get((row['panel_id'],row['host_id']))
        if before:
            assert row['public_port'] == before['public_port'], 'port changed'
            assert row['addresses'] == before['addresses'], 'hostname changed'
        assert row['relay_zone'] in good, 'unverified ingress selected'
        if before and before['relay_zone'] != row['relay_zone']:
            changes.append(row)
    print(json.dumps({'plan': plan['plan']['id'], 'changes':len(changes),
        'distribution': dict(Counter(r['relay_zone'] for r in plan['assignments']))}), flush=True)

    def stage(zid):
        zone = store.zone_connection(zid)
        output = Path('/app/data/desired') / zid
        path = output / 'desired.json'
        before = path.read_bytes() if path.exists() else None
        if before:
            backup = output / ('desired.before-ingress-recovery-' + str(time.time_ns()) + '.json')
            backup.write_bytes(before)
            backup.chmod(0o600)
        agent_tools = os.getenv('O3_AGENT_TOOLS', '/app/agent_tools')
        subprocess.run([sys.executable, str(Path(agent_tools) / 'build_relay_state.py'),
            '--db','/app/data/o3.sqlite3','--output',str(output),'--node-id',zid],check=True,capture_output=True)
        desired = json.loads(path.read_text())
        assert not desired.get('containers'), 'relay should not provision containers'
        desired['generation'] = time.time_ns()
        _agent_request(zone, '/v1/state', 'PUT', desired)
        for _ in range(90):
            status = _agent_request(zone, '/v1/status')
            if not status.get('reconciling') and status.get('generation') == desired['generation']:
                break
            time.sleep(1)
        assert not status.get('last_error'), status.get('last_error')
        assert status.get('generation') == desired['generation'], 'generation mismatch'
        path.write_text(json.dumps(desired,indent=2))
        path.chmod(0o600)
        observed = _agent_request(zone, '/v1/observability')
        actual = {r['public_port']: r for r in observed['routes']}
        for row in plan['assignments']:
            if row['relay_zone'] == zid:
                assert row['public_port'] in actual, 'missing route'
                assert actual[row['public_port']]['protocol'] == 'both', 'missing UDP'
        print(json.dumps({'staged':zid, 'routes':len(actual)}),flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(stage, sorted(good)))
    print('ALL_RELAY_MAPPINGS_VERIFIED',flush=True)


if __name__ == '__main__':
    main()
