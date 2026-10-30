"""Bounded observation-mode exception: accounting metadata only, no workloads.

Run inside the active controller container. Panel counters are audit evidence,
never additive billing credits: their intervals overlap agent measurements.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from o3_controller.reconcile import _agent_request
from o3_controller.store import Store


def run() -> None:
    store = Store(Path('/app/data/o3.sqlite3'),
                  database_url=os.environ['O3_DATABASE_URL'], initialize_schema=False)
    routing = store.routing_overview()
    plan_id = int(routing['plan']['id'])
    reports = []
    for zone in store.zones():
        if not zone.get('enabled') or zone['role'] != 'physical':
            continue
        zid = zone['zone_id']
        try:
            connection = store.zone_connection(zid)
            status = _agent_request(connection, '/v1/status', timeout=10)
            if status.get('reconciling'):
                reports.append({'server': zid, 'status': 'deferred_busy'})
                continue
            desired_path = Path('/app/data/desired') / zid / 'desired.json'
            desired = json.loads(desired_path.read_text())
            # Only modify the exact state the receiver currently acknowledges.
            if int(desired['generation']) != int(status['generation']):
                raise RuntimeError('retained/receiver generation mismatch')
            expected = {(a['panel_id'], str(int(a['inbound_number'])),
                         int(a['public_port'])) for a in routing['assignments']
                        if a['relay_zone'] == zid}
            found = set()
            changed = 0
            for route in desired['routes']:
                if route.get('scope') == 'management':
                    continue
                inbound = str(route.get('inbound_id', ''))
                key = (route.get('panel_id'),
                       str(int(inbound)) if inbound.isdigit() else inbound,
                       int(route['public_port']))
                accounted = key in expected
                if accounted:
                    found.add(key)
                scope = 'edge' if accounted else 'hop'
                changed += (bool(route.get('edge_accounted')) != accounted
                            or route.get('scope') != scope)
                route.update(edge_accounted=accounted, scope=scope)
            if found != expected:
                raise RuntimeError('assigned routes missing from receiver state')
            if changed:
                desired['generation'] = time.time_ns()
                desired['plan_id'] = plan_id
                preview = _agent_request(connection, '/v1/plan', 'POST', desired, timeout=20)
                if preview.get('containers'):
                    raise RuntimeError('refusing repair requiring container changes')
                if store.active_route_plan_id() != plan_id:
                    raise RuntimeError('active plan changed; retry next cycle')
                backup = desired_path.with_name(f'accounting-before-{status["generation"]}.json')
                if not backup.exists():
                    backup.write_bytes(desired_path.read_bytes())
                    backup.chmod(0o600)
                _agent_request(connection, '/v1/state', 'PUT', desired, timeout=20)
                temporary = desired_path.with_suffix('.accounting.tmp')
                temporary.write_text(json.dumps(desired))
                temporary.chmod(0o600)
                temporary.replace(desired_path)
            meters = _agent_request(connection, '/v1/metering', timeout=15)
            counters = meters.get('counters') or []
            report = {'server': zid, 'status': 'repaired' if changed else 'ok',
                      'assigned': len(expected), 'counters': len(counters)}
            if expected and not counters and not changed:
                report['status'] = 'error_empty_counters'
            reports.append(report)
        except Exception as exc:
            reports.append({'server': zid, 'status': 'error', 'error': str(exc)[:400]})
    payload = {'checked_at_ms': int(time.time() * 1000), 'plan_id': plan_id,
               'servers': reports}
    path = Path('/app/data/accounting-guard-latest.json')
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(payload))
    temporary.chmod(0o600)
    temporary.replace(path)
    print(json.dumps(payload), flush=True)
    if any(r['status'].startswith('error') for r in reports):
        raise SystemExit(1)


if __name__ == '__main__':
    run()
