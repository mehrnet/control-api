#!/usr/bin/env python3
"""Collect receiver counters into the existing atomic traffic/billing pipeline."""
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import sys
import time

from o3_controller import bedrock
from o3_controller.config import load_settings
from o3_controller.store import Store


def collect(settings, store, zone, routes, source):
    zid = zone['zone_id']
    desired = json.loads((settings.database_path.parent / 'desired' / zid / 'desired.json').read_text())
    containers = {c['name'] for c in desired.get('containers', [])}
    if 'o3-bcdn-ingress' not in containers:
        return {'zone_id': zid, 'skipped': 'no CDN ingress'}
    if any(r['container'] not in containers for r in routes):
        raise RuntimeError(f'{zid}: incomplete desired CDN receivers')
    for route in desired.get('routes', []):
        if route.get('edge_accounted') and any(
            int(route.get('destination_port', 0)) == int(r['port']) for r in routes
        ):
            raise RuntimeError(f'{zid}: receiver already has an edge meter')
    code = 'import sys,io\nsys.stdin=io.StringIO(' + repr(json.dumps(routes)) + ')\n' + source
    result = bedrock.execute(zone, {'argv': ['python3', '-c', code], 'timeout_seconds': 60})
    if result['exit_code']:
        raise RuntimeError(base64.b64decode(result['stderr_base64']).decode()[-2000:])
    payload = json.loads(base64.b64decode(result['stdout_base64']))
    sampled = int(payload['sampled_at_ms'])
    if abs(sampled - time.time_ns() // 1000000) > 120000:
        raise RuntimeError(f'{zid}: receiver clock is stale')
    with store.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(hashtext(?))", ('cdn-metering:' + zid,))
        prior = db.execute("SELECT max(last_seen_ms) AS latest FROM traffic_meter_state "
                           "WHERE zone_id=? AND meter_id LIKE 'cdn-%'", (zid,)).fetchone()
        if prior['latest'] is not None and int(prior['latest']) >= sampled:
            raise RuntimeError(f'{zid}: out-of-order sample rejected')
        stats = {}
        accepted = store.ingest_traffic(zid, payload, sampled, connection=db, stats=stats)
    return {'zone_id': zid, 'sampled_at_ms': sampled, 'meters': len(payload['counters']),
            'deltas': accepted, 'quarantined': stats.get('quarantined', 0), 'rx_bytes': sum(c['client_to_backend_bytes'] for c in payload['counters']),
            'tx_bytes': sum(c['backend_to_client_bytes'] for c in payload['counters'])}


def main():
    settings = load_settings()
    store = Store(settings.database_path, database_url=settings.database_url, initialize_schema=False)
    config = store.controller_setting('bcdn_ingress')
    if not config.get('enabled') or not config.get('routes'):
        raise RuntimeError('CDN ingress definition is absent or disabled')
    routes = config['routes']
    source = Path('/opt/o3-metering/receiver.py').read_text()
    requested = set(sys.argv[1:])
    zones = [z for z in store.zone_connections() if not requested or z['zone_id'] in requested]
    report = {'at_ms': time.time_ns() // 1000000, 'results': [], 'errors': []}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(collect, settings, store, z, routes, source): z for z in zones}
        for future in as_completed(futures):
            try:
                value = future.result()
                report['results'].append(value)
                if value.get('quarantined'):
                    report['errors'].append({'zone_id': value['zone_id'],
                                             'error': 'implausible CDN delta quarantined'})
            except Exception as error:
                report['errors'].append({'zone_id': futures[future]['zone_id'], 'error': str(error)})
    store.record_worker_health('cdn-receiver-metering', success=not report['errors'],
                             duration_ms=time.time_ns() // 1000000 - report['at_ms'],
                             error=json.dumps(report['errors']) if report['errors'] else None,
                             details=report)
    print(json.dumps(report), flush=True)
    if report['errors']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
