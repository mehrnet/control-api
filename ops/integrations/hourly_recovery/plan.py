#!/usr/bin/env python3
"""Read-only evidence capture: panel node IDs, exact hours, existing canonical bytes."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from urllib.parse import urlencode

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store
from model import HOUR, digest, shortfall


def stamp(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat()


def fetch(store, panel, start, stop, registrations):
    client = panel_client(replace(store.panel_config(panel), timeout_seconds=30))
    owned = {str(r['remote_node_id']): r['zone_id'] for r in registrations}
    if len(owned) != len(registrations):
        raise RuntimeError('ambiguous stable node ownership')
    evidence, measured = [], {}
    full_start = ((start + HOUR - 1) // HOUR) * HOUR
    first_hour = start // HOUR * HOUR
    if panel in ('fardad', 'n9ne', 'sanly'):
        endpoint = '/api/node/usage?' + urlencode({'period': 'hour', 'group_by_node': 'true',
                                                  'start': stamp(full_start), 'end': stamp(stop)})
        data = client.get(endpoint)
        evidence.append({'endpoint': endpoint, 'response': data})
        responses = [(data, False)]
        if start < full_start:
            endpoint = '/api/node/usage?' + urlencode({'period': 'minute', 'group_by_node': 'true',
                                                       'start': stamp(start), 'end': stamp(full_start)})
            partial = client.get(endpoint)
            evidence.append({'endpoint': endpoint, 'response': partial})
            responses.append((partial, True))
        flattened = {}
        for response, partial in responses:
            for node, rows in response['stats'].items():
                if partial:
                    combined = {'period_start': stamp(first_hour),
                                'uplink': sum(int(r['uplink']) for r in rows),
                                'downlink': sum(int(r['downlink']) for r in rows)}
                    rows = [combined]
                flattened.setdefault(node, []).extend(rows)
        for node, rows in flattened.items():
            if str(node) not in owned:
                continue
            for row in rows:
                hour = int(datetime.fromisoformat(row['period_start'].replace('Z', '+00:00')).timestamp() * 1000)
                key = (owned[str(node)], hour)
                if not first_hour <= hour < stop or hour % HOUR:
                    raise ValueError('panel returned a bucket outside the requested hours')
                value = measured.setdefault(key, {'up': 0, 'down': 0, 'node_ids': []})
                if str(node) in value['node_ids']:
                    raise ValueError('duplicate node/hour')
                value['node_ids'].append(str(node))
                value['up'] += int(row['uplink']); value['down'] += int(row['downlink'])
    else:
        for hour in range(first_hour, stop, HOUR):
            endpoint = '/api/nodes/usage?' + urlencode({'start': stamp(max(hour, start)), 'end': stamp(hour + HOUR - 1)})
            data = client.get(endpoint)
            evidence.append({'endpoint': endpoint, 'response': data})
            for row in data['usages']:
                node = str(row['node_id'])
                if node not in owned:
                    continue
                value = measured.setdefault((owned[node], hour), {'up': 0, 'down': 0, 'node_ids': []})
                if node in value['node_ids']:
                    raise ValueError('duplicate node/hour')
                value['node_ids'].append(node)
                value['up'] += int(row['uplink']); value['down'] += int(row['downlink'])
    if any(min(v['up'], v['down']) < 0 for v in measured.values()):
        raise ValueError('negative source counter')
    return measured, evidence


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    root = Path(os.environ['RECOVERY_ROOT']); root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (root / 'before-apply.json').exists():
        raise ValueError('this evidence directory was applied; use a new directory for a new plan')
    stop = (time.time_ns() // 1000000 // HOUR) * HOUR
    with store.connect() as db:
        introductions = [dict(r) for r in db.execute("SELECT resource_id,min(created_at) AS first_at FROM controller_audit_events WHERE action='panel.bcdn-inbound.add' GROUP BY resource_id")]
        registrations = [dict(r) for r in db.execute('SELECT * FROM o3_panel_node_registrations')]
        table_exists = db.execute("SELECT 1 FROM information_schema.tables WHERE table_name='panel_hour_recoveries'").fetchone()
        completed = {(r['panel_id'], r['zone_id'], int(r['hour_ms'])) for r in db.execute(
            'SELECT panel_id,zone_id,hour_ms FROM panel_hour_recoveries')} if table_exists else set()
    routes = {r['panel_id']: r['container'] for r in store.controller_setting('bcdn_ingress')['routes']}
    zones = set()
    for zone in store.zone_connections():
        desired = config.database_path.parent / 'desired' / zone['zone_id'] / 'desired.json'
        if desired.exists() and any(c['name'] == 'o3-bcdn-ingress' for c in json.loads(desired.read_text()).get('containers', [])):
            zones.add(zone['zone_id'])
    plan = {'created_at': stamp(time.time_ns() // 1000000), 'stop_ms': stop,
            'method': 'unmultiplied Xray outbound payload lower bound minus recorded wire bytes; whole-window cap',
            'panels': [], 'errors': [], 'unrecoverable': [{'panel_id': 'kovira', 'reason': 'native database has cumulative counters but no hourly traffic table'}]}

    def build(intro):
        pid = intro['resource_id']
        if pid == 'kovira': return None
        introduction = int(datetime.fromisoformat(intro['first_at']).timestamp() * 1000)
        start = ((introduction + 59999) // 60000) * 60000
        first_hour = start // HOUR * HOUR
        regs = [r for r in registrations if r['panel_id'] == pid and r['container_name'] == routes.get(pid) and r['zone_id'] in zones]
        if not regs: raise ValueError(pid + ': no owned CDN worker registrations')
        measured, evidence = fetch(store, pid, start, stop, regs)
        artifact = {'panel_id': pid, 'introduction': intro, 'registrations': regs, 'responses': evidence}
        evidence_path = root / (pid + '-evidence.json')
        evidence_path.write_text(json.dumps(artifact)); evidence_path.chmod(0o600)
        evidence_hash = digest(artifact)
        with store.connect() as db:
            recorded = [dict(r) for r in db.execute('''SELECT zone_id,(bucket_ms/?)*? AS hour_ms,
                sum(rx_bytes+tx_bytes) AS bytes FROM traffic_meter_5m
                WHERE panel_id=? AND edge_accounted=1 AND bucket_ms>=? AND bucket_ms<?
                GROUP BY 1,2''', (HOUR, HOUR, pid, first_hour, stop))]
        by_key = {(r['zone_id'], int(r['hour_ms'])): int(r['bytes']) for r in recorded}
        entries = []
        for zid in sorted(zones):
            actual = {h: v['up'] + v['down'] for (z,h),v in measured.items() if z == zid}
            existing = {h: by_key.get((zid,h), 0) for h in range(first_hour, stop, HOUR)}
            additions = shortfall(actual, existing)
            for hour, value in sorted(additions.items()):
                if (pid, zid, hour) in completed:
                    continue
                source = measured[(zid,hour)]
                entries.append({'panel_id': pid, 'zone_id': zid, 'hour_ms': hour,
                    'source_up': source['up'], 'source_down': source['down'],
                    'node_ids': sorted(source['node_ids']), 'recorded_bytes': existing.get(hour,0),
                    'add_bytes': value, 'evidence_hash': evidence_hash})
        return {'panel_id': pid, 'first_cdn_at': intro['first_at'], 'start_ms': start,
                'unallocated_initial_ms': start - introduction,
                'evidence_hash': evidence_hash, 'entries': entries,
                'add_bytes': sum(e['add_bytes'] for e in entries)}

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(build, r): r['resource_id'] for r in introductions}
        for future in as_completed(futures):
            try:
                result = future.result()
                if result: plan['panels'].append(result)
            except Exception as error:
                plan['errors'].append({'panel_id': futures[future], 'error': str(error)[:500]})
    (root / 'plan.json').write_text(json.dumps(plan)); (root / 'plan.json').chmod(0o600)
    print(json.dumps({'root': str(root), 'stop_ms': stop,
                     'panels': [{k:p[k] for k in ('panel_id','first_cdn_at','start_ms','add_bytes')} for p in plan['panels']],
                     'errors': plan['errors'], 'unrecoverable': plan['unrecoverable']}), flush=True)
    if plan['errors']: raise SystemExit(1)


if __name__ == '__main__': main()
