"""Retain O3-owned panel counter snapshots; never credit overlapping totals."""
import json
import os
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlencode

from o3_controller.client import panel_client
from o3_controller.store import Store


def run():
    store = Store(Path('/app/data/o3.sqlite3'),
                  database_url=os.environ['O3_DATABASE_URL'], initialize_schema=False)
    with store.connect() as db:
        tracked = [dict(r) for r in db.execute(
            'SELECT panel_id,remote_node_id,zone_id FROM o3_panel_node_registrations'
        ).fetchall()]
        totals = {r['panel_id']: dict(r) for r in db.execute(
            'SELECT panel_id,rx_bytes,tx_bytes FROM panel_traffic_totals'
        ).fetchall()}
    now = int(time.time() * 1000)
    results = []
    for pid in sorted({r['panel_id'] for r in tracked}):
        try:
            client = panel_client(store.panel_config(pid))
            response = client.get('/api/nodes')
            nodes = response if isinstance(response, list) else response.get('nodes', [])
            owned = {str(r['remote_node_id']) for r in tracked if r['panel_id'] == pid}
            nodes = [n for n in nodes if str(n.get('id')) in owned]
            fields = ('uplink', 'downlink', 'lifetime_uplink', 'lifetime_downlink')
            counters = [{'node_id': str(n['id']),
                         **{k: n[k] for k in fields if k in n}} for n in nodes]
            supported = bool(counters) and all(
                'lifetime_uplink' in n and 'lifetime_downlink' in n for n in counters)
            source = '/api/nodes'
            window = None
            if not supported:
                end = datetime.now(timezone.utc)
                start = end - timedelta(hours=1)
                window = {'start': start.isoformat(), 'end': end.isoformat()}
                usage = client.get('/api/nodes/usage?' + urlencode(window))
                counters = [{'node_id': str(n['node_id']),
                             'uplink': n['uplink'], 'downlink': n['downlink']}
                            for n in usage.get('usages', [])
                            if str(n.get('node_id')) in owned]
                supported = bool(counters)
                source = '/api/nodes/usage'
            results.append({'panel_id': pid, 'status': 'snapshot' if supported else 'unsupported',
                            'nodes': counters, 'controller_metered': totals.get(pid),
                            'source': source, 'window': window,
                            'comparison': 'different intervals; not additive or billable'})
        except Exception as exc:
            results.append({'panel_id': pid, 'status': 'error', 'error': str(exc)[:300]})
    path = Path('/app/data/panel-node-usage-audit')
    path.mkdir(mode=0o700, exist_ok=True)
    snapshot = path / f'{now}.json'
    snapshot.write_text(json.dumps({'sampled_at_ms': now, 'panels': results}))
    snapshot.chmod(0o600)
    for old in path.glob('*.json'):
        if int(old.stem) < now - 30 * 86400000:
            old.unlink()
    print(json.dumps({'sampled_at_ms': now,
                      'panels': [{k: r[k] for k in ('panel_id', 'status')} for r in results]}))


if __name__ == '__main__':
    run()
