#!/usr/bin/env python3
"""Apply a sealed recovery plan once; use canonical ingestion and existing billing."""
import json
import os
import sys
from pathlib import Path
import time

from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.customer_reconciliation import CustomerReconciliation
from model import HOUR, allocate, digest, identity


def initialize(store):
    with store.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS panel_hour_recoveries (
            panel_id TEXT NOT NULL, zone_id TEXT NOT NULL, hour_ms BIGINT NOT NULL,
            source_hash TEXT NOT NULL, source_up BIGINT NOT NULL, source_down BIGINT NOT NULL,
            recorded_bytes BIGINT NOT NULL, added_bytes BIGINT NOT NULL,
            node_ids_json TEXT NOT NULL, applied_at_ms BIGINT NOT NULL,
            PRIMARY KEY(panel_id,zone_id,hour_ms))''')


def apply_entry(store, entry, evidence_hash):
    pid, zid, hour = (entry[k] for k in ('panel_id', 'zone_id', 'hour_ms'))
    with store.connect() as db:
        if store.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext(?))", ('panel-hour-recovery:' + pid,))
        else:
            db.execute('BEGIN IMMEDIATE')
        old = db.execute('SELECT * FROM panel_hour_recoveries WHERE panel_id=? AND zone_id=? AND hour_ms=?',
                         (pid, zid, hour)).fetchone()
        if old:
            if old['source_hash'] != evidence_hash:
                raise ValueError('already recovered from different source evidence; explicit review required')
            return 0
        current = int(db.execute('''SELECT coalesce(sum(rx_bytes+tx_bytes),0) AS bytes
            FROM traffic_meter_5m WHERE panel_id=? AND zone_id=? AND edge_accounted=1
            AND bucket_ms>=? AND bucket_ms<?''', (pid, zid, hour, hour + HOUR)).fetchone()['bytes'])
        if current != entry['recorded_bytes']:
            raise ValueError('canonical hourly usage changed since planning; rebuild plan')
        amount = int(entry['add_bytes'])
        if not 0 <= amount <= max(0, entry['source_up'] + entry['source_down'] - current):
            raise ValueError('correction exceeds measured shortfall')
        if amount:
            lock_sql = 'SELECT last_seen_ms FROM panel_traffic_totals WHERE panel_id=?'
            if store.is_postgres:
                lock_sql += ' FOR UPDATE'
            latest = db.execute(lock_sql, (pid,)).fetchone()
            latest_ms = int(latest['last_seen_ms']) if latest else 0
            rx, tx = allocate(amount, entry['source_up'], entry['source_down'])
            item = {'meter_id': identity(pid, zid, hour), 'panel_id': pid,
                    'backend_id': 'panel-node-hour-recovery', 'backend_ip': 'recorded-panel-api',
                    'scope': 'edge', 'edge_accounted': True, 'inbound_id': 'hourly-recovery',
                    'inbound_tag': 'recovered-panel-hour', 'protocol': 'accounting',
                    'client_to_backend_bytes': 0, 'backend_to_client_bytes': 0}
            payload = {'counter_epoch': evidence_hash, 'counters': [item]}
            store.ingest_traffic(zid, payload, hour, connection=db)
            item.update(client_to_backend_bytes=rx, backend_to_client_bytes=tx)
            stats = {}
            accepted = store.ingest_traffic(zid, payload, hour + HOUR - 1, connection=db, stats=stats)
            if accepted != 1 or stats.get('quarantined'):
                raise ValueError('recovery delta rejected by canonical ingest')
            # Historical points must never make the live panel timestamp regress.
            db.execute('''UPDATE panel_traffic_totals SET last_seen_ms=CASE
                WHEN last_seen_ms<? THEN ? ELSE last_seen_ms END WHERE panel_id=?''',
                (latest_ms, latest_ms, pid))
        db.execute('''INSERT INTO panel_hour_recoveries
            (panel_id,zone_id,hour_ms,source_hash,source_up,source_down,recorded_bytes,added_bytes,node_ids_json,applied_at_ms)
            VALUES (?,?,?,?,?,?,?,?,?,?)''', (pid, zid, hour, evidence_hash, entry['source_up'], entry['source_down'],
                current, amount, json.dumps(entry['node_ids']), time.time_ns() // 1000000))
        return amount


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    root = Path(os.environ['RECOVERY_ROOT'])
    plan = json.loads((root / 'plan.json').read_text())
    if plan['errors']:
        raise ValueError('plan has unresolved source errors')
    initialize(store)
    selected = set(sys.argv[1:])
    if selected - {p['panel_id'] for p in plan['panels']}:
        raise ValueError('unknown recovery panel selection')
    backup = root / 'before-apply.json'
    if not backup.exists():
        with store.connect() as db:
            snapshot = {table: [dict(r) for r in db.execute('SELECT * FROM ' + table)] for table in
                        ('panel_traffic_totals', 'customer_usage_checkpoints', 'customer_wallets', 'panel_hour_recoveries')}
        backup.write_text(json.dumps(snapshot, default=str)); backup.chmod(0o600)
    report = []
    for panel in plan['panels']:
        pid = panel['panel_id']
        if selected and pid not in selected:
            continue
        evidence = json.loads((root / (pid + '-evidence.json')).read_text())
        if digest(evidence) != panel['evidence_hash']:
            raise ValueError('recovery source evidence was changed')
        # Preserve the newest real sample independently of historical insertion.
        with store.connect() as db:
            total_before = db.execute('SELECT rx_bytes+tx_bytes AS bytes FROM panel_traffic_totals WHERE panel_id=?', (pid,)).fetchone()
        added = 0
        for entry in panel['entries']:
            if entry['hour_ms'] + HOUR > plan['stop_ms'] or entry['hour_ms'] + HOUR <= panel['start_ms']:
                raise ValueError('hour outside authorized CDN period')
            added += apply_entry(store, entry, panel['evidence_hash'])
        store.record_audit_event(actor_id='root', actor_role='root', action='traffic.cdn-hourly.recover',
            resource_type='panel', resource_id=pid,
            reason='Recover verified hourly O3 payload floor only since first CDN introduction; exclude recorded traffic',
            details={'added_bytes': added, 'first_cdn_at': panel['first_cdn_at'], 'start_ms': panel['start_ms'],
                     'stop_ms': plan['stop_ms'], 'evidence_hash': panel['evidence_hash'], 'evidence_directory': str(root)})
        report.append({'panel_id': pid, 'added_bytes': added, 'total_before': int(total_before['bytes']) if total_before else 0})
    billing = CustomerReconciliation(store).run()
    result = {'panels': report, 'billing': billing, 'unrecoverable': plan['unrecoverable']}
    store.record_worker_health('cdn-hourly-recovery', success=True, details={'panels': report, 'unrecoverable': plan['unrecoverable']})
    receipt = root / ('apply-' + str(time.time_ns()) + '.json')
    receipt.write_text(json.dumps(result)); receipt.chmod(0o600)
    (root / 'applied.json').write_text(json.dumps(result)); (root / 'applied.json').chmod(0o600)
    print(json.dumps(result), flush=True)


if __name__ == '__main__': main()
