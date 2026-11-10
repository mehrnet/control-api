#!/usr/bin/env python3
"""Read-only, bounded owner dashboard export. Never run reconciliation here."""
import json
import time
from decimal import Decimal
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.customer_balances import CustomerBalances, money


def snapshot(store):
    now = int(time.time() * 1000)
    # Calendar days in the operator's reporting timezone, not rolling UTC bins.
    timezone = ZoneInfo('Asia/Tehran')
    today = datetime.fromtimestamp(now / 1000, timezone).replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=6)
    daily = {}
    with store.connect() as db:
        rows = db.execute('''SELECT panel_id,bucket_ms,sum(rx_bytes+tx_bytes) AS bytes
            FROM traffic_meter_5m WHERE edge_accounted=1 AND bucket_ms>=? AND bucket_ms<=?
            GROUP BY panel_id,bucket_ms ORDER BY bucket_ms''', (int(start.timestamp()*1000), now))
        for row in rows:
            day = datetime.fromtimestamp(int(row['bucket_ms']) / 1000, timezone).date().isoformat()
            key = (row['panel_id'], day)
            value = daily.setdefault(key, {'bytes': 0, 'buckets': 0})
            value['bytes'] += int(row['bytes'] or 0)
            value['buckets'] += 1
    service = CustomerBalances(store)
    live = {}
    for sample in store.live_traffic(now)['samples']:
        if not sample.get('edge_accounted') or sample.get('stale'):
            continue
        value = live.setdefault(sample['panel_id'], {'rx': 0, 'tx': 0, 'sample_ms': 0})
        for key in ('rx', 'tx'):
            value[key] += float(sample[key + '_bytes_per_second'])
        value['sample_ms'] = max(value['sample_ms'], int(sample['collected_at_ms']))
    customers = []
    for customer in service.customers():
        account = customer['account_id']
        wallet = customer['wallet']
        with store.connect() as db:
            credits = db.execute('''SELECT coalesce(sum(cash_delta),0) AS cash,
                coalesce(sum(bonus_delta),0) AS bonus FROM customer_balance_ledger
                WHERE account_id=? AND kind!='charge' ''', (account,)).fetchone()
            totals = {r['panel_id']: dict(r) for r in db.execute('''SELECT panel_id,
                rx_bytes,tx_bytes,first_seen_ms,last_seen_ms FROM panel_traffic_totals
                WHERE panel_id IN (SELECT panel_id FROM customer_billing_panels WHERE account_id=?)''', (account,))}
            history = [dict(r) for r in db.execute('''SELECT h.* FROM panel_traffic_history h
                JOIN customer_billing_panels p ON p.panel_id=h.panel_id WHERE p.account_id=?''', (account,))]
        for panel in wallet['panels']:
            pid = panel['panel_id']
            total = totals.get(pid)
            observed = int(total['rx_bytes']) + int(total['tx_bytes']) if total else None
            for row in history:
                if row['panel_id'] == pid and total and int(row['cutoff_ms']) <= int(total['first_seen_ms']):
                    observed += int(row['rx_bytes']) + int(row['tx_bytes'])
            days = []
            for index in range(7):
                day = start + timedelta(days=index)
                measured = daily.get((pid, day.date().isoformat()))
                days.append({'date': day.date().isoformat(), 'label': day.strftime('%d %b'),
                    'bytes': measured['bytes'] if measured else None,
                    'buckets': measured['buckets'] if measured else 0,
                    'partial': day.date() == today.date() or not measured or measured['buckets'] < 288})
            panel.update(total_bytes=observed, live=live.get(pid), daily=days, reporting_timezone='Asia/Tehran')
        customers.append({'id': account, 'name': customer['name'], 'wallet': wallet,
                          'recorded_cash_credits': money(int(credits['cash'])),
                          'recorded_bonus_credits': money(int(credits['bonus']))})
    policy = store.controller_setting('customer_usage_billing', {})
    rate = policy.get('rate_per_tb')
    change = policy.get('scheduled_change')
    if change and now >= int(datetime.fromisoformat(change['effective_at']).timestamp()*1000):
        rate = change['rate_per_tb']
    return {'generated_ms': now, 'customers': customers, 'metering_complete': False,
            'billing_rate_per_tb': rate}


if __name__ == '__main__':
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    print(json.dumps(snapshot(store), default=lambda v: str(v) if isinstance(v, Decimal) else None))
