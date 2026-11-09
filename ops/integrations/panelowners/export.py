#!/usr/bin/env python3
"""Read-only, bounded owner dashboard export. Never run reconciliation here."""
import json
import time
from decimal import Decimal

from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.customer_balances import CustomerBalances, money


def snapshot(store):
    now = int(time.time() * 1000)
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
            panel.update(total_bytes=observed, live=live.get(pid))
        customers.append({'id': account, 'name': customer['name'], 'wallet': wallet,
                          'recorded_cash_credits': money(int(credits['cash'])),
                          'recorded_bonus_credits': money(int(credits['bonus']))})
    return {'generated_ms': now, 'customers': customers, 'metering_complete': False}


if __name__ == '__main__':
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    print(json.dumps(snapshot(store), default=lambda v: str(v) if isinstance(v, Decimal) else None))
