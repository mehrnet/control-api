#!/usr/bin/env python3
"""Settle measured node usage before a live package cutover without moving its cursor."""
import argparse
from datetime import datetime
from fractions import Fraction
import json
import time

from .config import load_settings
from .customer_balances import CustomerBalances, amount_units, money
from .customer_fx import clock_ms, locked_quote, settle, settlement_details
from .customer_packages import (
    HOUR_MS, NODE_COUNTER, SETTING, TB, PackageReconciliation,
    assignments, node_usage_between, stamp,
)
from .store import Store


def backfill(store, panel_id, account_id, paid_through, *, apply=False):
    policy = store.controller_setting(SETTING, {})
    spec = policy['panels'][panel_id]
    if panel_id in store.controller_setting('customer_usage_billing', {}).get('paused_panel_ids', []):
        raise ValueError('panel billing is paused')
    if previous := spec.get('historical_reconciliation'):
        if previous['paid_through_ms'] != paid_through or previous['account_id'] != account_id:
            raise ValueError('panel already has a different historical reconciliation')
        return {**previous, 'status': 'already_applied'}
    _, live_hour, nodes = next(row for row in assignments(policy) if row[0] == panel_id)
    first_hour = ((paid_through + HOUR_MS - 1) // HOUR_MS) * HOUR_MS
    cutover = spec['opening_sample_ms']
    if not 0 < paid_through <= first_hour < live_hour <= cutover < live_hour + HOUR_MS:
        raise ValueError('the historical window must precede an already captured live baseline')
    if spec['opening_bytes'].keys() != nodes.keys():
        raise ValueError('the live baseline must contain every node')
    balances = CustomerBalances(store)
    node_only = spec.get('node_only') is True
    with store.connect() as db:
        owner = PackageReconciliation._owner(db, panel_id)
        currency_row = db.execute('SELECT currency FROM customer_wallets WHERE account_id=?',
                                  (account_id,)).fetchone()
        if owner is None or owner['account_id'] != account_id or currency_row is None:
            raise ValueError('billing owner or wallet does not match')
        currency = currency_row['currency']
        PackageReconciliation._check_source_overlap(db, panel_id, nodes, paid_through, node_only)

    config = store.panel_config(panel_id)
    if config is None or config.panel_type == 'xui':
        raise ValueError('no supported panel node counter')
    historical = node_usage_between(config, first_hour, live_hour, nodes.keys())
    boundary = None
    if first_hour != paid_through:
        # Marzban assigns each hourly bucket to the top of the hour. The cut
        # bucket contains both paid and unpaid traffic and cannot be split.
        bucket_start = first_hour - HOUR_MS
        boundary = {'bucket_start_ms': bucket_start, 'bucket_end_ms': first_hour,
                    'unsettled_start_ms': paid_through, 'bucket_node_bytes':
                        node_usage_between(config, bucket_start, first_hour, nodes.keys())}

    reconciled_at = clock_ms()
    quote = locked_quote(store, at_ms=reconciled_at) if any(
        p['currency'] != 'USD' or currency != 'USD' for p in nodes.values()) else None
    details = {'panel_id': panel_id, 'account_id': account_id, 'wallet_currency': currency,
               'reconciliation_method': NODE_COUNTER, 'paid_through_ms': paid_through,
               'first_full_hour_ms': first_hour, 'live_opening_sample_ms': cutover,
               'excluded_partial_bucket': boundary, 'nodes': {}}
    for node, package in sorted(nodes.items()):
        opening = spec['opening_bytes'][node]
        used = historical[node] + opening
        rate = amount_units(package['price_per_tb'])
        native = Fraction(used * rate, TB)
        fx = quote if currency != 'USD' or package['currency'] != 'USD' else None
        units, _ = settle(native, package['currency'], currency, fx)
        details['nodes'][node] = {
            'package_id': package['package_id'], 'package_name': package['name'],
            'full_hour_bytes': historical[node], 'opening_hour_bytes': opening,
            'usage_bytes': used, 'wallet_units': units,
            'native_price_per_tb': package['price_per_tb'], 'reconciled_at_ms': reconciled_at,
            **settlement_details(native, package['currency'], units, currency, fx),
        }
    details['usage_bytes'] = sum(row['usage_bytes'] for row in details['nodes'].values())
    details['amount'] = money(sum(row['wallet_units'] for row in details['nodes'].values()))
    if not apply:
        return {**details, 'status': 'preview'}

    now = stamp(time.time_ns() // 1_000_000)
    with store.connect() as db:
        if store.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
            db.execute("SELECT pg_advisory_xact_lock(hashtext(?))", ('customer-usage:' + panel_id,))
        else:
            db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT value_json FROM controller_settings WHERE setting_key=?', (SETTING,)).fetchone()
        current = json.loads(row['value_json'])
        if current != policy:
            raise RuntimeError('panel billing policy changed; repeat the preview')
        owner = PackageReconciliation._owner(db, panel_id)
        checkpoints = PackageReconciliation._rows(db, panel_id)
        if (owner is None or owner['account_id'] != account_id
                or panel_id in store.controller_setting('customer_usage_billing', {}).get('paused_panel_ids', [])
                or checkpoints.keys() != nodes.keys()
                or any(checkpoint['account_id'] != account_id or checkpoint['policy_json']
                       != json.dumps({'start_ms': live_hour, **nodes[node]}, sort_keys=True)
                       for node, checkpoint in checkpoints.items())):
            raise RuntimeError('live checkpoints or ownership do not match the backfill')
        PackageReconciliation._check_source_overlap(db, panel_id, nodes, paid_through, node_only)
        wallet = balances.lock_wallet(db, account_id, now)
        if wallet['currency'] != currency:
            raise RuntimeError('wallet currency changed; repeat the preview')
        for node, entry in details['nodes'].items():
            if entry['wallet_units']:
                balances.adjust(account_id, {
                    'kind': 'charge', 'amount': money(entry['wallet_units']), 'panel_id': panel_id,
                    'reason': f"{entry['package_name']} node #{node} · recovered usage from {stamp(first_hour)}",
                    'idempotency_key': f'package-history:{panel_id}:{node}:{paid_through}:{cutover}',
                }, 'package-history-reconciliation', connection=db, usage_details={
                    **entry, 'node_id': node, 'wallet_currency': currency,
                    'reconciliation_method': NODE_COUNTER, 'window_start_ms': first_hour,
                    'window_end_ms': cutover, 'paid_through_ms': paid_through,
                })
            db.execute('''UPDATE customer_package_checkpoints
                SET charged_bytes=charged_bytes+?, charged_units=charged_units+?
                WHERE panel_id=? AND source_id=?''',
                (entry['usage_bytes'], entry['wallet_units'], panel_id, node))
        details['applied_at'] = now
        spec['reconciliation_method'] = NODE_COUNTER
        spec['historical_reconciliation'] = details
        db.execute('UPDATE controller_settings SET value_json=?,updated_at=? WHERE setting_key=?',
                   (json.dumps(policy), now, SETTING))
        db.execute('''INSERT INTO controller_audit_events
            (actor_id,actor_role,action,resource_type,resource_id,reason,details_json,created_at)
            VALUES (?,?,?,?,?,?,?,?)''',
            ('root', 'root', 'billing.package.backfill', 'panel', panel_id,
             'Reconcile measured usage after the paid-through cutoff', json.dumps(details), now))
    return {**details, 'status': 'applied'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--panel', required=True)
    parser.add_argument('--account', required=True)
    parser.add_argument('--paid-through', required=True, type=datetime.fromisoformat)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if args.paid_through.utcoffset() is None:
        parser.error('--paid-through requires an explicit timezone')
    cfg = load_settings()
    store = Store(cfg.database_path, database_url=cfg.database_url, initialize_schema=False)
    result = backfill(store, args.panel, args.account, int(args.paid_through.timestamp() * 1000),
                      apply=args.apply)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
