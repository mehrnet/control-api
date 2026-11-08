#!/usr/bin/env python3
"""Import a dated opening wallet without deleting or rewriting financial history.

Historical settlement is distinct from the opening snapshot. Any difference
between the settlement and recorded pre-cutoff charges is an explicitly named
reconciliation correction, never represented as an extra payment.
"""
import argparse
import hashlib
import json
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from o3_controller.customer_balances import CustomerBalances, amount_units, money


def import_opening(store, *, account_id, panel_id, cutoff_ms, settled_tb,
                   cash, bonus, apply=False, actor_id='root'):
    balances = CustomerBalances(store)
    cash_units = amount_units(cash)
    bonus_units = amount_units(bonus)
    paid_units = amount_units(str(Decimal(settled_tb) * Decimal('1.25')))
    marker = f'customer_opening_balance:{account_id}:{cutoff_ms}'
    existing = store.controller_setting(marker)
    if existing:
        return {'status': 'already_imported', 'import': existing}
    panel_ids = {p['panel_id'] for p in balances.panels(account_id)}
    if panel_id not in panel_ids:
        raise ValueError('panel does not belong to this customer')
    with store.connect() as db:
        if store.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
            for pid in sorted(panel_ids):
                db.execute('SELECT pg_advisory_xact_lock(hashtext(?))', ('customer-usage:' + pid,))
        else:
            db.execute('BEGIN IMMEDIATE')
        # Check durable import identity again after writer admission.
        if db.execute('SELECT 1 FROM controller_settings WHERE setting_key=?', (marker,)).fetchone():
            return {'status': 'already_imported'}
        wallet = db.execute('SELECT * FROM customer_wallets WHERE account_id=?' +
                            (' FOR UPDATE' if store.is_postgres else ''), (account_id,)).fetchone()
        checkpoint = db.execute('SELECT * FROM customer_usage_checkpoints WHERE panel_id=?', (panel_id,)).fetchone()
        if not wallet or not checkpoint or checkpoint['account_id'] != account_id:
            raise ValueError('customer must be reconciled before importing its opening balance')
        manual = db.execute("SELECT 1 FROM customer_balance_ledger WHERE account_id=? AND actor_id<>'usage-reconciliation' LIMIT 1", (account_id,)).fetchone()
        if manual or int(wallet['bonus_units']) != 0:
            raise ValueError('existing manual adjustments require explicit review before opening import')
        first = db.execute('SELECT min(bucket_ms) AS first FROM traffic_meter_5m WHERE panel_id=? AND edge_accounted=1', (panel_id,)).fetchone()['first']
        if first is None or int(first) > cutoff_ms or cutoff_ms % 300000:
            raise ValueError('cutoff must align with retained five-minute usage history')
        usage = db.execute('''SELECT coalesce(sum(rx_bytes+tx_bytes),0) AS bytes
            FROM traffic_meter_5m WHERE panel_id=? AND edge_accounted=1
            AND bucket_ms>=? AND bucket_ms<=?''',
            (panel_id, cutoff_ms, int(checkpoint['last_sample_ms']))).fetchone()
        post_bytes = int(usage['bytes'])
        if post_bytes > int(checkpoint['charged_bytes']):
            raise ValueError('post-cutoff usage exceeds charged lifetime usage')
        post_units = post_bytes * 1_250_000 // 10**12
        pre_units = int(checkpoint['charged_units']) - post_units
        other_panel_charges = {}
        for pid in sorted(panel_ids - {panel_id}):
            other = db.execute('SELECT * FROM customer_usage_checkpoints WHERE panel_id=?', (pid,)).fetchone()
            if not other or other['account_id'] != account_id or int(other['last_sample_ms']) >= cutoff_ms:
                raise ValueError('additional panels with post-cutoff usage require chronological bonus allocation')
            pre_units += int(other['charged_units'])
            other_panel_charges[pid] = money(int(other['charged_units']))
        correction = pre_units - paid_units
        consumed_bonus = min(bonus_units, post_units)
        effective = datetime.fromtimestamp(cutoff_ms / 1000, timezone.utc).isoformat()
        report = {'account_id': account_id, 'panel_id': panel_id, 'panel_ids': sorted(panel_ids),
                  'other_panels_pre_cutoff_charges': other_panel_charges,
                  'effective_at': effective, 'settled_tb': settled_tb,
                  'settlement_credit': money(paid_units), 'opening_cash': money(cash_units),
                  'opening_bonus': money(bonus_units), 'pre_cutoff_recorded_charges': money(pre_units),
                  'opening_reconciliation_correction': money(correction),
                  'post_cutoff_recorded_bytes': post_bytes, 'post_cutoff_charges': money(post_units),
                  'bonus_consumed': money(consumed_bonus),
                  'resulting_cash': money(cash_units-post_units+consumed_bonus),
                  'resulting_bonus': money(bonus_units-consumed_bonus),
                  'metering_complete': False, 'status': 'applied' if apply else 'preview'}
        if not apply:
            return report
        def adjustment(suffix, kind, units, reason):
            if units:
                balances.adjust(account_id, {'kind': kind, 'amount': money(abs(units)),
                    'reason': reason, 'panel_id': panel_id,
                    'idempotency_key': marker + ':' + suffix}, actor_id, connection=db)
        adjustment('settlement', 'credit', paid_units,
                   f'Historical payment settlement: {settled_tb} TB at $1.25/TB, before {effective}')
        adjustment('opening-cash', 'credit', cash_units,
                   f'Operator-confirmed opening cash balance at {effective}; not an additional deposit')
        adjustment('baseline', 'credit' if correction >= 0 else 'debit', correction,
                   f'Opening-balance reconciliation correction at {effective}; aligns pre-cutoff recorded charges with historical settlement; not a payment')
        adjustment('opening-bonus', 'bonus_credit', bonus_units,
                   f'Operator-confirmed opening promotional bonus at {effective}')
        if consumed_bonus:
            # A zero-net allocation correction preserves the charged amount:
            # move already-recorded post-cutoff spend from cash to its bonus.
            row = db.execute('SELECT * FROM customer_wallets WHERE account_id=?', (account_id,)).fetchone()
            cash_after, bonus_after = int(row['cash_units'])+consumed_bonus, int(row['bonus_units'])-consumed_bonus
            now = datetime.now(timezone.utc).isoformat()
            key = marker + ':bonus-allocation'
            db.execute('''INSERT INTO customer_balance_ledger
                (id,account_id,idempotency_key,request_hash,kind,amount_units,cash_delta,bonus_delta,
                 cash_after,bonus_after,currency,reason,actor_id,panel_id,created_at)
                VALUES (?,?,?,?,?,0,?,?,?,?,?,?,?,?,?)''',
                (uuid.uuid4().hex,account_id,key,hashlib.sha256(key.encode()).hexdigest(),'charge',
                 consumed_bonus,-consumed_bonus,cash_after,bonus_after,row['currency'],
                 f'Bonus-first allocation correction for post-{effective} usage: {money(consumed_bonus)} USD moved from cash to bonus; no additional usage charge',
                 actor_id,panel_id,now))
            db.execute('UPDATE customer_wallets SET cash_units=?,bonus_units=?,updated_at=? WHERE account_id=?',
                       (cash_after,bonus_after,now,account_id))
        result = db.execute('SELECT cash_units,bonus_units FROM customer_wallets WHERE account_id=?', (account_id,)).fetchone()
        assert int(result['cash_units']) == cash_units-post_units+consumed_bonus
        assert int(result['bonus_units']) == bonus_units-consumed_bonus
        db.execute('INSERT INTO controller_settings(setting_key,value_json,updated_at) VALUES (?,?,?)',
                   (marker,json.dumps(report),datetime.now(timezone.utc).isoformat()))
    return report


def main():
    from o3_controller.config import load_settings
    from o3_controller.store import Store
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('account', 'panel', 'cutoff', 'settled-tb', 'cash', 'bonus'):
        parser.add_argument('--' + option, required=True)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    cutoff = datetime.fromisoformat(args.cutoff)
    if cutoff.tzinfo is None:
        raise ValueError('cutoff requires an explicit timezone')
    config = load_settings()
    store = Store(config.database_path,database_url=config.database_url,initialize_schema=False)
    report = import_opening(store, account_id=args.account,panel_id=args.panel,
        cutoff_ms=int(cutoff.timestamp()*1000),settled_tb=args.settled_tb,cash=args.cash,
        bonus=args.bonus,apply=args.apply,actor_id=config.account_id)
    if args.apply:
        store.record_audit_event(actor_id=config.account_id,actor_role='root',
            action='billing.opening-balance.import',resource_type='customer',resource_id=args.account,details=report)
    print(json.dumps(report),flush=True)


if __name__ == '__main__':
    main()
