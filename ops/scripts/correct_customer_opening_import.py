#!/usr/bin/env python3
"""Reverse an opening-baseline correction when the amounts were payments.

Preserve original payment, bonus, allocation, and usage ledger entries. Append
one idempotent reversal of the mistaken baseline adjustment; never reset usage.
"""
import argparse
import json
from datetime import datetime

from o3_controller.config import load_settings
from o3_controller.customer_balances import CustomerBalances, amount_units
from o3_controller.store import Store


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--account',required=True)
    parser.add_argument('--cutoff',required=True)
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    effective=datetime.fromisoformat(args.cutoff)
    if effective.tzinfo is None:
        raise ValueError('explicit timezone required')
    marker=f'customer_opening_balance:{args.account}:{int(effective.timestamp()*1000)}'
    config=load_settings()
    store=Store(config.database_path,database_url=config.database_url,initialize_schema=False)
    original=store.controller_setting(marker)
    if not original or original.get('status')!='applied':
        raise ValueError('no applied opening import found')
    value=original['opening_reconciliation_correction']
    negative=value.startswith('-')
    amount=value.lstrip('-')
    amount_units(amount)
    balances=CustomerBalances(store)
    before=balances.read(args.account)['wallet']
    report={'account_id':args.account,'source_import':marker,'reversal_amount':amount,
            'kind':'credit' if negative else 'debit','before':before,'status':'preview'}
    if args.apply:
        result=balances.adjust(args.account,{
            'kind':report['kind'],'amount':amount,'panel_id':original['panel_id'],
            'reason':'Correction of mistaken opening-balance interpretation: operator confirmed historical TB settlement plus subsequent cash/bonus top-ups, not a cutoff that waives earlier consumption. Reverse only the baseline correction; retain all usage charges and payments.',
            'idempotency_key':marker+':reverse-baseline'},config.account_id)
        report.update(status='applied',after=result['wallet'],transaction_id=result['transaction']['id'],replayed=result['replayed'])
        store.save_controller_setting('customer_payment_interpretation:'+args.account,{
            'source_import':marker,'interpretation':'settled_tb_plus_cash_and_bonus_payments',
            'baseline_correction_reversed_by':result['transaction']['id'],
            'settled_tb':original['settled_tb'],'cash_top_up':original['opening_cash'],
            'bonus_grant':original['opening_bonus'],'all_recorded_usage_billable':True})
        store.record_audit_event(actor_id=config.account_id,actor_role='root',
            action='billing.opening-interpretation.correct',resource_type='customer',resource_id=args.account,details=report)
    print(json.dumps(report),flush=True)


if __name__=='__main__':
    main()
