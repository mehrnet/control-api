#!/usr/bin/env python3
"""Persist a one-time prospective tariff change; never alter current balances."""
import argparse
from datetime import datetime, timezone
from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.customer_tariffs import units


def main():
    parser=argparse.ArgumentParser(__doc__)
    parser.add_argument('--effective-at',required=True)
    parser.add_argument('--rate',required=True)
    args=parser.parse_args()
    effective=datetime.fromisoformat(args.effective_at)
    if effective.tzinfo is None or effective <= datetime.now(timezone.utc):
        raise ValueError('a future timezone-aware date is required')
    if int(effective.timestamp()*1000)%300_000:
        raise ValueError('date must align with five-minute metering')
    units(args.rate)
    config=load_settings();store=Store(config.database_path,database_url=config.database_url,initialize_schema=False)
    policy=store.controller_setting('customer_usage_billing',{})
    if not policy.get('enabled') or policy.get('bytes_per_tb')!=10**12 or policy.get('rate_per_tb')!='1.25':
        raise ValueError('unexpected current billing policy')
    change={'id':'tariff-'+effective.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ'),
            'effective_at':effective.astimezone(timezone.utc).isoformat(),'rate_per_tb':args.rate}
    if policy.get('scheduled_change') and policy['scheduled_change']!=change:
        raise ValueError('another tariff change is already scheduled')
    policy['scheduled_change']=change
    store.save_controller_setting('customer_usage_billing',policy)
    assert store.controller_setting('customer_usage_billing')==policy
    store.record_audit_event(actor_id='root',actor_role='root',action='billing.tariff.schedule',
        resource_type='billing_policy',resource_id='customer_usage_billing',
        reason='Operator requested one-time increase at November 10 midnight Asia/Tehran',details=change)
    print(change,flush=True)


if __name__=='__main__':main()
