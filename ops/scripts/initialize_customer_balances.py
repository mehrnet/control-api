#!/usr/bin/env python3
"""Initialize explicitly supplied billing customers without inventing credit.

Run inside the controller with a private JSON array of account_id, name,
panel_ids, and optional login_account_id. Existing wallet and ledger entries
are never reset. This utility does not create authentication credentials.
"""
import argparse
import json

from o3_controller.config import load_settings
from o3_controller.customer_balances import CustomerBalances
from o3_controller.store import Store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profiles')
    args = parser.parse_args()
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    balances = CustomerBalances(store)
    balances.initialize()
    for profile in json.load(open(args.profiles)):
        old = balances.customer(profile['account_id'])
        if old:
            print(json.dumps({'customer': profile['account_id'], 'status': 'already_exists'}))
            continue
        balances.save_customer(profile['account_id'], profile['name'], profile['panel_ids'],
                               profile.get('login_account_id'))
        store.record_audit_event(actor_id=config.account_id, actor_role='root',
            action='billing.customer.initialize', resource_type='customer',
            resource_id=profile['account_id'], details={'panel_ids': profile['panel_ids'], 'opening_credit': '0'})
        print(json.dumps({'customer': profile['account_id'], 'status': 'created', 'opening_credit': '0'}))


if __name__ == '__main__':
    main()
