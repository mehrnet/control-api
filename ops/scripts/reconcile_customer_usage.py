#!/usr/bin/env python3
"""Run one durable customer usage billing cycle; safe to retry."""
import json

from o3_controller.config import load_settings
from o3_controller.store import Store
from o3_controller.customer_reconciliation import CustomerReconciliation


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    runner = CustomerReconciliation(store)
    runner.initialize()
    try:
        print(json.dumps(runner.run()), flush=True)
    except Exception as exc:
        store.record_worker_health('customer-usage-reconciliation', success=False, error=str(exc))
        raise


if __name__ == '__main__':
    main()
