#!/usr/bin/env python3
"""Run one durable customer usage billing cycle; safe to retry."""
import json

from .config import load_settings
from .store import Store
from .customer_reconciliation import CustomerReconciliation
from .customer_packages import PackageReconciliation
from .customer_fx import RateUnavailable, clock_ms, locked_quote


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    runner = CustomerReconciliation(store)
    runner.initialize()
    try:
        started = clock_ms()
        try:
            quote = locked_quote(store, at_ms=started)
        except RateUnavailable:
            quote = None
        result = runner.run(quote=quote, now_ms=started)
        result['packages'] = PackageReconciliation(store).run(quote=quote, now_ms=started)
        result['fx'] = quote.details() if quote else {'status': 'awaiting_fx'}
        if any(row['status'] in {'awaiting_fx', 'held'} for row in result['packages']):
            store.record_worker_health('customer-package-reconciliation', success=False,
                                       error='Some panel package charges are held', details=result['packages'])
        else:
            store.record_worker_health('customer-package-reconciliation', success=True,
                                       details=result['packages'])
        print(json.dumps(result), flush=True)
    except Exception as exc:
        store.record_worker_health('customer-usage-reconciliation', success=False, error=str(exc))
        raise


if __name__ == '__main__':
    main()
