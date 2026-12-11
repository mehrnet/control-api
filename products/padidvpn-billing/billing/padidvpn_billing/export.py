#!/usr/bin/env python3
"""Read-only, bounded owner dashboard export. Never run reconciliation here."""
import json
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from .client import PanelError
from .config import PanelConfig, load_settings
from .panel_contracts import panel_adapter
from .store import Store
from .customer_balances import CustomerBalances, money
from .customer_fx import RateUnavailable, read_locked_quote
from .customer_packages import CLOSE_GRACE_MS, HOUR_MS, SETTING, catalog, node_usage_between


BYTES_PER_TB = 10**12
O3_MONTHLY_ADDON_USD = Decimal('20.00')
ACCOUNT_ICONS_SETTING = 'panelowners_account_icons'
ACCOUNT_ICONS_ENABLED_SETTING = 'panelowners_account_icons_enabled'


def usage_runways(db, now, o3_panels, package_panels, eligible):
    """Estimate in wallet currency from recent, finalized usage charges."""
    hour = 3_600_000
    start = now - 72 * hour
    fresh = now - 2 * hour
    starts, sources, stale = {}, {}, set()
    edge = {r['panel_id']: r for r in db.execute('''
        SELECT m.panel_id,m.account_id,c.last_sample_ms,t.first_seen_ms
        FROM customer_billing_panels m
        LEFT JOIN customer_usage_checkpoints c ON c.panel_id=m.panel_id AND c.account_id=m.account_id
        LEFT JOIN panel_traffic_totals t ON t.panel_id=m.panel_id''')}
    nodes = {(r['panel_id'], r['source_id']): r for r in db.execute('''
        SELECT panel_id,source_id,account_id,window_ms,last_sample_ms
        FROM customer_package_checkpoints''')}
    for panel in (o3_panels | package_panels.keys()) & eligible:
        account = edge[panel]['account_id']
        spec = package_panels.get(panel)
        times = []
        if panel in o3_panels and not (spec and spec.get('node_only')):
            meter = edge[panel]
            if meter['first_seen_ms'] is None or int(meter['last_sample_ms'] or 0) < fresh:
                stale.add(account)
            else:
                times.append(int(meter['first_seen_ms']))
                sources[(panel, 'usage-reconciliation')] = account
        if spec:
            if any((r := nodes.get((panel, str(node)))) is None or r['account_id'] != account
                   or min(int(r['window_ms']), int(r['last_sample_ms'])) < fresh
                   for node in spec['nodes']):
                stale.add(account)
            else:
                times.append(int(spec['start_ms']))
                sources[(panel, 'package-reconciliation')] = account
        if times:
            starts[account] = max(starts.get(account, start), *times)
    totals = {}
    cutoff = datetime.fromtimestamp(start / 1000, timezone.utc).isoformat()
    for charge in db.execute("""SELECT l.account_id,l.panel_id,l.actor_id,l.amount_units,
        l.currency,l.created_at,l.reason,u.details_json
        FROM customer_balance_ledger l LEFT JOIN customer_ledger_usage u ON u.ledger_id=l.id
        WHERE l.kind='charge' AND l.actor_id IN ('usage-reconciliation','package-reconciliation')
          AND l.created_at>=?""", (cutoff,)):
        account = charge['account_id']
        if account in stale or sources.get((charge['panel_id'], charge['actor_id'])) != account:
            continue
        if charge['actor_id']=='usage-reconciliation' and charge['reason'].endswith('historical consumption'):
            continue
        details = json.loads(charge['details_json'] or '{}')
        measured = details.get('window_start_ms', details.get('reconciled_at_ms'))
        if measured is None:
            measured = int(datetime.fromisoformat(charge['created_at']).timestamp() * 1000)
        if starts[account] <= measured <= now:
            key = (account, charge['currency'])
            totals[key] = totals.get(key, 0) + int(charge['amount_units'])
    return {key:{'cost':money(units),'window_ms':now-starts[key[0]]}
            for key, units in totals.items() if units > 0 and now-starts[key[0]] >= 24 * hour}


def reconciled_costs(db, account, currency):
    """Display native usage prices without converting previously posted USD debits again."""
    rows = db.execute('''SELECT panel_id,charged_bytes,charged_units,NULL AS policy_json
        FROM customer_usage_checkpoints WHERE account_id=?
        UNION ALL
        SELECT panel_id,charged_bytes,charged_units,policy_json
        FROM customer_package_checkpoints WHERE account_id=?''', (account, account))
    panels = {}
    for row in rows:
        by_currency = panels.setdefault(row['panel_id'], {})
        irt_wallet_units = 0
        if row['policy_json'] is None:
            native_currency = 'USD'
            native = Decimal(money(int(row['charged_units'])))
            usd = native
        else:
            policy = json.loads(row['policy_json'])
            native_currency = policy['currency']
            native = int(row['charged_bytes']) * Decimal(policy['price_per_tb']) / BYTES_PER_TB
            if native_currency == 'USD':
                usd = native
            elif currency == 'USD':
                usd = Decimal(money(int(row['charged_units'])))
            else:
                # Use the finalized equivalents for the IRT wallet in one
                # aggregate below, never a fresh market quote.
                irt_wallet_units = int(row['charged_units'])
                usd = Decimal(0)
        total = by_currency.setdefault(native_currency,
            {'amount': Decimal(0), 'usd_amount': Decimal(0), 'irt_wallet_units': 0})
        total['amount'] += native
        total['usd_amount'] += usd
        total['irt_wallet_units'] += irt_wallet_units
    if currency == 'IRT':
        equivalents = {}
        for row in db.execute('''SELECT ledger.panel_id,ledger.amount_units,usage.details_json
            FROM customer_balance_ledger ledger
            JOIN customer_ledger_usage usage ON usage.ledger_id=ledger.id
            WHERE ledger.account_id=? AND ledger.currency='IRT' AND ledger.kind='charge' ''', (account,)):
            detail = json.loads(row['details_json'])
            if detail.get('native_currency') == 'IRT' and detail.get('usd_amount') is not None:
                units, dollars = equivalents.get(row['panel_id'], (0, Decimal(0)))
                equivalents[row['panel_id']] = (units + int(row['amount_units']),
                                                dollars + Decimal(detail['usd_amount']))
        for panel, totals in panels.items():
            if 'IRT' in totals:
                total = totals['IRT']
                units, dollars = equivalents.get(panel, (0, Decimal(0)))
                # Older IRT-wallet debits without a recorded USD equivalent
                # cannot be restated at a later rate.
                total['usd_amount'] = dollars if units == total['irt_wallet_units'] else None
    result = {}
    for panel, totals in panels.items():
        if 'IRT' in totals and 'USD' in totals and totals['USD']['amount'] < Decimal('0.005'):
            del totals['USD']
        result[panel] = [
            {'currency': cur, 'amount': format(total['amount'], '.6f'),
             'usd_amount': format(total['usd_amount'], '.6f') if total['usd_amount'] is not None else None}
            for cur, total in sorted(totals.items())
        ]
    return result


def node_day_windows(spec, start, now):
    """Group indivisible UTC counter hours by the Tehran date of their start."""
    first = spec['start_ms']
    history = spec.get('historical_reconciliation')
    if history:
        first = history['first_full_hour_ms']
    opening = sum(spec.get('opening_bytes', {}).values()) if not history else 0
    opening_is_partial = not history and spec.get('opening_sample_ms', first) > first

    def hour_ceil(day):
        ms = int(day.timestamp() * 1000)
        return (ms + HOUR_MS - 1) // HOUR_MS * HOUR_MS

    for index in range(7):
        day = start + timedelta(days=index)
        day_start, day_end = hour_ceil(day), hour_ceil(day + timedelta(days=1))
        begin, end = max(first, day_start), min(day_end, (now // HOUR_MS + 1) * HOUR_MS)
        if begin < end and begin <= now:
            partial = (begin > day_start or end + CLOSE_GRACE_MS > now
                       or (begin == first and opening_is_partial))
            yield day.date().isoformat(), begin, end, opening if begin == first else 0, partial


def node_daily_usage(store, panels, start, now, cache_path=None):
    if not panels:
        return {}
    cache = {}
    if cache_path is not None:
        try:
            value = json.loads(cache_path.read_text())
            if isinstance(value, dict):
                cache = value
        except (OSError, ValueError):
            pass

    jobs = []
    for panel_id, spec in panels.items():
        if spec.get('separate_from_o3') is not True:
            continue
        config = store.panel_config(panel_id)
        nodes = sorted(spec.get('nodes', {}))
        if nodes and config is not None and config.panel_type != 'xui':
            for day, begin, end, opening, partial in node_day_windows(spec, start, now):
                key = json.dumps([panel_id, nodes, begin, end, opening], separators=(',', ':'))
                jobs.append((key, panel_id, config, set(nodes), day, begin, end, opening, partial))

    def load(job):
        key, panel_id, config, nodes, day, begin, end, opening, partial = job
        previous = cache.get(key)
        if not (isinstance(previous, dict) and type(previous.get('at_ms')) is int
                and 'bytes' in previous and (previous['bytes'] is None
                    or type(previous['bytes']) is int and previous['bytes'] > 0)):
            previous = None
        # Closed windows rarely change. Refresh the active hour each minute.
        closed = end + CLOSE_GRACE_MS <= now
        ttl = 6 * HOUR_MS if closed else 60_000
        if previous is not None:
            age = now - previous['at_ms']
            if 0 <= age < ttl and (not closed or previous['at_ms'] >= end + CLOSE_GRACE_MS):
                return job, previous
        try:
            totals = node_usage_between(config, begin, end, nodes)
            value = sum(totals.values()) - opening
            if value > 0:
                return job, {'bytes': value, 'at_ms': now}
            # The API also returns zero when a node has no retained samples.
            # A zero aggregate alone cannot establish a measured zero.
            if previous is not None and previous['bytes'] is not None:
                return job, previous
            return job, {'bytes': None, 'at_ms': now}
        except (PanelError, KeyError, ValueError, TypeError):
            return job, previous

    result, updated = {}, {}
    with ThreadPoolExecutor(max_workers=4) as workers:
        for job, item in workers.map(load, jobs):
            key, panel_id, _, _, day, _, end, _, partial = job
            if item is not None:
                updated[key] = item
            result[(panel_id, day)] = {
                'bytes': item['bytes'] if item is not None else None,
                'partial': (partial or item is None or item['bytes'] is None
                            or item['at_ms'] < end + CLOSE_GRACE_MS),
            }
    if cache_path is not None and updated != cache:
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile('w', dir=cache_path.parent, delete=False) as output:
                temp_path = Path(output.name)
                json.dump(updated, output)
            os.replace(temp_path, cache_path)
        except OSError:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
    return result


def snapshot(store, node_cache_path=None):
    now = int(time.time() * 1000)
    package_policy = store.controller_setting(SETTING, {})
    package_panels = package_policy.get('panels', {}) if package_policy.get('enabled') else {}
    packages = catalog(package_policy)
    renewals = store.controller_setting('panel_renewals', {})
    account_icons = (store.controller_setting(ACCOUNT_ICONS_SETTING, {})
                     if store.controller_setting(ACCOUNT_ICONS_ENABLED_SETTING, True) else {})
    suspended = store.controller_setting('panel_suspensions', {})
    try:
        locked = read_locked_quote(store, at_ms=now) if package_policy.get('panels') else None
        quote = locked.toman_per_usd if locked is not None else None
    except RateUnavailable:
        quote = None
    # Physical meters can be grouped at Tehran midnight. Native node counters
    # can only be grouped by the local dates of their whole UTC hours.
    tehran = ZoneInfo('Asia/Tehran')
    today = datetime.fromtimestamp(now / 1000, tehran).replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=6)
    daily = {}
    with store.connect() as db:
        o3_panels = {row['panel_id'] for row in db.execute('''SELECT panel_id FROM panel_registry
            WHERE enabled=1 AND deleted=0 AND o3_enabled=1''')}
        rows = db.execute('''SELECT panel_id,bucket_ms,sum(rx_bytes+tx_bytes) AS bytes
            FROM traffic_meter_5m WHERE edge_accounted=1 AND bucket_ms>=? AND bucket_ms<=?
            GROUP BY panel_id,bucket_ms ORDER BY bucket_ms''', (int(start.timestamp()*1000), now))
        for row in rows:
            day = datetime.fromtimestamp(int(row['bucket_ms']) / 1000, tehran).date().isoformat()
            key = (row['panel_id'], day)
            value = daily.setdefault(key, {'bytes': 0, 'buckets': 0})
            value['bytes'] += int(row['bytes'] or 0)
            value['buckets'] += 1
    service = CustomerBalances(store)
    profiles = service.customers()
    policy = store.controller_setting('customer_usage_billing', {})
    eligible = {panel['panel_id'] for customer in profiles if customer['enabled']
                for panel in customer['wallet']['panels']} - set(policy.get('paused_panel_ids', []))
    node_panels = {pid: spec for pid, spec in package_panels.items() if pid in eligible}
    with store.connect() as db:
        runways = usage_runways(db, now, o3_panels if policy.get('enabled') else set(), node_panels, eligible)
    node_daily = node_daily_usage(store, node_panels, start, now, node_cache_path)
    live = {}
    with store.connect() as db:
        registry = {r['panel_id']: r for r in db.execute('SELECT panel_id,panel_type,enabled,deleted FROM panel_registry')}
    customers = []
    for customer in profiles:
        account = customer['account_id']
        wallet = customer['wallet']
        with store.connect() as db:
            costs = reconciled_costs(db, account, wallet['currency'])
            credits = db.execute('''SELECT coalesce(sum(cash_delta),0) AS cash,
                coalesce(sum(bonus_delta),0) AS bonus FROM customer_balance_ledger
                WHERE account_id=? AND kind!='charge' ''', (account,)).fetchone()
            totals = {r['panel_id']: dict(r) for r in db.execute('''SELECT panel_id,
                rx_bytes,tx_bytes,first_seen_ms,last_seen_ms FROM panel_traffic_totals
                WHERE panel_id IN (SELECT panel_id FROM customer_billing_panels WHERE account_id=?)''', (account,))}
            history = [dict(r) for r in db.execute('''SELECT h.* FROM panel_traffic_history h
                JOIN customer_billing_panels p ON p.panel_id=h.panel_id WHERE p.account_id=?''', (account,))]
            node_totals = {r['panel_id']: int(r['bytes']) for r in db.execute('''
                SELECT panel_id,sum(charged_bytes) AS bytes FROM customer_package_checkpoints
                WHERE account_id=? GROUP BY panel_id''', (account,))}
        for panel in wallet['panels']:
            pid = panel['panel_id']
            entry = registry.get(pid)
            if entry is None or not entry['enabled'] or entry['deleted']:
                panel['status'] = 'disabled'
            else:
                panel['status'] = 'suspended' if suspended.get(pid) else 'active'
            if entry is not None:
                config = PanelConfig(id=pid, name=panel['name'], base_url='', panel_type=entry['panel_type'])
                observed = None
                panel['adapter'] = panel_adapter(config, observed)
            panel['o3_enabled'] = pid in o3_panels
            if pid in renewals:
                renewal = dict(renewals[pid])
                if pid in o3_panels:
                    base = renewal['monthly_usd']
                    renewal.update(base_monthly_usd=base, o3_addon_usd=str(O3_MONTHLY_ADDON_USD),
                                   monthly_usd=str(Decimal(base) + O3_MONTHLY_ADDON_USD))
                panel['renewal'] = renewal
            total = totals.get(pid)
            observed = int(total['rx_bytes']) + int(total['tx_bytes']) if total else None
            for row in history:
                if row['panel_id'] == pid and total and int(row['cutoff_ms']) <= int(total['first_seen_ms']):
                    observed += int(row['rx_bytes']) + int(row['tx_bytes'])
            if pid in node_totals:
                observed = (observed or 0) + node_totals[pid]
            spec = node_panels.get(pid)
            if spec is not None:
                panel['daily_source'] = 'node_counter' if spec.get('node_only') else 'combined'
            days = []
            for index in range(7):
                day = start + timedelta(days=index)
                key = (pid, day.date().isoformat())
                measured = daily.get(key)
                node = node_daily.get(key)
                expect_edge = spec is None or not spec.get('node_only')
                if not expect_edge:
                    measured = None
                values = [item['bytes'] for item in (measured, node)
                          if item is not None and item['bytes'] is not None]
                days.append({'date': day.date().isoformat(), 'label': day.strftime('%d %b'),
                    'bytes': sum(values) if values else None,
                    'buckets': measured['buckets'] if measured else 0,
                    'partial': (day.date() == today.date()
                                or (expect_edge and (not measured or measured['buckets'] < 288))
                                or not values or (node is not None and node['partial']))})
            panel.update(total_bytes=observed, live=live.get(pid), daily=days,
                         reporting_timezone='Asia/Tehran', currency=wallet['currency'],
                         reconciled_costs=costs.get(pid, []))
            ids = sorted(set(package_panels.get(pid, {}).get('nodes', {}).values()))
            prices = []
            for package_id in ids:
                package = packages[package_id]
                amount = Decimal(package['price_per_tb'])
                usd = amount if package['currency'] == 'USD' else amount / quote if quote else None
                prices.append({'id': package_id, 'name': package['name'], 'currency': package['currency'],
                               'amount': format(amount, 'f'),
                               'usd_amount': format(usd, '.6f') if usd is not None else None})
            panel['package_prices'] = prices
        customers.append({'id': account, 'name': customer['name'], 'wallet': wallet,
                          'enabled': bool(customer['enabled']), 'usage_runway': runways.get((account, wallet['currency'])),
                          'recorded_cash_credits': money(int(credits['cash'])),
                          'recorded_bonus_credits': money(int(credits['bonus']))})
        icon = account_icons.get(account)
        if isinstance(icon, str) and re.fullmatch(r'[0-9]{1,20}', icon):
            customers[-1]['icon_custom_emoji_id'] = icon
    rate = policy.get('rate_per_tb')
    change = policy.get('scheduled_change')
    if change and now >= int(datetime.fromisoformat(change['effective_at']).timestamp()*1000):
        rate = change['rate_per_tb']
    result = {'generated_ms': int(time.time() * 1000), 'customers': customers, 'metering_complete': False,
              'billing_rate_per_tb': rate}
    return result


if __name__ == '__main__':
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    cache_path = config.database_path.parent / 'panel-node-daily-cache.json'
    print(json.dumps(snapshot(store, cache_path), default=lambda v: str(v) if isinstance(v, Decimal) else None))
