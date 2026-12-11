"""Prospective, per-node package charges for counters outside O3 ingress."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import json
import re
import time
from urllib.parse import urlencode

from .client import PanelError, panel_client
from .customer_balances import CustomerBalances, amount_units, money
from .customer_fx import CURRENCIES, QUOTE_UNSET, RateUnavailable, locked_quote, settle, settlement_details


SETTING = 'panel_package_billing'
PHYSICAL_SERVER = 'physical_server'
NODE_COUNTER = 'node_counter'
HOUR_MS = 3_600_000
CLOSE_GRACE_MS = 5 * 60_000
TB = 10**12
BUILTINS = {
    'o3': {'name': 'Ozone', 'currency': 'USD', 'price_per_tb': '1.75'},
    'o2': {'name': 'Oxygene', 'currency': 'IRT', 'price_per_tb': '2750000'},
    'o1': {'name': 'Radical', 'currency': None, 'price_per_tb': None},
}
DEFAULT_METHODS = {'o3': PHYSICAL_SERVER, 'o2': NODE_COUNTER, 'o1': None}


def catalog(policy):
    offerings = dict(BUILTINS)
    for key, value in policy.get('custom_packages', {}).items():
        if key in offerings or not re.fullmatch(r'[a-z0-9_-]{1,32}', key):
            raise ValueError('invalid or reserved package ID')
        if (not isinstance(value['name'], str) or not value['name'].strip()
                or len(value['name']) > 60 or value['currency'] not in CURRENCIES):
            raise ValueError('invalid package name or currency')
        amount_units(value['price_per_tb'])
        offerings[key] = {field: value[field] for field in ('name', 'currency', 'price_per_tb')}
    return offerings


def assignments(policy):
    """One cutover per panel, with one independently-priced assignment per node."""
    packages = catalog(policy)
    for panel_id, spec in policy.get('panels', {}).items():
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', panel_id):
            raise ValueError('invalid billing panel ID')
        start = spec['start_ms']
        if type(start) is not int or start <= 0 or start % HOUR_MS:
            raise ValueError('node package cutover must be on a UTC hour boundary')
        if spec.get('separate_from_o3') is not True or not spec['nodes']:
            raise ValueError('node assignments require disjoint O3 ingress and an explicit node list')
        if spec.get('reconciliation_method', NODE_COUNTER) != NODE_COUNTER:
            raise ValueError('panel node assignments require the node_counter method')
        opening = spec.get('opening_bytes', {})
        if (not opening.keys() <= spec['nodes'].keys()
                or any(type(n) is not int or n < 0 for n in opening.values())):
            raise ValueError('invalid opening usage baseline')
        nodes = {}
        for node_id, package_id in spec['nodes'].items():
            if not re.fullmatch(r'[1-9][0-9]{0,18}', node_id) or package_id == 'o1':
                raise ValueError('invalid node ID or inactive package')
            nodes[node_id] = {'package_id': package_id, **packages[package_id],
                              'opening_bytes': opening.get(node_id, 0)}
        yield panel_id, start, nodes


def node_usage(config, hour_ms, node_ids):
    return node_usage_between(config, hour_ms, hour_ms + HOUR_MS, node_ids)


def node_usage_between(config, start_ms, end_ms, node_ids):
    if start_ms >= end_ms or start_ms % 1000 or end_ms % 1000:
        raise ValueError('node reporting requires a nonempty range on second boundaries')
    start = datetime.fromtimestamp(start_ms / 1000, timezone.utc)
    end = datetime.fromtimestamp(end_ms / 1000, timezone.utc) - timedelta(seconds=1)
    query = urlencode({'start': start.isoformat(), 'end': end.isoformat()})
    client = panel_client(replace(config, timeout_seconds=5))
    totals = {}
    for row in client.get('/api/nodes/usage?' + query)['usages']:
        node = str(row['node_id'])
        if node not in node_ids:
            continue
        upload, download = row['uplink'], row['downlink']
        if node in totals or any(type(n) is not int or n < 0 for n in (upload, download)):
            raise ValueError('invalid or duplicate node usage')
        totals[node] = upload + download
    if totals.keys() != node_ids:
        raise ValueError('missing usage for a package node')
    return totals


def stamp(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat()


class PackageReconciliation:
    def __init__(self, store):
        self.store = store
        self.balances = CustomerBalances(store)

    @staticmethod
    def _rows(db, panel_id):
        return {row['source_id']: dict(row) for row in db.execute(
            'SELECT * FROM customer_package_checkpoints WHERE panel_id=?', (panel_id,))}

    @staticmethod
    def _owner(db, panel_id):
        return db.execute('''SELECT p.account_id FROM customer_billing_panels p
            JOIN customer_billing_profiles c ON c.account_id=p.account_id AND c.enabled=1
            WHERE p.panel_id=?''', (panel_id,)).fetchone()

    @staticmethod
    def _check_source_overlap(db, panel_id, nodes, start, node_only):
        registered = {row['remote_node_id'] for row in db.execute(
            'SELECT remote_node_id FROM o3_panel_node_registrations WHERE panel_id=?', (panel_id,))}
        if registered & nodes.keys():
            raise ValueError('package nodes overlap O3-managed registrations')
        if node_only and db.execute('SELECT 1 FROM panel_traffic_totals WHERE panel_id=? AND last_seen_ms>=?',
                                   (panel_id, start)).fetchone():
            raise ValueError('unexpected O3 traffic on a node-only panel')

    def run(self, *, now_ms=None, quote=QUOTE_UNSET):
        policy = self.store.controller_setting(SETTING, {})
        if not policy.get('enabled'):
            return []
        now_ms = time.time_ns() // 1_000_000 if now_ms is None else now_ms
        paused = self.store.controller_setting('customer_usage_billing', {}).get('paused_panel_ids', [])
        quote_attempted = quote is not QUOTE_UNSET
        if not quote_attempted:
            quote = None

        def get_quote():
            nonlocal quote, quote_attempted
            if not quote_attempted:
                quote_attempted = True
                quote = locked_quote(self.store, at_ms=now_ms)
            if quote is None:
                raise RateUnavailable('no quote for this reconciliation window')
            return quote

        result = []
        for panel_id, start, nodes in assignments(policy):
            status = {'panel_id': panel_id}
            if panel_id in paused or now_ms < start:
                result.append({**status, 'status': 'paused' if panel_id in paused else 'scheduled'})
                continue
            try:
                outcome = self._panel(panel_id, start, nodes, now_ms, get_quote, policy)
            except RateUnavailable:
                outcome = {'status': 'awaiting_fx'}
            except (PanelError, KeyError, TypeError, ValueError) as exc:
                outcome = {'status': 'held', 'reason': 'node usage API unavailable'
                           if isinstance(exc, PanelError) else str(exc)}
            result.append({**status, **outcome})
        return result

    def _panel(self, panel_id, start, nodes, now_ms, get_quote, policy):
        node_only = policy['panels'][panel_id].get('node_only') is True
        with self.store.connect() as db:
            owner = self._owner(db, panel_id)
            before = self._rows(db, panel_id)
            self._check_source_overlap(db, panel_id, nodes, start, node_only)
            if owner is None:
                raise ValueError('panel has no enabled billing customer')
            account_id = owner['account_id']
            wallet = db.execute('SELECT currency FROM customer_wallets WHERE account_id=?',
                                (account_id,)).fetchone()
            currency = wallet['currency'] if wallet else 'USD'
        policies = {node: json.dumps({'start_ms': start, **package}, sort_keys=True)
                    for node, package in nodes.items()}
        if before and (before.keys() != nodes.keys() or any(
                row['policy_json'] != policies[node] or row['account_id'] != account_id
                for node, row in before.items())):
            raise ValueError('started assignments are immutable and require a billing migration')
        hour = int(next(iter(before.values()))['window_ms']) if before else start
        config = self.store.panel_config(panel_id)
        if config is None or config.panel_type == 'xui':
            raise ValueError('no supported node usage source')
        observed = node_usage(config, hour, nodes.keys())
        previous = {node: int(before[node]['window_bytes']) if before else package['opening_bytes']
                    for node, package in nodes.items()}
        for node, value in observed.items():
            if value < previous[node]:
                raise ValueError(f'node {node} usage decreased')
        growing = {node for node, value in observed.items() if value > previous[node]}
        quote = get_quote() if any(currency != 'USD' or nodes[node]['currency'] != 'USD'
                                   for node in growing) else None

        with self.store.connect() as db:
            if self.store.is_postgres:
                db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
                db.execute("SELECT pg_advisory_xact_lock(hashtext(?))", ('customer-usage:' + panel_id,))
            else:
                db.execute('BEGIN IMMEDIATE')
            current_owner = self._owner(db, panel_id)
            if (current_owner is None or current_owner['account_id'] != account_id
                    or self._rows(db, panel_id) != before
                    or self.store.controller_setting(SETTING, {}) != policy
                    or panel_id in self.store.controller_setting('customer_usage_billing', {}).get('paused_panel_ids', [])):
                return {'status': 'changed'}
            self._check_source_overlap(db, panel_id, nodes, start, node_only)
            reconciled_at = stamp(now_ms)
            wallet = self.balances.lock_wallet(db, account_id, reconciled_at)
            if wallet['currency'] != currency:
                return {'status': 'changed'}
            close = now_ms >= hour + HOUR_MS + CLOSE_GRACE_MS
            debited = 0
            for node, package in nodes.items():
                old = before.get(node, {})
                delta_bytes = observed[node] - previous[node]
                rate_units = amount_units(package['price_per_tb'])
                native_amount = Fraction(delta_bytes * rate_units, TB)
                fx = quote if currency != 'USD' or package['currency'] != 'USD' else None
                carry = int(old.get('rounding_carry', 0))
                units = 0
                if delta_bytes:
                    units, carry = settle(native_amount, package['currency'], currency, fx, carry)
                if units:
                    rate_text = f"{package['price_per_tb']} {package['currency']}/TB"
                    self.balances.adjust(account_id, {
                        'kind': 'charge', 'amount': money(units), 'panel_id': panel_id,
                        'reason': f"{package['name']} node #{node} · {rate_text} · {delta_bytes:,} bytes",
                        'idempotency_key': f'package:{panel_id}:{node}:{hour}:{observed[node]}',
                    }, 'package-reconciliation', connection=db, usage_details={
                        'package_id': package['package_id'], 'package_name': package['name'],
                        'reconciliation_method': NODE_COUNTER,
                        'node_id': node, 'window_start_ms': hour, 'usage_bytes': delta_bytes,
                        'native_price_per_tb': package['price_per_tb'],
                        'reconciled_at_ms': now_ms,
                        **settlement_details(native_amount, package['currency'], units, currency, fx),
                        'rounding_carry_before': int(old.get('rounding_carry', 0)),
                        'rounding_carry_after': carry,
                    })
                debited += units
                db.execute('''INSERT INTO customer_package_checkpoints
                    (panel_id,source_id,account_id,policy_json,window_ms,window_bytes,charged_bytes,
                     charged_units,rounding_carry,last_sample_ms,reconciled_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(panel_id,source_id) DO UPDATE SET window_ms=excluded.window_ms,
                      window_bytes=excluded.window_bytes,charged_bytes=excluded.charged_bytes,
                      charged_units=excluded.charged_units,rounding_carry=excluded.rounding_carry,
                      last_sample_ms=excluded.last_sample_ms,reconciled_at=excluded.reconciled_at''',
                    (panel_id, node, account_id, policies[node], hour + HOUR_MS if close else hour,
                     0 if close else observed[node], int(old.get('charged_bytes', 0)) + delta_bytes,
                     int(old.get('charged_units', 0)) + units, carry, now_ms, reconciled_at))
        return {'status': 'charged' if debited else 'current', 'amount': money(debited),
                'reconciliation_method': NODE_COUNTER,
                'currency': currency, 'window_start_ms': hour, 'window_closed': close}
