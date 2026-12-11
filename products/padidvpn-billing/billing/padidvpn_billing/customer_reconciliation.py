"""Idempotent per-panel charging of retained canonical edge-byte totals."""
import time
from datetime import datetime, timezone

from .customer_balances import CustomerBalances, money
from .customer_fx import QUOTE_UNSET, RateUnavailable, clock_ms, locked_quote, settle, settlement_details
from .customer_packages import PHYSICAL_SERVER
from . import customer_tariffs

TB = 10**12


class CustomerReconciliation:
    def __init__(self, store):
        self.store = store
        self.balances = CustomerBalances(store)

    def initialize(self):
        self.balances.initialize()
        with self.store.connect() as db:
            customer_tariffs.initialize(db)

    def run(self, quote=QUOTE_UNSET, *, now_ms=None):
        started = time.monotonic()
        now_ms = clock_ms() if now_ms is None else now_ms
        policy = self.store.controller_setting('customer_usage_billing', {})
        if not policy.get('enabled'):
            return {'status': 'disabled', 'panels': []}
        if policy.get('rate_per_tb') != '1.25' or policy.get('bytes_per_tb') != TB:
            raise RuntimeError('unsupported billing rate; explicit rate migration required')
        change = policy.get('scheduled_change')
        cutoff = int(datetime.fromisoformat(change['effective_at']).timestamp()*1000) if change else 2**62
        report = []
        with self.store.connect() as db:
            panels = [dict(r) for r in db.execute('''SELECT p.panel_id,p.account_id,w.currency
                FROM customer_billing_panels p JOIN customer_billing_profiles c
                ON c.account_id=p.account_id LEFT JOIN customer_wallets w ON w.account_id=p.account_id
                WHERE c.enabled=1 ORDER BY p.account_id,p.panel_id''')]
        if quote is QUOTE_UNSET:
            quote = None
            if any(p['currency'] == 'IRT' for p in panels):
                try:
                    quote = locked_quote(self.store, at_ms=now_ms)
                except RateUnavailable:
                    pass
        for panel in panels:
            pid, account = panel['panel_id'], panel['account_id']
            now = datetime.now(timezone.utc).isoformat()
            with self.store.connect() as db:
                if self.store.is_postgres:
                    db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
                    db.execute("SELECT pg_advisory_xact_lock(hashtext(?))", ('customer-usage:' + pid,))
                else:
                    db.execute('BEGIN IMMEDIATE')
                # Mapping must still match the snapshot taken before admission.
                current = db.execute('SELECT account_id FROM customer_billing_panels WHERE panel_id=?', (pid,)).fetchone()
                if not current or current['account_id'] != account:
                    raise RuntimeError('billing ownership changed during reconciliation')
                # Explicit offboarding preserves the existing wallet/checkpoint and
                # does not waive recorded history or hide the billing account.
                current_policy = self.store.controller_setting('customer_usage_billing', {})
                if pid in current_policy.get('paused_panel_ids', []):
                    report.append({'panel_id': pid, 'status': 'paused'})
                    continue
                old = db.execute('SELECT * FROM customer_usage_checkpoints WHERE panel_id=?', (pid,)).fetchone()
                if old and old['account_id'] != account:
                    raise RuntimeError('charged panel ownership changed; explicit financial migration required')
                total = db.execute('''SELECT rx_bytes,tx_bytes,first_seen_ms,last_seen_ms,
                    (SELECT COALESCE(SUM(m.rx_bytes+m.tx_bytes),0) FROM traffic_meter_5m m
                     WHERE m.panel_id=? AND m.edge_accounted=1 AND m.bucket_ms>=?) AS post_tariff_bytes
                    FROM panel_traffic_totals WHERE panel_id=?''', (pid, cutoff, pid)).fetchone()
                if total is None:
                    report.append({'panel_id': pid, 'status': 'no_recorded_usage'})
                    continue
                observed = int(total['rx_bytes']) + int(total['tx_bytes'])
                # Retained pre-metering imports are additive only when their
                # audited cutoff precedes the canonical live-meter baseline.
                for historic in db.execute('SELECT * FROM panel_traffic_history WHERE panel_id=?', (pid,)):
                    if int(historic['cutoff_ms']) > int(total['first_seen_ms']):
                        raise RuntimeError('historical import overlaps live meters for ' + pid)
                    observed += int(historic['rx_bytes']) + int(historic['tx_bytes'])
                previous_bytes = int(old['charged_bytes']) if old else 0
                previous_units = int(old['charged_units']) if old else 0
                if observed < previous_bytes:
                    raise RuntimeError('canonical usage decreased for ' + pid + '; refusing automatic credit/reset')
                target_units, rate = customer_tariffs.target(db, pid, observed, policy, post_bytes=total['post_tariff_bytes'])
                native_delta = target_units - previous_units
                if native_delta < 0:
                    raise RuntimeError('billing rate/checkpoint mismatch')
                delta = native_delta
                if native_delta:
                    wallet = self.balances.lock_wallet(db, account, now)
                    currency = wallet['currency']
                    carry = 0
                    if currency != 'USD':
                        fx = db.execute('SELECT * FROM customer_o3_wallet_totals WHERE panel_id=?',
                                        (pid,)).fetchone()
                        carry = int(fx['rounding_carry']) if fx else 0
                        try:
                            delta, carry = settle(native_delta, 'USD', currency, quote, carry)
                        except RateUnavailable:
                            report.append({'panel_id': pid, 'status': 'awaiting_fx'})
                            continue
                        db.execute('''INSERT INTO customer_o3_wallet_totals(panel_id,charged_units,rounding_carry)
                            VALUES (?,?,?) ON CONFLICT(panel_id) DO UPDATE SET
                            charged_units=customer_o3_wallet_totals.charged_units+excluded.charged_units,
                            rounding_carry=excluded.rounding_carry''', (pid, delta, carry))
                if delta:
                    self.balances.adjust(account, {
                        'kind': 'charge', 'amount': money(delta), 'panel_id': pid,
                        'reason': f'Ozone recorded ingress usage; current tariff ${rate} per decimal TB; '
                                  + ('historical consumption' if old is None else 'incremental consumption'),
                        'idempotency_key': f'usage-v1:{pid}:{previous_units}:{target_units}',
                    }, 'usage-reconciliation', connection=db, usage_details={
                        'package_id': 'o3', 'package_name': 'Ozone',
                        'reconciliation_method': PHYSICAL_SERVER,
                        'usage_bytes': observed - previous_bytes, 'current_tariff_per_tb': rate,
                        'reconciled_at_ms': now_ms,
                        **settlement_details(native_delta, 'USD', delta, currency, quote if currency != 'USD' else None),
                    })
                db.execute('''INSERT INTO customer_usage_checkpoints
                    (panel_id,account_id,charged_bytes,charged_units,last_sample_ms,reconciled_at)
                    VALUES (?,?,?,?,?,?) ON CONFLICT(panel_id) DO UPDATE SET
                    charged_bytes=excluded.charged_bytes,charged_units=excluded.charged_units,
                    last_sample_ms=excluded.last_sample_ms,reconciled_at=excluded.reconciled_at''',
                    (pid, account, observed, target_units, total['last_seen_ms'], now))
                report.append({'panel_id': pid, 'account_id': account, 'charged_bytes': observed,
                               'charged': money(delta), 'status': 'charged' if delta else 'current'})
        result = {'panels': report, 'rate_per_tb': (change['rate_per_tb'] if change and datetime.now(timezone.utc) >= datetime.fromisoformat(change['effective_at']) else policy['rate_per_tb']),
                  'scheduled_change': change, 'bytes_per_tb': TB,
                  'source': 'panel_traffic_totals+nonoverlapping_history',
                  'reconciliation_method': PHYSICAL_SERVER, 'metering_complete': False}
        self.store.record_worker_health('customer-usage-reconciliation', success=True,
            duration_ms=round((time.monotonic()-started)*1000), details=result)
        return result
