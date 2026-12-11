"""Customer wallets: integer money, atomic bonus-first charges, immutable ledger.

Usage measurements are evidence, not automatic invoices. No external panel or
agent mutations are performed by this module.
"""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from typing import Any

from .customer_fx import CURRENCIES, initialize_quotes, precise_money

SCALE = 1_000_000
MAX_MONEY = 10**15
KINDS = {'credit', 'debit', 'bonus_credit', 'bonus_debit', 'charge', 'set_cash', 'set_bonus'}
WARNING = ('Recorded O3 edge traffic only. CDN path coverage and panel-counter '
           'reconciliation are incomplete. Charges cover recorded ingress bytes only; '
           'missing usage is not estimated.')


def money(value: int) -> str:
    return format(Decimal(value) / SCALE, '.6f')


def amount_units(value: Any, *, allow_zero: bool = False, allow_negative: bool = False) -> int:
    if not isinstance(value, str):
        raise ValueError('amount must be a positive decimal string')
    try:
        number = Decimal(value)
        scaled = number * SCALE
        if (not number.is_finite() or abs(number) > Decimal(MAX_MONEY) / SCALE
                or (number < 0 and not allow_negative) or (number == 0 and not allow_zero)):
            raise ValueError('amount is outside the supported range')
        if scaled != scaled.to_integral_value():
            raise ValueError('amount supports at most six decimal places')
        return int(scaled)
    except InvalidOperation as exc:
        raise ValueError('invalid amount') from exc


class CustomerBalances:
    def __init__(self, store):
        self.store = store

    def initialize(self) -> None:
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS customer_billing_profiles (
                    account_id TEXT PRIMARY KEY, name TEXT NOT NULL,
                    login_account_id TEXT UNIQUE, enabled INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS customer_billing_panels (
                    account_id TEXT NOT NULL, panel_id TEXT PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS customer_usage_checkpoints (
                    panel_id TEXT PRIMARY KEY, account_id TEXT NOT NULL,
                    charged_bytes BIGINT NOT NULL DEFAULT 0,
                    charged_units BIGINT NOT NULL DEFAULT 0,
                    last_sample_ms BIGINT, reconciled_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS customer_wallets (
                    account_id TEXT PRIMARY KEY, currency TEXT NOT NULL DEFAULT 'USD',
                    cash_units BIGINT NOT NULL DEFAULT 0,
                    bonus_units BIGINT NOT NULL DEFAULT 0 CHECK(bonus_units>=0),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS customer_balance_ledger (
                    id TEXT PRIMARY KEY, account_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, request_hash TEXT NOT NULL,
                    kind TEXT NOT NULL, amount_units BIGINT NOT NULL,
                    cash_delta BIGINT NOT NULL, bonus_delta BIGINT NOT NULL,
                    cash_after BIGINT NOT NULL, bonus_after BIGINT NOT NULL,
                    currency TEXT NOT NULL, reason TEXT NOT NULL,
                    actor_id TEXT NOT NULL, panel_id TEXT, created_at TEXT NOT NULL,
                    UNIQUE(account_id,idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS customer_balance_ledger_account_time
                    ON customer_balance_ledger(account_id,created_at,id);
                CREATE TABLE IF NOT EXISTS customer_ledger_usage (
                    ledger_id TEXT PRIMARY KEY, details_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS customer_package_checkpoints (
                    panel_id TEXT NOT NULL, source_id TEXT NOT NULL, account_id TEXT NOT NULL,
                    policy_json TEXT NOT NULL, window_ms BIGINT NOT NULL,
                    window_bytes BIGINT NOT NULL, charged_bytes BIGINT NOT NULL,
                    charged_units BIGINT NOT NULL, rounding_carry BIGINT NOT NULL,
                    last_sample_ms BIGINT NOT NULL, reconciled_at TEXT NOT NULL,
                    PRIMARY KEY (panel_id,source_id)
                );
                CREATE TABLE IF NOT EXISTS customer_o3_wallet_totals (
                    panel_id TEXT PRIMARY KEY, charged_units BIGINT NOT NULL,
                    rounding_carry BIGINT NOT NULL
                );
            ''')
            initialize_quotes(db)

    def customer(self, account_id: str):
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM customer_billing_profiles WHERE account_id=?', (account_id,)).fetchone()
        return dict(row) if row else None

    def customer_for_login(self, login_id: str) -> str | None:
        with self.store.connect() as db:
            row = db.execute('SELECT account_id FROM customer_billing_profiles WHERE login_account_id=? AND enabled=1', (login_id,)).fetchone()
        return row['account_id'] if row else None

    def customers(self) -> list[dict]:
        with self.store.connect() as db:
            rows = db.execute('SELECT * FROM customer_billing_profiles ORDER BY name,account_id').fetchall()
        return [{**dict(r), 'wallet': self.read(r['account_id'], include_history=False)['wallet']} for r in rows]

    def save_customer(self, account_id: str, name: str, panel_ids: list[str], login_id: str | None = None) -> dict:
        import re
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', account_id) or not name.strip() or len(name) > 120:
            raise ValueError('a valid customer ID and name are required')
        if not isinstance(panel_ids, list) or not panel_ids or any(not isinstance(p, str) for p in panel_ids):
            raise ValueError('at least one panel assignment is required')
        ids = sorted(set(panel_ids))
        if login_id and (not isinstance(login_id, str) or len(login_id) > 64):
            raise ValueError('invalid linked login ID')
        if login_id:
            account = self.store.control_account(login_id)
            if account is None or not set(ids).issubset(set(account['panel_ids'])):
                raise ValueError('linked login must have access to every customer panel')
        with self.store.connect() as db:
            if not self.store.is_postgres:
                db.execute('BEGIN IMMEDIATE')
            else:
                db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
            for pid in ids:
                if not db.execute('SELECT 1 FROM panel_registry WHERE panel_id=? AND deleted=0', (pid,)).fetchone():
                    raise ValueError('unknown panel: ' + pid)
                owner = db.execute('SELECT account_id FROM customer_billing_panels WHERE panel_id=?', (pid,)).fetchone()
                checkpoint_table = db.execute("SELECT 1 FROM information_schema.tables WHERE table_name='customer_usage_checkpoints'").fetchone() if self.store.is_postgres else db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='customer_usage_checkpoints'").fetchone()
                checkpoint = db.execute('SELECT account_id FROM customer_usage_checkpoints WHERE panel_id=?', (pid,)).fetchone() if checkpoint_table else None
                if checkpoint and checkpoint['account_id'] != account_id:
                    raise ValueError('charged panel ownership requires an explicit financial migration')
                package_checkpoint = db.execute('SELECT account_id FROM customer_package_checkpoints WHERE panel_id=? LIMIT 1',
                                                (pid,)).fetchone()
                if package_checkpoint and package_checkpoint['account_id'] != account_id:
                    raise ValueError('package billing ownership requires an explicit financial migration')
                if owner and owner['account_id'] != account_id:
                    raise ValueError('panel already belongs to another billing customer: ' + pid)
            if login_id:
                owner = db.execute('SELECT account_id FROM customer_billing_profiles WHERE login_account_id=?', (login_id,)).fetchone()
                if owner and owner['account_id'] != account_id:
                    raise ValueError('login already belongs to another billing customer')
            db.execute('INSERT INTO customer_billing_profiles(account_id,name,login_account_id) VALUES (?,?,?) '
                       'ON CONFLICT(account_id) DO UPDATE SET name=excluded.name,login_account_id=excluded.login_account_id',
                       (account_id, name.strip(), login_id))
            db.execute('DELETE FROM customer_billing_panels WHERE account_id=?', (account_id,))
            for pid in ids:
                db.execute('INSERT INTO customer_billing_panels(account_id,panel_id) VALUES (?,?)', (account_id, pid))
        return self.read(account_id)

    def panels(self, account_id: str, *, root: bool = False) -> list[dict]:
        if root:
            rows = self.store.control_account_panel_assignments(None)
            return [{'panel_id': r['panel_id'], 'name': r.get('panel_name') or r.get('name') or r['panel_id']}
                    for r in rows]
        with self.store.connect() as db:
            rows = db.execute('SELECT c.panel_id,p.name FROM customer_billing_panels c '
                              'JOIN panel_registry p ON p.panel_id=c.panel_id WHERE c.account_id=? ORDER BY c.panel_id',
                              (account_id,)).fetchall()
        return [dict(r) for r in rows]

    def _wallet(self, account_id: str, row, *, root: bool = False, panels=None) -> dict:
        row = dict(row) if row else {}
        cash, bonus = int(row.get('cash_units', 0)), int(row.get('bonus_units', 0))
        return {'account_id': account_id, 'currency': row.get('currency', 'USD'),
                'cash': money(cash), 'bonus': money(bonus), 'available': money(cash + bonus),
                'status': 'in-debt' if cash < 0 else 'green',
                'panels': self.panels(account_id, root=root) if panels is None else panels, 'metering_complete': False,
                'updated_at': row.get('updated_at')}

    @staticmethod
    def transaction(row) -> dict:
        value = dict(row)
        for key in ('request_hash', 'idempotency_key'):
            value.pop(key, None)
        for key in ('cash_delta', 'bonus_delta', 'cash_after', 'bonus_after'):
            value[key] = money(int(value[key]))
        value['amount'] = money(int(value.pop('amount_units')))
        details = value.pop('details_json', None)
        if details:
            usage = json.loads(details)
            # Earlier quotes already carry immutable bytes and tariffs. Expose
            # their native amount without modifying a posted ledger row.
            if ('native_amount' not in usage and 'usage_bytes' in usage
                    and 'native_price_per_tb' in usage):
                tariff = amount_units(usage['native_price_per_tb'])
                usage['native_amount'] = precise_money(Fraction(int(usage['usage_bytes']) * tariff, 10**12))
            usage.setdefault('wallet_amount', value['amount'])
            if value['currency'] == 'USD':
                usage.setdefault('usd_amount', value['amount'])
            elif usage.get('native_currency') == 'USD':
                usage.setdefault('usd_amount', usage.get('native_amount'))
            value['usage_charge'] = usage
        return value

    def read(self, account_id: str, *, root: bool = False, include_history: bool = True) -> dict:
        # One SQL statement is one PostgreSQL MVCC snapshot: never combine
        # a newer usage checkpoint with an older wallet balance (or vice versa).
        with self.store.connect() as db:
            snapshot = [dict(r) for r in db.execute("""SELECT w.currency,w.cash_units,w.bonus_units,w.updated_at,
                p.panel_id,p.name,
                CASE WHEN c.charged_bytes IS NOT NULL OR pkg.charged_bytes IS NOT NULL
                    THEN COALESCE(c.charged_bytes,0)+COALESCE(pkg.charged_bytes,0) END AS charged_bytes,
                CASE WHEN c.charged_units IS NOT NULL OR pkg.charged_units IS NOT NULL
                    THEN COALESCE(fx.charged_units,c.charged_units,0)+COALESCE(pkg.charged_units,0) END AS charged_units,
                CASE WHEN c.last_sample_ms > pkg.last_sample_ms THEN c.last_sample_ms
                    ELSE COALESCE(pkg.last_sample_ms,c.last_sample_ms) END AS last_sample_ms,
                CASE WHEN c.reconciled_at > pkg.reconciled_at THEN c.reconciled_at
                    ELSE COALESCE(pkg.reconciled_at,c.reconciled_at) END AS reconciled_at
                FROM (SELECT ? AS account_id) owner
                LEFT JOIN customer_wallets w ON w.account_id=owner.account_id
                LEFT JOIN customer_billing_panels m ON m.account_id=owner.account_id
                LEFT JOIN panel_registry p ON p.panel_id=m.panel_id
                LEFT JOIN customer_usage_checkpoints c ON c.panel_id=p.panel_id AND c.account_id=owner.account_id
                LEFT JOIN customer_o3_wallet_totals fx ON fx.panel_id=c.panel_id
                LEFT JOIN (
                    SELECT panel_id,account_id,SUM(charged_bytes) AS charged_bytes,
                           SUM(charged_units) AS charged_units,MAX(last_sample_ms) AS last_sample_ms,
                           MAX(reconciled_at) AS reconciled_at
                    FROM customer_package_checkpoints GROUP BY panel_id,account_id
                ) pkg ON pkg.panel_id=p.panel_id AND pkg.account_id=owner.account_id
                ORDER BY p.panel_id""", (account_id,))]
            row = snapshot[0] if snapshot and snapshot[0]['cash_units'] is not None else None
            billed_panels = [{'panel_id': r['panel_id'], 'name': r['name'],
                'billed_bytes': int(r['charged_bytes']) if r['charged_bytes'] is not None else None,
                'charged': money(int(r['charged_units'])) if r['charged_units'] is not None else None,
                'last_sample_ms': r['last_sample_ms'], 'reconciled_at': r['reconciled_at']}
                for r in snapshot if r['panel_id'] is not None]
            history = db.execute('''SELECT ledger.*,usage.details_json FROM customer_balance_ledger ledger
                LEFT JOIN customer_ledger_usage usage ON usage.ledger_id=ledger.id
                WHERE ledger.account_id=? ORDER BY ledger.created_at DESC,ledger.id DESC LIMIT 100''',
                (account_id,)).fetchall() if include_history else []
        with self.store.connect() as db:
            charges = [dict(r) for r in db.execute('''SELECT panel_id,sum(amount_units) AS units,
                sum(-cash_delta) AS cash_units,sum(-bonus_delta) AS bonus_units
                FROM customer_balance_ledger WHERE account_id=? AND kind='charge'
                GROUP BY panel_id''', (account_id,))] if include_history else []
        return {'panel_charges': [{'panel_id': r['panel_id'], 'charged': money(int(r['units'])),
                                  'cash_consumed': money(int(r['cash_units'])),
                                  'bonus_consumed': money(int(r['bonus_units']))} for r in charges],
                'wallet': self._wallet(account_id, row, root=root, panels=billed_panels),
                'transactions': [self.transaction(r) for r in history],
                'transaction_limit': 100,
                'automatic_charging_enabled': bool(self.store.controller_setting('customer_usage_billing', {}).get('enabled')),
                'billing_policy': self.store.controller_setting('customer_usage_billing', {})}

    def lock_wallet(self, db, account_id, now):
        db.execute('''INSERT INTO customer_wallets(account_id,updated_at) VALUES (?,?)
                      ON CONFLICT(account_id) DO NOTHING''', (account_id, now))
        return db.execute('SELECT * FROM customer_wallets WHERE account_id=?' +
                          (' FOR UPDATE' if self.store.is_postgres else ''), (account_id,)).fetchone()

    def set_primary_currency(self, account_id, currency):
        if not isinstance(currency, str) or currency not in CURRENCIES:
            raise ValueError('primary wallet currency must be USD or IRT')
        now = datetime.now(timezone.utc).isoformat()
        with self.store.connect() as db:
            if not self.store.is_postgres:
                db.execute('BEGIN IMMEDIATE')
            row = self.lock_wallet(db, account_id, now)
            if currency != row['currency']:
                used = db.execute('SELECT 1 FROM customer_balance_ledger WHERE account_id=? LIMIT 1',
                                  (account_id,)).fetchone()
                # A sub-micro charge can have accrued without a ledger entry.
                accrued = db.execute('''SELECT 1 FROM customer_package_checkpoints
                    WHERE account_id=? AND charged_bytes>0 UNION ALL
                    SELECT 1 FROM customer_usage_checkpoints WHERE account_id=? AND charged_bytes>0
                    LIMIT 1''', (account_id, account_id)).fetchone()
                if used or accrued or row['cash_units'] or row['bonus_units']:
                    raise ValueError('an active wallet requires an explicit currency migration')
                db.execute('UPDATE customer_wallets SET currency=?,updated_at=? WHERE account_id=?',
                           (currency, now, account_id))
        return self.read(account_id)['wallet']

    def adjust(self, account_id: str, payload: dict, actor_id: str, *, connection=None, usage_details=None) -> dict:
        kind = payload.get('kind')
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError('unsupported adjustment kind')
        units = amount_units(payload.get('amount'), allow_zero=kind in {'set_cash', 'set_bonus'},
                             allow_negative=kind == 'set_cash')
        reason, key = payload.get('reason'), payload.get('idempotency_key')
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 1000:
            raise ValueError('a reason of 1–1000 characters is required')
        if not isinstance(key, str) or not 8 <= len(key) <= 128:
            raise ValueError('an idempotency key of 8–128 characters is required')
        panel_id = payload.get('panel_id') or None
        if panel_id is not None and not isinstance(panel_id, str):
            raise ValueError('panel_id must be a string')
        if panel_id and panel_id not in {r['panel_id'] for r in self.panels(account_id)}:
            raise ValueError('panel is not assigned to this customer')
        canonical = {'kind': kind, 'units': units, 'reason': reason.strip(), 'panel_id': panel_id}
        if usage_details is not None:
            if connection is None or kind != 'charge':
                raise ValueError('usage metadata requires a reconciled charge')
            canonical['usage'] = usage_details
        digest = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        with (nullcontext(connection) if connection is not None else self.store.connect()) as db:
            if connection is None and not self.store.is_postgres:
                db.execute('BEGIN IMMEDIATE')
            row = self.lock_wallet(db, account_id, now)
            prior = db.execute('''SELECT * FROM customer_balance_ledger
                WHERE account_id=? AND idempotency_key=?''', (account_id, key)).fetchone()
            if prior:
                if prior['request_hash'] != digest:
                    raise ValueError('idempotency key was already used for a different adjustment')
                record, replayed = dict(prior), True
            else:
                cash, bonus = int(row['cash_units']), int(row['bonus_units'])
                cash_delta = bonus_delta = 0
                if kind == 'set_cash':
                    cash_delta = units - cash
                elif kind == 'set_bonus':
                    bonus_delta = units - bonus
                elif kind == 'credit':
                    cash_delta = units
                elif kind == 'debit':
                    cash_delta = -units
                elif kind == 'bonus_credit':
                    bonus_delta = units
                elif kind == 'bonus_debit':
                    if units > bonus:
                        raise ValueError('bonus removal exceeds available bonus')
                    bonus_delta = -units
                else:
                    bonus_delta = -min(bonus, units)
                    cash_delta = -(units + bonus_delta)
                cash += cash_delta
                bonus += bonus_delta
                if abs(cash) > MAX_MONEY or bonus > MAX_MONEY:
                    raise ValueError('wallet balance would exceed the supported range')
                record = {'id': uuid.uuid4().hex, 'account_id': account_id,
                          'idempotency_key': key, 'request_hash': digest, 'kind': kind,
                          'amount_units': units, 'cash_delta': cash_delta, 'bonus_delta': bonus_delta,
                          'cash_after': cash, 'bonus_after': bonus, 'currency': row['currency'],
                          'reason': reason.strip(), 'actor_id': actor_id, 'panel_id': panel_id,
                          'created_at': now}
                columns = list(record)
                db.execute('INSERT INTO customer_balance_ledger (' + ','.join(columns) +
                           ') VALUES (' + ','.join('?' for _ in columns) + ')', tuple(record.values()))
                if usage_details is not None:
                    db.execute('INSERT INTO customer_ledger_usage(ledger_id,details_json) VALUES (?,?)',
                               (record['id'], json.dumps(usage_details, sort_keys=True)))
                db.execute('''UPDATE customer_wallets SET cash_units=?,bonus_units=?,updated_at=?
                              WHERE account_id=?''', (cash, bonus, now, account_id))
                replayed = False
            wallet = dict(db.execute('SELECT * FROM customer_wallets WHERE account_id=?', (account_id,)).fetchone())
        if usage_details is not None:
            record['details_json'] = json.dumps(usage_details)
        return {'wallet': self._wallet(account_id, wallet),
                'transaction': self.transaction(record), 'replayed': replayed}

    def usage(self, account_id: str, view: str, panel_id: str | None, *, root: bool = False) -> dict:
        windows = {'hour': (3600, 300), 'day': (86400, 300),
                   'week': (7 * 86400, 3600), 'month': (30 * 86400, 21600)}
        if view not in windows:
            raise ValueError('range must be hour, day, week, or month')
        panels = self.panels(account_id, root=root)
        if panel_id:
            if panel_id not in {p['panel_id'] for p in panels}:
                raise PermissionError('panel is outside this customer account')
            panels = [p for p in panels if p['panel_id'] == panel_id]
        end = int(time.time() * 1000)
        duration, step = (n * 1000 for n in windows[view])
        start = (end - duration) // step * step
        ids = tuple(p['panel_id'] for p in panels)
        points, totals = [], {}
        if ids:
            placeholders = ','.join('?' for _ in ids)
            with self.store.connect() as db:
                points = db.execute('''SELECT CAST(bucket_ms / ? AS BIGINT)*? AS at_ms,
                    sum(rx_bytes) AS rx_bytes,sum(tx_bytes) AS tx_bytes
                    FROM traffic_meter_5m WHERE edge_accounted=1 AND bucket_ms>=? AND bucket_ms<=?
                    AND panel_id IN (''' + placeholders + ''') GROUP BY 1 ORDER BY 1''',
                    (step, step, start, end, *ids)).fetchall()
                totals = {r['panel_id']: {**dict(r), 'rx_bytes': int(r['rx_bytes']), 'tx_bytes': int(r['tx_bytes'])} for r in db.execute(
                    '''SELECT t.panel_id,t.rx_bytes+coalesce(h.rx,0) AS rx_bytes,
                        t.tx_bytes+coalesce(h.tx,0) AS tx_bytes,t.last_seen_ms
                        FROM panel_traffic_totals t LEFT JOIN (
                            SELECT panel_id,sum(rx_bytes) AS rx,sum(tx_bytes) AS tx
                            FROM panel_traffic_history GROUP BY panel_id
                        ) h ON h.panel_id=t.panel_id WHERE t.panel_id IN (''' + placeholders + ')', ids)}
        billing = self.read(account_id, root=root)
        charges = {r['panel_id']: r for r in billing['panel_charges']}
        series = [{k: int(r[k] or 0) for k in ('at_ms', 'rx_bytes', 'tx_bytes')} for r in points]
        return {'range': view, 'start_ms': start, 'end_ms': end, 'bucket_ms': step,
                'series': series, 'panels': [{**p, **charges.get(p['panel_id'], {'charged': '0.000000', 'cash_consumed': '0.000000', 'bonus_consumed': '0.000000'}), **totals.get(p['panel_id'],
                    {'rx_bytes': 0, 'tx_bytes': 0, 'last_seen_ms': None})} for p in panels],
                'rx_bytes': sum(r['rx_bytes'] for r in series),
                'tx_bytes': sum(r['tx_bytes'] for r in series),
                'currency': billing['wallet']['currency'], 'metering_complete': False, 'warning': WARNING}
