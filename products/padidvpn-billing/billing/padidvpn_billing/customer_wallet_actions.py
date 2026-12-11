"""Customer wallet operations for the trusted, local Telegram bot bridge."""
from calendar import monthrange
from datetime import date, datetime, time, timedelta, timezone
import json
import re
import sys
import uuid
from zoneinfo import ZoneInfo

from .config import load_settings
from .customer_balances import MAX_MONEY, CustomerBalances, amount_units, money
from .customer_fx import QUOTE_WINDOW_MS, RateUnavailable, clock_ms, read_locked_quote, settle
from .store import Store

SETTING = 'panel_wallet_self_service'
RENEWAL_SETTING = 'panel_renewals'
CUSTOMER_ID = re.compile(r'[A-Za-z0-9_-]{1,64}')
# The dot keeps wallet IDs disjoint from existing billing account IDs.
PUBLIC_ID = re.compile(r'C\.[0-9A-F]{12}', re.ASCII | re.IGNORECASE)
PAYMENT_REF = re.compile(r'[A-Za-z0-9_.:/-]{3,100}')
RENEWAL_NUMBER = re.compile(r'R-[0-9]{6,18}')
ATTEMPT_ID = re.compile(r'[0-9a-f]{32}')
TEHRAN = ZoneInfo('Asia/Tehran')


def page_window(page, size, count):
    if type(page) is not int or not 1 <= page <= 999_999:
        raise ValueError('invalid page')
    last = max(1, (count + size - 1) // size)
    page = min(page, last)
    return page, last, (page - 1) * size


class WalletActions:
    def __init__(self, store):
        self.store = store
        self.balances = CustomerBalances(store)

    def initialize(self):
        self.balances.initialize()
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS customer_wallet_public_ids (
                    account_id TEXT PRIMARY KEY, public_id TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS customer_wallet_transfers (
                    id TEXT PRIMARY KEY, actor_id TEXT NOT NULL, source_id TEXT NOT NULL,
                    target_id TEXT NOT NULL, source_currency TEXT NOT NULL, target_currency TEXT NOT NULL,
                    source_units BIGINT NOT NULL, target_units BIGINT NOT NULL, fx_json TEXT,
                    expires_at_ms BIGINT NOT NULL, completed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS customer_wallet_topups (
                    id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                    amount_units BIGINT NOT NULL, currency TEXT NOT NULL, reference TEXT NOT NULL,
                    reference_key TEXT NOT NULL,
                    request_time TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                    reviewed_at TEXT, reviewed_by TEXT,
                    UNIQUE(customer_id,reference_key,currency,amount_units)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS customer_wallet_topups_paid_reference
                    ON customer_wallet_topups(reference_key) WHERE status='approved';
                CREATE INDEX IF NOT EXISTS customer_wallet_topups_pending
                    ON customer_wallet_topups(customer_id,status,request_time);
            ''')
        with self.store.connect() as db:
            self._serialize(db)
            self.initialize_renewal_payments(db)
            for row in db.execute('SELECT account_id FROM customer_billing_profiles WHERE enabled=1').fetchall():
                self._public_id(db, row['account_id'])

    @staticmethod
    def initialize_renewal_payments(db):
        db.execute('''CREATE TABLE IF NOT EXISTS customer_renewal_payment_attempts (
            attempt_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, invoice_number TEXT NOT NULL,
            result_json TEXT NOT NULL)''')

    def _serialize(self, db):
        if self.store.is_postgres:
            db.execute("SELECT pg_advisory_xact_lock(hashtext('customer-billing-profiles'))")
        else:
            db.execute('BEGIN IMMEDIATE')

    @staticmethod
    def _customer(db, customer_id):
        if not isinstance(customer_id, str) or not CUSTOMER_ID.fullmatch(customer_id):
            raise ValueError('customer_unavailable')
        if not db.execute('SELECT 1 FROM customer_billing_profiles WHERE account_id=? AND enabled=1',
                          (customer_id,)).fetchone():
            raise ValueError('customer_unavailable')
        panels = {row['panel_id'] for row in db.execute(
            'SELECT panel_id FROM customer_billing_panels WHERE account_id=?', (customer_id,))}
        if not panels:
            raise ValueError('customer_unavailable')
        return panels

    def _authorize(self, db, customer_id, actor):
        panels = self._customer(db, customer_id)
        if not actor['owner'] and not panels.issubset(actor['panels']):
            raise ValueError('customer_unavailable')

    def _authorize_recipient(self, db, recipient, actor, policy):
        if policy.get('external_transfers'):
            self._customer(db, recipient)
        else:
            self._authorize(db, recipient, actor)

    @staticmethod
    def _public_id(db, account_id):
        for _ in range(5):
            row = db.execute('SELECT public_id FROM customer_wallet_public_ids WHERE account_id=?',
                             (account_id,)).fetchone()
            if row:
                return row['public_id']
            candidate = 'C.' + uuid.uuid4().hex[:12].upper()
            inserted = db.execute('''INSERT INTO customer_wallet_public_ids(account_id,public_id)
                VALUES (?,?) ON CONFLICT DO NOTHING''', (account_id, candidate))
            if inserted.rowcount:
                return candidate
        raise RuntimeError('could not allocate a unique wallet ID')

    @staticmethod
    def _recipient_id(db, recipient):
        if isinstance(recipient, str) and PUBLIC_ID.fullmatch(recipient):
            row = db.execute('SELECT account_id FROM customer_wallet_public_ids WHERE public_id=?',
                             (recipient.upper(),)).fetchone()
            if not row:
                raise ValueError('customer_unavailable')
            return row['account_id']
        return recipient

    @staticmethod
    def _wallet(db, customer_id):
        row = db.execute('SELECT currency,cash_units,bonus_units FROM customer_wallets WHERE account_id=?',
                         (customer_id,)).fetchone()
        return dict(row) if row else {'currency': 'USD', 'cash_units': 0, 'bonus_units': 0}

    def _transfer_result(self, db, row):
        return {'id': row['id'], 'source_id': row['source_id'], 'target_id': row['target_id'],
                'source_public_id': self._public_id(db, row['source_id']),
                'target_public_id': self._public_id(db, row['target_id']),
                'source_amount': money(int(row['source_units'])), 'source_currency': row['source_currency'],
                'target_amount': money(int(row['target_units'])), 'target_currency': row['target_currency'],
                'fx': json.loads(row['fx_json']) if row['fx_json'] else None,
                'completed': row['completed_at'] is not None}

    def wallet(self, customer_id, actor, policy):
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            row = self._wallet(db, customer_id)
            public_id = self._public_id(db, customer_id)
        return {'customer_id': customer_id, 'public_id': public_id, 'currency': row['currency'],
                'cash': money(int(row['cash_units'])), 'bonus': money(int(row['bonus_units'])),
                'manual_topups': bool(policy.get('manual_topups')),
                'external_transfers': bool(policy.get('external_transfers'))}

    def transactions(self, customer_id, actor, policy, cursor=None, newer=False, page=None):
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            if page is not None:
                count = db.execute('SELECT COUNT(*) AS total FROM customer_balance_ledger WHERE account_id=?',
                                   (customer_id,)).fetchone()['total']
                page, last, offset = page_window(page, 8, count)
                rows = db.execute('''SELECT * FROM customer_balance_ledger WHERE account_id=?
                    ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?''',
                    (customer_id, 8, offset)).fetchall()
                return {'rows': [self.balances.transaction(row) for row in rows], 'page': page, 'last': last}
            params = [customer_id]
            condition = ''
            if cursor is not None:
                anchor = db.execute('SELECT created_at,id FROM customer_balance_ledger WHERE account_id=? AND id=?',
                                    (customer_id, cursor)).fetchone()
                if not anchor:
                    raise ValueError('transaction_unavailable')
                sign = '>' if newer else '<'
                condition = f' AND (created_at,id) {sign} (?,?)'
                params.extend((anchor['created_at'],anchor['id']))
            sort = 'ASC' if newer else 'DESC'
            rows = db.execute('SELECT * FROM customer_balance_ledger WHERE account_id=?'+condition+
                f' ORDER BY created_at {sort},id {sort} LIMIT 9', params).fetchall()
        page = [self.balances.transaction(row) for row in rows[:8]]
        return {'rows': page[::-1] if newer else page,
                'older': bool(cursor) if newer else len(rows)>8,
                'newer': len(rows)>8 if newer else bool(cursor)}

    def transaction(self, customer_id, actor, policy, transaction_id):
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            row = db.execute('''SELECT ledger.*,usage.details_json FROM customer_balance_ledger ledger
                LEFT JOIN customer_ledger_usage usage ON usage.ledger_id=ledger.id
                WHERE ledger.account_id=? AND ledger.id=?''', (customer_id,transaction_id)).fetchone()
        if row is None:
            raise ValueError('transaction_unavailable')
        return self.balances.transaction(row)

    def transfer_history(self, customer_id, actor, policy, cursor=None, page=None):
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            scope = '(t.source_id=? OR t.target_id=?) AND t.completed_at IS NOT NULL'
            params = (customer_id, customer_id)
            if cursor is not None:
                anchor = db.execute(f'SELECT t.completed_at FROM customer_wallet_transfers t WHERE {scope} AND t.id=?',
                                    (*params, cursor)).fetchone()
                if anchor is None:
                    raise ValueError('transfer_unavailable')
                scope += ' AND (t.completed_at,t.id)<(?,?)'
                params += (anchor['completed_at'], cursor)
            limit, offset = 9, 0
            if page is not None:
                count = db.execute(f'SELECT COUNT(*) AS total FROM customer_wallet_transfers t WHERE {scope}',
                                   params).fetchone()['total']
                page, last, offset = page_window(page, 8, count)
                limit = 8
            rows = db.execute(f'''SELECT t.*, counterpart.public_id FROM customer_wallet_transfers t
                LEFT JOIN customer_wallet_public_ids counterpart
                    ON counterpart.account_id=CASE WHEN t.source_id=? THEN t.target_id ELSE t.source_id END
                WHERE {scope} ORDER BY t.completed_at DESC,t.id DESC LIMIT ? OFFSET ?''',
                (customer_id, *params, limit, offset)).fetchall()
        transfers = []
        for row in rows[:8]:
            incoming = row['target_id'] == customer_id
            side = 'target' if incoming else 'source'
            transfers.append({'id': row['id'], 'completed_at': row['completed_at'], 'incoming': incoming,
                              'counterparty': row['public_id'], 'currency': row[side+'_currency'],
                              'amount': money(int(row[side+'_units']))})
        return {'rows': transfers, 'page': page, 'last': last} if page is not None else {
            'rows': transfers, 'older': len(rows) > 8}

    def weekly_costs(self, customer_id, actor, policy):
        now = datetime.now(TEHRAN)
        days = [now.date() - timedelta(days=age) for age in range(6, -1, -1)]
        start = datetime.combine(days[0], time.min, TEHRAN).astimezone(timezone.utc).isoformat()
        end = now.astimezone(timezone.utc).isoformat()
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            currency = self._wallet(db, customer_id)['currency']
            panels = {row['panel_id']: row['name'] for row in db.execute('''SELECT p.panel_id,p.name
                FROM customer_billing_panels m JOIN panel_registry p ON p.panel_id=m.panel_id
                WHERE m.account_id=? ORDER BY p.name,p.panel_id''', (customer_id,))}
            charges = db.execute('''SELECT panel_id,amount_units,created_at FROM customer_balance_ledger
                WHERE account_id=? AND currency=? AND created_at>=? AND created_at<=? AND panel_id IS NOT NULL
                    AND (kind='charge' OR (kind='debit' AND idempotency_key LIKE ?))''',
                (customer_id, currency, start, end, 'panel-renewal:%')).fetchall()
        totals = {panel: dict.fromkeys(days, 0) for panel in panels}
        for row in charges:
            day = datetime.fromisoformat(row['created_at']).astimezone(TEHRAN).date()
            if row['panel_id'] in totals:
                totals[row['panel_id']][day] += int(row['amount_units'])
        return {'currency': currency, 'days': [day.isoformat() for day in days], 'panels': [
            {'panel_id': panel, 'name': name, 'amounts': [money(units) for units in totals[panel].values()]}
            for panel, name in panels.items()]}

    def prepare_transfer(self, customer_id, actor, policy, recipient, amount, report_shortfall=False):
        debit = amount_units(amount)
        now = clock_ms()
        with self.store.connect() as db:
            self._serialize(db)
            self._authorize(db, customer_id, actor)
            recipient = self._recipient_id(db, recipient)
            if recipient == customer_id:
                raise ValueError('same_customer')
            self._authorize_recipient(db, recipient, actor, policy)
            source = self._wallet(db, customer_id)
            target = self._wallet(db, recipient)
            if int(source['cash_units']) < debit:
                if report_shortfall:
                    return self._cash_shortfall(source, debit)
                raise ValueError('insufficient_cash')
            fx = None
            expires = now + 10 * 60_000
            if source['currency'] != target['currency']:
                fx = read_locked_quote(self.store, at_ms=now)
                if fx is None:
                    raise ValueError('fx_unavailable')
                expires = min(expires, fx.window_start_ms + QUOTE_WINDOW_MS)
            credit, _ = settle(debit, source['currency'], target['currency'], fx)
            if not 0 < credit <= MAX_MONEY or int(target['cash_units']) + credit > MAX_MONEY:
                raise ValueError('invalid_amount')
            row = {'id': uuid.uuid4().hex, 'actor_id': actor['id'], 'source_id': customer_id,
                   'target_id': recipient, 'source_currency': source['currency'],
                   'target_currency': target['currency'], 'source_units': debit, 'target_units': credit,
                   'fx_json': json.dumps(fx.details()) if fx else None, 'expires_at_ms': expires,
                   'completed_at': None}
            db.execute('''INSERT INTO customer_wallet_transfers
                (id,actor_id,source_id,target_id,source_currency,target_currency,
                 source_units,target_units,fx_json,expires_at_ms,completed_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)''', tuple(row.values()))
            return self._transfer_result(db, row)

    @staticmethod
    def _cash_shortfall(wallet, debit):
        return {'error':'insufficient_cash','shortfall':money(debit-int(wallet['cash_units'])),
                'currency':wallet['currency']}

    def transfer_preview(self, customer_id, actor, policy, operation):
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            row = db.execute('''SELECT * FROM customer_wallet_transfers
                WHERE id=? AND source_id=? AND actor_id=?''', (operation, customer_id, actor['id'])).fetchone()
            if not row:
                raise ValueError('transfer_unavailable')
            if row['completed_at'] is None:
                if clock_ms() >= int(row['expires_at_ms']):
                    raise ValueError('transfer_expired')
                self._authorize_recipient(db, row['target_id'], actor, policy)
            return self._transfer_result(db, row)

    def confirm_transfer(self, customer_id, actor, policy, operation, report_shortfall=False):
        with self.store.connect() as db:
            self._serialize(db)
            self._authorize(db, customer_id, actor)
            row = db.execute('''SELECT * FROM customer_wallet_transfers
                WHERE id=? AND source_id=? AND actor_id=?''', (operation, customer_id, actor['id'])).fetchone()
            if not row:
                raise ValueError('transfer_unavailable')
            if row['completed_at']:
                return self._transfer_result(db, row)
            self._authorize_recipient(db, row['target_id'], actor, policy)
            if clock_ms() >= int(row['expires_at_ms']):
                raise ValueError('transfer_expired')
            now = datetime.now(timezone.utc).isoformat()
            wallets = {aid: self.balances.lock_wallet(db, aid, now)
                       for aid in sorted((customer_id, row['target_id']))}
            source, target = wallets[customer_id], wallets[row['target_id']]
            if (source['currency'], target['currency']) != (row['source_currency'], row['target_currency']):
                raise ValueError('transfer_expired')
            debit, credit = int(row['source_units']), int(row['target_units'])
            if int(source['cash_units']) < debit:
                if report_shortfall:
                    return self._cash_shortfall(source,debit)
                raise ValueError('insufficient_cash')
            if int(target['cash_units']) + credit > MAX_MONEY:
                raise ValueError('invalid_amount')
            if clock_ms() >= int(row['expires_at_ms']):
                raise ValueError('transfer_expired')
            for account, kind, units in ((customer_id, 'debit', debit), (row['target_id'], 'credit', credit)):
                self.balances.adjust(account, {'kind': kind, 'amount': money(units),
                    'reason': f'Customer wallet transfer {operation}',
                    'idempotency_key': f'wallet-transfer:{operation}:{kind}'}, actor['id'], connection=db)
            db.execute('UPDATE customer_wallet_transfers SET completed_at=? WHERE id=?', (now, operation))
            return self._transfer_result(db, {**dict(row), 'completed_at': now})

    def pay_renewal(self, customer_id, actor, policy, attempt_id, invoice_number, panel_id, amount_usd):
        if not (ATTEMPT_ID.fullmatch(attempt_id) and RENEWAL_NUMBER.fullmatch(invoice_number)
                and CUSTOMER_ID.fullmatch(panel_id)):
            raise ValueError('invalid renewal payment')
        usd_units = amount_units(amount_usd)
        now = datetime.now(timezone.utc).isoformat()
        key = 'panel-renewal:' + invoice_number
        with self.store.connect() as db:
            self._serialize(db)
            attempt = db.execute('''SELECT * FROM customer_renewal_payment_attempts
                WHERE attempt_id=?''', (attempt_id,)).fetchone()
            if attempt:
                if (attempt['account_id'],attempt['invoice_number']) != (customer_id,invoice_number):
                    raise ValueError('invalid renewal payment')
                return json.loads(attempt['result_json'])
            ledger = db.execute('''SELECT id,amount_units,currency,panel_id,cash_after FROM customer_balance_ledger
                WHERE account_id=? AND idempotency_key=? AND kind='debit' ''',(customer_id,key)).fetchone()
            result = self._renewal_result(db, customer_id, actor, panel_id, invoice_number, usd_units, ledger, key, now)
            db.execute('INSERT INTO customer_renewal_payment_attempts VALUES (?,?,?,?)',
                       (attempt_id,customer_id,invoice_number,json.dumps(result)))
        return result

    def advance_renewal(self, customer_id, actor, policy, invoice_number, panel_id, due_on, ledger_id):
        if not actor['owner']:
            raise ValueError('customer_unavailable')
        unsettled = 'invalid renewal receipt'
        if not (RENEWAL_NUMBER.fullmatch(invoice_number) and CUSTOMER_ID.fullmatch(panel_id)
                and ATTEMPT_ID.fullmatch(ledger_id)):
            raise ValueError(unsettled)
        due = date.fromisoformat(due_on)
        if due.isoformat() != due_on:
            raise ValueError(unsettled)
        reason = f'Settled renewal invoice #{invoice_number}'
        with self.store.connect() as db:
            self._serialize(db)
            if self.store.is_postgres:
                db.execute('SELECT pg_advisory_xact_lock(hashtext(?))', (RENEWAL_SETTING,))
            if not db.execute('''SELECT 1 FROM customer_balance_ledger
                WHERE id=? AND account_id=? AND panel_id=? AND kind='debit' AND idempotency_key=?''',
                (ledger_id, customer_id, panel_id, 'panel-renewal:' + invoice_number)).fetchone():
                raise ValueError(unsettled)
            previous = db.execute('''SELECT details_json FROM controller_audit_events
                WHERE resource_type='panel' AND resource_id=? AND action='billing.panel-renewal.advance'
                    AND reason=?''', (panel_id, reason)).fetchall()
            if any(json.loads(row['details_json']).get('ledger_id') == ledger_id for row in previous):
                return {'status': 'already_advanced'}
            row = db.execute('SELECT value_json FROM controller_settings WHERE setting_key=?',
                             (RENEWAL_SETTING,)).fetchone()
            renewals = json.loads(row['value_json']) if row else {}
            renewal = renewals.get(panel_id, {})
            if renewal.get('due_on') != due_on or not db.execute('''SELECT 1 FROM customer_billing_panels m
                JOIN customer_billing_profiles c ON c.account_id=m.account_id AND c.enabled=1
                JOIN panel_registry p ON p.panel_id=m.panel_id AND p.deleted=0
                WHERE m.account_id=? AND m.panel_id=?''', (customer_id, panel_id)).fetchone():
                return {'status': 'different_cycle'}
            next_month = due.replace(day=28) + timedelta(days=4)
            anchor = renewal.get('anchor_day', due.day)
            next_due = next_month.replace(day=min(anchor, monthrange(next_month.year, next_month.month)[1])).isoformat()
            renewals[panel_id] = {**renewal, 'due_on': next_due, 'anchor_day': anchor}
            now = datetime.now(timezone.utc).isoformat()
            db.execute('UPDATE controller_settings SET value_json=?,updated_at=? WHERE setting_key=?',
                       (json.dumps(renewals), now, RENEWAL_SETTING))
            details = {'previous_due_on': due_on, 'due_on': next_due, 'ledger_id': ledger_id,
                       'account_id': customer_id, 'invoice_number': invoice_number}
            db.execute('''INSERT INTO controller_audit_events
                (actor_id,actor_role,action,resource_type,resource_id,reason,details_json,created_at)
                VALUES (?,?,?,?,?,?,?,?)''', ('service:panelowners', 'root', 'billing.panel-renewal.advance',
                'panel', panel_id, reason, json.dumps(details), now))
        return {'status': 'advanced', 'due_on': next_due}

    def _renewal_result(self, db, customer_id, actor, panel_id, invoice_number, usd_units, ledger, key, now):
        if ledger and ledger['panel_id']==panel_id:
            return {'ledger_id':ledger['id'],'amount':money(int(ledger['amount_units'])),'currency':ledger['currency'],'cash_after':money(int(ledger['cash_after']))}
        try:
            self._authorize(db, customer_id, actor)
            if panel_id not in self._customer(db, customer_id):
                raise ValueError('customer_unavailable')
        except ValueError:
            return {'error':'customer_unavailable'}
        wallet = self.balances.lock_wallet(db, customer_id, now)
        currency = wallet['currency']
        balance = {'cash_after': money(int(wallet['cash_units'])), 'currency': currency}
        quote = read_locked_quote(self.store) if currency == 'IRT' else None
        if currency == 'IRT' and quote is None:
            return {'error':'fx_unavailable', **balance}
        units, _ = settle(usd_units, 'USD', currency, quote)
        if not 0 < units <= MAX_MONEY:
            return {'error':'invalid_amount', **balance}
        if int(wallet['cash_units']) < units:
            return {**self._cash_shortfall(wallet,units), **balance}
        details = f'Panel renewal invoice #{invoice_number} ({money(usd_units)} USD)'
        if quote:
            details += f' at {quote.toman_per_usd} IRT/USD'
        result = self.balances.adjust(customer_id, {'kind':'debit','amount':money(units),
            'panel_id':panel_id,'reason':details,'idempotency_key':key}, actor['id'], connection=db)
        return {'ledger_id':result['transaction']['id'],'amount':money(units),'currency':currency,
                'cash_after':result['transaction']['cash_after']}

    @staticmethod
    def _topup_result(row):
        return {'id': row['id'], 'amount': money(int(row['amount_units'])), 'currency': row['currency'],
                'reference': row['reference'], 'status': row['status']}

    def request_topup(self, customer_id, actor, policy, amount, reference):
        if not policy.get('manual_topups'):
            raise ValueError('topup_unavailable')
        if not isinstance(reference, str) or not PAYMENT_REF.fullmatch(reference):
            raise ValueError('invalid_reference')
        reference_key = reference.casefold()
        units = amount_units(amount)
        now = datetime.now(timezone.utc).isoformat()
        with self.store.connect() as db:
            self._serialize(db)
            self._authorize(db, customer_id, actor)
            currency = self._wallet(db, customer_id)['currency']
            db.execute('''INSERT INTO customer_wallet_topups
                (id,customer_id,actor_id,amount_units,currency,reference,reference_key,request_time)
                VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(customer_id,reference_key,currency,amount_units) DO NOTHING''',
                (uuid.uuid4().hex, customer_id, actor['id'], units, currency, reference, reference_key, now))
            row = db.execute('''SELECT * FROM customer_wallet_topups
                WHERE customer_id=? AND reference_key=? AND currency=? AND amount_units=?''',
                (customer_id, reference_key, currency, units)).fetchone()
        return self._topup_result(row)

    def topup_queue(self, customer_id, actor, policy):
        if not actor['owner']:
            raise ValueError('customer_unavailable')
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            rows = db.execute('''SELECT * FROM customer_wallet_topups WHERE customer_id=? AND status='pending'
                ORDER BY request_time,id LIMIT 20''', (customer_id,)).fetchall()
        return [self._topup_result(row) for row in rows]

    def topup_details(self, customer_id, actor, policy, operation):
        if not actor['owner']:
            raise ValueError('customer_unavailable')
        with self.store.connect() as db:
            self._authorize(db, customer_id, actor)
            row = db.execute('SELECT * FROM customer_wallet_topups WHERE customer_id=? AND id=?',
                             (customer_id, operation)).fetchone()
            if not row:
                raise ValueError('topup_unavailable')
            return {**self._topup_result(row), 'public_id': self._public_id(db, customer_id)}

    def review_topup(self, customer_id, actor, policy, operation, approve):
        if not actor['owner'] or type(approve) is not bool:
            raise ValueError('customer_unavailable')
        now = datetime.now(timezone.utc).isoformat()
        with self.store.connect() as db:
            self._serialize(db)
            self._authorize(db, customer_id, actor)
            row = db.execute('SELECT * FROM customer_wallet_topups WHERE customer_id=? AND id=?',
                             (customer_id, operation)).fetchone()
            if not row:
                raise ValueError('topup_unavailable')
            if row['status'] != 'pending':
                return self._topup_result(row)
            if approve:
                if db.execute("SELECT 1 FROM customer_wallet_topups WHERE reference_key=? AND status='approved'",
                              (row['reference_key'],)).fetchone():
                    raise ValueError('reference_already_used')
                wallet = self.balances.lock_wallet(db, customer_id, now)
                if wallet['currency'] != row['currency']:
                    raise ValueError('wallet_currency_changed')
                self.balances.adjust(customer_id, {'kind': 'credit', 'amount': money(int(row['amount_units'])),
                    'reason': f'Verified wallet top-up {operation}',
                    'idempotency_key': f'wallet-topup:{operation}'}, actor['id'], connection=db)
            status = 'approved' if approve else 'rejected'
            db.execute('UPDATE customer_wallet_topups SET status=?,reviewed_at=?,reviewed_by=? WHERE id=?',
                       (status, now, actor['id'], operation))
        return self._topup_result({**dict(row), 'status': status})


def main():
    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    actions = WalletActions(store)
    if sys.argv[1:] == ['--init']:
        actions.initialize()
        return
    if sys.argv[1:] == ['--init-renewal-payments']:
        with store.connect() as db:
            actions.initialize_renewal_payments(db)
        return
    print(json.dumps(handle_request(actions, json.load(sys.stdin))))


def handle_request(actions, request):
    store = actions.store
    handlers = {'wallet': actions.wallet, 'prepare_transfer': actions.prepare_transfer,
                'transfer_preview': actions.transfer_preview,
                'transactions': actions.transactions, 'transaction': actions.transaction,
                'transfer_history': actions.transfer_history, 'weekly_costs': actions.weekly_costs,
                'confirm_transfer': actions.confirm_transfer, 'pay_renewal': actions.pay_renewal,
                'advance_renewal': actions.advance_renewal,
                'request_topup': actions.request_topup,
                'topup_queue': actions.topup_queue, 'topup_details': actions.topup_details,
                'review_topup': actions.review_topup}
    policy = store.controller_setting(SETTING, {})
    try:
        action = request['action']
        if action.startswith('gateway_'):
            from .customer_gateway_topups import dispatch
            result = dispatch(actions, action, request['customer_id'], request['actor'], request['params'])
        else:
            result = handlers[action](request['customer_id'], request['actor'], policy, **request['params'])
            if action == 'wallet':
                from .customer_gateway_topups import configured
                result['gateway_topups'] = configured()
    except RateUnavailable:
        return {'error': 'fx_unavailable'}
    except ValueError as error:
        return {'error': str(error)}
    else:
        return {'result': result}


if __name__ == '__main__':
    main()
