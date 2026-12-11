"""MehrGateway invoices and atomic cash and traffic bonus credits."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid

from .customer_balances import MAX_MONEY, amount_units, money
from .customer_fx import RateUnavailable, clock_ms, locked_quote, settle

API = 'https://gateway-api.mehrnet.com/api'
TOKEN_PATH = Path('/app/secrets/mehrgateway.token')
AUTOBANK_CONFIG_PATH = TOKEN_PATH.with_name('autobank.json')
AUTOBANK_ALLOWED_ACTORS = frozenset({'telegram:8521821743', 'telegram:5490710901', 'telegram:6278832571', 'telegram:8138889891'})
WEBHOOK_KEY_PATH = TOKEN_PATH.with_name('mehrgateway-webhook.key')
BASE_URL = os.environ.get('PADIDVPN_PUBLIC_API_URL', 'https://vpn-api.padid.net').rstrip('/')
WEBHOOK_URL = BASE_URL + '/hooks/mehrgateway/panelowners'
CACHE_KEY = 'panel_wallet_gateway_routes'
CACHE_MS = 300_000
DRAFT_MS = 15 * 60_000
CHECK_MS = 30_000
INVOICE_WINDOW_SECONDS = 6 * 60 * 60
STATUS_DELIVERY_LEASE_MS = 120_000
RETRY_CREATE_MS = 24 * 60 * 60_000
WATCH_STATES = ('creating', 'pending', 'confirming')
BONUS_TIERS = ((500, 5), (1_000, 8), (2_000, 10), (5_000, 20), (10_000, 30), (20_000, 50))
DIGITS = str.maketrans('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩٫٬', '01234567890123456789.,')
USD_NUMBER = re.compile(r'(?:[0-9]{1,5}|[0-9]{1,3}(?:,[0-9]{3}){1,2})(?:\.[0-9]{1,2})?|\.[0-9]{1,2}')
IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,120}')
SYMBOL = re.compile(r'[A-Za-z0-9_.-]{1,20}')
ADDRESS = re.compile(r'[A-Za-z0-9_:\-]{10,160}')
PAYABLE = re.compile(r'[0-9]{1,32}(?:\.[0-9]{1,30})?')


def usd_cents(raw):
    if not isinstance(raw, str) or len(raw) > 24:
        raise ValueError('gateway_amount_invalid')
    value = raw.translate(DIGITS).strip().removeprefix('$').strip()
    if not USD_NUMBER.fullmatch(value):
        raise ValueError('gateway_amount_invalid')
    cents = int(Decimal(value.replace(',', '')) * 100)
    if not 10 <= cents <= 1_000_000:
        raise ValueError('gateway_amount_invalid')
    return cents


def usd_price(cents):
    return f'{cents // 100}.{cents % 100:02d}'


def bonus_tiers(at_ms):
    return BONUS_TIERS


def traffic_bonus(payment_cents, credit_units, cash_units, *, at_ms):
    eligible_units = max(0, credit_units + min(0, cash_units))
    percent = next((rate for threshold, rate in reversed(bonus_tiers(at_ms)) if payment_cents >= threshold), 0)
    return eligible_units, percent, eligible_units * percent // 100


def option_key(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def is_identifier(value):
    return isinstance(value, str) and bool(IDENTIFIER.fullmatch(value))


def usd_rate_available(value):
    try:
        rate = Decimal(str(value))
        return rate.is_finite() and rate > 0
    except InvalidOperation:
        return False


class GatewayError(RuntimeError):
    def __init__(self, status=None):
        self.status = status
        super().__init__(f'MehrGateway HTTP {status}' if status else 'MehrGateway request failed')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GatewayClient:
    def __init__(self, token, webhook_key=None):
        self.token = token
        self.webhook_key = webhook_key

    def request(self, path, payload=None):
        body = None if payload is None else json.dumps(payload).encode()
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json',
                   'Content-Type': 'application/json', 'User-Agent': 'O3-PanelWallet/1.0'}
        if body is not None:
            headers['Idempotency-Key'] = payload['externalId']
        try:
            opener = build_opener(ProxyHandler({}), NoRedirect())
            with opener.open(Request(API + path, data=body, headers=headers), timeout=7) as response:
                result = json.loads(response.read(2 * 1024 * 1024))
            if not isinstance(result, dict):
                raise GatewayError()
            return result
        except HTTPError as exc:
            raise GatewayError(exc.code) from None
        except (OSError, ValueError) as exc:
            raise GatewayError() from exc

    def routes(self):
        try:
            wallets = self.request('/wallets')['wallets']
            catalog = self.request('/networks')
            networks = {row['key']: row for row in catalog['networks']}
            priced = {row['assetId'] for row in catalog['rates']['assets'] if usd_rate_available(row.get('valueUsd'))}
            routes = {}
            # Prefer the newest wallet when a currency and network have several active wallets.
            for wallet in wallets:
                address, chain = wallet.get('address', ''), wallet['chain']
                if (not wallet['isActive'] or not is_identifier(wallet['id'])
                        or not is_identifier(chain) or not ADDRESS.fullmatch(address)):
                    continue
                for asset in wallet['watchedAssets']:
                    symbol = asset['symbol']
                    if not SYMBOL.fullmatch(symbol) or asset['id'] not in priced or not is_identifier(asset['id']):
                        continue
                    route_key = wallet['id'] + ':' + asset['id']
                    network = networks.get(chain, {})
                    name = network.get('name', chain)
                    routes.setdefault((symbol, chain), {
                        'key': option_key(route_key), 'route_key': route_key,
                        'wallet_id': wallet['id'], 'asset_id': asset['id'],
                        'symbol': symbol, 'chain': chain, 'network': name,
                        'network_fa': (network.get('names') or {}).get('fa') or name,
                        'address': address,
                    })
            return sorted(routes.values(), key=lambda row: (row['symbol'], row['network']))
        except (KeyError, TypeError, AttributeError) as exc:
            raise GatewayError() from exc

    def create(self, order, route):
        payload = {
            'externalId': external_id(order['id']),
            'expiresInSeconds': INVOICE_WINDOW_SECONDS,
            'pricing': {'selection': 'fixed', 'options': [
                {'amount': usd_price(order['usd_cents']), 'currency': 'USD'},
            ]},
            'settlement': {'selection': 'fixed', 'routes': [
                {'walletId': route['wallet_id'], 'assetId': route['asset_id'], 'amounts': {'price-1': None}},
            ]},
        }
        if self.webhook_key:
            payload.update(webhookUrl=WEBHOOK_URL, webhookSecret=self.webhook_key)
        return self.request('/invoices', payload).get('invoice')

    def invoice(self, invoice_id):
        if not is_identifier(invoice_id):
            raise GatewayError()
        return self.request('/invoices/' + invoice_id).get('invoice')


class AutoBankClient:
    def __init__(self, account, token, webhook_key=None):
        if not is_identifier(account) or not token:
            raise ValueError('gateway_unavailable')
        self.url = f'https://autobank.mehrnet.com/api/v1/accounts/{account}/invoices'
        self.account = account
        self.token = token
        self.webhook_key = webhook_key

    def request(self, suffix='', payload=None):
        body = json.dumps(payload).encode() if payload is not None else None
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json',
                   'Content-Type': 'application/json', 'User-Agent': 'O3-PanelWallet/1.0'}
        try:
            opener = build_opener(ProxyHandler({}), NoRedirect())
            with opener.open(Request(self.url + suffix, data=body, headers=headers), timeout=8) as response:
                result = json.loads(response.read(2 * 1024 * 1024))
        except HTTPError as exc:
            raise GatewayError(exc.code) from None
        except (OSError, ValueError) as exc:
            raise GatewayError() from exc
        if not isinstance(result, dict) or result.get('ok') is not True:
            raise GatewayError()
        return result

    def route(self):
        return {'key': option_key('autobank-rial'), 'symbol': 'IRR', 'chain': 'autobank',
                'network': 'بلوبانک', 'network_fa': 'بلوبانک', 'address': '',
                'provider': 'autobank', 'account': self.account}

    def create(self, order, route):
        payload = {
            'amount_rial': route['base_rial'], 'window_minutes': 20,
            'order_id': external_id(order['id']), 'description': 'PanelOwners payment',
        }
        if self.webhook_key:
            proof = hmac.new(self.webhook_key.encode(), ('autobank:' + order['id']).encode(), hashlib.sha256).hexdigest()
            payload['callback_url'] = BASE_URL + '/hooks/autobank/panelowners/' + proof
        return self.request(payload=payload).get('invoice')

    def invoice(self, invoice_id):
        if not is_identifier(invoice_id):
            raise GatewayError()
        return self.request('/' + invoice_id).get('invoice')

    def find(self, order_id):
        invoices = self.request().get('invoices')
        if not isinstance(invoices, list):
            raise GatewayError()
        matches = [v for v in invoices if v.get('order_id') == external_id(order_id)]
        if len(matches) > 1:
            raise GatewayError()
        return self.invoice(matches[0]['id']) if matches else None


def autobank_time(raw):
    try:
        value = datetime.fromisoformat(raw)
    except (TypeError, ValueError) as exc:
        raise GatewayError() from exc
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp() * 1000)


def autobank_details(order, route, invoice):
    statuses = {'PENDING': 'pending', 'PAID': 'paid', 'EXPIRED': 'expired',
                'CANCELLED': 'canceled', 'FAILED': 'failed'}
    try:
        invoice_id = invoice['id']
        payable = invoice['payable_amount_rial']
        base = invoice['base_amount_rial']
        card = invoice['destination']['card_number']
        expires = autobank_time(invoice['expires_at'])
        if (not is_identifier(invoice_id) or (order['invoice_id'] and order['invoice_id'] != invoice_id)
                or invoice['bank_account_id'] != route['account']
                or invoice['order_id'] != external_id(order['id'])
                or type(base) is not int or base != route['base_rial']
                or type(payable) is not int or payable < base
                or invoice['micro_offset_rial'] != payable - base
                or not re.fullmatch(r'[0-9]{16}', card)
                or expires <= order['created_ms']):
            raise GatewayError()
        details = {'id': invoice_id, 'status': statuses[invoice['status']],
                   'payable_amount': str(payable), 'expires_at_ms': expires, 'address': card}
        old = json.loads(order['invoice_json']) if order['invoice_json'] else None
        if old and any(old[key] != details[key] for key in ('payable_amount', 'address', 'expires_at_ms')):
            raise GatewayError()
        return details
    except (KeyError, TypeError, ArithmeticError, ValueError) as exc:
        raise GatewayError() from exc


def external_id(order_id):
    return 'panelwallet-' + order_id


def invoice_details(order, route, invoice):
    """Bind the provider invoice and its exact quote to the local order."""
    try:
        priced = invoice['pricing']['options']
        routes = invoice['routes']
        amount = invoice['payableAmount']
        invoice_id = invoice['id']
        expires_at = invoice['expiresAt']
        status = invoice['status']
        if (
            not is_identifier(invoice_id) or (order['invoice_id'] and order['invoice_id'] != invoice_id)
            or invoice['externalId'] != external_id(order['id'])
            or invoice['chain'] != route['chain'] or invoice['asset'] != route['symbol']
            or invoice['walletAddress'] != route['address']
            or len(priced) != 1 or priced[0]['currency'] != 'USD'
            or Decimal(priced[0]['amount']) != Decimal(usd_price(order['usd_cents']))
            or len(routes) != 1 or routes[0]['routeKey'] != route['route_key']
            or routes[0]['pricingOptionId'] != priced[0]['id']
            or routes[0]['payableAmount'] != amount or not PAYABLE.fullmatch(amount)
            or Decimal(amount) <= 0 or type(expires_at) is not int or expires_at <= order['created_ms']
            or status not in {'pending', 'confirming', 'paid', 'expired', 'canceled'}
        ):
            raise GatewayError()
        existing = json.loads(order['invoice_json']) if order['invoice_json'] else None
        if existing and existing['payable_amount'] != amount:
            raise GatewayError()
        return {'id': invoice_id, 'status': status, 'payable_amount': amount, 'expires_at_ms': expires_at}
    except (KeyError, TypeError, IndexError, ArithmeticError, ValueError) as exc:
        raise GatewayError() from exc


def confirmed_payment(invoice):
    tx = invoice.get('paymentTxHash')
    paid_at = invoice.get('paidAt')
    if invoice.get('status') != 'paid' or type(paid_at) is not int or paid_at <= 0:
        return False
    if tx is None or (isinstance(tx, str) and not tx.strip()):
        # The authenticated gateway can mark an invoice paid without a
        # blockchain transfer (for example, after manual reconciliation).
        return True
    actual = invoice.get('confirmations')
    required = invoice.get('requiredConfirmations')
    return (isinstance(tx, str) and 10 <= len(tx) <= 180
            and type(actual) is int and type(required) is int and actual >= required >= 1)


class GatewayTopups:
    def __init__(self, wallets, gateway, autobank=None):
        self.wallets = wallets
        self.store = wallets.store
        self.gateway = gateway
        self.autobank = autobank

    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS customer_gateway_topups (
                    id TEXT PRIMARY KEY, account_id TEXT NOT NULL, actor_id TEXT NOT NULL,
                    status TEXT NOT NULL, usd_cents BIGINT, symbol TEXT, route_json TEXT,
                    invoice_id TEXT UNIQUE, invoice_json TEXT, settlement_json TEXT,
                    ledger_id TEXT UNIQUE, created_ms BIGINT NOT NULL, draft_until_ms BIGINT NOT NULL,
                    next_check_ms BIGINT NOT NULL DEFAULT 0, purpose_json TEXT
                );
                CREATE INDEX IF NOT EXISTS customer_gateway_topups_due
                    ON customer_gateway_topups(status,next_check_ms);
                CREATE INDEX IF NOT EXISTS customer_gateway_topups_actor
                    ON customer_gateway_topups(actor_id,account_id,created_ms);
                CREATE TABLE IF NOT EXISTS customer_gateway_invoice_events (
                    id TEXT PRIMARY KEY, order_id TEXT NOT NULL, sequence BIGINT NOT NULL,
                    receipt_json TEXT NOT NULL, created_ms BIGINT NOT NULL, due_ms BIGINT NOT NULL,
                    delivered_ms BIGINT, UNIQUE(order_id,sequence)
                );
                CREATE INDEX IF NOT EXISTS customer_gateway_invoice_events_due
                    ON customer_gateway_invoice_events(delivered_ms,due_ms);
            ''')
            if self.store.is_postgres:
                db.execute('ALTER TABLE customer_gateway_topups ADD COLUMN IF NOT EXISTS purpose_json TEXT')
            elif 'purpose_json' not in {r[1] for r in db.execute('PRAGMA table_info(customer_gateway_topups)')}:
                db.execute('ALTER TABLE customer_gateway_topups ADD COLUMN purpose_json TEXT')

    def catalog(self, actor=None):
        bank = self.autobank if actor and actor['id'] in AUTOBANK_ALLOWED_ACTORS else None
        scope = option_key(self.gateway.token)
        now = clock_ms()
        cache = self.store.controller_setting(CACHE_KEY, {})
        if cache.get('scope') == scope and 0 <= now - cache.get('fetched_ms', 0) < CACHE_MS:
            routes = cache['routes']
        else:
            try:
                routes = self.gateway.routes()
            except GatewayError:
                if not bank:
                    raise
                routes = []
            else:
                self.store.save_controller_setting(CACHE_KEY, {
                    'fetched_ms': clock_ms(), 'scope': scope, 'routes': routes,
                })
        return [*routes, bank.route()] if bank else routes

    @staticmethod
    def view(order):
        result = {key: order[key] for key in ('id', 'status', 'usd_cents', 'symbol')}
        if order['purpose_json']:
            purpose = json.loads(order['purpose_json'])
            result.update(purpose=purpose['kind'], renewal_number=purpose['number'])
        if order['route_json']:
            route = json.loads(order['route_json'])
            result.update(network=route['network'], network_fa=route.get('network_fa') or route['network'],
                          chain=route['chain'], address=route['address'])
            if route.get('provider') == 'autobank':
                result['payment_provider'] = 'autobank'
        if order['invoice_json']:
            invoice = json.loads(order['invoice_json'])
            result.update(invoice_id=invoice['id'], payable_amount=invoice['payable_amount'],
                          expires_at_ms=invoice['expires_at_ms'])
            if 'address' in invoice:
                result['address'] = invoice['address']
        if order['settlement_json']:
            settlement = json.loads(order['settlement_json'])
            result.update(credited_amount=money(settlement['units']), credited_currency=settlement['currency'])
            if 'applied' in settlement:
                result.update(applied=settlement['applied'], renewal_ledger_id=settlement.get('renewal_ledger_id'),
                              applied_amount=settlement.get('applied_amount'))
            if settlement.get('bonus_units'):
                result.update(bonus_amount=money(settlement['bonus_units']),
                              bonus_eligible_amount=money(settlement['bonus_eligible_units']),
                              bonus_percent=settlement['bonus_percent'])
        return result

    @staticmethod
    def _order(db, account, actor, order_id):
        row = db.execute('''SELECT * FROM customer_gateway_topups
            WHERE id=? AND account_id=? AND actor_id=?''', (order_id, account, actor['id'])).fetchone()
        if not row:
            raise ValueError('gateway_order_unavailable')
        return dict(row)

    def _authorized_order(self, account, actor, order_id):
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            return self._order(db, account, actor, order_id)

    @staticmethod
    def _is_draft(order):
        return order['status'] == 'draft' and order['draft_until_ms'] > clock_ms()

    def begin(self, account, actor, amount=None):
        cents = None if amount is None else usd_cents(amount)
        order_id, now = uuid.uuid4().hex, clock_ms()
        with self.store.connect() as db:
            self.wallets._serialize(db)
            self.wallets._authorize(db, account, actor)
            db.execute("""UPDATE customer_gateway_topups SET status='canceled'
                WHERE account_id=? AND actor_id=? AND status='draft' AND purpose_json IS NULL""",
                       (account, actor['id']))
            db.execute('''INSERT INTO customer_gateway_topups
                (id,account_id,actor_id,status,usd_cents,created_ms,draft_until_ms)
                VALUES (?,?,?,'draft',?,?,?)''',
                       (order_id, account, actor['id'], cents, now, now + DRAFT_MS))
        if cents is not None:
            return self.currencies(account, actor, order_id)
        return self._amount_view(order_id)

    @staticmethod
    def _amount_view(order_id):
        return {'id': order_id, 'status': 'amount',
                'bonus_tiers': [{'usd_cents': cents, 'percent': rate} for cents, rate in bonus_tiers(clock_ms())]}

    def checkout_renewal(self, account, actor, order_id, invoice_number, panel_id, amount):
        if not re.fullmatch(r'[0-9a-f]{32}', order_id) or not re.fullmatch(r'R-[0-9]{6,18}', invoice_number):
            raise ValueError('gateway_order_unavailable')
        total = usd_cents(amount)
        with self.store.connect() as db:
            self.wallets._serialize(db)
            self.wallets._authorize(db, account, actor)
            if panel_id not in self.wallets._customer(db, account) or db.execute('''SELECT 1
                FROM customer_balance_ledger WHERE account_id=? AND idempotency_key=?''',
                (account,'panel-renewal:'+invoice_number)).fetchone():
                raise ValueError('gateway_order_unavailable')
            existing = db.execute('SELECT * FROM customer_gateway_topups WHERE id=? AND account_id=?',
                                  (order_id, account)).fetchone()
            if existing is None:
                wallet = self.wallets._wallet(db, account)
                currency = wallet['currency']
                purpose = {'kind':'renewal','number':invoice_number,'panel_id':panel_id,
                    'currency':currency}
                self._create_checkout(db,account,actor,order_id,total,purpose)
            else:
                if not existing['purpose_json'] or json.loads(existing['purpose_json']).get('number')!=invoice_number:
                    raise ValueError('gateway_order_unavailable')
        return self._checkout_view(account,actor,order_id)

    def _create_checkout(self, db, account, actor, order_id, cents, purpose):
        now = clock_ms()
        db.execute('''INSERT INTO customer_gateway_topups
            (id,account_id,actor_id,status,usd_cents,created_ms,draft_until_ms,purpose_json)
            VALUES (?,?,?,'draft',?,?,?,?)''', (order_id,account,actor['id'],cents,now,now+DRAFT_MS,json.dumps(purpose)))

    def _checkout_view(self, account, actor, order_id):
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            row = dict(db.execute('SELECT * FROM customer_gateway_topups WHERE account_id=? AND id=?',
                                  (account,order_id)).fetchone())
        if row['status']=='draft':
            if row['actor_id'] != actor['id']:
                return {**self.view(row),'status':'creating'}
            return self.currencies(account,actor,order_id)
        return self.check(account,actor,order_id)

    def checkout_state(self, account, actor, order_id):
        with self.store.connect() as db:
            row = db.execute('''SELECT * FROM customer_gateway_topups WHERE id=? AND account_id=? AND actor_id=?
                AND purpose_json IS NOT NULL''',(order_id,account,actor['id'])).fetchone()
        if not row:
            return {'status':'missing'}
        data = dict(row)
        if data['status']=='draft' and not self._is_draft(data):
            return {**self.view(data),'status':'expired'}
        return self.view(data)

    def amount(self, account, actor, amount):
        with self.store.connect() as db:
            self.wallets._serialize(db)
            self.wallets._authorize(db, account, actor)
            row = db.execute('''SELECT id FROM customer_gateway_topups
                WHERE account_id=? AND actor_id=? AND status='draft' AND usd_cents IS NULL
                AND purpose_json IS NULL
                AND draft_until_ms>? ORDER BY created_ms DESC LIMIT 1''',
                             (account, actor['id'], clock_ms())).fetchone()
            if not row:
                return {'status': 'no_draft'}
            order_id = row['id']
            db.execute('UPDATE customer_gateway_topups SET usd_cents=? WHERE id=?', (usd_cents(amount), order_id))
        return self.currencies(account, actor, order_id)

    def currencies(self, account, actor, order_id):
        order = self._authorized_order(account, actor, order_id)
        if not self._is_draft(order) or order['usd_cents'] is None:
            raise ValueError('gateway_order_unavailable')
        symbols = dict.fromkeys(route['symbol'] for route in self.catalog(actor))
        if not symbols:
            raise ValueError('gateway_routes_unavailable')
        return {**self.view(order), 'status': 'currency',
                'options': [{'key': option_key(symbol), 'label': symbol} for symbol in symbols]}

    def networks(self, account, actor, order_id, key):
        order = self._authorized_order(account, actor, order_id)
        if not self._is_draft(order) or order['usd_cents'] is None:
            raise ValueError('gateway_order_unavailable')
        candidates = [route for route in self.catalog(actor) if option_key(route['symbol']) == key]
        if not candidates:
            raise ValueError('gateway_routes_unavailable')
        symbol = candidates[0]['symbol']
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            changed = db.execute("""UPDATE customer_gateway_topups SET symbol=?
                WHERE id=? AND status='draft' AND draft_until_ms>?""", (symbol, order_id, clock_ms()))
            if not changed.rowcount:
                raise ValueError('gateway_order_unavailable')
        if symbol == 'IRR' and len(candidates) == 1 and candidates[0].get('provider') == 'autobank':
            return self.select(account, actor, order_id, candidates[0]['key'])
        return self._network_view(order, symbol, candidates)

    def _network_view(self, order, symbol, candidates):
        return {**self.view(order), 'status': 'network', 'symbol': symbol,
                'options': [{'key': row['key'], 'label': row['network'], 'chain': row['chain']}
                            for row in candidates]}

    def draft_view(self, account, actor, order_id, stage):
        order = self._authorized_order(account, actor, order_id)
        if order['status'] == 'canceled':
            return self.view(order)
        if not self._is_draft(order):
            raise ValueError('gateway_order_unavailable')
        if stage == 'amount':
            return self._amount_view(order_id) if order['usd_cents'] is None else self.currencies(account, actor, order_id)
        if stage == 'network' and order['symbol']:
            symbol = order['symbol']
            candidates = [route for route in self.catalog(actor) if route['symbol'] == symbol]
            if candidates:
                return self._network_view(order, symbol, candidates)
        return self.currencies(account, actor, order_id)

    def select(self, account, actor, order_id, key):
        current = self._authorized_order(account, actor, order_id)
        if current['status'] != 'draft':
            return self.check(account, actor, order_id)
        if not self._is_draft(current) or current['usd_cents'] is None:
            raise ValueError('gateway_order_unavailable')
        route = next((row for row in self.catalog(actor) if row['key'] == key and row['symbol'] == current['symbol']), None)
        if not route:
            raise ValueError('gateway_routes_unavailable')
        with self.store.connect() as db:
            wallet = self.wallets._wallet(db, account)
        if route.get('provider') == 'autobank':
            quote = locked_quote(self.store)
            irt_units, _ = settle(current['usd_cents'] * 10_000, 'USD', 'IRT', quote)
            # One rial is one tenth of a toman (100,000 wallet units).
            base_rial = (irt_units + 99_999) // 100_000
            route = {**route, 'base_rial': base_rial, 'fx': quote.details()}
            units = base_rial * 100_000 if wallet['currency'] == 'IRT' else current['usd_cents'] * 10_000
        else:
            units, _ = self._settlement(current['usd_cents'], wallet['currency'])
        cash = int(wallet['cash_units'])
        _, _, bonus = traffic_bonus(current['usd_cents'], units, cash, at_ms=clock_ms()) if not current.get('purpose_json') else (0,0,0)
        if (not 0 < units <= MAX_MONEY or cash + units > MAX_MONEY
                or int(wallet['bonus_units']) + bonus > MAX_MONEY):
            raise ValueError('gateway_credit_limit')
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            db.execute("""UPDATE customer_gateway_topups
                SET status='creating',route_json=?,next_check_ms=0
                WHERE id=? AND status='draft' AND symbol=? AND draft_until_ms>?""",
                       (json.dumps(route), order_id, route['symbol'], clock_ms()))
            current = self._order(db, account, actor, order_id)
            if current['status'] == 'draft':
                raise ValueError('gateway_order_unavailable')
        return self.check(account, actor, order_id)

    def cancel(self, account, actor, order_id):
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            self._order(db, account, actor, order_id)
            db.execute("""UPDATE customer_gateway_topups SET status='canceled'
                WHERE id=? AND status='draft'""", (order_id,))
            return self.view(self._order(db, account, actor, order_id))

    def history(self, account, actor, before=None, page=None):
        from .customer_wallet_actions import page_window

        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            params = [account]
            condition = ''
            if before is not None:
                anchor = self._issued_order(db, account, before)
                params.extend((anchor['created_ms'],anchor['id']))
                condition = ' AND (created_ms,id)<(?,?)'
            scope = """account_id=? AND purpose_json IS NULL AND status<>'draft'
                AND (status<>'canceled' OR invoice_id IS NOT NULL)""" + condition
            offset = 0
            if page is not None:
                count = db.execute(f'SELECT COUNT(*) AS total FROM customer_gateway_topups WHERE {scope}',
                                   params).fetchone()['total']
                page, last, offset = page_window(page, 10, count)
            rows = db.execute(f'''SELECT * FROM customer_gateway_topups WHERE {scope}
                ORDER BY created_ms DESC,id DESC LIMIT ? OFFSET ?''', (*params, 10, offset)).fetchall()
            history = [self.view(row) for row in rows]
            return history if page is None else {'rows': history, 'page': page, 'last': last}

    @staticmethod
    def _issued_order(db, account, order_id):
        row = db.execute('''SELECT * FROM customer_gateway_topups WHERE account_id=? AND id=?
            AND status<>'draft' AND (status<>'canceled' OR invoice_id IS NOT NULL)''', (account,order_id)).fetchone()
        if not row:
            raise ValueError('gateway_order_unavailable')
        return dict(row)

    def check(self, account, actor, order_id):
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            order = self._issued_order(db, account, order_id)
        if order['status'] in WATCH_STATES:
            try:
                self.refresh(order_id)
            except (GatewayError, RateUnavailable):
                # The durable lease lets the poller retry after transient failures.
                pass
            with self.store.connect() as db:
                self.wallets._authorize(db, account, actor)
                order = self._issued_order(db, account, order_id)
        return self.view(order)

    def invoice_view(self, account, actor, order_id):
        with self.store.connect() as db:
            self.wallets._authorize(db, account, actor)
            return self.view(self._issued_order(db, account, order_id))

    def refresh(self, order_id, *, notify_issued=False):
        now = clock_ms()
        lease = now + CHECK_MS
        with self.store.connect() as db:
            claimed = db.execute("""UPDATE customer_gateway_topups SET next_check_ms=?
                WHERE id=? AND next_check_ms<=? AND status IN ('creating','pending','confirming')""",
                                 (lease, order_id, now))
            if not claimed.rowcount:
                return False
            order = dict(db.execute('SELECT * FROM customer_gateway_topups WHERE id=?', (order_id,)).fetchone())
        route = json.loads(order['route_json'])
        is_bank = route.get('provider') == 'autobank'
        if is_bank:
            invoice = self._bank_invoice(order, route, lease)
            if invoice is None:
                return False
            details = autobank_details(order, route, invoice)
            invoice = {**invoice, 'status': details['status'], 'expiresAt': details['expires_at_ms']}
            if details['status'] == 'paid':
                transaction = invoice.get('matched_transaction_id')
                if is_identifier(transaction) and invoice.get('paid_at'):
                    paid_at = autobank_time(invoice['paid_at'])
                    if paid_at >= order['created_ms'] - 999:
                        invoice.update(paidAt=paid_at, paymentTxHash=transaction)
        elif order['invoice_id'] is None:
            if now - order['created_ms'] > RETRY_CREATE_MS:
                self._save_status(order_id, lease, 'review')
                return False
            try:
                invoice = self.gateway.create(order, route)
            except GatewayError as exc:
                if exc.status in (400, 402, 403, 404, 422):
                    self._save_status(order_id, lease, 'failed')
                    return False
                raise
        else:
            invoice = self.gateway.invoice(order['invoice_id'])

        if not is_bank:
            details = invoice_details(order, route, invoice)
        status = details['status']
        if status == 'paid':
            confirmed = bool(invoice.get('paidAt', 0) > 0 and invoice.get('paymentTxHash')) if is_bank else confirmed_payment(invoice)
            status = 'confirming' if confirmed else 'review'
        paying = details['status'] == 'paid' and status == 'confirming'
        initial_pending = order['status'] == 'creating' and status == 'pending'
        with self.store.connect() as db:
            saved = db.execute('''UPDATE customer_gateway_topups SET status=?,invoice_id=?,invoice_json=?
                WHERE id=? AND next_check_ms=? AND status IN ('creating','pending','confirming')''',
                               (status, details['id'], json.dumps(details), order_id, lease))
            if saved.rowcount and not paying and (notify_issued or not initial_pending):
                self._queue_status(db, order_id, order['status'])
        if saved.rowcount and paying:
            return self._credit(order, invoice)
        return False

    def _bank_invoice(self, order, route, lease):
        if not self.autobank or self.autobank.account != route['account']:
            raise GatewayError()
        if order['invoice_id']:
            return self.autobank.invoice(order['invoice_id'])
        if route.get('create_attempted'):
            # AutoBank does not document create idempotency. Reconcile by
            # external order reference after an ambiguous response.
            invoice = self.autobank.find(order['id'])
            if invoice is None:
                self._save_status(order['id'], lease, 'review')
            return invoice
        with self.store.connect() as db:
            changed = db.execute(
                "UPDATE customer_gateway_topups SET route_json=? WHERE id=? AND next_check_ms=? AND status='creating'",
                (json.dumps({**route, 'create_attempted': True}), order['id'], lease),
            )
            if not changed.rowcount:
                return None
        try:
            return self.autobank.create(order, route)
        except GatewayError as exc:
            if exc.status in (400, 401, 402, 403, 404, 422):
                self._save_status(order['id'], lease, 'failed')
                return None
            raise

    def autobank_webhook_payment(self, order_id, invoice_id, account):
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM customer_gateway_topups WHERE id=?', (order_id,)).fetchone()
        if not row or not row['route_json'] or row['invoice_id'] not in (None, invoice_id):
            return None
        order = dict(row)
        route = json.loads(order['route_json'])
        if (route.get('provider') != 'autobank' or route['account'] != account
                or not self.autobank or self.autobank.account != account):
            return None
        if order['status'] == 'credited':
            return self._receipt(order)
        if order['status'] in ('draft', 'failed'):
            return None
        invoice = self.autobank.invoice(invoice_id)
        details = autobank_details(order, route, invoice)
        if details['id'] != invoice_id or details['status'] != 'paid':
            raise GatewayError()
        tx = invoice.get('matched_transaction_id')
        if not is_identifier(tx) or not invoice.get('paid_at'):
            raise GatewayError()
        paid_at = autobank_time(invoice['paid_at'])
        if paid_at < order['created_ms'] - 999:
            raise GatewayError()
        invoice.update(paidAt=paid_at, expiresAt=details['expires_at_ms'], paymentTxHash=tx)
        now = clock_ms()
        with self.store.connect() as db:
            saved = db.execute("""UPDATE customer_gateway_topups SET status='confirming',invoice_id=?,invoice_json=?,
                next_check_ms=CASE WHEN next_check_ms>=? THEN next_check_ms+1 ELSE ? END
                WHERE id=? AND (invoice_id=? OR (invoice_id IS NULL AND status='creating'))
                  AND status IN ('creating','pending','confirming','expired','canceled','review')""",
                               (invoice_id, json.dumps(details), now, now + CHECK_MS, order_id, invoice_id))
        if saved.rowcount:
            self._credit(order, invoice)
        with self.store.connect() as db:
            current = db.execute('SELECT * FROM customer_gateway_topups WHERE id=?', (order_id,)).fetchone()
        if current['status'] == 'credited':
            return self._receipt(current)
        if current['status'] == 'review':
            return None
        raise GatewayError()

    def webhook_payment(self, order_id, invoice_id):
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM customer_gateway_topups WHERE id=?', (order_id,)).fetchone()
        if (not row or not row['route_json'] or row['invoice_id'] not in (None, invoice_id)
                or (not row['invoice_id'] and row['status'] != 'creating')):
            return None
        order = dict(row)
        if json.loads(order['route_json']).get('provider') == 'autobank':
            return None
        if order['status'] == 'credited':
            return self._receipt(order)
        if order['status'] in {'draft', 'failed'}:
            return None
        invoice = self.gateway.invoice(invoice_id)
        details = invoice_details(order, json.loads(order['route_json']), invoice)
        if details['id'] != invoice_id or details['status'] != 'paid':
            raise GatewayError()
        status = 'confirming' if confirmed_payment(invoice) else 'review'
        if order['status'] == status == 'review':
            return None
        next_check = clock_ms() + CHECK_MS
        with self.store.connect() as db:
            saved = db.execute("""UPDATE customer_gateway_topups SET status=?,invoice_id=?,invoice_json=?,
                    next_check_ms=CASE WHEN next_check_ms>=? THEN next_check_ms+1 ELSE ? END
                WHERE id=? AND (invoice_id=? OR (invoice_id IS NULL AND status='creating'))
                AND status IN ('creating','pending','confirming','expired','canceled','review')""",
                               (status, invoice_id, json.dumps(details), next_check, next_check, order_id, invoice_id))
            if saved.rowcount and status == 'review':
                self._queue_status(db, order_id, order['status'])
        if saved.rowcount and status == 'confirming':
            self._credit(order, invoice)
        with self.store.connect() as db:
            current = db.execute('SELECT * FROM customer_gateway_topups WHERE id=?', (order_id,)).fetchone()
        if current['status'] == 'review':
            return None
        if current['status'] != 'credited':
            raise GatewayError()
        return self._receipt(current)

    def _receipt(self, order):
        return {'account_id': order['account_id'], 'actor_id': order['actor_id'], 'invoice': self.view(order)}

    def _queue_status(self, db, order_id, previous):
        order = db.execute('SELECT * FROM customer_gateway_topups WHERE id=?', (order_id,)).fetchone()
        if order['status'] == previous:
            return
        # The status write already holds the order lock. Sequence all of its
        # notifications in the same transaction as the status transition.
        now = clock_ms()
        db.execute('''INSERT INTO customer_gateway_invoice_events
            (id,order_id,sequence,receipt_json,created_ms,due_ms)
            SELECT ?,?,COALESCE(MAX(sequence),0)+1,?,?,?
            FROM customer_gateway_invoice_events WHERE order_id=?''',
                   (uuid.uuid4().hex, order_id, json.dumps(self._receipt(order)), now, now, order_id))

    def claim_status_events(self):
        now = clock_ms()
        lease = now + STATUS_DELIVERY_LEASE_MS
        result = []
        with self.store.connect() as db:
            if not self.store.is_postgres:
                db.execute('BEGIN IMMEDIATE')
            lock = ' FOR UPDATE SKIP LOCKED' if self.store.is_postgres else ''
            rows = db.execute('''SELECT e.id,e.receipt_json FROM customer_gateway_invoice_events e
                WHERE e.delivered_ms IS NULL AND e.due_ms<=? AND NOT EXISTS (
                    SELECT 1 FROM customer_gateway_invoice_events earlier
                    WHERE earlier.order_id=e.order_id AND earlier.sequence<e.sequence
                    AND earlier.delivered_ms IS NULL
                ) ORDER BY e.created_ms,e.id LIMIT 8''' + lock, (now,)).fetchall()
            for row in rows:
                db.execute('UPDATE customer_gateway_invoice_events SET due_ms=? WHERE id=?', (lease, row['id']))
                result.append({'id': row['id'], 'lease_ms': lease, **json.loads(row['receipt_json'])})
        return result

    def finish_status_events(self, results):
        now = clock_ms()
        with self.store.connect() as db:
            for item in results:
                db.execute('''UPDATE customer_gateway_invoice_events SET delivered_ms=?,due_ms=?
                    WHERE id=? AND due_ms=? AND delivered_ms IS NULL''',
                           (now if item['delivered'] else None, now + CHECK_MS, item['id'], item['lease_ms']))

    def _save_status(self, order_id, lease, status):
        with self.store.connect() as db:
            saved = db.execute("""UPDATE customer_gateway_topups SET status=? WHERE id=? AND next_check_ms=?
                AND status='creating'""", (status, order_id, lease))
            if saved.rowcount:
                self._queue_status(db, order_id, 'creating')

    def _settlement(self, cents, currency):
        quote = locked_quote(self.store) if currency == 'IRT' else None
        units, _ = settle(cents * 10_000, 'USD', currency, quote)
        return units, quote

    def _credit(self, order, invoice):
        account = order['account_id']
        purpose = json.loads(order['purpose_json']) if order.get('purpose_json') else None
        with self.store.connect() as db:
            currency = self.wallets._wallet(db, account)['currency']
        route = json.loads(order['route_json'])
        is_bank = route.get('provider') == 'autobank'
        provider = 'autobank' if is_bank else 'mehrgateway'
        provider_name = 'AutoBank' if is_bank else 'MehrGateway'
        if is_bank:
            units = route['base_rial'] * 100_000 if currency == 'IRT' else order['usd_cents'] * 10_000
            fx = route['fx']
        else:
            units, quote = self._settlement(order['usd_cents'], currency)
            fx = quote.details() if quote else None
        now = datetime.now(timezone.utc).isoformat()
        with self.store.connect() as db:
            if purpose:
                self.wallets._serialize(db)
            elif not self.store.is_postgres:
                db.execute('BEGIN IMMEDIATE')
            lock = ' FOR UPDATE' if self.store.is_postgres else ''
            current = db.execute('SELECT * FROM customer_gateway_topups WHERE id=?' + lock, (order['id'],)).fetchone()
            if current['ledger_id'] or current['status'] != 'confirming' or current['invoice_id'] != invoice['id']:
                return False
            wallet = self.wallets.balances.lock_wallet(db, account, now)
            if wallet['currency'] != currency:
                return False
            cash = int(wallet['cash_units'])
            eligible, percent, bonus = traffic_bonus(order['usd_cents'], units, cash, at_ms=invoice['paidAt']) if not purpose else (0,0,0)
            if (not 0 < units <= MAX_MONEY or cash + units > MAX_MONEY
                    or int(wallet['bonus_units']) + bonus > MAX_MONEY):
                db.execute("UPDATE customer_gateway_topups SET status='review' WHERE id=?", (order['id'],))
                self._queue_status(db, order['id'], 'confirming')
                return False
            payment_id = invoice['paymentTxHash'] if is_bank else invoice['id']
            payment_key = provider + ':' + payment_id
            result = self.wallets.balances.adjust(account, {
                'kind': 'credit', 'amount': money(units),
                'reason': f'Confirmed {provider_name} ' + ('checkout ' if purpose else 'wallet top-up ') + invoice['id'],
                'idempotency_key': payment_key,
            }, 'service:' + provider, connection=db)
            bonus_ledger_id = None
            if bonus:
                award = self.wallets.balances.adjust(account, {
                    'kind': 'bonus_credit', 'amount': money(bonus),
                    'reason': f'{provider_name} traffic bonus for ' + invoice['id'],
                    'idempotency_key': payment_key + ':bonus',
                }, 'service:' + provider, connection=db)
                bonus_ledger_id = award['transaction']['id']
            settlement = {
                'usd': usd_price(order['usd_cents']), 'currency': currency, 'units': units,
                'fx': fx,
                'paid_at_ms': invoice['paidAt'],
                'bonus_units': bonus, 'bonus_eligible_units': eligible,
                'bonus_percent': percent, 'bonus_ledger_id': bonus_ledger_id,
            }
            if purpose:
                applied = (self._apply_checkout(db, account, purpose, currency, units, provider, provider_name)
                           if invoice['paidAt']<=invoice['expiresAt'] else None)
                settlement['applied'] = bool(applied)
                settlement['renewal_ledger_id'] = applied
                if applied:
                    settlement['applied_amount'] = money(units)
            if is_bank:
                settlement['base_amount_rial'] = route['base_rial']
                settlement['payable_amount_rial'] = invoice['payable_amount_rial']
            tx = invoice.get('paymentTxHash')
            if isinstance(tx, str) and tx.strip():
                settlement['tx'] = tx
            db.execute("""UPDATE customer_gateway_topups SET status='credited',ledger_id=?,settlement_json=?
                WHERE id=?""", (result['transaction']['id'], json.dumps(settlement), order['id']))
            self._queue_status(db, order['id'], 'confirming')
        return True

    def _apply_checkout(self, db, account, purpose, currency, external, provider, provider_name):
        if currency != purpose['currency']:
            return None
        number, panel_id = purpose['number'], purpose['panel_id']
        key = 'panel-renewal:' + number
        if db.execute('SELECT 1 FROM customer_balance_ledger WHERE account_id=? AND idempotency_key=?',
                      (account,key)).fetchone():
            return None
        try:
            if panel_id not in self.wallets._customer(db, account):
                return None
        except ValueError:
            return None
        result = self.wallets.balances.adjust(account, {'kind':'debit','amount':money(external),
            'panel_id':panel_id,'reason':f'Panel renewal invoice #{number} · {provider_name} checkout',
            'idempotency_key':key}, 'service:' + provider, connection=db)
        return result['transaction']['id']

    def poll(self):
        with self.store.connect() as db:
            ids = [row['id'] for row in db.execute('''SELECT id FROM customer_gateway_topups
                WHERE status IN ('creating','pending','confirming') AND next_check_ms<=?
                ORDER BY next_check_ms,created_ms LIMIT 24''', (clock_ms(),))]
        def refresh(order_id):
            try:
                return 'credited' if self.refresh(order_id, notify_issued=True) else 'checked'
            except (GatewayError, RateUnavailable) as exc:
                print(f'Gateway order {order_id} will retry: {type(exc).__name__}', file=sys.stderr)
                return 'retry'
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(refresh, ids))
        return {'checked': len(ids), 'credited': outcomes.count('credited'), 'retry': outcomes.count('retry')}


def configured():
    return TOKEN_PATH.is_file()


def service(wallets):
    if not configured():
        raise ValueError('gateway_unavailable')
    token = TOKEN_PATH.read_text().strip()
    if not token:
        raise ValueError('gateway_unavailable')
    key = WEBHOOK_KEY_PATH.read_text().strip() if WEBHOOK_KEY_PATH.is_file() else None
    bank = AutoBankClient(**json.loads(AUTOBANK_CONFIG_PATH.read_text()), webhook_key=key) if AUTOBANK_CONFIG_PATH.is_file() else None
    return GatewayTopups(wallets, GatewayClient(token, key), bank)


def dispatch(wallets, action, account, actor, params):
    if action == 'gateway_amount' and not configured():
        return {'status': 'no_draft'}
    topups = service(wallets)
    handlers = {'gateway_begin': topups.begin, 'gateway_amount': topups.amount,
                'gateway_renewal': topups.checkout_renewal, 'gateway_checkout_state': topups.checkout_state,
                'gateway_currencies': topups.currencies, 'gateway_networks': topups.networks,
                'gateway_select': topups.select, 'gateway_check': topups.check,
                'gateway_draft_view': topups.draft_view, 'gateway_invoice_view': topups.invoice_view,
                'gateway_cancel': topups.cancel, 'gateway_history': topups.history}
    try:
        return handlers[action](account, actor, **params)
    except GatewayError as exc:
        raise ValueError('gateway_unavailable') from exc


def main():
    from .config import load_settings
    from .customer_wallet_actions import WalletActions
    from .store import Store

    config = load_settings()
    store = Store(config.database_path, database_url=config.database_url, initialize_schema=False)
    topups = service(WalletActions(store))
    if sys.argv[1:] == ['--init']:
        topups.initialize()
    elif sys.argv[1:] == ['--catalog']:
        routes = topups.catalog()
        print(json.dumps({'routes': len(routes), 'currencies': len({row['symbol'] for row in routes}),
                          'networks': len({row['chain'] for row in routes})}))
    elif sys.argv[1:] == ['--poll']:
        result = topups.poll()
        if result['checked']:
            print(json.dumps(result))
    elif sys.argv[1:] == ['--autobank-webhook-payment']:
        event = json.load(sys.stdin)
        try:
            print(json.dumps({'receipt': topups.autobank_webhook_payment(**event)}))
        except (GatewayError, RateUnavailable):
            print(json.dumps({'retry': True}))
    elif sys.argv[1:] == ['--webhook-payment']:
        event = json.load(sys.stdin)
        try:
            receipt = topups.webhook_payment(event['order_id'], event['invoice_id'])
        except (GatewayError, RateUnavailable):
            print(json.dumps({'retry': True}))
        else:
            print(json.dumps({'receipt': receipt}))
    elif sys.argv[1:] == ['--claim-status-events']:
        print(json.dumps(topups.claim_status_events()))
    elif sys.argv[1:] == ['--finish-status-events']:
        topups.finish_status_events(json.load(sys.stdin))
    else:
        raise SystemExit('unknown MehrGateway command')


if __name__ == '__main__':
    main()
