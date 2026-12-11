"""PadidVPN billing API for the customer web app.

Owns customer links, reminders, renewals and wallet reads without importing
Telegram bot transport modules or the bot database.
"""
from contextlib import contextmanager
from datetime import date
import json
import os
from pathlib import Path
import re
import socketserver
import sys

import reminders
import renewal_reminders as renewals
import wallet
from snapshot import read_snapshot
from state import connect
from webdb import connect as web_connect

SOCKET = Path(os.environ.get('PADIDVPN_API_SOCKET', '/run/padidvpn/workspace.sock'))

PANEL_FIELDS = ('panel_id', 'name', 'adapter', 'status', 'renewal', 'live', 'billed_bytes',
                'total_bytes', 'charged', 'currency', 'package_prices', 'reconciled_at')
PAGE = {'page': 'page?'}
ORDER = {'order_id': 'key'}
GATEWAY_KEY = {'order_id': 'key', 'key': 'key'}
WALLET = {
    'wallet': {}, 'weekly_costs': {}, 'transactions': PAGE, 'transfer_history': PAGE,
    'gateway_history': PAGE, 'transaction': {'transaction_id': 'key'},
    'prepare_transfer': {'recipient': 'key', 'amount': 'amount'},
    'confirm_transfer': {'operation': 'key'}, 'transfer_preview': {'operation': 'key'},
    'gateway_begin': {'amount': 'amount'},
    'gateway_currencies': ORDER, 'gateway_networks': GATEWAY_KEY, 'gateway_select': GATEWAY_KEY,
    'gateway_invoice_view': ORDER, 'gateway_cancel': ORDER, 'gateway_check': ORDER,
}


billing_db = connect


class Rejected(ValueError):
    pass


def linked_users(customer):
    with billing_db() as db:
        billing = {str(row[0]) for row in db.execute(
            'SELECT telegram_id FROM telegram_customer_links WHERE customer_id=?', (customer,))}
    with web_connect() as db:
        vpn = {row[0] for row in db.execute('''SELECT telegram_id FROM telegram_links
            JOIN accounts ON accounts.id=telegram_links.account_id WHERE customer_ref=?''', (customer,))}
    return sorted(billing & vpn)


def verify_args(params, schema):
    if not isinstance(params, dict) or set(params) - schema.keys():
        raise Rejected('invalid_parameters')
    rules = {
        'page': lambda value: type(value) is int and 1 <= value <= 10000,
        'key': lambda value: isinstance(value, str) and re.fullmatch(r'[\w.:-]{1,128}', value, re.ASCII),
        'amount': lambda value: isinstance(value, str) and re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,6})?', value),
        'bool': lambda value: type(value) is bool,
        'days': lambda value: type(value) is int and value in renewals.LEAD_DAYS,
        'kind': lambda value: value in ('cash', 'runway'),
        'list': lambda value: isinstance(value, list) and len(value) <= 8 and all(type(x) is int for x in value),
        'invoice': lambda value: isinstance(value, str) and re.fullmatch(r'R-[0-9]{6,15}', value),
    }
    if any(not rules[rule.rstrip('?')](params.get(key)) for key, rule in schema.items()
           if key in params or not rule.endswith('?')):
        raise Rejected('invalid_parameters')
    return params


def reminders_action(bot, account, panels, telegram, action, params):
    if action == 'reminder_rules':
        rules = reminders.configured_rules(bot, account)
        return {'cash': rules['cash'], 'runway': rules['runway'],
                'invoices': {p['panel_id']: sorted(renewals.active_rules(bot, account, p['panel_id'])) for p in panels}}
    if action == 'set_mute':
        if telegram is None:
            raise Rejected('telegram_required')
        muted = verify_args(params, {'muted': 'bool'})['muted']
        reminders.set_muted(bot, telegram, account, muted)
        return {'muted': muted}
    if action == 'invoice_reminder':
        args = verify_args(params, {'panel_id': 'key', 'days': 'days', 'enabled': 'bool'})
        if args['panel_id'] not in {p['panel_id'] for p in panels}:
            raise Rejected('panel_unavailable')
        renewals.set_rule(bot, account, args['panel_id'], args['days'], args['enabled'])
        return {'saved': True}
    args = verify_args(params, {'kind': 'kind', 'thresholds': 'list'})
    bounds = (1, 999_999_999_999_999) if args['kind'] == 'cash' else (5, 43_200)
    if any(not bounds[0] <= value <= bounds[1] for value in args['thresholds']):
        raise Rejected('invalid_parameters')
    reminders.save_rules(bot, account, args['kind'], set(args['thresholds']))
    return {'saved': True}


def wallet_result(response):
    receipt = response.get('result')
    if isinstance(receipt, dict) and receipt.get('error'):
        return {'error': receipt['error'], 'details': receipt}
    return response


def invoice_action(bot, account, panels, uid, action, params):
    if action == 'invoices':
        page = verify_args(params, PAGE).get('page', 1)
        rows, page, last = renewals.invoice_history(bot, account, panels, page)
        return {'result': {'rows': rows, 'page': page, 'last': last}}
    number = verify_args(params, {'number': 'invoice'})['number']
    invoice_id = int(number[2:])
    record = renewals.invoice_by_id(bot, account, panels, invoice_id)
    if record is None:
        raise Rejected('invoice_unavailable')
    if action == 'invoice':
        return {'result': record}
    if uid is None:
        raise Rejected('linked_identity_required')
    mode = 'wallet' if action == 'invoice_pay' else 'direct'
    job = renewals.reserve_payment(bot, account, panels, invoice_id, uid, mode)
    if not job or job['payment_actor_id'] != uid:
        raise Rejected('invoice_payment_pending_or_closed')
    if mode == 'wallet':
        receipt = wallet.settle_renewal(bot, job)
        return wallet_result({'result': receipt or {'payment_pending': True}})
    return wallet.call_wallet('gateway_renewal', account, uid, {p['panel_id'] for p in panels}, False,
                              order_id=job['payment_attempt'], invoice_number=number,
                              panel_id=job['panel_id'], amount=job['price_usd'].replace(',', ''))


def admin_action(request, snapshot, bot):
    owner = request.get('ownerAccount')
    with web_connect() as db:
        allowed = db.execute('SELECT telegram_id FROM account_owners WHERE account_id=?', (owner,)).fetchone()
        if not allowed or request.get('telegramId') not in (None, allowed[0]):
            raise Rejected('owner_required')
        accounts = {row[0]: row[1] for row in db.execute('SELECT id,customer_ref FROM accounts')}
    customers = {c['id']: c for c in snapshot['customers'] if c.get('enabled', True)}
    if request['action'] == 'admin_accounts':
        return {'result': [{'id': id, 'name': customers[ref]['name']}
                           for id, ref in accounts.items() if ref in customers]}
    target = verify_args(request['params'], {'id': 'key'})['id']
    customer = customers.get(accounts.get(target))
    if customer is None:
        raise Rejected('customer_unavailable')
    ref = customer['id']
    panels = customer['wallet']['panels']
    rows, _, _ = renewals.invoice_history(bot, ref, panels)
    billing = {key: customer['wallet'].get(key) for key in ('cash', 'bonus', 'currency')}
    return {'result': {'name': customer['name'], **billing, 'invoices': rows,
                        'panels': [{k: p.get(k) for k in PANEL_FIELDS} for p in panels]}}




class BotShim:
    """Minimal identity surface used by wallet renewal settlement."""

    def __init__(self, snapshot):
        self._snapshot = snapshot

    def customer_id(self, uid):
        return customer_id(uid)

    def assigned_panels(self, uid):
        return assigned_panels(uid)


def dispatch(request):
    action, account, params = request.get('action'), request.get('customer'), request.get('params')
    tg = request.get('telegramId')
    if not isinstance(account, str) or not isinstance(action, str) or not isinstance(params, dict):
        raise Rejected('invalid_parameters')
    snapshot = read_snapshot()
    bot = BotShim(snapshot)
    if action in ('admin_accounts', 'admin_billing'):
        return admin_action(request, snapshot, bot)
    customer = next((c for c in snapshot['customers'] if c['id'] == account and c.get('enabled', True)), None)
    if customer is None:
        raise Rejected('customer_unavailable')
    users = linked_users(account)
    if tg is not None and tg not in users:
        raise Rejected('customer_unavailable')
    telegram = int(tg) if tg else None
    uid = telegram if telegram is not None else (int(users[0]) if len(users) == 1 else None)
    panels = customer['wallet']['panels']
    if action == 'overview':
        return {'result': {
            'name': customer['name'], 'telegram': telegram is not None,
            'personalMute': reminders.is_muted(bot, telegram, account) if telegram is not None else None,
            'panels': [{k: p.get(k) for k in PANEL_FIELDS} for p in panels],
            'subscriptionsAvailable': False, 'purchasesAvailable': False,
        }}
    if action in ('reminder_rules', 'save_reminder', 'invoice_reminder', 'set_mute'):
        return {'result': reminders_action(bot, account, panels, telegram, action, params)}
    if action in ('invoices', 'invoice', 'invoice_pay', 'invoice_checkout'):
        return invoice_action(bot, account, panels, uid, action, params)
    if action not in WALLET:
        raise Rejected('unsupported_action')
    if uid is None:
        raise Rejected('linked_identity_required')
    schema = WALLET[action]
    if action == 'weekly_costs':
        verify_args(params, PAGE)
        params = {}
    if action in ('prepare_transfer', 'confirm_transfer'):
        params = {**verify_args(params, schema), 'report_shortfall': True}
    else:
        params = verify_args(params, schema)
    return wallet_result(wallet.call_wallet(action, account, uid, {p['panel_id'] for p in panels}, False, **params))


def date_json(value):
    if isinstance(value, date):
        return value.isoformat()
    raise TypeError('Unexpected controller response')


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(25)
        try:
            line = self.rfile.readline(16_385)
            if len(line) > 16_384 or not line.endswith(b'\n'):
                return
            result = dispatch(json.loads(line))
        except Rejected as error:
            result = {'error': str(error)}
        except Exception as error:
            print('VPN workspace operation failed:', type(error).__name__, flush=True)
            result = {'error': 'workspace_unavailable'}
        try:
            self.wfile.write(json.dumps(result, ensure_ascii=False, default=date_json).encode() + b'\n')
        except OSError:
            pass


def customer_id(uid):
    with billing_db() as db:
        row = db.execute('SELECT customer_id FROM telegram_customer_links WHERE telegram_id=?', (uid,)).fetchone()
        return row[0] if row else None


def assigned_panels(uid):
    account = customer_id(uid)
    return [panel['panel_id'] for customer in read_snapshot()['customers']
            if customer['id'] == account and customer.get('enabled', True)
            for panel in customer['wallet']['panels']]


if __name__ == '__main__':
    SOCKET.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(SOCKET), Handler) as server:
        os.chown(SOCKET, 0, 65532)
        SOCKET.chmod(0o660)
        server.daemon_threads = True
        server.serve_forever()
