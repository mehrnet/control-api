"""Loopback receiver for signed MehrGateway payment events."""
import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import urllib.error
from threading import BoundedSemaphore, Thread
import time

from bot_identity import secondary_is_preferred
from reminders import recipients
from renewal_reminders import finish_gateway_renewal
from wallet import gateway_command, invoice_card, invoice_notice, sync_paid_renewals

PATH = '/hooks/mehrgateway/panelowners'
AUTOBANK_PATH = '/hooks/autobank/panelowners/'
PORT = 48903
KEY_PATH = Path('/etc/padidvpn/secrets/mehrgateway-webhook.key')
MAX_BODY = 64 * 1024
SIGNATURE = re.compile(r't=([0-9]{1,12}),v1=([0-9a-fA-F]{64})')
EXTERNAL_ID = re.compile(r'panelwallet-([0-9a-f]{32})')
INVOICE_ID = re.compile(r'[A-Za-z0-9_-]{1,120}')
ACTOR = re.compile(r'telegram:([1-9][0-9]{0,17})')


def verified_event(raw, signature, key, *, now=None):
    match = SIGNATURE.fullmatch(signature)
    now = int(time.time()) if now is None else now
    if not match or abs(now - int(match[1])) > 300:
        raise PermissionError('invalid signature or timestamp')
    digest = hmac.new(key, match[1].encode() + b'.' + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(digest, match[2].lower()):
        raise PermissionError('invalid signature')
    body = json.loads(raw)
    if not isinstance(body, dict):
        raise ValueError('invalid event')
    if body.get('type') != 'invoice.paid' or body.get('test') is True:
        return None
    invoice = body.get('invoice')
    if not isinstance(invoice, dict):
        raise ValueError('missing invoice')
    order = EXTERNAL_ID.fullmatch(str(invoice.get('externalId') or ''))
    if not order:
        return None
    invoice_id = invoice.get('id')
    if not isinstance(invoice_id, str) or not INVOICE_ID.fullmatch(invoice_id) or body.get('id') != invoice_id:
        raise ValueError('invalid invoice identifier')
    return {'order_id': order[1], 'invoice_id': invoice_id}


def verified_autobank_event(raw, proof, key):
    body = json.loads(raw)
    if not isinstance(body, dict):
        raise ValueError('invalid event')
    invoice = body.get('data')
    if body.get('event') != 'INVOICE_PAID' or not isinstance(invoice, dict):
        return None
    order = EXTERNAL_ID.fullmatch(str(invoice.get('order_id') or ''))
    if not order:
        return None
    expected = hmac.new(key, ('autobank:' + order[1]).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(proof, expected):
        raise PermissionError('invalid AutoBank callback proof')
    invoice_id, account = invoice.get('id'), body.get('account_id')
    if not all(isinstance(v, str) and INVOICE_ID.fullmatch(v) for v in (invoice_id, account)):
        raise ValueError('invalid AutoBank invoice or account')
    return {'order_id': order[1], 'invoice_id': invoice_id, 'account': account}


class PaymentHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *args):
        pass

    def _reply(self, status):
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()

    def do_POST(self):
        if self.path != PATH and not self.path.startswith(AUTOBANK_PATH):
            self._reply(404)
            return
        if not self.server.slots.acquire(blocking=False):
            self._reply(503)
            return
        try:
            self._reply(self._accept())
        finally:
            self.server.slots.release()

    def _accept(self):
        signatures = self.headers.get_all('X-Gateway-Signature') or []
        bank = self.path.startswith(AUTOBANK_PATH)
        if not bank and (len(signatures) != 1 or self.headers.get('X-Gateway-Event') != 'invoice.paid'):
            return 401
        lengths = self.headers.get_all('Content-Length') or []
        if len(lengths) != 1 or self.headers.get('Transfer-Encoding') or not re.fullmatch(r'[0-9]{1,8}', lengths[0]):
            return 400
        length = int(lengths[0])
        if not 0 < length <= MAX_BODY:
            return 413
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                return 400
            event = (verified_autobank_event(raw, self.path.removeprefix(AUTOBANK_PATH), self.server.key)
                     if bank else verified_event(raw, signatures[0], self.server.key))
        except PermissionError:
            return 401
        except (ValueError, UnicodeError, OSError):
            return 400
        if event is None:
            return 204
        coroutine = self.server.process(event, '--autobank-webhook-payment') if bank else self.server.process(event)
        task = asyncio.run_coroutine_threadsafe(coroutine, self.server.loop)
        try:
            return task.result(timeout=9)
        except FutureTimeout:
            # MehrGateway retries, and canonical settlement is idempotent.
            return 503


class PaymentServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, dashboard, key):
        self.dashboard = dashboard
        self.loop = asyncio.get_running_loop()
        self.key = key
        self.slots = BoundedSemaphore(12)
        self.wake = asyncio.Event()
        super().__init__(('127.0.0.1', PORT), PaymentHandler)
        self.thread = Thread(target=self.serve_forever, name='mehrgateway-webhook', daemon=True)

    def start(self):
        self.thread.start()
        self.notifications = asyncio.create_task(self.deliver_events())

    async def close(self):
        await asyncio.to_thread(self.shutdown)
        self.server_close()
        self.notifications.cancel()
        await asyncio.gather(self.notifications, return_exceptions=True)

    async def process(self, event, command='--webhook-payment'):
        try:
            result = await self.dashboard.bot.offload(gateway_command, command, event)
            self.wake.set()
            if result.get('retry'):
                return 503
            return 204
        except Exception as exc:
            self.dashboard.bot.log('MehrGateway webhook settlement deferred: ' + type(exc).__name__)
            return 503

    async def deliver_events(self):
        bot = self.dashboard.bot
        while True:
            self.wake.clear()
            try:
                while events := await bot.offload(gateway_command, '--claim-status-events'):
                    delivered = await asyncio.gather(*(self.update_invoice(event) for event in events))
                    results = [{'id': event['id'], 'lease_ms': event['lease_ms'], 'delivered': sent}
                               for event, sent in zip(events, delivered)]
                    await bot.offload(gateway_command, '--finish-status-events', results)
            except Exception as exc:
                bot.log('MehrGateway invoice status delivery deferred: ' + type(exc).__name__)
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=30)
            except asyncio.TimeoutError:
                pass

    async def update_invoice(self, event):
        bot = self.dashboard.bot
        try:
            view = event['invoice']
            if view.get('purpose')=='renewal' and view['status']=='credited':
                invoice_id = await bot.offload(finish_gateway_renewal, bot, event['account_id'], view)
                if invoice_id is not None:
                    await bot.offload(sync_paid_renewals, bot, invoice_id)
            actor = ACTOR.fullmatch(event['actor_id'])
            if not actor:
                return True
            creator = int(actor[1])
            data = await bot.offload(self.dashboard.read_snapshot)
            customer = next((row for row in data['customers'] if row['id'] == event['account_id']), None)
            if not customer or not customer.get('enabled',True):
                return True
            chats = set(await bot.offload(recipients, bot, customer))
            caption, rows = invoice_card(view, customer)
            notice = invoice_notice(view, customer)
            complete = True
            for chat in sorted(chats):
                try:
                    event_id = event['id'] if chat == creator else f'{event["id"]}:{chat}'
                    messages = self.dashboard.messages
                    secondary = getattr(self.dashboard, 'secondary_messages', None)
                    if secondary:
                        primary_view = await bot.offload(messages.view, chat)
                        secondary_view = await bot.offload(secondary.view, chat)
                        primary_matches = bool(primary_view and primary_view['customer_id'] == customer['id']
                                               and primary_view['invoice_order_id'] == view['id'])
                        secondary_matches = bool(secondary_view and secondary_view['customer_id'] == customer['id']
                                                 and secondary_view['invoice_order_id'] == view['id'])
                        preferred = await bot.offload(secondary_is_preferred, bot, chat)
                        use_secondary = bool(secondary_matches) if primary_matches != secondary_matches else preferred
                        if use_secondary:
                            messages = secondary
                    await messages.deliver_invoice_status(chat, event_id, view, notice, caption, rows,
                                                          customer_id=customer['id'])
                except urllib.error.HTTPError as exc:
                    if exc.code != 403:
                        complete = False
                except (OSError, RuntimeError, ValueError):
                    complete = False
            return complete
        except Exception as exc:
            bot.log('MehrGateway invoice status update deferred: ' + type(exc).__name__)
            return False
