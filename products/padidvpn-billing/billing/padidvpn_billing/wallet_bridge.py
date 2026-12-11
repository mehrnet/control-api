#!/usr/bin/env python3
"""Private controller-side request loop for wallet and payment menus."""
import json
import os
from pathlib import Path
import socketserver
import sys

from .config import load_settings
from .customer_fx import RateUnavailable
from .customer_gateway_topups import GatewayError, service
from .customer_wallet_actions import WalletActions, handle_request
from .store import Store

SOCKET = Path('/app/panel-wallet-ipc/wallet.sock')


def gateway_request(actions, command, payload):
    topups = service(actions)
    if command == '--claim-status-events':
        return topups.claim_status_events()
    if command == '--finish-status-events':
        return topups.finish_status_events(payload)
    if command == '--autobank-webhook-payment':
        try:
            return {'receipt': topups.autobank_webhook_payment(**payload)}
        except (GatewayError, RateUnavailable):
            return {'retry': True}
    if command == '--webhook-payment':
        try:
            return {'receipt': topups.webhook_payment(payload['order_id'], payload['invoice_id'])}
        except (GatewayError, RateUnavailable):
            return {'retry': True}
    raise ValueError('unsupported gateway command')


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(20)
        try:
            request = json.loads(self.rfile.readline(256 * 1024))
            if 'wallet' in request:
                value = handle_request(self.server.actions, request['wallet'])
            else:
                value = gateway_request(self.server.actions, request['gateway'], request.get('payload'))
            result = {'value': value}
        except Exception as error:
            print('Wallet bridge error:', type(error).__name__, flush=True)
            result = {'bridge_error': True}
        try:
            self.wfile.write(json.dumps(result).encode() + b'\n')
        except OSError:
            pass


def main():
    os.umask(0o077)
    cfg = load_settings()
    store = Store(cfg.database_path, database_url=cfg.database_url, initialize_schema=False)
    SOCKET.parent.mkdir(mode=0o700, exist_ok=True)
    SOCKET.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(SOCKET), Handler) as server:
        server.daemon_threads = True
        server.actions = WalletActions(store)
        server.timeout = 1
        inode = SOCKET.stat().st_ino
        while SOCKET.exists() and SOCKET.stat().st_ino == inode:
            server.handle_request()


if __name__ == '__main__':
    main()
