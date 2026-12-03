"""Panel-scoped Marzyar lifecycle protocol, independent of HTTP transport.

The transport must enforce mTLS and provide the verified peer DER certificate.
The backend must serialize and durably apply each panel's intended user state.
No operation in this module may restart or stop the shared Xray process.
"""

import json
import sqlite3
import time
from identity import NativeIdentity
from marzyar_backend import StaleSnapshot

MAX_CONFIG_BYTES = 16 * 1024 * 1024


class MarzyarREST:
    def __init__(self, identity: NativeIdentity, backend):
        self.identity = identity
        self.backend = backend

    def request(self, certificate: bytes, path: str, payload: dict) -> tuple[int, dict]:
        if not isinstance(payload, dict):
            return 400, {'detail': 'Expected an object'}
        try:
            if path == '/connect':
                return 200, {'session_id': self.identity.connect(certificate)}
            panel = self.identity.authenticate(certificate, payload.get('session_id'))
        except PermissionError:
            return 401, {'detail': 'Unauthorized'}
        try:
            if path == '/ping':
                return 200, {'status': 'ok'}
            if path == '/mapping':
                return 200, {'identity_prefix': self.backend.prefixes.get(panel, ''),
                             'source_tags': self.backend.mappings[panel]}
            if path == '/quota/claim':
                return 200, self.backend.native_usage.claim_batch(panel)
            if path == '/quota/clock':
                return 200, {'time_ms': time.time_ns() // 1_000_000}
            if path == '/quota/ack':
                self.backend.native_usage.ack_batch(panel, payload['batch_id'])
                return 200, {'acknowledged': True}
            if path == '/observe':
                observation = self.backend.observation(panel)
                if observation is None:
                    return 503, {'detail': 'Panel state is not available; retry'}
                return 200, {'observation': observation}
            if path == '/reconcile':
                self.backend.repair(panel, payload['observation'], payload['users'], payload['sources'], direct=True)
                return 200, {'reconciled': True}
            if path == '/':
                return 200, {'started': self.backend.started(panel),
                             'core_version': self.backend.core_version()}
            if path in ('/start', '/restart'):
                config = payload.get('config')
                if not isinstance(config, str) or len(config.encode('utf-8')) > MAX_CONFIG_BYTES:
                    return 400, {'detail': 'Invalid configuration'}
                config = json.loads(config)
                if not isinstance(config, dict) or not isinstance(config.get('inbounds'), list):
                    return 400, {'detail': 'Invalid configuration'}
                # Backend must durably apply the panel projection, not restart Xray.
                self.backend.start(panel, config)
                return 200, {'started': True}
            if path == '/stop':
                self.backend.stop(panel)
                return 200, {'started': False}
            if path == '/disconnect':
                self.identity.disconnect(certificate, payload['session_id'])
                return 200, {'status': 'disconnected'}
            return 404, {'detail': 'Unknown endpoint'}
        except StaleSnapshot:
            return 409, {'detail': 'Panel state changed; retry'}
        except (ValueError, UnicodeError, KeyError):
            return 400, {'detail': 'Invalid request'}
        except (RuntimeError, OSError, sqlite3.Error):
            return 503, {'detail': 'Panel state is not available; retry'}
