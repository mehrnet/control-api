"""Experimental PasarGuard protobuf-over-HTTPS adapter.

All access must pass TLS and a panel-specific API key. It is not production
ready until a single-writer handoff, quota source cutover, and client tests pass.
"""

import json
import sqlite3
import time
from google.protobuf.message import DecodeError
from pasarguard_backend import system_stats_fields, user_stats
from marzyar_backend import StaleSnapshot

MAX_BODY = 16 * 1024 * 1024
MAX_USERS = 100_000


def parse_chunks(body, service):
    users, offset, expected, finished = [], 0, 0, False
    while offset < len(body):
        value = shift = 0
        while True:
            if offset >= len(body) or shift >= 35:
                raise ValueError('invalid protobuf frame')
            byte = body[offset]
            offset += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                break
            shift += 7
        if value > MAX_BODY or offset + value > len(body) or finished:
            raise ValueError('truncated or trailing protobuf frame')
        chunk = service.UsersChunk.FromString(body[offset:offset + value])
        offset += value
        if chunk.index != expected:
            raise ValueError('out-of-order protobuf frame')
        expected += 1
        finished = chunk.last
        users.extend(chunk.users)
        if len(users) > MAX_USERS:
            raise ValueError('too many users')
    if not finished:
        raise ValueError('incomplete protobuf stream')
    return users


class PasarGuardREST:
    def __init__(self, identity, backend, service, *, controller_quota_enabled=False, usage=None, native_panels=()):
        self.native_panels = frozenset(native_panels)
        self.usage = usage
        if controller_quota_enabled is not True and not self.native_panels:
            raise ValueError('controller quota delivery must be explicitly enabled')
        if self.native_panels and (usage is None or not self.native_panels <= set(backend.mappings)):
            raise ValueError('native usage requires configured panel checkpoints')
        self.identity, self.backend, self.service = identity, backend, service

    def request(self, key, method, path, body=b''):
        try:
            panel = self.identity.authenticate(key)
        except PermissionError:
            return 401, b'', 'application/x-protobuf'
        if len(body) > MAX_BODY:
            return 413, b'', 'application/x-protobuf'
        try:
            s = self.service
            if method == 'POST' and path == '/o3/mapping':
                value = {'identity_prefix': self.backend.prefixes.get(panel, ''),
                         'source_tags': self.backend.mappings[panel]}
                return 200, json.dumps(value).encode(), 'application/json'
            if method == 'POST' and path == '/o3/quota/claim':
                return 200, json.dumps(self.usage.claim_batch(panel)).encode(), 'application/json'
            if method == 'POST' and path == '/o3/quota/clock':
                return 200, json.dumps({'time_ms': time.time_ns() // 1_000_000}).encode(), 'application/json'
            if method == 'POST' and path == '/o3/quota/ack':
                payload = json.loads(body)
                self.usage.ack_batch(panel, payload['batch_id'])
                return 200, b'{"acknowledged":true}', 'application/json'
            if method == 'POST' and path == '/o3/observe':
                observation = self.backend.observation(panel)
                if observation is None:
                    return 503, b'{}', 'application/json'
                return 200, json.dumps({'observation': observation}).encode(), 'application/json'
            if method == 'POST' and path == '/o3/reconcile':
                payload = json.loads(body)
                self.backend.repair(panel, payload['observation'], payload['users'], payload['sources'], direct=True)
                return 200, b'{"reconciled":true}', 'application/json'
            if method == 'GET' and path == '/':
                return 200, b'{}', 'application/json'
            if method == 'GET' and path == '/info':
                reply = s.BaseInfoResponse(started=self.backend.started(panel),
                    core_version=self.backend.core_version(), node_version='0.2.0')
            elif method == 'GET' and path == '/stats/backend':
                stats = self.backend.backend_stats(panel)
                reply = s.BackendStatsResponse(**system_stats_fields(s, stats))
            elif method == 'POST' and path == '/start':
                request = s.Backend.FromString(body)
                if request.type != s.XRAY:
                    raise ValueError('only Xray backends are supported')
                self.backend.start_users(panel, json.loads(request.config), request.users,
                                         request.exclude_inbounds)
                reply = s.BaseInfoResponse(started=True, core_version=self.backend.core_version(),
                                           node_version='0.2.0')
            elif method == 'PUT' and path == '/stop':
                self.backend.stop(panel)
                reply = s.Empty()
            elif method == 'PUT' and path in ('/users/sync', '/user/sync'):
                request = (s.Users if path == '/users/sync' else s.User).FromString(body)
                self.backend.sync_users(panel, request.users if path == '/users/sync' else [request])
                reply = s.Empty()
            elif method == 'PUT' and path == '/users/sync/chunked':
                self.backend.sync_users(panel, parse_chunks(body, s))
                reply = s.Empty()
            elif method == 'GET' and path == '/stats':
                stats_request = s.StatRequest.FromString(body)
                boundary = self.usage.boundary_status(panel) if self.usage is not None else None
                reply = (user_stats(s, self.usage, panel, stats_request)
                         if boundary and boundary['activated'] and boundary.get('delivery_mode', 'native') == 'native'
                         else s.StatResponse())
            else:
                return 404, b'', 'application/x-protobuf'
            return 200, reply.SerializeToString(), 'application/x-protobuf'
        except StaleSnapshot:
            return 409, b'{}', 'application/json'
        except (ValueError, KeyError, TypeError, DecodeError):
            return 400, b'', 'application/x-protobuf'
        except (RuntimeError, OSError, sqlite3.Error):
            return 503, b'', 'application/x-protobuf'
