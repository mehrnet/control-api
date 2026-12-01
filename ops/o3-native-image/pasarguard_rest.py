"""Experimental PasarGuard protobuf-over-HTTPS adapter.

All access must pass TLS and a panel-specific API key. It is not production
ready until a single-writer handoff, quota source cutover, and client tests pass.
"""

import json
from google.protobuf.message import DecodeError
from pasarguard_backend import system_stats_fields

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
    def __init__(self, identity, backend, service, *, controller_quota_enabled=False):
        if controller_quota_enabled is not True:
            raise ValueError('controller quota delivery must be explicitly enabled')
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
                s.StatRequest.FromString(body)
                reply = s.StatResponse()
            else:
                return 404, b'', 'application/x-protobuf'
            return 200, reply.SerializeToString(), 'application/x-protobuf'
        except (ValueError, KeyError, TypeError, DecodeError):
            return 400, b'', 'application/x-protobuf'
        except (RuntimeError, OSError):
            return 503, b'', 'application/x-protobuf'
