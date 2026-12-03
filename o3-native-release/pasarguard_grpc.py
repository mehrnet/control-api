"""Experimental PasarGuard node protocol over authenticated TLS gRPC."""

import json
import sqlite3
from concurrent import futures
import grpc
from pasarguard_backend import system_stats_fields, user_stats

MAX_USERS = 100_000


class PasarGuardGRPC:
    def __init__(self, identity, backend, service, *, controller_quota_enabled=False, usage=None, native_panels=()):
        self.native_panels = frozenset(native_panels)
        self.usage = usage
        if controller_quota_enabled is not True and not self.native_panels:
            raise ValueError('controller quota delivery must be explicitly enabled')
        if self.native_panels and (usage is None or not self.native_panels <= set(backend.mappings)):
            raise ValueError('native usage requires configured panel checkpoints')
        self.identity, self.backend, self.service = identity, backend, service

    def _panel(self, context):
        keys = [item.value for item in context.invocation_metadata() if item.key.lower() == 'x-api-key']
        if len(keys) != 1:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, 'one API key is required')
        try:
            return self.identity.authenticate(keys[0])
        except PermissionError:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, 'invalid API key')

    def _invoke(self, context, fn):
        try:
            return fn()
        except (ValueError, KeyError, TypeError):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'invalid panel request')
        except (RuntimeError, OSError, sqlite3.Error):
            context.abort(grpc.StatusCode.UNAVAILABLE, 'shared node state unavailable')

    def Start(self, request, context):
        panel = self._panel(context)
        def apply():
            if request.type != self.service.XRAY:
                raise ValueError('only Xray backends are supported')
            if len(request.users) > MAX_USERS:
                raise ValueError('too many users')
            self.backend.start_users(panel, json.loads(request.config), request.users,
                                     request.exclude_inbounds)
            return self.service.BaseInfoResponse(started=True, core_version=self.backend.core_version(),
                                                 node_version='0.2.0')
        return self._invoke(context, apply)

    def Stop(self, request, context):
        panel = self._panel(context)
        self._invoke(context, lambda: self.backend.stop(panel))
        return self.service.Empty()

    def GetBaseInfo(self, request, context):
        panel = self._panel(context)
        return self.service.BaseInfoResponse(started=self.backend.started(panel),
            core_version=self.backend.core_version(), node_version='0.2.0')

    def GetStats(self, request, context):
        panel = self._panel(context)
        def stats():
            boundary = self.usage.boundary_status(panel) if self.usage is not None else None
            if not boundary or not boundary['activated'] or boundary.get('delivery_mode', 'native') != 'native':
                return self.service.StatResponse()
            return user_stats(self.service, self.usage, panel, request)
        return self._invoke(context, stats)

    def GetBackendStats(self, request, context):
        panel = self._panel(context)
        stats = self._invoke(context, lambda: self.backend.backend_stats(panel))
        return self._invoke(context, lambda: self.service.BackendStatsResponse(
            **system_stats_fields(self.service, stats)))

    def SyncUsers(self, request, context):
        panel = self._panel(context)
        if len(request.users) > MAX_USERS:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, 'too many users')
        self._invoke(context, lambda: self.backend.sync_users(panel, request.users))
        return self.service.Empty()

    def SyncUser(self, requests, context):
        panel = self._panel(context)
        users = []
        for user in requests:
            users.append(user)
            if len(users) > MAX_USERS:
                context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, 'too many users')
        self._invoke(context, lambda: self.backend.sync_users(panel, users))
        return self.service.Empty()

    def SyncUsersChunked(self, requests, context):
        panel = self._panel(context)
        users, expected, finished = [], 0, False
        for chunk in requests:
            if finished or chunk.index != expected:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'invalid chunk order')
            users.extend(chunk.users)
            if len(users) > MAX_USERS:
                context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, 'too many users')
            expected += 1
            finished = chunk.last
        if not finished:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'incomplete chunk stream')
        self._invoke(context, lambda: self.backend.sync_users(panel, users))
        return self.service.Empty()


def create_server(address, *, identity, backend, service, certificate, private_key,
                  controller_quota_enabled=False, usage=None, native_panels=()):
    api = PasarGuardGRPC(identity, backend, service, controller_quota_enabled=controller_quota_enabled,
                         usage=usage, native_panels=native_panels)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8),
                         options=[('grpc.max_receive_message_length', 16 * 1024 * 1024)])
    definitions = {
        'Start': (api.Start, service.Backend, False), 'Stop': (api.Stop, service.Empty, False),
        'GetBaseInfo': (api.GetBaseInfo, service.Empty, False),
        'GetBackendStats': (api.GetBackendStats, service.Empty, False),
        'GetStats': (api.GetStats, service.StatRequest, False),
        'SyncUsers': (api.SyncUsers, service.Users, False),
        'SyncUser': (api.SyncUser, service.User, True),
        'SyncUsersChunked': (api.SyncUsersChunked, service.UsersChunk, True),
    }
    methods = {}
    for name, (handler, message, streaming) in definitions.items():
        factory = grpc.stream_unary_rpc_method_handler if streaming else grpc.unary_unary_rpc_method_handler
        methods[name] = factory(handler, request_deserializer=message.FromString,
                                response_serializer=lambda result: result.SerializeToString())
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler('service.NodeService', methods),))
    credentials = grpc.ssl_server_credentials([(private_key, certificate)])
    if not server.add_secure_port(address, credentials):
        raise OSError('could not bind PasarGuard gRPC endpoint')
    return server
