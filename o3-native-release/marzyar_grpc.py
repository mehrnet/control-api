"""Experimental authenticated panel-scoped subset of the Xray gRPC API.

Requires the Marzyar Xray protocol modules and a gRPC client configured with
its panel's certificate. Native usage is opt-in per panel; all other panels
continue to use the controller quota writer.
"""

import ssl
import sqlite3
from concurrent import futures

import grpc
from xray_api.proto.app.proxyman.command import command_pb2, command_pb2_grpc
from xray_api.proto.app.stats.command import command_pb2 as stats_pb2
from xray_api.proto.app.stats.command import command_pb2_grpc as stats_grpc
from xray_api.proto.proxy.vless import account_pb2


class Handler(command_pb2_grpc.HandlerServiceServicer):
    def __init__(self, identity, backend):
        self.identity, self.backend = identity, backend

    def AlterInbound(self, request, context):
        try:
            pem = context.auth_context().get('x509_pem_cert', [b''])[0]
            panel = self.identity.identify(ssl.PEM_cert_to_DER_cert(pem.decode('ascii')))
            if request.tag not in self.backend.mappings[panel]:
                # Marzyar broadcasts updates for all protocol/inbound types
                # to every node. Unmapped panel inbounds are out of scope.
                return command_pb2.AlterInboundResponse()
            operation = request.operation
            if operation.type == command_pb2.AddUserOperation.DESCRIPTOR.full_name:
                add = command_pb2.AddUserOperation.FromString(operation.value)
                if add.user.account.type != account_pb2.Account.DESCRIPTOR.full_name:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'expected VLESS account')
                account = account_pb2.Account.FromString(add.user.account.value)
                if account.flow:
                    context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'VLESS flow is not supported')
                self.backend.alter_user(panel, request.tag, add.user.email, account.id)
            elif operation.type == command_pb2.RemoveUserOperation.DESCRIPTOR.full_name:
                remove = command_pb2.RemoveUserOperation.FromString(operation.value)
                self.backend.alter_user(panel, request.tag, remove.email)
            else:
                context.abort(grpc.StatusCode.UNIMPLEMENTED, 'unsupported inbound operation')
            return command_pb2.AlterInboundResponse()
        except PermissionError:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, 'unknown panel certificate')
        except (ValueError, KeyError, UnicodeError):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'invalid panel user operation')
        except (RuntimeError, OSError):
            context.abort(grpc.StatusCode.UNAVAILABLE, 'shared node state unavailable')


class ControllerQuotaStats(stats_grpc.StatsServiceServicer):
    """Serve panel-scoped usage only for explicitly selected native panels."""
    def __init__(self, identity, backend, usage=None, native_panels=()):
        self.identity, self.backend = identity, backend
        self.usage = usage
        self.native_panels = frozenset(native_panels)

    def _authenticate(self, context):
        try:
            pem = context.auth_context().get('x509_pem_cert', [b''])[0]
            return self.identity.identify(ssl.PEM_cert_to_DER_cert(pem.decode('ascii')))
        except (PermissionError, ValueError, UnicodeError):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, 'unknown panel certificate')

    def QueryStats(self, request, context):
        panel = self._authenticate(context)
        try:
            boundary = self.usage.boundary_status(panel) if self.usage is not None else None
            if not boundary or not boundary['activated'] or boundary.get('delivery_mode', 'native') != 'native':
                return stats_pb2.QueryStatsResponse()
            values = self.usage.read(panel, reset=request.reset, pattern=request.pattern)
            return stats_pb2.QueryStatsResponse(stat=[stats_pb2.Stat(
                name=f'user>>>{user}>>>traffic>>>{direction}', value=value)
                for user, direction, value in values])
        except (RuntimeError, ValueError, OSError, sqlite3.Error):
            context.abort(grpc.StatusCode.UNAVAILABLE, 'shared node usage unavailable')

    def GetStats(self, request, context):
        panel = self._authenticate(context)
        try:
            boundary = self.usage.boundary_status(panel) if self.usage is not None else None
            if not boundary or not boundary['activated'] or boundary.get('delivery_mode', 'native') != 'native':
                return stats_pb2.GetStatsResponse()
            values = self.usage.read(panel, reset=request.reset, pattern=request.name, exact=True)
            if not values:
                return stats_pb2.GetStatsResponse()
            user, direction, value = values[0]
            return stats_pb2.GetStatsResponse(stat=stats_pb2.Stat(
                name=f'user>>>{user}>>>traffic>>>{direction}', value=value))
        except (RuntimeError, ValueError, OSError, sqlite3.Error):
            context.abort(grpc.StatusCode.UNAVAILABLE, 'shared node usage unavailable')

    def GetSysStats(self, request, context):
        panel = self._authenticate(context)
        try:
            values = self.backend.core_stats(panel)
            fields = stats_pb2.SysStatsResponse.DESCRIPTOR.fields_by_name
            if any(type(values.get(name)) is not int or values[name] < 0 for name in fields):
                raise ValueError('invalid Xray system statistics')
            return stats_pb2.SysStatsResponse(**{name: values[name] for name in fields})
        except (RuntimeError, ValueError, OSError):
            context.abort(grpc.StatusCode.UNAVAILABLE, 'shared node state unavailable')


def create_server(address, *, identity, backend, certificate, private_key, client_ca,
                  controller_quota_enabled=False, usage=None, native_panels=()):
    native_panels = frozenset(native_panels)
    if controller_quota_enabled is not True and not native_panels:
        raise ValueError('controller quota delivery must be explicitly enabled')
    if native_panels and (usage is None or not native_panels <= set(backend.mappings)):
        raise ValueError('native usage requires configured panel checkpoints')
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8),
                         options=[('grpc.max_receive_message_length', 16 * 1024 * 1024)])
    command_pb2_grpc.add_HandlerServiceServicer_to_server(Handler(identity, backend), server)
    stats_grpc.add_StatsServiceServicer_to_server(
        ControllerQuotaStats(identity, backend, usage, native_panels), server)
    credentials = grpc.ssl_server_credentials([(private_key, certificate)], root_certificates=client_ca,
                                              require_client_auth=True)
    if not server.add_secure_port(address, credentials):
        raise OSError('could not bind native gRPC endpoint')
    return server
