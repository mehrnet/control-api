"""Experimental panel-scoped subset of the Xray gRPC API.

Two authentication modes are supported:

* client-certificate mode (shared port) for clients that present the panel
  certificate;
* dedicated-port mode for stock Marzyar clients that do not present a client
  certificate. The per-panel port selects the panel; an optional source-IP
  allowlist can be supplied for operators that want it.

Native usage is opt-in per panel; all other panels continue to use the
controller quota writer.
"""

import ssl
import sqlite3
import ipaddress
from concurrent import futures

import grpc
from xray_api.proto.app.proxyman.command import command_pb2, command_pb2_grpc
from xray_api.proto.app.stats.command import command_pb2 as stats_pb2
from xray_api.proto.app.stats.command import command_pb2_grpc as stats_grpc
from xray_api.proto.proxy.vless import account_pb2


def panel_identity(context, identity, fixed_panel=None, allowed_sources=()):
    if fixed_panel is None:
        pem = context.auth_context().get('x509_pem_cert', [b''])[0]
        return identity.identify(ssl.PEM_cert_to_DER_cert(pem.decode('ascii')))
    # Stock Marzyar gRPC does not present its client certificate. A dedicated
    # per-panel port is the panel identity in that mode; an optional source-IP
    # allowlist can add a network gate for operators that need one.
    if not allowed_sources:
        return fixed_panel
    peer = context.peer()
    if not peer.startswith('ipv4:'):
        raise PermissionError('native gRPC peer is not IPv4')
    address = ipaddress.ip_address(peer[5:].rsplit(':', 1)[0])
    if not any(address in network for network in allowed_sources):
        raise PermissionError('native gRPC source is not authorized')
    return fixed_panel


class Handler(command_pb2_grpc.HandlerServiceServicer):
    def __init__(self, identity, backend, fixed_panel=None, allowed_sources=()):
        self.identity, self.backend = identity, backend
        self.fixed_panel, self.allowed_sources = fixed_panel, allowed_sources

    def AlterInbound(self, request, context):
        try:
            panel = panel_identity(context, self.identity, self.fixed_panel, self.allowed_sources)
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
    def __init__(self, identity, backend, usage=None, native_panels=(), fixed_panel=None, allowed_sources=()):
        self.identity, self.backend = identity, backend
        self.usage = usage
        self.native_panels = frozenset(native_panels)
        self.fixed_panel, self.allowed_sources = fixed_panel, allowed_sources

    def _authenticate(self, context):
        try:
            return panel_identity(context, self.identity, self.fixed_panel, self.allowed_sources)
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
                  controller_quota_enabled=False, usage=None, native_panels=(),
                  fixed_panel=None, allowed_sources=()):
    native_panels = frozenset(native_panels)
    if controller_quota_enabled is not True and not native_panels:
        raise ValueError('controller quota delivery must be explicitly enabled')
    if native_panels and (usage is None or not native_panels <= set(backend.mappings)):
        raise ValueError('native usage requires configured panel checkpoints')
    if fixed_panel is not None:
        if fixed_panel not in backend.mappings:
            raise ValueError('fixed panel is not configured')
        if not isinstance(allowed_sources, (list, tuple)):
            raise ValueError('authorized source networks must be a list')
        try:
            allowed_sources = tuple(ipaddress.ip_network(value, strict=True) for value in allowed_sources)
        except ValueError as exc:
            raise ValueError('invalid authorized native gRPC source') from exc
        if allowed_sources and any(network.version != 4 or network.prefixlen != 32 for network in allowed_sources):
            raise ValueError('native gRPC requires explicit IPv4 host addresses')
    elif allowed_sources:
        raise ValueError('source restrictions require a dedicated panel')
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8),
                         options=[('grpc.max_receive_message_length', 16 * 1024 * 1024)])
    command_pb2_grpc.add_HandlerServiceServicer_to_server(Handler(identity, backend, fixed_panel, allowed_sources), server)
    stats_grpc.add_StatsServiceServicer_to_server(
        ControllerQuotaStats(identity, backend, usage, native_panels, fixed_panel, allowed_sources), server)
    credentials = grpc.ssl_server_credentials([(private_key, certificate)], root_certificates=client_ca,
                                              require_client_auth=fixed_panel is None)
    if not server.add_secure_port(address, credentials):
        raise OSError('could not bind native gRPC endpoint')
    return server
