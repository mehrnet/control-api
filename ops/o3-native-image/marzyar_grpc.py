"""Experimental authenticated panel-scoped subset of the Xray gRPC API.

Requires the Marzyar Xray protocol modules and a gRPC client configured with
its panel's certificate. Statistics are intentionally empty: the existing
controller quota writer must be the sole quota source for this panel.
"""

import ssl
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
    """Prevent panel-native polling from charging controller-delivered quota twice."""
    def __init__(self, identity, backend):
        self.identity, self.backend = identity, backend

    def _authenticate(self, context):
        try:
            pem = context.auth_context().get('x509_pem_cert', [b''])[0]
            return self.identity.identify(ssl.PEM_cert_to_DER_cert(pem.decode('ascii')))
        except (PermissionError, ValueError, UnicodeError):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, 'unknown panel certificate')

    def QueryStats(self, request, context):
        self._authenticate(context)
        return stats_pb2.QueryStatsResponse()

    def GetStats(self, request, context):
        self._authenticate(context)
        return stats_pb2.GetStatsResponse()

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
                  controller_quota_enabled=False):
    if controller_quota_enabled is not True:
        raise ValueError('controller quota delivery must be explicitly enabled')
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8),
                         options=[('grpc.max_receive_message_length', 16 * 1024 * 1024)])
    command_pb2_grpc.add_HandlerServiceServicer_to_server(Handler(identity, backend), server)
    stats_grpc.add_StatsServiceServicer_to_server(ControllerQuotaStats(identity, backend), server)
    credentials = grpc.ssl_server_credentials([(private_key, certificate)], root_certificates=client_ca,
                                              require_client_auth=True)
    if not server.add_secure_port(address, credentials):
        raise OSError('could not bind native gRPC endpoint')
    return server
