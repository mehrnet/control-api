"""Experimental loopback-only native lifecycle transport for a shared node.

The native lifecycle service is deliberately opt-in. The Xray gRPC contract and
single-writer handoff are not implemented; do not connect production panels.
"""
import importlib.util
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, '/app')
import server
from identity import NativeIdentity
from marzyar_backend import MarzyarBackend, StaleSnapshot
from marzyar_http import create_server
from marzyar_rest import MarzyarREST


class CanaryNode(server.Node):
    def __init__(self, config_dir, state_dir):
        super().__init__(config_dir, state_dir)
        config = json.loads((config_dir / 'native-canary.json').read_text())
        backend = MarzyarBackend(self, config['mappings'],
                                 identity_prefixes=config.get('identity_prefixes'),
                                 authoritative_ttl=config.get('authoritative_ttl'))
        self.native_backends = {panel: backend for panel in config['mappings']}
        adapter = MarzyarREST(NativeIdentity(config['certificates']), backend)
        native = create_server(('0.0.0.0', 62052), adapter=adapter,
                               certificate=str(config_dir / 'marz-server.crt'),
                               private_key=str(config_dir / 'marz-server.key'),
                               client_ca=str(config_dir / 'native-ca.crt'))
        self.native_server = native
        threading.Thread(target=native.serve_forever, daemon=True).start()
        grpc_options = config.get('grpc')
        if grpc_options:
            from marzyar_grpc import create_server as create_grpc_server
            grpc_server = create_grpc_server(
                '0.0.0.0:62053', identity=adapter.identity, backend=backend,
                certificate=(config_dir / 'marz-server.crt').read_bytes(),
                private_key=(config_dir / 'marz-server.key').read_bytes(),
                client_ca=(config_dir / 'native-ca.crt').read_bytes(),
                controller_quota_enabled=grpc_options.get('controller_quota_enabled') is True,
            )
            grpc_server.start()
            self.grpc_server = grpc_server
        self.isolated_servers = []
        isolated = config.get('isolated_marzyar_endpoints') or {}
        if not isinstance(isolated, dict) or not set(isolated) <= set(config['mappings']):
            raise ValueError('invalid isolated Marzyar endpoints')
        for panel, endpoint in isolated.items():
            from marzyar_grpc import create_server as create_grpc_server
            filename = endpoint['certificate_file']
            if Path(filename).name != filename:
                raise ValueError('invalid isolated certificate filename')
            ca = config_dir / filename
            http_server = create_server(('0.0.0.0', endpoint['http_port']), adapter=adapter,
                                        certificate=str(config_dir / 'marz-server.crt'),
                                        private_key=str(config_dir / 'marz-server.key'), client_ca=str(ca))
            threading.Thread(target=http_server.serve_forever, daemon=True).start()
            grpc_server = create_grpc_server(
                f"0.0.0.0:{endpoint['grpc_port']}", identity=adapter.identity, backend=backend,
                certificate=(config_dir / 'marz-server.crt').read_bytes(),
                private_key=(config_dir / 'marz-server.key').read_bytes(),
                client_ca=ca.read_bytes(), controller_quota_enabled=True)
            grpc_server.start()
            self.isolated_servers.extend((http_server, grpc_server))
        pasar_options = config.get('pasarguard')
        if pasar_options:
            from identity import APIKeyIdentity
            from pasarguard_backend import PasarGuardBackend
            from pasarguard_http import create_server as create_pasar_server
            from pasarguard_rest import PasarGuardREST
            spec = importlib.util.spec_from_file_location('pasar_service', '/native/pasar_service_pb2.py')
            service = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(service)
            pasar_backend = PasarGuardBackend(self, pasar_options['mappings'],
                                             identity_prefixes=pasar_options.get('identity_prefixes'),
                                             authoritative_ttl=pasar_options.get('authoritative_ttl'))
            if set(self.native_backends) & set(pasar_options['mappings']):
                raise ValueError('native panel has multiple adapter owners')
            self.native_backends.update({panel: pasar_backend for panel in pasar_options['mappings']})
            pasar_adapter = PasarGuardREST(APIKeyIdentity(pasar_options['api_keys']),
                                           pasar_backend, service,
                                           controller_quota_enabled=pasar_options.get('controller_quota_enabled') is True)
            pasar_server = create_pasar_server(('0.0.0.0', 62054), adapter=pasar_adapter,
                                               certificate=str(config_dir / 'native-server.crt'),
                                               private_key=str(config_dir / 'native-server.key'))
            self.pasar_server = pasar_server
            threading.Thread(target=pasar_server.serve_forever, daemon=True).start()
            if pasar_options.get('grpc'):
                from pasarguard_grpc import create_server as create_pasar_grpc
                pasar_grpc = create_pasar_grpc(
                    '0.0.0.0:62055', identity=pasar_adapter.identity, backend=pasar_backend,
                    service=service, certificate=(config_dir / 'native-server.crt').read_bytes(),
                    private_key=(config_dir / 'native-server.key').read_bytes(),
                    controller_quota_enabled=pasar_options.get('controller_quota_enabled') is True,
                )
                pasar_grpc.start()
                self.pasar_grpc = pasar_grpc
        if any(value.guard for value in set(self.native_backends.values())):
            threading.Thread(target=self._expire_native_leases, daemon=True).start()

    def _expire_native_leases(self):
        import time
        while True:
            try:
                for backend in set(self.native_backends.values()):
                    backend.expire_leases()
            except Exception:
                # If we cannot enforce a lease, terminate the shared data plane
                # and let the existing process monitor restart the container.
                if self.core.process.poll() is None:
                    self.core.process.terminate()
                return
            time.sleep(1)

    def stats(self):
        result = super().stats()
        for panel, backend in self.native_backends.items():
            observation = backend.observation(panel)
            if observation is not None:
                result['panels'][panel]['native_observation'] = observation
        return result

    def repair_native(self, panel, payload):
        if not isinstance(payload, dict) or set(payload) != {'revision', 'users', 'sources'}:
            raise ValueError('invalid native repair payload')
        backend = self.native_backends.get(panel)
        if backend is None:
            raise ValueError('native adapter is not configured for this panel')
        try:
            backend.repair(panel, payload['revision'], payload['users'], payload['sources'])
        except StaleSnapshot as exc:
            raise server.Conflict(str(exc)) from exc


server.Node = CanaryNode
server.main()
