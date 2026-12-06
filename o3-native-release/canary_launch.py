"""Opt-in native panel adapters for a shared Xray node.

Deployment and quota handoff require the safeguards documented in README.md.
"""
import importlib.util
import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, '/app')
import server
from identity import NativeIdentity
from marzyar_backend import MarzyarBackend, StaleSnapshot
from marzyar_http import create_server
from marzyar_rest import MarzyarREST
from native_usage import NativeUsage
from writer_fence import Fence, StaleWriter


def validate_legacy_source_scope(panel_ids, panel, sources):
    # A dedicated per-panel port is the identity in trusted-port mode (sources
    # is None). If source IPs are supplied, they must uniquely identify the
    # panel because a shared host/NAT cannot isolate panels by address alone.
    if sources is not None and set(panel_ids) != {panel}:
        raise ValueError('source-only native gRPC is unsafe on a multi-panel node')


class CanaryNode(server.Node):
    def __init__(self, config_dir, state_dir):
        super().__init__(config_dir, state_dir)
        config = json.loads((config_dir / 'native-canary.json').read_text())
        if type(config.get('writer_fence_enabled', False)) is not bool:
            raise ValueError('writer_fence_enabled must be boolean')
        strict = config.get('native_panel_writer_ids', [])
        panel_ids = set(config['mappings']) | set((config.get('pasarguard') or {}).get('mappings', {}))
        if (not isinstance(strict, list) or len(strict) != len(set(strict)) or not set(strict) <= panel_ids or
                (strict and config.get('writer_fence_enabled') is not True)):
            raise ValueError('invalid fenced native panel writers')
        strict = set(strict)
        fence = Fence(state_dir / 'native-writer-fence.db') if config.get('writer_fence_enabled') is True else None
        if fence is not None:
            for panel in sorted(panel_ids):
                fence.ensure(panel, 'panel' if panel in strict else 'controller')
        self.native_server = None
        self.grpc_server = None
        self.isolated_servers = []
        self.native_usage = {}
        self.native_backends = {}
        native_panels = config.get('native_usage_panels', [])
        if (not isinstance(native_panels, list) or len(native_panels) != len(set(native_panels))):
            raise ValueError('invalid native usage panels')
        if native_panels:
            raise ValueError('native usage must be activated through the durable quota boundary')
        excluded = config.get('controller_quota_excluded_panels', [])
        if (not isinstance(excluded, list) or len(excluded) != len(set(excluded)) or
                set(native_panels) != set(excluded)):
            raise ValueError('native usage requires explicit controller quota exclusions')
        if config['mappings']:
            backend = MarzyarBackend(self, config['mappings'],
                                     identity_prefixes=config.get('identity_prefixes'),
                                     authoritative_ttl=config.get('authoritative_ttl'), writer_fence=fence,
                                     native_panel_writers=strict & set(config['mappings']))
            native_usage = NativeUsage(state_dir / 'native-usage.db', backend, cached_reads=True)
            backend.native_usage = native_usage
            self.native_usage = {panel: native_usage for panel in config['mappings']}
            marzyar_panels = set(native_panels) & set(config['mappings'])
            self.native_backends = {panel: backend for panel in config['mappings']}
            adapter = MarzyarREST(NativeIdentity(config['certificates']), backend)
            if config.get('shared_marzyar_server', True):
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
                        usage=native_usage, native_panels=marzyar_panels,
                    )
                    grpc_server.start()
                    self.grpc_server = grpc_server
            self.isolated_servers = []
            isolated = config.get('isolated_marzyar_endpoints') or {}
            if not isinstance(isolated, dict) or not set(isolated) <= set(config['mappings']):
                raise ValueError('invalid isolated Marzyar endpoints')
            legacy_sources = set()
            for panel, endpoint in isolated.items():
                from marzyar_grpc import create_server as create_grpc_server
                filename = endpoint['certificate_file']
                if Path(filename).name != filename:
                    raise ValueError('invalid isolated certificate filename')
                ca = config_dir / filename
                identities = {digest: value for digest, value in config['certificates'].items() if value == panel}
                if len(identities) != 1:
                    raise ValueError('isolated Marzyar endpoint needs one panel certificate')
                scoped_adapter = MarzyarREST(NativeIdentity(identities), backend)
                http_server = create_server(('0.0.0.0', endpoint['http_port']), adapter=scoped_adapter,
                                            certificate=str(config_dir / 'marz-server.crt'),
                                            private_key=str(config_dir / 'marz-server.key'), client_ca=str(ca))
                threading.Thread(target=http_server.serve_forever, daemon=True).start()
                sources = endpoint.get('native_client_source_ips')
                trusted_port = endpoint.get('trusted_port') is True
                if trusted_port and sources is not None:
                    raise ValueError('trusted_port and native_client_source_ips are mutually exclusive')
                validate_legacy_source_scope(panel_ids, panel, sources)
                if sources is not None:
                    import ipaddress
                    if not isinstance(sources, list) or not sources:
                        raise ValueError('native client source IPs must not be empty')
                    normalized = {str(ipaddress.ip_address(source)) for source in sources}
                    if len(normalized) != len(sources) or legacy_sources.intersection(normalized):
                        raise ValueError('unmodified gRPC source IP must be unique to one panel')
                    legacy_sources.update(normalized)
                grpc_server = create_grpc_server(
                    f"0.0.0.0:{endpoint['grpc_port']}", identity=scoped_adapter.identity, backend=backend,
                    certificate=(config_dir / 'marz-server.crt').read_bytes(),
                    private_key=(config_dir / 'marz-server.key').read_bytes(),
                    client_ca=ca.read_bytes(), controller_quota_enabled=True,
                    usage=native_usage, native_panels=marzyar_panels,
                    fixed_panel=panel if (sources is not None or trusted_port) else None,
                    allowed_sources=sources or ())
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
                                             authoritative_ttl=pasar_options.get('authoritative_ttl'), writer_fence=fence,
                                             native_panel_writers=strict & set(pasar_options['mappings']))
            pasar_panels = set(native_panels) & set(pasar_options['mappings'])
            pasar_usage = NativeUsage(state_dir / 'native-usage.db', pasar_backend, cached_reads=True)
            pasar_backend.native_usage = pasar_usage
            self.native_usage.update({panel: pasar_usage for panel in pasar_options['mappings']})
            if set(self.native_backends) & set(pasar_options['mappings']):
                raise ValueError('native panel has multiple adapter owners')
            self.native_backends.update({panel: pasar_backend for panel in pasar_options['mappings']})
            pasar_adapter = PasarGuardREST(APIKeyIdentity(pasar_options['api_keys']),
                                           pasar_backend, service,
                                           controller_quota_enabled=pasar_options.get('controller_quota_enabled') is True,
                                           usage=pasar_usage, native_panels=pasar_panels)
            isolated_pasar = pasar_options.get('isolated_endpoints') or {}
            if not isinstance(isolated_pasar, dict) or not set(isolated_pasar) <= set(pasar_options['mappings']):
                raise ValueError('invalid isolated PasarGuard endpoints')
            for panel, endpoint in isolated_pasar.items():
                if (not isinstance(endpoint, dict) or set(endpoint) not in ({'http_port'}, {'http_port', 'grpc_port'})
                        or type(endpoint['http_port']) is not int or not 1 <= endpoint['http_port'] <= 65535
                        or ('grpc_port' in endpoint and (type(endpoint['grpc_port']) is not int
                                                        or not 1 <= endpoint['grpc_port'] <= 65535))):
                    raise ValueError('invalid PasarGuard endpoint port')
                identities = {digest: value for digest, value in pasar_options['api_keys'].items() if value == panel}
                if len(identities) != 1:
                    raise ValueError('isolated PasarGuard endpoint needs one panel key')
                scoped = PasarGuardREST(APIKeyIdentity(identities), pasar_backend, service,
                                         controller_quota_enabled=pasar_options.get('controller_quota_enabled') is True,
                                         usage=pasar_usage, native_panels=pasar_panels)
                isolated_server = create_pasar_server(('0.0.0.0', endpoint['http_port']), adapter=scoped,
                                    certificate=str(config_dir / 'native-server.crt'),
                                    private_key=str(config_dir / 'native-server.key'))
                threading.Thread(target=isolated_server.serve_forever, daemon=True).start()
                self.isolated_servers.append(isolated_server)
                if 'grpc_port' in endpoint:
                    from pasarguard_grpc import create_server as create_pasar_grpc
                    isolated_grpc = create_pasar_grpc(
                        f"0.0.0.0:{endpoint['grpc_port']}", identity=APIKeyIdentity(identities),
                        backend=pasar_backend, service=service,
                        certificate=(config_dir / 'native-server.crt').read_bytes(),
                        private_key=(config_dir / 'native-server.key').read_bytes(),
                        controller_quota_enabled=pasar_options.get('controller_quota_enabled') is True,
                        usage=pasar_usage, native_panels=pasar_panels)
                    isolated_grpc.start()
                    self.isolated_servers.append(isolated_grpc)
            if pasar_options.get('shared_server', True):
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
                        usage=pasar_usage, native_panels=pasar_panels,
                    )
                    pasar_grpc.start()
                    self.pasar_grpc = pasar_grpc
        known_panels = set(self.native_backends)
        if set(native_panels) - known_panels:
            raise ValueError('unknown native usage panel')
        native_collectors = [(usage, panel, panel in native_panels)
                             for panel, usage in self.native_usage.items()]
        if native_collectors:
            retention = config.get('native_replay_retention_days', 30)
            if type(retention) is not int or not 1 <= retention <= 3650:
                raise ValueError('invalid native replay retention')
            threading.Thread(target=self._collect_native_usage, args=(native_collectors,), daemon=True).start()
            threading.Thread(target=self._prune_native_replay, args=(native_collectors, retention), daemon=True).start()
        if any(value.guard for value in set(self.native_backends.values())):
            threading.Thread(target=self._expire_native_leases, daemon=True).start()

    def _prune_native_replay(self, collectors, retention_days):
        # The pruning path cannot discard unconfirmed data. Bounded transactions
        # keep it from competing with the 5-second collector on busy nodes.
        while True:
            time.sleep(60)
            for collector, panel, _ in collectors:
                try:
                    collector.prune_replay(panel, retention_days=retention_days, limit=1000)
                except Exception as error:
                    print(f'native replay retention failed for {panel}: {type(error).__name__}',
                          file=sys.stderr, flush=True)

    def _collect_native_usage(self, collectors):
        while True:
            self._collect_native_cycle(collectors)
            time.sleep(5)

    def _collect_native_cycle(self, collectors):
        # All panel adapters use the same Xray. Sample its counters once per
        # cycle, rather than starting an Xray CLI process for every panel.
        eligible = []
        for collector, panel, always in collectors:
            try:
                if collector.backend.started(panel) and (always or collector.boundary_status(panel) is not None):
                    eligible.append((collector, panel))
            except Exception as error:
                print(f'native usage eligibility failed for {panel}: {type(error).__name__}',
                      file=sys.stderr, flush=True)
        if not eligible:
            return
        core = self.core
        try:
            epoch = core.epoch
            started_at = time.time_ns() // 1_000_000
            counters = core.user_counters()
            observed_at = time.time_ns() // 1_000_000
            if core.epoch != epoch:
                raise RuntimeError('shared Xray epoch changed while sampling')
            if observed_at < started_at:
                raise RuntimeError('node clock moved backwards while sampling')
            snapshot = (epoch, observed_at, counters)
        except Exception as error:
            print(f'native usage fleet sample failed: {type(error).__name__}', file=sys.stderr, flush=True)
            return
        for collector, panel in eligible:
            try:
                collector.collect(panel, snapshot)
            except Exception as error:
                print(f'native usage collection failed for {panel}: {type(error).__name__}',
                      file=sys.stderr, flush=True)

    def prepare_native_quota(self, panel, payload):
        if (not isinstance(payload, dict) or not {'cutover_id', 'epoch', 'baseline'} <= set(payload)
                or set(payload) - {'cutover_id', 'epoch', 'baseline', 'delivery_mode', 'observed_at_ms'}):
            raise ValueError('invalid native quota preparation')
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        self.native_usage[panel].prepare_boundary(
            panel, payload['cutover_id'], payload['epoch'], payload['baseline'],
            payload.get('delivery_mode', 'native'), payload.get('observed_at_ms'))
        return self.native_usage[panel].boundary_status(panel)

    def activate_native_quota(self, panel, payload):
        if not isinstance(payload, dict) or set(payload) != {'cutover_id'}:
            raise ValueError('invalid native quota activation')
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        self.native_usage[panel].activate_boundary(panel, payload['cutover_id'])
        return self.native_usage[panel].boundary_status(panel)

    def cancel_native_quota(self, panel, payload):
        if not isinstance(payload, dict) or set(payload) != {'cutover_id'}:
            raise ValueError('invalid native quota cancellation')
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        self.native_usage[panel].cancel_boundary(panel, payload['cutover_id'])
        return {'cancelled': True}

    def native_reset_receipts(self, panel, *, after=0, limit=100):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return self.native_usage[panel].reset_receipts(panel, after=after, limit=limit)

    def native_reset_receipt_chunk(self, panel, receipt_id, index):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return self.native_usage[panel].reset_receipt_chunk(panel, receipt_id, index)

    def native_usage_replay_status(self, panel):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return self.native_usage[panel].replay_status(panel)

    def native_usage_replay(self, panel, start_ms, end_ms, *, limit=500, cursor=None):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return self.native_usage[panel].replay_page(panel, start_ms, end_ms, limit=limit, cursor=cursor)

    def confirm_native_usage_replay(self, panel, payload):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        if not isinstance(payload, dict) or set(payload) != {'consumer', 'before_ms', 'proof'}:
            raise ValueError('invalid native replay confirmation')
        return self.native_usage[panel].acknowledge_replay(panel, payload['consumer'], payload['before_ms'], payload['proof'])

    def native_usage_totals(self, panel):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return self.native_usage[panel].cumulative_snapshot(panel)

    def native_usage_summary(self, panel):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return self.native_usage[panel].cumulative_summary(panel)

    def billing_usage_summary(self, panel):
        value = self.native_usage_summary(panel)
        return {**value, 'resettable': False, 'counter_scope': 'billing'}

    def billing_usage_totals(self, panel):
        value = self.native_usage_totals(panel)
        return {**value, 'resettable': False, 'counter_scope': 'billing'}

    def native_quota_status(self, panel):
        if panel not in self.native_usage:
            raise ValueError('native panel is not configured')
        return {'boundary': self.native_usage[panel].boundary_status(panel), 'replay_version': 2}

    def native_writer_status(self, panel):
        backend = self.native_backends.get(panel)
        if backend is None or backend.writer_fence is None:
            raise ValueError('native writer fencing is unavailable')
        return backend.writer_fence.current(panel)

    def native_projection(self, panel):
        backend = self.native_backends.get(panel)
        if backend is None:
            raise ValueError('native panel is not configured')
        return backend.projection_status(panel)

    def transfer_native_writer(self, panel, payload):
        backend = self.native_backends.get(panel)
        if backend is None or backend.writer_fence is None:
            raise ValueError('native writer fencing is unavailable')
        if not isinstance(payload, dict) or set(payload) != {'owner', 'generation', 'new_owner'}:
            raise ValueError('invalid native writer transfer')
        if payload['owner'] not in ('controller', 'panel') or payload['new_owner'] not in ('controller', 'panel'):
            raise ValueError('invalid native writer owner')
        try:
            generation = backend.writer_fence.transfer(panel, payload['owner'], payload['generation'], payload['new_owner'])
        except StaleWriter as error:
            raise server.Conflict('native writer ownership changed') from error
        return {'owner': payload['new_owner'], 'generation': generation}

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
            direct = backend.direct_status(panel)
            if direct is not None:
                result['panels'][panel]['native_direct'] = direct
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


if __name__ == '__main__':
    server.Node = CanaryNode
    server.main()
