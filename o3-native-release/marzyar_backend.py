"""Panel-scoped native lifecycle and incremental user projection.

The shared Node atomically stores both the projected users and their original
panel inbound permissions. This preserves many-to-many mappings on retries and
across process restarts. A native panel must exclusively own its snapshot.
"""

import hashlib
import json
import threading
import time
import uuid
from contextlib import nullcontext
from state import NAME, normalize
from writer_fence import StaleWriter
from projection_digest import digest as projection_digest


class StaleSnapshot(RuntimeError):
    """The node changed while an authoritative snapshot was being read."""


class MarzyarBackend:
    def __init__(self, node, panel_mappings, *, identity_prefixes=None, timeout=8, interval=0.05,
                 authoritative_ttl=None, clock=time.monotonic, writer_fence=None, native_panel_writers=()):
        self.node = node
        self.boot_id = uuid.uuid4().hex
        self.writer_fence = writer_fence
        self.mappings = {}
        self.timeout, self.interval = timeout, interval
        self.locks = {panel: threading.Lock() for panel in panel_mappings}
        self.pending_lock = threading.Lock()
        self.pending = {panel: [] for panel in panel_mappings}
        self.batch_running = set()
        self.stats_lock = threading.Lock()
        self.stats_cached = None
        self.stats_observed = 0.0
        self.active = {panel: False for panel in panel_mappings}
        self.clock = clock
        self.ttl = authoritative_ttl or {}
        if (not isinstance(self.ttl, dict) or set(self.ttl) - set(panel_mappings) or
                any(type(value) is not int or not 30 <= value <= 900 for value in self.ttl.values())):
            raise ValueError('invalid native authoritative lease')
        if (not isinstance(native_panel_writers, (list, tuple, set, frozenset)) or
                any(not isinstance(panel, str) for panel in native_panel_writers) or
                len(native_panel_writers) != len(set(native_panel_writers))):
            raise ValueError('invalid native panel writer scopes')
        self.native_panel_writers = frozenset(native_panel_writers)
        if (self.native_panel_writers - set(panel_mappings) or self.native_panel_writers & set(self.ttl) or
                (self.native_panel_writers and writer_fence is None)):
            raise ValueError('native panel writers require distinct fenced scopes')
        if writer_fence is not None and set(self.ttl) | self.native_panel_writers != set(panel_mappings):
            raise ValueError('writer fencing requires guarded or native panel scopes')
        self.guard = {panel: {'boot': uuid.uuid4().hex, 'sequence': 0, 'lifecycle': 0,
                              'observations': {}, 'mutations': {}, 'applied': 0,
                              'deadline': 0.0, 'ack': None} for panel in self.ttl}
        self.direct_reconciled = {}
        self.prefixes = identity_prefixes or {}
        if set(self.prefixes) - set(panel_mappings) or set(panel_mappings) - set(node.panels):
            raise ValueError('unknown native panel')
        for panel, mapping in panel_mappings.items():
            if node.panels[panel].get('writer', 'bridge') != 'native':
                raise ValueError('native adapter requires exclusive snapshot ownership')
            normalized = {}
            for source, targets in mapping.items():
                targets = [targets] if isinstance(targets, str) else targets
                if (not isinstance(source, str) or not source or len(source) > 256 or '\0' in source
                        or not isinstance(targets, list) or not targets
                        or len(targets) != len(set(targets))
                        or not set(targets) <= node.allowed_tags(panel)):
                    raise ValueError('invalid native inbound mapping')
                normalized[source] = sorted(targets)
            if not normalized:
                raise ValueError('native inbound mapping must not be empty')
            self.mappings[panel] = normalized
            prefix = self.prefixes.get(panel, '')
            if not isinstance(prefix, str) or (prefix and not NAME.fullmatch(prefix)):
                raise ValueError('invalid native identity prefix')

    def _native_panel_mutation(self, panel):
        """Fence stock native writes against controller writer ownership."""
        if panel not in self.native_panel_writers:
            return nullcontext()
        authority = self.writer_fence.current(panel)
        if authority['owner'] != 'panel':
            raise StaleWriter('native panel does not own this user scope')
        return self.writer_fence.mutation(panel, 'panel', authority['generation'])

    def _identity(self, panel, user_id):
        result = self.prefixes.get(panel, '') + user_id
        if not NAME.fullmatch(result):
            raise ValueError('invalid projected user identity')
        return result

    def _target_tags(self, panel, sources):
        return sorted({target for source in sources for target in self.mappings[panel][source]})

    def _next_guard_sequence(self, panel):
        guard = self.guard[panel]
        guard['sequence'] += 1
        return guard['sequence']

    def _guard_lifecycle(self, panel):
        if panel in self.guard:
            guard = self.guard[panel]
            guard['lifecycle'] += 1
            guard['observations'].clear()
            guard['mutations'].clear()
            guard['deadline'] = 0.0
            self._next_guard_sequence(panel)

    def observation(self, panel):
        """Issue a short-lived source-read fence, without exposing user data."""
        if panel not in self.guard:
            return None
        # Metering must stay available while an unrelated native operation is
        # waiting for Xray. A busy panel can be observed on the next scan.
        if not self.locks[panel].acquire(blocking=False):
            return None
        try:
            if not self.active[panel]:
                return None
            guard, now = self.guard[panel], self.clock()
            guard['observations'] = {key: value for key, value in guard['observations'].items()
                                     if now - value <= self.ttl[panel]}
            if len(guard['observations']) >= 2048:
                guard['observations'].pop(next(iter(guard['observations'])))
            sequence = self._next_guard_sequence(panel)
            guard['observations'][sequence] = now
            result = {'boot': guard['boot'], 'lifecycle': guard['lifecycle'], 'sequence': sequence}
            if self.writer_fence is not None:
                result['authority'] = self.writer_fence.current(panel)
            return result
        finally:
            self.locks[panel].release()

    def _invalidate(self, panel, user_ids, users, sources):
        """Native deltas can revoke access, but cannot independently grant it."""
        guard = self.guard[panel]
        for user_id in user_ids:
            guard['mutations'][user_id] = self._next_guard_sequence(panel)
            users.pop(user_id, None)
            sources.pop(user_id, None)

    def _guarded_replace_locked(self, panel, users, sources, active):
        try:
            self._replace_locked(panel, users, sources, active)
        except Exception:
            # An unsuccessful revocation must not leave the data plane running
            # indefinitely. The process supervisor restarts the isolated core.
            process = getattr(getattr(self.node, 'core', None), 'process', None)
            if process is not None and process.poll() is None:
                process.terminate()
            raise

    def expire_leases(self):
        """Fail closed when the panel source has not been read in time."""
        for panel in self.guard:
            with self.locks[panel]:
                guard = self.guard[panel]
                if guard['deadline'] and self.clock() >= guard['deadline']:
                    self._guard_lifecycle(panel)
                    self._guarded_replace_locked(panel, {}, {}, self.active[panel])

    def _replace(self, panel, users, sources, active):
        with self.locks[panel]:
            self._replace_locked(panel, users, sources, active)

    def _replace_locked(self, panel, users, sources, active):
        with self.node.lock:
            revision = self.node.snapshots.get(panel, {}).get('revision', 0) + 1
        payload = {'revision': revision, 'users': list(users.values())}
        permissions = {key: sorted(value) for key, value in sources.items()}
        deadline = time.monotonic() + self.timeout
        while True:
            result = self.node.replace(panel, payload, writer='native', native_sources=permissions)
            if result['applied']:
                self.active[panel] = active
                return
            if time.monotonic() >= deadline:
                raise RuntimeError('shared node did not apply native panel state')
            time.sleep(self.interval)

    def _current(self, panel):
        with self.node.lock:
            snapshot = self.node.snapshots.get(panel, {})
            current = snapshot.get('users', {})
            sources = snapshot.get('native_sources')
            if sources is None or set(sources) != set(current):
                raise RuntimeError('native permissions require a fresh panel snapshot')
            return ({key: {'user_id': key, 'uuid': value['uuid'], 'inbounds': list(value['inbounds'])}
                     for key, value in current.items()},
                    {key: list(value) for key, value in sources.items()})

    def projection_status(self, panel):
        """Describe a converged stock-panel snapshot without exposing users."""
        if panel not in self.native_panel_writers:
            raise ValueError('stock native panel scope required')
        with self.locks[panel], self._native_panel_mutation(panel):
            if not self.started(panel):
                raise RuntimeError('native panel has not converged')
            authority = self.writer_fence.current(panel)
            users, sources = self._current(panel)
            with self.node.lock:
                revision = self.node.snapshots[panel]['revision']
            result = projection_digest(list(users.values()), sources)
            return {'boot_id': self.boot_id, 'generation': authority['generation'],
                    'revision': revision, **result}

    def repair(self, panel, observed_revision, users, sources, *, direct=False):
        """Apply an authoritative projection only if no native event raced it.

        The reader must obtain observed_revision before reading panel state and
        retry on StaleSnapshot. The endpoint must be separately authenticated;
        this method alone does not grant another writer access.
        """
        if panel in self.native_panel_writers:
            raise ValueError('stock native panel owns this user scope')
        guarded = panel in self.guard
        if direct and not guarded:
            raise ValueError('direct panel reconciliation requires an authoritative lease')
        if not guarded and (type(observed_revision) is not int or observed_revision <= 0):
            raise ValueError('invalid observed revision')
        expected = {'boot', 'lifecycle', 'sequence'} | ({'authority'} if self.writer_fence else set())
        if guarded and (not isinstance(observed_revision, dict) or set(observed_revision) != expected):
            raise ValueError('invalid authoritative observation')
        if self.writer_fence:
            authority = observed_revision.get('authority')
            if (not guarded or not isinstance(authority, dict) or set(authority) != {'owner', 'generation'}
                    or authority['owner'] not in ('controller', 'panel')
                    or type(authority['generation']) is not int or authority['generation'] <= 0):
                raise ValueError('invalid writer authority')
        requested = normalize({'revision': 1 if guarded else observed_revision, 'users': users},
                              self.node.allowed_tags(panel))['users']
        if not isinstance(sources, dict) or set(sources) != set(requested):
            raise ValueError('source permissions must match users')
        normalized_sources = {}
        for user_id, tags in sources.items():
            prefix = self.prefixes.get(panel, '')
            if not user_id.startswith(prefix) or not user_id[len(prefix):].isdecimal():
                raise ValueError('user identity does not belong to this panel')
            if (not isinstance(tags, list) or not tags
                    or any(not isinstance(tag, str) or tag not in self.mappings[panel] for tag in tags)
                    or len(tags) != len(set(tags))):
                raise ValueError('invalid source permissions')
            normalized_sources[user_id] = sorted(tags)
            if requested[user_id]['inbounds'] != self._target_tags(panel, tags):
                raise ValueError('source permissions do not match projected inbounds')
        with self.locks[panel]:
            if not self.active[panel]:
                raise RuntimeError('native panel has not started')
            owner = 'panel' if direct else 'controller'
            scope = (self.writer_fence.mutation(panel, owner, authority['generation'])
                     if self.writer_fence else nullcontext())
            try:
                with scope:
                    if guarded:
                        self._guarded_repair_locked(panel, observed_revision, requested, normalized_sources)
                        if direct:
                            guard = self.guard[panel]
                            generation = authority['generation'] if self.writer_fence else None
                            self.direct_reconciled[panel] = (self.clock(), guard['lifecycle'], guard['applied'], generation)
                        return
            except StaleWriter as error:
                raise StaleSnapshot('native writer ownership changed') from error
            with self.node.lock:
                revision = self.node.snapshots.get(panel, {}).get('revision')
            if revision != observed_revision:
                raise StaleSnapshot('native panel changed during reconciliation')
            current, current_sources = self._current(panel)
            desired = {key: {'user_id': key, **value} for key, value in requested.items()}
            if current != desired or current_sources != normalized_sources:
                self._replace_locked(panel, desired, normalized_sources, True)

    def direct_status(self, panel):
        if panel in self.native_panel_writers:
            if not self.locks[panel].acquire(blocking=False):
                return None
            try:
                authority = self.writer_fence.current(panel)
                return {'mode':'stock-native', 'current':bool(authority['owner'] == 'panel' and self.started(panel)),
                        'writer_generation':authority['generation']}
            finally:
                self.locks[panel].release()
        if panel not in self.guard or not self.locks[panel].acquire(blocking=False):
            return None
        try:
            item = self.direct_reconciled.get(panel)
            if item is None:
                return None
            observed, lifecycle, applied, generation = item
            guard = self.guard[panel]
            age = self.clock() - observed
            current = (0 <= age < self.ttl[panel] and guard['lifecycle'] == lifecycle and
                       guard['applied'] == applied and self.clock() < guard['deadline'] and
                       not any(sequence > applied for sequence in guard['mutations'].values()))
            if self.writer_fence:
                current = current and self.writer_fence.current(panel) == {'owner': 'panel', 'generation': generation}
            return {'age_ms': max(0, int(age * 1000)), 'current': bool(current)}
        finally:
            self.locks[panel].release()

    def _guarded_repair_locked(self, panel, observation, requested, requested_sources):
        guard = self.guard[panel]
        sequence = observation['sequence']
        if (observation['boot'] != guard['boot'] or
                type(observation['lifecycle']) is not int or
                observation['lifecycle'] != guard['lifecycle'] or
                type(sequence) is not int or sequence <= 0):
            raise StaleSnapshot('native panel lifecycle changed')
        digest = hashlib.sha256(json.dumps(
            {'users': requested, 'sources': requested_sources},
            sort_keys=True, separators=(',', ':')).encode()).digest()
        if sequence == guard['applied'] and guard['ack'] == digest:
            return  # An uncertain response can be retried without extending the lease.
        started = guard['observations'].get(sequence)
        if (sequence <= guard['applied'] or started is None or
                not 0 <= self.clock() - started < self.ttl[panel]):
            raise StaleSnapshot('native panel observation expired or was superseded')
        current, current_sources = self._current(panel)
        desired = {key: {'user_id': key, **value} for key, value in requested.items()}
        # A panel event after the source read was started revokes the affected
        # identity and must not be overwritten by this older snapshot. Other
        # identities can still converge while a busy panel is receiving events.
        for user_id, event_sequence in guard['mutations'].items():
            if event_sequence > sequence:
                if user_id in current:
                    desired[user_id] = current[user_id]
                    requested_sources[user_id] = current_sources[user_id]
                else:
                    desired.pop(user_id, None)
                    requested_sources.pop(user_id, None)
        if current != desired or current_sources != requested_sources:
            self._guarded_replace_locked(panel, desired, requested_sources, True)
        if self.clock() >= started + self.ttl[panel]:
            self._guard_lifecycle(panel)
            self._guarded_replace_locked(panel, {}, {}, True)
            raise StaleSnapshot('native panel observation expired while applying')
        guard['applied'] = sequence
        guard['ack'] = digest
        guard['deadline'] = started + self.ttl[panel]
        guard['observations'] = {key: value for key, value in guard['observations'].items()
                                 if key > sequence}
        guard['mutations'] = {key: value for key, value in guard['mutations'].items()
                              if value > sequence}

    def alter_user(self, panel, inbound, email, credential=None):
        if inbound not in self.mappings[panel]:
            return
        numeric_id, _, _ = email.partition('.')
        if not numeric_id.isdecimal():
            raise ValueError('Marzyar email has no numeric user ID')
        user_id = self._identity(panel, numeric_id)
        if credential is not None:
            try:
                credential = str(uuid.UUID(credential))
            except (ValueError, TypeError, AttributeError):
                raise ValueError('invalid VLESS UUID') from None
        completed = threading.Event()
        item = {'user_id': user_id, 'inbound': inbound, 'credential': credential,
                'completed': completed, 'error': None}
        with self.pending_lock:
            if len(self.pending[panel]) >= 2048:
                raise RuntimeError('native panel update queue is full')
            self.pending[panel].append(item)
            leader = panel not in self.batch_running
            if leader:
                self.batch_running.add(panel)
        if leader:
            self._drain(panel)
        else:
            completed.wait()
        if item['error'] is not None:
            raise item['error']

    def _drain(self, panel):
        while True:
            # Collect a short burst to avoid one full Xray reconciliation for
            # every inbound of every user. Each caller waits for confirmation.
            time.sleep(0.02)
            with self.pending_lock:
                batch = self.pending[panel]
                self.pending[panel] = []
            try:
                self._apply_batch(panel, batch)
            except Exception as error:
                for item in batch:
                    item['error'] = error
            finally:
                for item in batch:
                    item['completed'].set()
            with self.pending_lock:
                if not self.pending[panel]:
                    self.batch_running.remove(panel)
                    return

    def _apply_batch(self, panel, batch):
        with self.locks[panel], self._native_panel_mutation(panel):
            if not self.active[panel]:
                raise RuntimeError('native panel has not started')
            users, sources = self._current(panel)
            if panel in self.guard:
                before = set(users)
                changed = set()
                for item in batch:
                    existing = users.get(item['user_id'])
                    if (item['credential'] is not None and existing and
                            existing['uuid'] == item['credential'] and
                            item['inbound'] in sources[item['user_id']]):
                        continue  # A duplicate add cannot create new access.
                    changed.add(item['user_id'])
                self._invalidate(panel, changed, users, sources)
                if set(users) != before:
                    self._guarded_replace_locked(panel, users, sources, True)
                return
            changed = False
            for item in batch:
                user_id, inbound, credential = item['user_id'], item['inbound'], item['credential']
                user = users.get(user_id)
                tags = sources.get(user_id, [])
                if credential is None:
                    if inbound not in tags:
                        continue
                    tags.remove(inbound)
                    if not tags:
                        users.pop(user_id); sources.pop(user_id)
                    else:
                        user['inbounds'] = self._target_tags(panel, tags)
                else:
                    if user and user['uuid'].lower() != credential.lower():
                        raise ValueError('conflicting user UUID')
                    if inbound in tags:
                        continue
                    tags.append(inbound); sources[user_id] = tags
                    users[user_id] = {'user_id': user_id, 'uuid': credential,
                                      'inbounds': self._target_tags(panel, tags)}
                changed = True
            if changed:
                self._replace_locked(panel, users, sources, True)

    def start(self, panel, config):
        # A concurrent incremental update must not be acknowledged while an
        # older start snapshot is being parsed and later replaces it.
        with self.locks[panel], self._native_panel_mutation(panel):
            self._start_locked(panel, config)

    def _start_locked(self, panel, config):
        mapping = self.mappings[panel]
        entries = config.get('inbounds')
        if not isinstance(entries, list):
            raise ValueError('invalid panel inbounds')
        inbounds = {}
        for entry in entries:
            tag = entry.get('tag') if isinstance(entry, dict) else None
            if tag in mapping:
                if tag in inbounds or entry.get('protocol') != 'vless':
                    raise ValueError('invalid or duplicate mapped VLESS inbound')
                inbounds[tag] = entry
        if set(inbounds) != set(mapping):
            raise ValueError('shared source inbound missing from panel configuration')
        users, sources = {}, {}
        for source, inbound in inbounds.items():
            for client in inbound['settings']['clients']:
                numeric_id, _, _ = client['email'].partition('.')
                if not numeric_id.isdecimal():
                    raise ValueError('Marzyar email has no numeric user ID')
                user_id = self._identity(panel, numeric_id)
                try:
                    credential = str(uuid.UUID(client['id']))
                except (ValueError, TypeError, AttributeError):
                    raise ValueError('invalid VLESS UUID') from None
                existing = users.get(user_id)
                if existing and existing['uuid'] != credential:
                    raise ValueError('conflicting user UUID')
                tags = sources.setdefault(user_id, [])
                if source not in tags:
                    tags.append(source)
                users[user_id] = {'user_id': user_id, 'uuid': credential,
                                  'inbounds': self._target_tags(panel, tags)}
        if panel in self.guard:
            # A native snapshot can have been constructed before a concurrent
            # panel database change. Only the authoritative reader grants access.
            self._guard_lifecycle(panel)
            users, sources = {}, {}
            self._guarded_replace_locked(panel, users, sources, True)
        else:
            self._replace_locked(panel, users, sources, True)

    def stop(self, panel):
        with self.locks[panel], self._native_panel_mutation(panel):
            self._guard_lifecycle(panel)
            if panel in self.guard:
                self._guarded_replace_locked(panel, {}, {}, False)
            else:
                self._replace_locked(panel, {}, {}, False)

    def started(self, panel):
        with self.node.lock:
            snapshot = self.node.snapshots.get(panel)
            return bool(self.active[panel] and snapshot is not None and self.node.applied and
                        self.node.applied[0].get(panel) == snapshot and
                        not self.node.applying and not self.node.reconcile_error)

    def core_version(self):
        return '26.10.21'

    def core_stats(self, panel):
        if not self.started(panel):
            raise RuntimeError('panel is not running')
        with self.stats_lock:
            now = time.monotonic()
            if self.stats_cached is not None and now - self.stats_observed < 5:
                return dict(self.stats_cached)
            try:
                value = self.node.core.api('statssys', decode=True)
            except Exception as error:
                raise RuntimeError('shared Xray system statistics unavailable') from error
            if not isinstance(value, dict):
                raise RuntimeError('invalid shared Xray system statistics')
            self.stats_cached, self.stats_observed = value, now
            return dict(value)
