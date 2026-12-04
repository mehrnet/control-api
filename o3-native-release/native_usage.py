"""Panel-scoped native usage checkpoints over non-destructive Xray counters."""

import sqlite3
import threading
import json
import uuid
import time
from contextlib import closing

import native_usage_replay as replay
import native_reset_audit as reset_audit


class NativeUsage:
    def __init__(self, path, backend, *, cached_reads=False, max_sample_age_ms=30000):
        if type(cached_reads) is not bool or type(max_sample_age_ms) is not int or max_sample_age_ms <= 0:
            raise ValueError('invalid native usage cache settings')
        self.path = str(path)
        self.backend = backend
        self.cached_reads, self.max_sample_age_ms = cached_reads, max_sample_age_ms
        self.lock = threading.Lock()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('BEGIN IMMEDIATE')
            # Existing pending bytes are the only safe baseline for databases
            # created before cumulative native counters were introduced.
            # Older already-reset history is not reconstructed here.
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_checkpoints (
                panel TEXT NOT NULL, user_id TEXT NOT NULL, direction TEXT NOT NULL,
                epoch TEXT NOT NULL, value INTEGER NOT NULL, pending INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(panel,user_id,direction))''')
            columns = {row[1] for row in db.execute('PRAGMA table_info(native_usage_checkpoints)')}
            if 'pending' not in columns:
                db.execute('ALTER TABLE native_usage_checkpoints ADD COLUMN pending INTEGER NOT NULL DEFAULT 0')
            legacy_counters = 'cumulative' not in columns
            if legacy_counters:
                db.execute('ALTER TABLE native_usage_checkpoints ADD COLUMN cumulative INTEGER NOT NULL DEFAULT 0')
                db.execute('UPDATE native_usage_checkpoints SET cumulative=pending')
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_metadata (
                id INTEGER PRIMARY KEY CHECK(id=1), baseline_at_ms INTEGER NOT NULL, history_complete INTEGER NOT NULL)''')
            db.execute('''INSERT OR IGNORE INTO native_usage_metadata(id,baseline_at_ms,history_complete)
                          VALUES(1,?,0)''', (time.time_ns() // 1_000_000,))
            # A fresh database does not prove that the node had no traffic
            # before its baseline, and earlier versions inferred that from an
            # empty table. Do not make that unverified claim on upgrades either.
            db.execute('UPDATE native_usage_metadata SET history_complete=0 WHERE history_complete<>0')
            if 'panel_position' not in columns:
                db.execute('ALTER TABLE native_usage_checkpoints ADD COLUMN panel_position INTEGER NOT NULL DEFAULT 0')
            if 'panel_reset_at_ms' not in columns:
                db.execute('ALTER TABLE native_usage_checkpoints ADD COLUMN panel_reset_at_ms INTEGER')
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_samples (
                panel TEXT PRIMARY KEY, epoch TEXT NOT NULL, observed_at_ms INTEGER NOT NULL)''')
            for name in ('observed_at_ms', 'pending_start_ms', 'pending_end_ms'):
                if name not in columns:
                    db.execute(f'ALTER TABLE native_usage_checkpoints ADD COLUMN {name} INTEGER')
            db.execute('''CREATE INDEX IF NOT EXISTS native_usage_pending_idx
                          ON native_usage_checkpoints(panel,user_id,direction) WHERE pending>0''')
            # One durable cumulative counter per panel lets billing poll in
            # constant space, without scanning or returning every user. The
            # identifier changes if an uncommitted boundary is cancelled and
            # later prepared again; consumers must fence source changes.
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_panel_totals (
                panel TEXT PRIMARY KEY, counter_id TEXT NOT NULL,
                uplink INTEGER NOT NULL CHECK(uplink>=0),
                downlink INTEGER NOT NULL CHECK(downlink>=0)) WITHOUT ROWID''')
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_panel_totals_metadata (
                id INTEGER PRIMARY KEY CHECK(id=1))''')
            # Backfill each panel independently. The metadata row only marks
            # that the table has been initialized; it must not prevent a panel
            # created later (or restored from an older database) from getting
            # its already-observed cumulative baseline.
            db.execute('''INSERT INTO native_usage_panel_totals(panel,counter_id,uplink,downlink)
                SELECT c.panel,lower(hex(randomblob(16))),
                    SUM(CASE WHEN c.direction='uplink' THEN c.cumulative ELSE 0 END),
                    SUM(CASE WHEN c.direction='downlink' THEN c.cumulative ELSE 0 END)
                FROM native_usage_checkpoints c
                WHERE NOT EXISTS (SELECT 1 FROM native_usage_panel_totals t WHERE t.panel=c.panel)
                GROUP BY c.panel''')
            if not db.execute('SELECT 1 FROM native_usage_panel_totals_metadata WHERE id=1').fetchone():
                db.execute('INSERT INTO native_usage_panel_totals_metadata(id) VALUES(1)')
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_boundaries (
                panel TEXT PRIMARY KEY, cutover_id TEXT NOT NULL, epoch TEXT NOT NULL,
                baseline_json TEXT NOT NULL, activated INTEGER NOT NULL DEFAULT 0)''')
            boundary_columns = {row[1] for row in db.execute('PRAGMA table_info(native_usage_boundaries)')}
            if 'activated' not in boundary_columns:
                db.execute('ALTER TABLE native_usage_boundaries ADD COLUMN activated INTEGER NOT NULL DEFAULT 0')
            if 'delivery_mode' not in boundary_columns:
                db.execute("ALTER TABLE native_usage_boundaries ADD COLUMN delivery_mode TEXT NOT NULL DEFAULT 'native'")
            if 'observed_at_ms' not in boundary_columns:
                db.execute('ALTER TABLE native_usage_boundaries ADD COLUMN observed_at_ms INTEGER')
            replay.initialize(db)
            reset_audit.initialize(db)
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_batches (
                panel TEXT PRIMARY KEY, batch_id TEXT NOT NULL UNIQUE, payload_json TEXT NOT NULL)''')
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_hourly (
                panel TEXT NOT NULL, user_id TEXT NOT NULL, direction TEXT NOT NULL,
                hour INTEGER NOT NULL, pending INTEGER NOT NULL,
                interval_start_ms INTEGER, observed_at_ms INTEGER NOT NULL,
                PRIMARY KEY(panel,user_id,direction,hour))''')
            # Preserve checkpoints written by earlier reliable-mode canaries.
            # Their original distribution across hours is unavailable.
            db.execute('''INSERT INTO native_usage_hourly
                (panel,user_id,direction,hour,pending,interval_start_ms,observed_at_ms)
                SELECT c.panel,c.user_id,c.direction,c.pending_end_ms/3600000,c.pending,
                       c.pending_start_ms,c.pending_end_ms
                FROM native_usage_checkpoints c JOIN native_usage_boundaries b ON b.panel=c.panel
                WHERE b.delivery_mode='reliable' AND c.pending>0 AND c.pending_end_ms IS NOT NULL
                ON CONFLICT(panel,user_id,direction,hour) DO UPDATE SET
                pending=pending+excluded.pending,
                interval_start_ms=CASE WHEN interval_start_ms IS NULL OR excluded.interval_start_ms IS NULL
                    THEN NULL ELSE MIN(interval_start_ms,excluded.interval_start_ms) END,
                observed_at_ms=MAX(observed_at_ms,excluded.observed_at_ms)''')
            db.execute('''UPDATE native_usage_checkpoints SET pending=0,pending_start_ms=NULL,pending_end_ms=NULL
                WHERE pending>0 AND pending_end_ms IS NOT NULL AND panel IN
                (SELECT panel FROM native_usage_boundaries WHERE delivery_mode='reliable')''')
            if db.execute('''SELECT 1 FROM native_usage_checkpoints c
                JOIN native_usage_boundaries b ON b.panel=c.panel
                WHERE b.delivery_mode='reliable' AND c.pending>0 AND c.pending_end_ms IS NULL LIMIT 1''').fetchone():
                raise RuntimeError('legacy native usage has no observation time and requires review')
            db.commit()

    def claim_batch(self, panel, limit=500):
        """Return the same durable panel batch until it is acknowledged."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('invalid native quota batch limit')
        prefix = self.backend.prefixes.get(panel, '')
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            boundary = db.execute('SELECT activated,delivery_mode FROM native_usage_boundaries WHERE panel=?', (panel,)).fetchone()
            if not boundary or not boundary[0] or boundary[1] != 'reliable':
                raise RuntimeError('reliable native quota boundary is not active')
            batch = db.execute('SELECT payload_json FROM native_usage_batches WHERE panel=?', (panel,)).fetchone()
            if batch:
                return json.loads(batch[0])
            rows = db.execute('''SELECT user_id,direction,hour,MIN(pending,100000000000),interval_start_ms,observed_at_ms
                FROM native_usage_hourly WHERE panel=? AND pending>0 ORDER BY hour,user_id,direction LIMIT ?''',
                              (panel, limit)).fetchall()
            if not rows:
                db.commit()
                return {'batch_id': None, 'items': []}
            items = [{'user_id': identity[len(prefix):], 'direction': direction, 'bytes': value,
                      'interval_start_ms': start, 'observed_at_ms': end}
                     for identity, direction, hour, value, start, end in rows]
            batch_id = uuid.uuid4().hex
            payload = {'batch_id': batch_id, 'items': items}
            db.execute('INSERT INTO native_usage_batches VALUES (?,?,?)',
                       (panel, batch_id, json.dumps(payload, separators=(',', ':'))))
            db.executemany('''UPDATE native_usage_hourly SET pending=pending-?
                WHERE panel=? AND user_id=? AND direction=? AND hour=?''',
                [(value, panel, identity, direction, hour) for identity, direction, hour, value, _, _ in rows])
            db.execute('DELETE FROM native_usage_hourly WHERE panel=? AND pending=0', (panel,))
            db.commit()
            return payload

    def ack_batch(self, panel, batch_id):
        if not isinstance(batch_id, str) or not batch_id or len(batch_id) > 128:
            raise ValueError('invalid native quota batch ID')
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT batch_id FROM native_usage_batches WHERE panel=?', (panel,)).fetchone()
            if row and row[0] != batch_id:
                raise ValueError('native quota batch differs from pending batch')
            if row:
                db.execute('DELETE FROM native_usage_batches WHERE panel=?', (panel,))
            db.commit()

    def prepare_boundary(self, panel, cutover_id, epoch, baseline, delivery_mode='native', observed_at_ms=None):
        """Prepare a controller-sampled baseline without consuming any usage."""
        if (not isinstance(cutover_id, str) or not cutover_id or len(cutover_id) > 128
                or not isinstance(epoch, str) or not epoch or not isinstance(baseline, dict)
                or delivery_mode not in ('native', 'reliable')):
            raise ValueError('invalid native quota boundary')
        if observed_at_ms is not None and (type(observed_at_ms) is not int or observed_at_ms <= 0):
            raise ValueError('invalid baseline observation time')
        if delivery_mode == 'reliable' and observed_at_ms is None:
            raise ValueError('reliable quota requires a baseline observation time')
        if not self.backend.started(panel):
            raise RuntimeError('panel is not running')
        prefix = self.backend.prefixes.get(panel, '')
        normalized = {}
        for identity, sample in baseline.items():
            if (not isinstance(identity, str) or not identity.startswith(prefix)
                    or not identity[len(prefix):].isdecimal() or not isinstance(sample, dict)
                    or set(sample) - {'uplink', 'downlink'}):
                raise ValueError('invalid native quota baseline user')
            values = {direction: sample.get(direction, 0) for direction in ('uplink', 'downlink')}
            if any(type(value) is not int or value < 0 for value in values.values()):
                raise ValueError('invalid native quota baseline counter')
            normalized[identity] = values
        encoded = json.dumps(normalized, sort_keys=True, separators=(',', ':'))
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT cutover_id,epoch,baseline_json,delivery_mode,observed_at_ms FROM native_usage_boundaries WHERE panel=?',
                                  (panel,)).fetchone()
            if existing:
                if existing != (cutover_id, epoch, encoded, delivery_mode, observed_at_ms):
                    raise ValueError('panel already has a different native quota boundary')
                if self.backend.node.core.epoch != epoch:
                    raise RuntimeError('shared Xray epoch changed after quota preparation')
                return
            if db.execute('SELECT 1 FROM native_usage_checkpoints WHERE panel=? LIMIT 1', (panel,)).fetchone():
                raise ValueError('panel already has native quota checkpoints')
            core = self.backend.node.core
            if core.epoch != epoch:
                raise RuntimeError('shared Xray epoch changed before quota preparation')
            try:
                current = core.user_counters(panel).get(panel, {})
            except Exception as error:
                raise RuntimeError('shared Xray counters unavailable') from error
            for identity, values in normalized.items():
                if identity not in current:
                    raise RuntimeError('baseline user is no longer present in Xray counters')
                for direction, value in values.items():
                    live = current[identity].get(direction, 0)
                    if type(live) is not int or live < value:
                        raise RuntimeError('baseline exceeds current Xray counter')
                    db.execute('''INSERT INTO native_usage_checkpoints
                                  (panel,user_id,direction,epoch,value,pending,observed_at_ms)
                                  VALUES (?,?,?,?,?,?,?)''',
                               (panel, identity, direction, epoch, value, 0, observed_at_ms))
            db.execute('''INSERT INTO native_usage_boundaries
                          (panel,cutover_id,epoch,baseline_json,delivery_mode,observed_at_ms)
                          VALUES (?,?,?,?,?,?)''',
                       (panel, cutover_id, epoch, encoded, delivery_mode, observed_at_ms))
            self._collect(db, panel)
            db.commit()

    def boundary_status(self, panel):
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            row = db.execute('SELECT cutover_id,epoch,activated,delivery_mode FROM native_usage_boundaries WHERE panel=?',
                             (panel,)).fetchone()
        if row is None:
            return None
        return {'cutover_id': row[0], 'epoch': row[1], 'activated': bool(row[2]), 'delivery_mode': row[3],
                'current_epoch': self.backend.node.core.epoch}

    def cancel_boundary(self, panel, cutover_id):
        """Discard an uncommitted preparation after the controller confirms it did not switch."""
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT cutover_id,activated FROM native_usage_boundaries WHERE panel=?',
                             (panel,)).fetchone()
            if row is None:
                return
            if row[0] != cutover_id or row[1]:
                raise ValueError('native quota preparation is not cancellable')
            db.execute('DELETE FROM native_usage_checkpoints WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_samples WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_panel_totals WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_hourly WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_replay WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_reset_chunks WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_reset_receipts WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_reset_sequences WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_replay_progress WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_replay_receipts_v2 WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_replay_consumer_progress WHERE panel=?', (panel,))
            db.execute('DELETE FROM native_usage_boundaries WHERE panel=?', (panel,))
            db.commit()

    def activate_boundary(self, panel, cutover_id):
        """Activate only after the controller has durably committed the boundary."""
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT cutover_id,epoch,activated FROM native_usage_boundaries WHERE panel=?',
                             (panel,)).fetchone()
            if row is None or row[0] != cutover_id:
                raise ValueError('unknown native quota boundary')
            if row[2]:
                return
            if self.backend.node.core.epoch != row[1]:
                raise RuntimeError('shared Xray epoch changed before quota activation')
            self._collect(db, panel)
            db.execute('UPDATE native_usage_boundaries SET activated=1 WHERE panel=?', (panel,))
            db.commit()

    def _collect(self, db, panel, snapshot=None):
        if not self.backend.started(panel):
            raise RuntimeError('panel is not running')
        prefix = self.backend.prefixes.get(panel, '')
        core = self.backend.node.core
        if snapshot is None:
            epoch = core.epoch
            started_at = time.time_ns() // 1_000_000
            try:
                counters = core.user_counters(panel).get(panel, {})
            except Exception as error:
                raise RuntimeError('shared Xray counters unavailable') from error
            observed_at = time.time_ns() // 1_000_000
            if core.epoch != epoch:
                raise RuntimeError('shared Xray epoch changed while sampling')
            if observed_at < started_at:
                raise RuntimeError('node clock moved backwards while sampling')
        else:
            epoch, observed_at, all_counters = snapshot
            if core.epoch != epoch:
                raise RuntimeError('shared Xray epoch changed while sampling')
            counters = all_counters.get(panel, {})
        if type(observed_at) is not int or not 0 <= observed_at <= replay.MAX_INTEGER:
            raise RuntimeError('invalid native observation timestamp')
        last_sample = db.execute('SELECT observed_at_ms FROM native_usage_samples WHERE panel=?', (panel,)).fetchone()
        if last_sample and observed_at < last_sample[0]:
            raise RuntimeError('node clock moved backwards since quota observation')
        boundary = db.execute('SELECT observed_at_ms,delivery_mode FROM native_usage_boundaries WHERE panel=?', (panel,)).fetchone()
        reliable = bool(boundary and boundary[1] == 'reliable')
        checkpoints = {(identity, direction): (prior_epoch, value, timestamp, cumulative)
                       for identity, direction, prior_epoch, value, timestamp, cumulative in db.execute(
                           '''SELECT user_id,direction,epoch,value,observed_at_ms,cumulative
                              FROM native_usage_checkpoints WHERE panel=?''', (panel,))}
        updates, hourly, replay_rows = [], [], []
        panel_deltas = {'uplink': 0, 'downlink': 0}
        for identity, directions in sorted(counters.items()):
            if prefix and not identity.startswith(prefix):
                raise RuntimeError('counter identity does not belong to panel')
            if not identity[len(prefix):].isdecimal():
                raise RuntimeError('invalid native counter identity')
            for direction in ('uplink', 'downlink'):
                value = directions.get(direction, 0)
                if type(value) is not int or not 0 <= value <= 9223372036854775807:
                    raise RuntimeError('invalid counter')
                prior = checkpoints.get((identity, direction))
                if prior and prior[2] is not None and observed_at < prior[2]:
                    raise RuntimeError('node clock moved backwards since quota observation')
                previous = prior[1] if prior and prior[0] == epoch else 0
                if value < previous:
                    raise RuntimeError('counter decreased within an epoch')
                delta = value - previous
                panel_deltas[direction] += delta
                if (prior[3] if prior else 0) > 9223372036854775807 - delta:
                    raise RuntimeError('cumulative counter overflow')
                # Expand the start conservatively to cover bounded panel/node
                # clock skew and reset timestamps with one-second precision.
                previous_time = prior[2] if prior else (boundary[0] if boundary else None)
                start = previous_time - 60_000 if previous_time and previous_time > 60_000 else None
                updates.append((panel, identity, direction, epoch, value, 0 if reliable else delta, observed_at,
                                start if delta else None, observed_at if delta else None, delta))
                if delta:
                    replay_rows.append((panel, observed_at // replay.HOUR_MS * replay.HOUR_MS,
                                        identity, direction, epoch, delta, start, observed_at))
                if reliable and delta:
                    hourly.append((panel, identity, direction, observed_at // 3_600_000, delta, start, observed_at))
        totals = db.execute('SELECT uplink,downlink FROM native_usage_panel_totals WHERE panel=?',
                            (panel,)).fetchone()
        if totals is None:
            db.execute('INSERT INTO native_usage_panel_totals VALUES(?,?,0,0)', (panel, uuid.uuid4().hex))
            totals = (0, 0)
        if any(delta > replay.MAX_INTEGER - value for delta, value in
               zip((panel_deltas['uplink'], panel_deltas['downlink']), totals)):
            raise RuntimeError('panel cumulative counter overflow')
        db.execute('''UPDATE native_usage_panel_totals SET uplink=uplink+?,downlink=downlink+?
                      WHERE panel=?''', (panel_deltas['uplink'], panel_deltas['downlink'], panel))
        db.executemany('''INSERT INTO native_usage_checkpoints
                    (panel,user_id,direction,epoch,value,pending,observed_at_ms,pending_start_ms,pending_end_ms,cumulative)
                    VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(panel,user_id,direction) DO UPDATE SET
                    epoch=excluded.epoch,value=excluded.value,observed_at_ms=excluded.observed_at_ms,
                    cumulative=cumulative+excluded.cumulative,
                    pending_start_ms=CASE WHEN excluded.pending=0 THEN pending_start_ms
                        WHEN pending=0 THEN excluded.pending_start_ms ELSE pending_start_ms END,
                    pending_end_ms=CASE WHEN excluded.pending=0 THEN pending_end_ms ELSE excluded.pending_end_ms END,
                    pending=pending+excluded.pending''', updates)
        db.executemany('''INSERT INTO native_usage_hourly
                    (panel,user_id,direction,hour,pending,interval_start_ms,observed_at_ms)
                    VALUES (?,?,?,?,?,?,?) ON CONFLICT(panel,user_id,direction,hour) DO UPDATE SET
                    pending=pending+excluded.pending,
                    interval_start_ms=CASE WHEN interval_start_ms IS NULL OR excluded.interval_start_ms IS NULL
                        THEN NULL ELSE MIN(interval_start_ms,excluded.interval_start_ms) END,
                    observed_at_ms=MAX(observed_at_ms,excluded.observed_at_ms)''', hourly)
        replay.record(db, replay_rows)
        db.execute('''INSERT INTO native_usage_samples(panel,epoch,observed_at_ms) VALUES (?,?,?)
                      ON CONFLICT(panel) DO UPDATE SET epoch=excluded.epoch,observed_at_ms=excluded.observed_at_ms''',
                   (panel, epoch, observed_at))

    def collect(self, panel, snapshot=None):
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            self._collect(db, panel, snapshot)
            if snapshot is not None and self.backend.node.core.epoch != snapshot[0]:
                raise RuntimeError('shared Xray epoch changed while committing sample')
            db.commit()

    def read(self, panel, *, reset, pattern='user>>>', exact=False):
        """Return this panel's usage since its last destructive native read."""
        prefix = self.backend.prefixes.get(panel, '')
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            mode = db.execute('SELECT delivery_mode FROM native_usage_boundaries WHERE panel=?', (panel,)).fetchone()
            if mode and mode[0] == 'reliable':
                raise RuntimeError('native reset polling is disabled for reliable quota delivery')
            if self.cached_reads:
                sample = db.execute('SELECT epoch,observed_at_ms FROM native_usage_samples WHERE panel=?',
                                    (panel,)).fetchone()
                age = time.time_ns() // 1_000_000 - sample[1] if sample else None
                if (not self.backend.started(panel) or not sample or sample[0] != self.backend.node.core.epoch
                        or age is None or not 0 <= age <= self.max_sample_age_ms):
                    raise RuntimeError('native usage snapshot unavailable or stale')
            else:
                self._collect(db, panel)
            result, resets, receipt = [], [], []
            rows = db.execute('''SELECT user_id,direction,pending,cumulative,panel_position,pending_start_ms,pending_end_ms
                                 FROM native_usage_checkpoints WHERE panel=? ORDER BY user_id,direction DESC''', (panel,)).fetchall()
            for identity, direction, pending, cumulative, panel_position, pending_start, pending_end in rows:
                if cumulative - panel_position != pending:
                    raise RuntimeError('panel usage cursor is inconsistent')
                native_id = identity[len(prefix):]
                name = f'user>>>{native_id}>>>traffic>>>{direction}'
                if (name != pattern if exact else pattern not in name):
                    continue
                result.append((native_id, direction, pending))
                if reset and pending:
                    resets.append((panel, identity, direction))
                    receipt.append((identity, direction, panel_position, cumulative, pending_start, pending_end))
            if resets:
                timestamp = time.time_ns() // 1_000_000
                sample = db.execute('SELECT epoch,observed_at_ms FROM native_usage_samples WHERE panel=?',
                                    (panel,)).fetchone()
                if not sample:
                    raise RuntimeError('native reset has no observed sample')
                reset_audit.record(db, panel, sample[1], sample[0], timestamp, receipt)
                db.executemany('''UPDATE native_usage_checkpoints SET pending=0, panel_position=cumulative,
                                  panel_reset_at_ms=? WHERE panel=? AND user_id=? AND direction=?''',
                               [(timestamp, *item) for item in resets])
            db.commit()
            return result

    def cumulative_snapshot(self, panel):
        """Return durable, panel-scoped totals independently of native resets.

        Totals begin at the migration baseline, not before this schema existed.
        This method does not sample Xray or advance any panel/billing cursor.
        """
        if panel not in self.backend.prefixes:
            raise ValueError('unknown native panel')
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN')
            sample = db.execute('SELECT epoch,observed_at_ms FROM native_usage_samples WHERE panel=?',
                                (panel,)).fetchone()
            rows = db.execute('''SELECT user_id,direction,cumulative,panel_position,panel_reset_at_ms
                                 FROM native_usage_checkpoints WHERE panel=? ORDER BY user_id,direction''',
                              (panel,)).fetchall()
            metadata = db.execute('SELECT baseline_at_ms,history_complete FROM native_usage_metadata WHERE id=1').fetchone()
            db.commit()
        return {'epoch': sample[0] if sample else None, 'observed_at_ms': sample[1] if sample else None,
                'baseline_at_ms': metadata[0], 'history_complete': bool(metadata[1]),
                'users': [{'user_id': identity, 'direction': direction, 'bytes': total,
                           'panel_position': position, 'panel_reset_at_ms': reset_at}
                          for identity, direction, total, position, reset_at in rows]}

    def cumulative_summary(self, panel):
        """Return the panel's persistent totals without scanning user rows.

        The counter id identifies the baseline independently of Xray's epoch.
        Consumers must not bill an unready or stale snapshot, and must perform
        an explicit source handoff before using it instead of another meter.
        """
        if panel not in self.backend.prefixes:
            raise ValueError('unknown native panel')
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN')
            totals = db.execute('''SELECT counter_id,uplink,downlink FROM native_usage_panel_totals
                                   WHERE panel=?''', (panel,)).fetchone()
            sample = db.execute('SELECT epoch,observed_at_ms FROM native_usage_samples WHERE panel=?',
                                (panel,)).fetchone()
            metadata = db.execute('SELECT baseline_at_ms,history_complete FROM native_usage_metadata WHERE id=1').fetchone()
            db.commit()
        age = time.time_ns() // 1_000_000 - sample[1] if sample else None
        ready = bool(totals and sample and self.backend.started(panel)
                     and sample[0] == self.backend.node.core.epoch
                     and age is not None and 0 <= age <= self.max_sample_age_ms)
        return {'counter_id': totals[0] if totals else None, 'uplink': totals[1] if totals else 0,
                'downlink': totals[2] if totals else 0, 'epoch': sample[0] if sample else None,
                'observed_at_ms': sample[1] if sample else None, 'ready': ready,
                'baseline_at_ms': metadata[0], 'history_complete': bool(metadata[1])}

    def reset_receipts(self, panel, *, after=0, limit=100):
        return reset_audit.receipts(self.path, self.backend, panel, after=after, limit=limit)

    def reset_receipt_chunk(self, panel, receipt_id, index):
        return reset_audit.chunk(self.path, self.backend, panel, receipt_id, index)

    def replay_status(self, panel):
        return replay.status(self.path, self.backend, panel)

    def replay_page(self, panel, start_ms, end_ms, *, limit=500, cursor=None):
        return replay.page(self.path, self.backend, panel, start_ms, end_ms, limit=limit, cursor=cursor)

    def acknowledge_replay(self, panel, consumer, before_ms, proof):
        return replay.acknowledge(self.path, self.backend, panel, consumer, before_ms, proof)

    def prune_replay(self, panel, *, retention_days=30, limit=5000, now_ms=None):
        return replay.prune(self.path, self.backend, panel, retention_days=retention_days,
                            limit=limit, now_ms=now_ms)
