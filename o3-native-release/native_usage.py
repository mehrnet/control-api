"""Panel-scoped native usage checkpoints over non-destructive Xray counters."""

import sqlite3
import threading
import json
import uuid
import time
from contextlib import closing


class NativeUsage:
    def __init__(self, path, backend):
        self.path = str(path)
        self.backend = backend
        self.lock = threading.Lock()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS native_usage_checkpoints (
                panel TEXT NOT NULL, user_id TEXT NOT NULL, direction TEXT NOT NULL,
                epoch TEXT NOT NULL, value INTEGER NOT NULL, pending INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(panel,user_id,direction))''')
            columns = {row[1] for row in db.execute('PRAGMA table_info(native_usage_checkpoints)')}
            if 'pending' not in columns:
                db.execute('ALTER TABLE native_usage_checkpoints ADD COLUMN pending INTEGER NOT NULL DEFAULT 0')
            for name in ('observed_at_ms', 'pending_start_ms', 'pending_end_ms'):
                if name not in columns:
                    db.execute(f'ALTER TABLE native_usage_checkpoints ADD COLUMN {name} INTEGER')
            db.execute('''CREATE INDEX IF NOT EXISTS native_usage_pending_idx
                          ON native_usage_checkpoints(panel,user_id,direction) WHERE pending>0''')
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
            db.execute('DELETE FROM native_usage_hourly WHERE panel=?', (panel,))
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
            observed_at = time.time_ns() // 1_000_000
            try:
                counters = core.user_counters(panel).get(panel, {})
            except Exception as error:
                raise RuntimeError('shared Xray counters unavailable') from error
            if core.epoch != epoch:
                raise RuntimeError('shared Xray epoch changed while sampling')
        else:
            epoch, observed_at, all_counters = snapshot
            if core.epoch != epoch:
                raise RuntimeError('shared Xray epoch changed while sampling')
            counters = all_counters.get(panel, {})
        boundary = db.execute('SELECT observed_at_ms,delivery_mode FROM native_usage_boundaries WHERE panel=?', (panel,)).fetchone()
        reliable = bool(boundary and boundary[1] == 'reliable')
        checkpoints = {(identity, direction): (prior_epoch, value, timestamp)
                       for identity, direction, prior_epoch, value, timestamp in db.execute(
                           '''SELECT user_id,direction,epoch,value,observed_at_ms
                              FROM native_usage_checkpoints WHERE panel=?''', (panel,))}
        updates, hourly = [], []
        for identity, directions in sorted(counters.items()):
            if prefix and not identity.startswith(prefix):
                raise RuntimeError('counter identity does not belong to panel')
            if not identity[len(prefix):].isdecimal():
                raise RuntimeError('invalid native counter identity')
            for direction in ('uplink', 'downlink'):
                value = directions.get(direction, 0)
                if type(value) is not int or value < 0:
                    raise RuntimeError('invalid counter')
                prior = checkpoints.get((identity, direction))
                if prior and prior[2] is not None and observed_at < prior[2]:
                    raise RuntimeError('node clock moved backwards since quota observation')
                previous = prior[1] if prior and prior[0] == epoch else 0
                if value < previous:
                    raise RuntimeError('counter decreased within an epoch')
                delta = value - previous
                # Expand the start conservatively to cover bounded panel/node
                # clock skew and reset timestamps with one-second precision.
                previous_time = prior[2] if prior else (boundary[0] if boundary else None)
                start = previous_time - 60_000 if previous_time and previous_time > 60_000 else None
                updates.append((panel, identity, direction, epoch, value, 0 if reliable else delta, observed_at,
                                start if delta else None, observed_at if delta else None))
                if reliable and delta:
                    hourly.append((panel, identity, direction, observed_at // 3_600_000, delta, start, observed_at))
        db.executemany('''INSERT INTO native_usage_checkpoints
                    (panel,user_id,direction,epoch,value,pending,observed_at_ms,pending_start_ms,pending_end_ms)
                    VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(panel,user_id,direction) DO UPDATE SET
                    epoch=excluded.epoch,value=excluded.value,observed_at_ms=excluded.observed_at_ms,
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

    def collect(self, panel, snapshot=None):
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            self._collect(db, panel, snapshot)
            db.commit()

    def read(self, panel, *, reset, pattern='user>>>', exact=False):
        """Return this panel's usage since its last destructive native read."""
        prefix = self.backend.prefixes.get(panel, '')
        with self.lock, closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute('BEGIN IMMEDIATE')
            mode = db.execute('SELECT delivery_mode FROM native_usage_boundaries WHERE panel=?', (panel,)).fetchone()
            if mode and mode[0] == 'reliable':
                raise RuntimeError('native reset polling is disabled for reliable quota delivery')
            self._collect(db, panel)
            result = []
            rows = db.execute('''SELECT user_id,direction,pending FROM native_usage_checkpoints
                                 WHERE panel=? ORDER BY user_id,direction DESC''', (panel,)).fetchall()
            for identity, direction, pending in rows:
                native_id = identity[len(prefix):]
                name = f'user>>>{native_id}>>>traffic>>>{direction}'
                if (name != pattern if exact else pattern not in name):
                    continue
                result.append((native_id, direction, pending))
                if reset:
                    db.execute('''UPDATE native_usage_checkpoints SET pending=0
                                  WHERE panel=? AND user_id=? AND direction=?''',
                               (panel, identity, direction))
            db.commit()
            return result
