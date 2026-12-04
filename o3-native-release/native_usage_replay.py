"""Bounded, panel-scoped usage replay over durable observation-hour buckets.

This ledger is distinct from wallet billing and the panel's reset position.
A bucket records bytes observed during an hour, not a claim that every byte
was transferred in that hour. Never discard an interval that has not been
explicitly confirmed by an independent reconciliation consumer.
"""

import base64
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import native_reset_audit as reset_audit

HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS
MAX_INTEGER = 2**63 - 1
PROOF = re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z')


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS native_usage_replay (
        panel TEXT NOT NULL, hour_ms INTEGER NOT NULL, user_id TEXT NOT NULL,
        direction TEXT NOT NULL, epoch TEXT NOT NULL, bytes INTEGER NOT NULL,
        interval_start_ms INTEGER, observed_at_ms INTEGER NOT NULL,
        PRIMARY KEY(panel,hour_ms,user_id,direction,epoch)) WITHOUT ROWID''')
    db.execute('''CREATE TABLE IF NOT EXISTS native_usage_replay_metadata (
        id INTEGER PRIMARY KEY CHECK(id=1), baseline_at_ms INTEGER NOT NULL)''')
    db.execute('''INSERT OR IGNORE INTO native_usage_replay_metadata(id,baseline_at_ms) VALUES(1,?)''',
               (time.time_ns() // 1_000_000,))
    db.execute('''CREATE TABLE IF NOT EXISTS native_usage_replay_progress (
        panel TEXT PRIMARY KEY, reconciled_before_ms INTEGER NOT NULL DEFAULT 0,
        pruned_before_ms INTEGER NOT NULL DEFAULT 0, prune_generation INTEGER NOT NULL DEFAULT 0)''')
    columns = {row[1] for row in db.execute('PRAGMA table_info(native_usage_replay_progress)')}
    if 'prune_generation' not in columns:
        db.execute('ALTER TABLE native_usage_replay_progress ADD COLUMN prune_generation INTEGER NOT NULL DEFAULT 0')
    db.execute('''CREATE TABLE IF NOT EXISTS native_usage_replay_consumer_progress (
        panel TEXT NOT NULL, consumer TEXT NOT NULL, before_ms INTEGER NOT NULL,
        PRIMARY KEY(panel,consumer)) WITHOUT ROWID''')
    db.execute('''CREATE TABLE IF NOT EXISTS native_usage_replay_receipts_v2 (
        panel TEXT NOT NULL, consumer TEXT NOT NULL, proof TEXT NOT NULL, before_ms INTEGER NOT NULL,
        PRIMARY KEY(panel,consumer,proof)) WITHOUT ROWID''')


def record(db, rows):
    """Append observed deltas in the same transaction as the hot counters."""
    db.executemany('''INSERT INTO native_usage_replay
        (panel,hour_ms,user_id,direction,epoch,bytes,interval_start_ms,observed_at_ms)
        VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(panel,hour_ms,user_id,direction,epoch)
        DO UPDATE SET bytes=bytes+excluded.bytes,
            interval_start_ms=CASE WHEN interval_start_ms IS NULL OR excluded.interval_start_ms IS NULL
                THEN NULL ELSE MIN(interval_start_ms,excluded.interval_start_ms) END,
            observed_at_ms=MAX(observed_at_ms,excluded.observed_at_ms)''', rows)


def _panel(backend, panel):
    if panel not in getattr(backend, 'mappings', backend.prefixes):
        raise ValueError('unknown native panel')


def _integer(value, name, maximum=MAX_INTEGER):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f'invalid {name}')
    return value


def _cursor_encode(value):
    raw = json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def _cursor_decode(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,1500}', value):
        raise ValueError('invalid replay cursor')
    try:
        raw = base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
        decoded = json.loads(raw)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError('invalid replay cursor') from None
    if (not isinstance(decoded, dict) or set(decoded) != {'panel', 'start', 'end', 'pruned', 'generation', 'after'}
            or not isinstance(decoded['panel'], str)
            or type(decoded['start']) is not int or type(decoded['end']) is not int
            or type(decoded['pruned']) is not int or type(decoded['generation']) is not int
            or not isinstance(decoded['after'], list) or len(decoded['after']) != 4
            or type(decoded['after'][0]) is not int
            or any(not isinstance(item, str) or not item or len(item) > 256 for item in decoded['after'][1:])):
        raise ValueError('invalid replay cursor')
    return decoded


def page(path, backend, panel, start_ms, end_ms, *, limit=500, cursor=None):
    _panel(backend, panel)
    _integer(start_ms, 'start'); _integer(end_ms, 'end')
    if start_ms >= end_ms or start_ms % HOUR_MS or end_ms % HOUR_MS or type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError('invalid replay range or page limit')
    decoded = _cursor_decode(cursor) if cursor is not None else None
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.execute('BEGIN')
        sample = db.execute('SELECT observed_at_ms FROM native_usage_samples WHERE panel=?', (panel,)).fetchone()
        progress = db.execute('''SELECT reconciled_before_ms,pruned_before_ms,prune_generation FROM native_usage_replay_progress
                                 WHERE panel=?''', (panel,)).fetchone() or (0, 0, 0)
        metadata = db.execute('SELECT baseline_at_ms FROM native_usage_replay_metadata WHERE id=1').fetchone()
        if sample is None:
            raise RuntimeError('native usage has not been sampled')
        # Only closed hours are exposed. A future valid sample cannot modify
        # them because collection rejects out-of-order panel observations.
        closed_before = sample[0] // HOUR_MS * HOUR_MS
        safe_end = min(end_ms, closed_before)
        after = None
        if decoded:
            if (decoded['panel'] != panel or decoded['start'] != start_ms or
                    decoded['pruned'] != progress[1] or decoded['generation'] != progress[2] or not start_ms < decoded['end'] <= safe_end):
                raise ValueError('replay cursor scope or retention changed')
            safe_end, after = decoded['end'], tuple(decoded['after'])
            if not start_ms <= after[0] < safe_end:
                raise ValueError('replay cursor outside query range')
        query = '''SELECT hour_ms,user_id,direction,epoch,bytes,interval_start_ms,observed_at_ms
                   FROM native_usage_replay WHERE panel=? AND hour_ms>=? AND hour_ms<?'''
        params = [panel, start_ms, safe_end]
        if after is not None:
            query += ' AND (hour_ms,user_id,direction,epoch)>(?,?,?,?)'
            params.extend(after)
        query += ' ORDER BY hour_ms,user_id,direction,epoch LIMIT ?'
        params.append(limit + 1)
        rows = db.execute(query, params).fetchall()
        db.commit()
    more = len(rows) > limit
    rows = rows[:limit]
    result = [{'hour_ms': h, 'user_id': user, 'direction': direction, 'epoch': epoch,
               'bytes': size, 'interval_start_ms': start, 'observed_at_ms': observed}
              for h,user,direction,epoch,size,start,observed in rows]
    next_cursor = None
    if more:
        next_cursor = _cursor_encode({'panel':panel, 'start':start_ms, 'end':safe_end,
                                      'pruned':progress[1], 'generation':progress[2], 'after':list(rows[-1][:4])})
    return {'items':result, 'next_cursor':next_cursor, 'closed_before_ms':safe_end,
            'baseline_at_ms':metadata[0],
            'reconciled_before_ms':progress[0], 'pruned_before_ms':progress[1]}


def acknowledge(path, backend, panel, consumer, before_ms, proof):
    """Record one independently confirmed consumer watermark idempotently.

    Callers must only confirm work already durably applied by that consumer.
    Both panel quota and wallet billing are required before pruning.
    """
    _panel(backend, panel); _integer(before_ms, 'reconciliation watermark')
    if consumer not in ('quota', 'billing'):
        raise ValueError('invalid replay consumer')
    if before_ms % HOUR_MS or not isinstance(proof, str) or not PROOF.fullmatch(proof):
        raise ValueError('invalid reconciliation watermark or proof')
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.execute('BEGIN IMMEDIATE')
        existing = db.execute('''SELECT before_ms FROM native_usage_replay_receipts_v2
                                 WHERE panel=? AND consumer=? AND proof=?''',
                              (panel, consumer, proof)).fetchone()
        if existing:
            if existing[0] != before_ms:
                raise ValueError('reconciliation proof was reused for another watermark')
            current = db.execute('SELECT reconciled_before_ms FROM native_usage_replay_progress WHERE panel=?',
                                 (panel,)).fetchone()[0]
            return {'reconciled_before_ms':current, 'replayed':True}
        sample = db.execute('SELECT observed_at_ms FROM native_usage_samples WHERE panel=?', (panel,)).fetchone()
        if not sample or before_ms > sample[0] // HOUR_MS * HOUR_MS:
            raise ValueError('reconciliation watermark exceeds the last closed hour')
        previous = db.execute('''SELECT before_ms FROM native_usage_replay_consumer_progress
                                 WHERE panel=? AND consumer=?''', (panel, consumer)).fetchone()
        if previous and before_ms < previous[0]:
            raise ValueError('reconciliation watermark cannot move backwards')
        db.execute('INSERT INTO native_usage_replay_receipts_v2(panel,consumer,proof,before_ms) VALUES (?,?,?,?)',
                   (panel, consumer, proof, before_ms))
        db.execute('''INSERT INTO native_usage_replay_consumer_progress(panel,consumer,before_ms) VALUES (?,?,?)
                      ON CONFLICT(panel,consumer) DO UPDATE SET before_ms=excluded.before_ms''',
                   (panel, consumer, before_ms))
        consumer_marks = dict(db.execute('''SELECT consumer,before_ms FROM native_usage_replay_consumer_progress
                                            WHERE panel=?''', (panel,)).fetchall())
        safe_before = min(consumer_marks.get('quota', 0), consumer_marks.get('billing', 0))
        db.execute('''INSERT INTO native_usage_replay_progress(panel,reconciled_before_ms) VALUES (?,?)
                      ON CONFLICT(panel) DO UPDATE SET reconciled_before_ms=excluded.reconciled_before_ms''',
                   (panel, safe_before))
        db.commit()
    return {'reconciled_before_ms':safe_before, 'replayed':False}


def prune(path, backend, panel, *, retention_days=30, limit=5000, now_ms=None):
    """Delete only confirmed old rows, with bounded transaction size."""
    _panel(backend, panel)
    if type(retention_days) is not int or not 1 <= retention_days <= 3650 or type(limit) is not int or not 1 <= limit <= 10000:
        raise ValueError('invalid replay retention settings')
    now_ms = time.time_ns() // 1_000_000 if now_ms is None else _integer(now_ms, 'current time')
    retained_after = max(0, (now_ms - retention_days * DAY_MS) // HOUR_MS * HOUR_MS)
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.execute('BEGIN IMMEDIATE')
        progress = db.execute('''SELECT reconciled_before_ms,pruned_before_ms,prune_generation FROM native_usage_replay_progress
                                 WHERE panel=?''', (panel,)).fetchone()
        if not progress:
            return {'removed':0, 'reset_receipts_removed':0, 'pruned_before_ms':0, 'more':False}
        cutoff = min(retained_after, progress[0])
        rows = db.execute('''SELECT hour_ms,user_id,direction,epoch FROM native_usage_replay
                             WHERE panel=? AND hour_ms<? ORDER BY hour_ms,user_id,direction,epoch LIMIT ?''',
                          (panel, cutoff, limit)).fetchall()
        db.executemany('''DELETE FROM native_usage_replay
                          WHERE panel=? AND hour_ms=? AND user_id=? AND direction=? AND epoch=?''',
                       [(panel, *row) for row in rows])
        reset_removed, reset_more = reset_audit.prune(db, panel, cutoff, max(0, limit - len(rows)))
        more = reset_more or db.execute('SELECT 1 FROM native_usage_replay WHERE panel=? AND hour_ms<? LIMIT 1',
                                        (panel, cutoff)).fetchone() is not None
        # If an hour is partially deleted, it is no longer a complete replay
        # interval; report the *end* of that hour as the safe lower bound.
        # Every deletion also invalidates all pre-existing page cursors.
        remaining = db.execute('SELECT MIN(hour_ms) FROM native_usage_replay WHERE panel=? AND hour_ms<?',
                               (panel, cutoff)).fetchone()[0]
        new_low = cutoff if remaining is None else min(cutoff, remaining + HOUR_MS)
        new_low = max(progress[1], new_low)
        db.execute('''UPDATE native_usage_replay_progress SET pruned_before_ms=?,
                      prune_generation=prune_generation+? WHERE panel=?''', (new_low, int(bool(rows)), panel))
        db.commit()
    return {'removed':len(rows), 'reset_receipts_removed':reset_removed, 'pruned_before_ms':new_low, 'more':more}


def status(path, backend, panel):
    """Return indexed watermarks and the oldest unconfirmed interval."""
    _panel(backend, panel)
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.execute('BEGIN')
        sample = db.execute('SELECT observed_at_ms FROM native_usage_samples WHERE panel=?', (panel,)).fetchone()
        progress = db.execute('''SELECT reconciled_before_ms,pruned_before_ms FROM native_usage_replay_progress
                                 WHERE panel=?''', (panel,)).fetchone() or (0, 0)
        consumers = dict(db.execute('''SELECT consumer,before_ms FROM native_usage_replay_consumer_progress
                                       WHERE panel=?''', (panel,)).fetchall())
        oldest = db.execute('''SELECT MIN(hour_ms) FROM native_usage_replay
                               WHERE panel=? AND hour_ms>=?''', (panel, progress[0])).fetchone()[0]
        baseline = db.execute('SELECT baseline_at_ms FROM native_usage_replay_metadata WHERE id=1').fetchone()[0]
        page_size = db.execute('PRAGMA page_size').fetchone()[0]
        allocated = db.execute('PRAGMA page_count').fetchone()[0] * page_size
        reusable = db.execute('PRAGMA freelist_count').fetchone()[0] * page_size
        db.commit()
    try:
        filesystem = os.statvfs(Path(path).parent)
        available = filesystem.f_bavail * filesystem.f_frsize
    except OSError:
        available = None
    return {'baseline_at_ms':baseline, 'last_sample_at_ms':sample[0] if sample else None,
            'quota_confirmed_before_ms':consumers.get('quota', 0),
            'billing_confirmed_before_ms':consumers.get('billing', 0),
            'reconciled_before_ms':progress[0], 'pruned_before_ms':progress[1],
            'oldest_unconfirmed_hour_ms':oldest, 'database_allocated_bytes':allocated,
            'database_reusable_bytes':reusable, 'filesystem_available_bytes':available}
