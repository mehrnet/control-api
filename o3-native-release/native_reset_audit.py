"""Compact, durable evidence of native reset-on-read responses.

This ledger records what the node returned, not whether the panel committed it.
Each response uses one panel-local sequence number and bounded compressed chunks.
It is written atomically with advancement of the panel's reset position.
"""

import hashlib
import json
import re
import sqlite3
import time
import zlib
from contextlib import closing

CHUNK_SIZE = 500
MAX_ENTRIES = 200_000
MAX_RAW_CHUNK = 1_000_000
MAX_INTEGER = 2**63 - 1


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS native_reset_metadata (
        id INTEGER PRIMARY KEY CHECK(id=1), baseline_at_ms INTEGER NOT NULL)''')
    db.execute('INSERT OR IGNORE INTO native_reset_metadata(id,baseline_at_ms) VALUES(1,?)',
               (time.time_ns() // 1_000_000,))
    db.execute('''CREATE TABLE IF NOT EXISTS native_reset_sequences (
        panel TEXT PRIMARY KEY, last_id INTEGER NOT NULL, last_reset_ms INTEGER NOT NULL,
        pruned_through_id INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID''')
    db.execute('''CREATE TABLE IF NOT EXISTS native_reset_receipts (
        panel TEXT NOT NULL, id INTEGER NOT NULL, reset_at_ms INTEGER NOT NULL,
        observed_at_ms INTEGER NOT NULL, epoch TEXT NOT NULL, chunk_count INTEGER NOT NULL,
        entry_count INTEGER NOT NULL, total_bytes INTEGER NOT NULL,
        PRIMARY KEY(panel,id)) WITHOUT ROWID''')
    db.execute('''CREATE INDEX IF NOT EXISTS native_reset_retention
                  ON native_reset_receipts(panel,reset_at_ms,id)''')
    db.execute('''CREATE TABLE IF NOT EXISTS native_reset_chunks (
        panel TEXT NOT NULL, receipt_id INTEGER NOT NULL, chunk INTEGER NOT NULL,
        sha256 TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(panel,receipt_id,chunk)) WITHOUT ROWID''')


def record(db, panel, observed_at_ms, epoch, timestamp, entries):
    """Persist one reset response inside the caller's existing transaction."""
    if not entries:
        return None
    if (len(entries) > MAX_ENTRIES or type(timestamp) is not int or type(observed_at_ms) is not int or
            timestamp < observed_at_ms or not isinstance(epoch, str) or not epoch):
        raise ValueError('invalid native reset receipt')
    row = db.execute('SELECT last_id,last_reset_ms FROM native_reset_sequences WHERE panel=?', (panel,)).fetchone()
    if row and (row[0] >= MAX_INTEGER or timestamp < row[1]):
        raise RuntimeError('native reset clock moved backwards or receipt sequence exhausted')
    sequence = row[0] + 1 if row else 1
    total = sum(item[3] - item[2] for item in entries)
    if not 0 < total <= MAX_INTEGER:
        raise ValueError('invalid native reset receipt amount')
    chunks = []
    for offset in range(0, len(entries), CHUNK_SIZE):
        raw = json.dumps(entries[offset:offset+CHUNK_SIZE], ensure_ascii=True,
                         separators=(',', ':')).encode('ascii')
        if len(raw) > MAX_RAW_CHUNK:
            raise ValueError('native reset receipt chunk is too large')
        chunks.append((panel, sequence, offset // CHUNK_SIZE, hashlib.sha256(raw).hexdigest(), zlib.compress(raw, 1)))
    db.execute('''INSERT INTO native_reset_receipts
                  (panel,id,reset_at_ms,observed_at_ms,epoch,chunk_count,entry_count,total_bytes)
                  VALUES(?,?,?,?,?,?,?,?)''',
               (panel, sequence, timestamp, observed_at_ms, epoch, len(chunks), len(entries), total))
    db.executemany('INSERT INTO native_reset_chunks VALUES(?,?,?,?,?)', chunks)
    db.execute('''INSERT INTO native_reset_sequences(panel,last_id,last_reset_ms) VALUES(?,?,?)
                  ON CONFLICT(panel) DO UPDATE SET last_id=excluded.last_id,last_reset_ms=excluded.last_reset_ms''',
               (panel, sequence, timestamp))
    return sequence


def _panel(backend, panel):
    if panel not in getattr(backend, 'mappings', backend.prefixes):
        raise ValueError('unknown native panel')


def _number(value, *, minimum=0, maximum=MAX_INTEGER):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('invalid native reset receipt parameter')
    return value


def receipts(path, backend, panel, *, after=0, limit=100):
    _panel(backend, panel); _number(after); _number(limit, minimum=1, maximum=1000)
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.execute('BEGIN')
        seq = db.execute('SELECT last_id,pruned_through_id FROM native_reset_sequences WHERE panel=?', (panel,)).fetchone()
        baseline = db.execute('SELECT baseline_at_ms FROM native_reset_metadata WHERE id=1').fetchone()[0]
        rows = db.execute('''SELECT id,reset_at_ms,observed_at_ms,epoch,chunk_count,entry_count,total_bytes
                             FROM native_reset_receipts WHERE panel=? AND id>? ORDER BY id LIMIT ?''',
                          (panel, after, limit+1)).fetchall()
        db.commit()
    more = len(rows) > limit
    rows = rows[:limit]
    return {'receipts':[{'id':i,'reset_at_ms':reset,'observed_at_ms':observed,'epoch':epoch,
                         'chunks':chunks,'entries':count,'bytes':size}
                        for i,reset,observed,epoch,chunks,count,size in rows],
            'baseline_at_ms':baseline, 'next_after':rows[-1][0] if more else None,
            'resume_after':rows[-1][0] if rows else after,
            'last_id':seq[0] if seq else 0, 'pruned_through_id':seq[1] if seq else 0,
            'has_gap':bool(seq and after < seq[1])}


def chunk(path, backend, panel, receipt_id, index):
    _panel(backend, panel); _number(receipt_id, minimum=1); _number(index, maximum=MAX_ENTRIES // CHUNK_SIZE)
    with closing(sqlite3.connect(path, timeout=10)) as db:
        row = db.execute('''SELECT sha256,data FROM native_reset_chunks
                            WHERE panel=? AND receipt_id=? AND chunk=?''', (panel, receipt_id, index)).fetchone()
    if row is None:
        raise ValueError('native reset receipt chunk not found')
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(row[1], MAX_RAW_CHUNK + 1)
        if len(raw) > MAX_RAW_CHUNK or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError('invalid native reset receipt chunk')
        if hashlib.sha256(raw).hexdigest() != row[0]:
            raise ValueError('native reset receipt integrity check failed')
        values = json.loads(raw)
    except (zlib.error, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError('invalid native reset receipt chunk') from None
    if not isinstance(values, list) or not 1 <= len(values) <= CHUNK_SIZE:
        raise ValueError('invalid native reset receipt chunk')
    entries = []
    for item in values:
        if (not isinstance(item, list) or len(item) != 6 or not isinstance(item[0], str) or
                item[1] not in ('uplink','downlink') or
                type(item[2]) is not int or type(item[3]) is not int or not 0 <= item[2] < item[3] <= MAX_INTEGER or
                any(value is not None and (type(value) is not int or value < 0) for value in item[4:])):
            raise ValueError('invalid native reset receipt chunk')
        entries.append({'user_id':item[0], 'direction':item[1], 'position_before':item[2],
                        'position_after':item[3], 'interval_start_ms':item[4], 'observed_at_ms':item[5]})
    return {'receipt_id':receipt_id, 'chunk':index, 'sha256':row[0], 'entries':entries}


def prune(db, panel, cutoff, limit):
    """Delete bounded fully reconciled receipts in an existing transaction."""
    rows = db.execute('''SELECT id FROM native_reset_receipts WHERE panel=? AND reset_at_ms<?
                         ORDER BY id LIMIT ?''', (panel, cutoff, limit)).fetchall()
    ids = [(panel, row[0]) for row in rows]
    db.executemany('DELETE FROM native_reset_chunks WHERE panel=? AND receipt_id=?', ids)
    db.executemany('DELETE FROM native_reset_receipts WHERE panel=? AND id=?', ids)
    if ids:
        db.execute('''UPDATE native_reset_sequences SET pruned_through_id=MAX(pruned_through_id,?)
                      WHERE panel=?''', (ids[-1][1], panel))
    more = db.execute('SELECT 1 FROM native_reset_receipts WHERE panel=? AND reset_at_ms<? LIMIT 1',
                      (panel, cutoff)).fetchone() is not None
    return len(ids), more
