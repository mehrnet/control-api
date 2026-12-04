"""Experimental durable single-writer fence for one panel on a shared node.

All mutation paths must enter `mutation` before this can protect production.
The persisted generation is a fencing token, not a time-based lease: a stalled
writer must finish or lose its per-panel process lock before ownership transfers.
"""
import contextlib
import fcntl
import hashlib
import os
import sqlite3
from pathlib import Path


class StaleWriter(RuntimeError):
    pass


class Fence:
    def __init__(self, path):
        self.path = str(path)
        self.lock_dir = Path(self.path + '.locks')
        self.lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.lock_dir.is_symlink() or not self.lock_dir.is_dir():
            raise ValueError('writer fence lock directory is invalid')
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS writer_fence '
                       '(panel TEXT PRIMARY KEY, owner TEXT NOT NULL, generation INTEGER NOT NULL)')

    def connect(self):
        return sqlite3.connect(self.path, timeout=30, isolation_level=None)

    def initialize(self, panel, owner):
        self._validate(panel, owner)
        with self.connect() as db:
            db.execute('INSERT OR IGNORE INTO writer_fence VALUES (?, ?, 1)', (panel, owner))
            value = db.execute('SELECT owner,generation FROM writer_fence WHERE panel=?', (panel,)).fetchone()
        if value[0] != owner:
            raise StaleWriter('panel is already owned by another writer')
        return value[1]

    def ensure(self, panel, initial_owner):
        """Initialize an absent scope without changing a persisted owner."""
        self._validate(panel, initial_owner)
        with self.connect() as db:
            db.execute('INSERT OR IGNORE INTO writer_fence VALUES (?, ?, 1)', (panel, initial_owner))
        return self.current(panel)

    def current(self, panel):
        if not isinstance(panel, str) or not panel:
            raise ValueError('panel is required')
        with self.connect() as db:
            row = db.execute('SELECT owner,generation FROM writer_fence WHERE panel=?', (panel,)).fetchone()
        if row is None:
            raise StaleWriter('panel has no initialized writer')
        return {'owner': row[0], 'generation': row[1]}

    def transfer(self, panel, expected_owner, generation, new_owner):
        self._validate(panel, expected_owner)
        self._validate(panel, new_owner)
        if expected_owner == new_owner or type(generation) is not int or generation < 1:
            raise ValueError('invalid writer transfer')
        with self._panel_lock(panel), self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                changed = db.execute('UPDATE writer_fence SET owner=?, generation=generation+1 '
                                     'WHERE panel=? AND owner=? AND generation=?',
                                     (new_owner, panel, expected_owner, generation)).rowcount
                if changed != 1:
                    raise StaleWriter('writer transfer is stale')
                db.commit()
            except BaseException:
                db.rollback()
                raise
        return generation + 1

    @contextlib.contextmanager
    def mutation(self, panel, owner, generation):
        self._validate(panel, owner)
        with self._panel_lock(panel):
            if self.current(panel) != {'owner': owner, 'generation': generation}:
                raise StaleWriter('writer does not own this panel generation')
            yield

    @contextlib.contextmanager
    def _panel_lock(self, panel):
        name = hashlib.sha256(panel.encode('utf-8')).hexdigest() + '.lock'
        fd = os.open(self.lock_dir / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _validate(panel, owner):
        if not isinstance(panel, str) or not panel or not isinstance(owner, str) or not owner:
            raise ValueError('panel and owner are required')
