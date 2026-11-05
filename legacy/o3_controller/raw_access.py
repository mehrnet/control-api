"""Durable, byte-preserving ingress archive and ordered background replay."""
from contextlib import contextmanager
import tempfile
import fcntl
import gzip
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import sqlite3
import time

logger = logging.getLogger(__name__)
MAX_EXPANDED = 16 * 1024 * 1024


def decode(body: bytes) -> dict:
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
        expanded = stream.read(MAX_EXPANDED + 1)
    if len(expanded) > MAX_EXPANDED:
        raise ValueError("expanded batch is too large")
    payload = json.loads(expanded)
    if not isinstance(payload, dict):
        raise ValueError("invalid batch envelope")
    return payload


class RawArchive:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.catalog = root / "catalog.sqlite3"
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS batches (
                id TEXT PRIMARY KEY, stream TEXT NOT NULL, first INTEGER NOT NULL,
                last INTEGER NOT NULL, digest TEXT NOT NULL, size INTEGER NOT NULL,
                received INTEGER NOT NULL, parsed INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT '')""")
            db.execute("CREATE INDEX IF NOT EXISTS raw_stream_order ON batches(stream,parsed,first)")
            db.execute("CREATE INDEX IF NOT EXISTS raw_ready ON batches(parsed,received)")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.catalog, timeout=30)
        db.execute("PRAGMA synchronous=FULL")
        try:
            with db:
                yield db
        finally:
            db.close()

    def accept(self, body: bytes, payload: dict) -> dict:
        first, last = int(payload["first_sequence"]), int(payload["last_sequence"])
        records = payload.get("events")
        if first <= 0 or last < first or not isinstance(records, list) or not 1 <= len(records) <= 2000:
            raise ValueError("invalid raw batch sequence or record count")
        sequences = [int(record["sequence"]) for record in records]
        if sequences != sorted(set(sequences)) or sequences[0] != first or sequences[-1] != last:
            raise ValueError("invalid record ordering")
        identity = [payload[key] for key in ("node_id", "instance_id", "boot_id")]
        stream = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
        key = f"{stream}-{first:020d}-{last:020d}"
        digest = hashlib.sha256(body).hexdigest()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT digest FROM batches WHERE id=?", (key,)).fetchone()
            if existing:
                if existing[0] != digest:
                    raise ValueError("conflicting replay of archived sequence")
                return {"ack_sequence": last, "duplicate": True, "accepted": 0}
            used = db.execute("SELECT COALESCE(SUM(size),0) FROM batches").fetchone()[0]
            if used + len(body) > int(os.environ.get("O3_RAW_ACCESS_MAX_BYTES", str(8 << 30))):
                raise OSError("raw access archive capacity exhausted; delivery must retry")
            path = self.root / (key + ".json.gz")
            if path.exists():
                if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                    raise ValueError("conflicting orphan archive")
            else:
                fd, temporary = tempfile.mkstemp(prefix=".incoming-", dir=self.root)
                try:
                    with os.fdopen(fd, "wb") as output:
                        output.write(body)
                        output.flush()
                        os.fsync(output.fileno())
                    os.replace(temporary, path)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            db.execute("INSERT INTO batches(id,stream,first,last,digest,size,received) VALUES (?,?,?,?,?,?,?)",
                       (key, stream, first, last, digest, len(body), int(time.time()*1000)))
        return {"ack_sequence": last, "duplicate": False, "accepted": len(records)}

    def status(self):
        with self.connect() as db:
            total, size, pending, failed, oldest = db.execute("""SELECT COUNT(*),
                COALESCE(SUM(size),0), COALESCE(SUM(parsed=0),0),
                COALESCE(SUM(error!=''),0), MIN(CASE WHEN parsed=0 THEN received END)
                FROM batches""").fetchone()
        return dict(batches=total, compressed_bytes=size, pending=pending,
                    failed=failed, oldest_pending_ms=oldest)

    def process(self, store, limit=10, *, per_stream=1):
        from .raw_access_parser import parse_records
        from .access_evidence import EvidenceCapacityError, prune
        if not 1 <= limit <= 128 or not 1 <= per_stream <= 16:
            raise ValueError('raw replay selection exceeds bounded admission')
        with (self.root / "worker.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 0
            with self.connect() as db:
                rows = db.execute("""WITH pending AS (
                    SELECT id,digest,received,stream,first,
                        row_number() OVER (PARTITION BY stream ORDER BY first) AS position
                    FROM batches WHERE parsed=0),
                    heads AS (SELECT stream,received AS oldest FROM pending WHERE position=1)
                    SELECT pending.id,pending.digest,pending.received,pending.stream
                    FROM pending JOIN heads USING(stream) WHERE position<=?
                    ORDER BY heads.oldest,pending.stream,position LIMIT ?""",
                    (per_stream,limit)).fetchall()
            streams = {}
            for key,digest,received,stream in rows:
                streams.setdefault(stream,[]).append((key,digest,received))
            def replay(row):
                key, digest, received = row
                try:
                    body = (self.root / (key + ".json.gz")).read_bytes()
                    if hashlib.sha256(body).hexdigest() != digest:
                        raise ValueError("archive checksum mismatch")
                    payload = decode(body)
                    events = parse_records(payload)
                    store.ingest_access_log_batch(payload["node_id"], payload["instance_id"],
                        payload["boot_id"], events, payload["first_sequence"],
                        payload["last_sequence"], received, allow_empty=True)
                    with self.connect() as db:
                        db.execute("UPDATE batches SET parsed=1,error='' WHERE id=?", (key,))
                    return 1
                except EvidenceCapacityError:
                    # Raw files remain the source of truth. Reclaim only the
                    # bounded derived index, then retry this same ordered batch.
                    settings = store.access_log_settings()
                    with store.connect() as index:
                        prune(index, now_ms=int(time.time()*1000),
                              retention_hours=settings["evidence_retention_hours"],
                              max_rows=settings["evidence_max_rows"], check_quota=True)
                except Exception as exc:
                    logger.exception("raw access batch replay failed: %s", key)
                    with self.connect() as db:
                        db.execute("UPDATE batches SET error=? WHERE id=?", (str(exc)[:1000], key))
                return 0
            def replay_stream(rows):
                completed = 0
                for row in rows:
                    if not replay(row):
                        break  # A failed oldest batch blocks this stream only.
                    completed += 1
                return completed
            # Parallelize independent streams, never records within a stream.
            # Small serial windows prevent a quiet/slow stream from imposing a
            # global synchronization barrier on each busy stream's next batch.
            if store.is_postgres is True and len(streams) > 1:
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(max_workers=4, thread_name_prefix='raw-replay') as pool:
                    return sum(pool.map(replay_stream, streams.values()))
            return sum(replay_stream(rows) for rows in streams.values())
