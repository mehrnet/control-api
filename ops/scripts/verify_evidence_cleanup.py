"""Verify cleanup/ingest concurrency in an isolated, automatically removed PG schema."""
import json
import time
import uuid

from o3_controller import access_evidence


def verify(store):
    if not store.is_postgres:
        raise ValueError('PostgreSQL verification requires the PostgreSQL Store')
    schema = 'o3_prune_canary_' + uuid.uuid4().hex
    with store.connect() as db:
        db.execute('CREATE SCHEMA ' + schema)
        for table in ('access_session_evidence', 'outbound_nat_evidence', 'access_evidence_budget'):
            db.execute('CREATE TABLE ' + schema + '.' + table + ' (LIKE public.' + table + ' INCLUDING ALL)')
        db.execute('INSERT INTO ' + schema + ".access_evidence_budget VALUES ('global',3)")
        for seq in (1, 2, 3):
            db.execute('INSERT INTO ' + schema + '''.outbound_nat_evidence
                (zone_id,instance_id,boot_id,sequence,observed_at_ms,network,
                 local_ip,local_port,destination,destination_port,public_ip,public_port,conntrack_id)
                VALUES ('test','i','b',?,?,'udp','10.0.0.2',?,'1.1.1.1',53,'198.51.100.2',?,?)''',
                (seq, seq * 1000, 5000 + seq, 6000 + seq, str(seq)))
    try:
        with store.connect() as writer:
            writer.execute('SET LOCAL search_path TO ' + schema + ',public')
            writer.execute('SELECT sequence FROM outbound_nat_evidence WHERE sequence=1 FOR UPDATE').fetchall()
            with store.connect() as cleaner:
                cleaner.execute('SET LOCAL search_path TO ' + schema + ',public')
                cleaner.execute("SET LOCAL lock_timeout='1s'")
                started = time.monotonic()
                report = access_evidence.prune(cleaner, now_ms=4000, retention_hours=1,
                                              max_rows=1, check_quota=True, skip_locked=True)
                remaining = cleaner.execute('SELECT sequence FROM outbound_nat_evidence ORDER BY sequence').fetchall()
                if [row[0] for row in remaining] != [1, 3]:
                    raise AssertionError('cleanup must preserve locked and newer rows')
                if cleaner.execute('SELECT retained_rows FROM access_evidence_budget').fetchone()[0] != 2:
                    raise AssertionError('cleanup quota must reflect only deleted rows')
                result = dict(locked_row_preserved=True, budget_consistent=True,
                              seconds=round(time.monotonic() - started, 3), **report)
                cleaner.rollback()
            writer.rollback()
    finally:
        with store.connect() as db:
            db.execute('DROP SCHEMA ' + schema + ' CASCADE')
    return result


if __name__ == '__main__':
    from o3_controller.config import load_settings
    from o3_controller.store import Store
    settings = load_settings()
    store = Store(settings.database_path, database_url=settings.database_url, initialize_schema=False)
    print(json.dumps(verify(store)))
