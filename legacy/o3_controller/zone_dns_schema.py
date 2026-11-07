"""Preserve existing DNS tracking while allowing multiple records per name."""
from typing import Any


def migrate_record_identity(db: Any, *, postgres: bool) -> None:
    if postgres:
        row = db.execute("""SELECT pg_get_constraintdef(oid) AS definition
                            FROM pg_constraint WHERE conrelid='o3_zone_dns_records'::regclass
                            AND contype='p'""").fetchone()
        if row and 'record_id' in row['definition']:
            return
        db.execute('ALTER TABLE o3_zone_dns_records DROP CONSTRAINT o3_zone_dns_records_pkey')
        db.execute('ALTER TABLE o3_zone_dns_records ADD PRIMARY KEY (zone_id,record_id)')
        return
    columns = db.execute('PRAGMA table_info(o3_zone_dns_records)').fetchall()
    if any(row[1] == 'record_id' and row[5] for row in columns):
        return
    db.execute('ALTER TABLE o3_zone_dns_records RENAME TO o3_zone_dns_records_single')
    db.execute('''CREATE TABLE o3_zone_dns_records (
        zone_id TEXT NOT NULL, fqdn TEXT NOT NULL, cloudflare_zone_id TEXT NOT NULL,
        record_id TEXT NOT NULL, record_type TEXT NOT NULL, content TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        PRIMARY KEY (zone_id,record_id))''')
    db.execute('INSERT INTO o3_zone_dns_records SELECT * FROM o3_zone_dns_records_single')
    db.execute('DROP TABLE o3_zone_dns_records_single')
