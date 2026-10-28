# PostgreSQL migration

O3 does not switch databases merely because a PostgreSQL server is present.
The migration and runtime cutover are separate, reversible gates.

## Create and verify a candidate database

Create a dedicated database and role, then run:

```sh
python ops/scripts/migrate_sqlite_to_postgres.py \
  /opt/o3-controller/data/o3.sqlite3 \
  --report /var/backups/o3-controller/postgres-migration.json
```

The copy occurs in one PostgreSQL transaction. Every table is verified using
both a row count and an ordered SHA-256 digest. Existing destination tables are
rejected unless `--replace` is explicitly supplied.

Do not stop SQLite backups or select PostgreSQL as the runtime store until the
dual-engine store compatibility suite and a production shadow-read pass are
green. Preserve the SQLite database as the rollback source during cutover.

Runtime selection is an explicit final gate. Set `O3_STORAGE_DATABASE_URL` to
the verified PostgreSQL DSN only after the final quiesced copy; the historical
`O3_DATABASE_URL` remains available to migration/backup tooling and does not
silently change the live store.

## Backups

```sh
python ops/scripts/backup_o3_postgres.py /var/backups/o3-controller --retain 7
```

The output is a compressed PostgreSQL custom-format `.dump`. It is smaller and
more flexible than a plain SQL gzip and supports selective and parallel
restore with `pg_restore`. The job validates the restore catalog before it
promotes the temporary backup. For point-in-time recovery, archive PostgreSQL
WAL in addition to these daily logical backups.

Test restoration regularly into a disposable database; a backup that has not
been restored is not yet proven.
