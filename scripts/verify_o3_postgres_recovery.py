#!/usr/bin/env python3
"""Exercise restoration of the newest O3 PostgreSQL backup safely.

Catalog inspection proves that a dump is readable.  This drill goes one step
further: it restores that dump into a disposable database inside the local
PostgreSQL container, validates that application tables and rows exist, then
always drops the disposable database.  The live O3 database is never a target.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def run(command: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, input=input_text, text=True, capture_output=True, check=True,
    )


def docker_psql(user: str, database: str, sql: str) -> str:
    completed = run([
        "docker", "exec", "o3-postgres", "psql", "-U", user, "-d", database,
        "-v", "ON_ERROR_STOP=1", "-Atqc", sql,
    ])
    return completed.stdout.strip()


def latest_verified_backup(root: Path) -> tuple[Path, Path]:
    for dump in sorted(root.glob("o3-*.dump"), reverse=True):
        manifest = dump.with_suffix(".dump.verified.json")
        try:
            value = json.loads(manifest.read_text())
        except (OSError, ValueError):
            continue
        if (value.get("backup") == dump.name
                and bool(value.get("restore_catalog_verified"))
                and int(value.get("backup_bytes") or 0) == dump.stat().st_size):
            return dump, manifest
    raise RuntimeError(f"no verified PostgreSQL dump found in {root}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("backup_root", type=Path, nargs="?", default=Path("/var/backups/o3-controller"))
    parser.add_argument("--postgres-container", default="o3-postgres")
    parser.add_argument("--postgres-user", default=os.getenv("POSTGRES_USER", "o3"))
    parser.add_argument("--maintenance-db", default="postgres")
    parser.add_argument("--keep-restored-db", action="store_true")
    args = parser.parse_args()

    # The helper is intentionally local-only.  Refuse a container override
    # that could make an accidental remote or application DB target possible.
    if args.postgres_container != "o3-postgres":
        raise SystemExit("only the local o3-postgres container is permitted")
    dump, manifest_path = latest_verified_backup(args.backup_root)
    suffix = secrets.token_hex(6)
    database = f"o3_recovery_verify_{suffix}"
    user = str(args.postgres_user)
    restored = False
    started = datetime.now(timezone.utc)
    try:
        docker_psql(user, args.maintenance_db, f'CREATE DATABASE "{database}"')
        # Emit SQL from the host and feed it directly to the disposable DB;
        # no decrypted or expanded dump is written to disk.
        restore = subprocess.Popen(
            ["pg_restore", "--clean", "--if-exists", "--no-owner", "--no-privileges",
             "--format=custom", "--file=-", str(dump)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        apply = subprocess.run(
            ["docker", "exec", "-i", "o3-postgres", "psql", "-U", user, "-d", database,
             "-v", "ON_ERROR_STOP=1"],
            stdin=restore.stdout, text=True, capture_output=True,
        )
        assert restore.stdout is not None
        restore.stdout.close()
        restore_stderr = restore.stderr.read() if restore.stderr else ""
        restore_code = restore.wait()
        if restore_code or apply.returncode:
            detail = (apply.stderr or restore_stderr or "restore failed").strip()
            raise RuntimeError(detail[-2000:])
        tables = int(docker_psql(
            user, database,
            "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'",
        ) or "0")
        panels = int(docker_psql(user, database, "SELECT count(*) FROM panel_registry") or "0")
        if tables < 10 or panels < 1:
            raise RuntimeError(f"restore sanity check failed: tables={tables}, panels={panels}")
        restored = True
        manifest = json.loads(manifest_path.read_text())
        manifest["recovery_restore_verified_at"] = datetime.now(timezone.utc).isoformat()
        manifest["recovery_restore_tables"] = tables
        manifest["recovery_restore_panels"] = panels
        manifest_path.write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
        manifest_path.chmod(0o600)
        print(json.dumps({
            "status": "verified", "backup": dump.name, "temporary_database": database,
            "tables": tables, "panels": panels,
            "duration_ms": round((datetime.now(timezone.utc) - started).total_seconds() * 1000),
        }, separators=(",", ":")))
    finally:
        if not args.keep_restored_db:
            try:
                docker_psql(
                    user, args.maintenance_db,
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    f"WHERE datname='{database}' AND pid <> pg_backend_pid(); "
                )
                # PostgreSQL does not allow DROP DATABASE in the same command
                # batch as another statement.  Keep both calls separate so a
                # successful drill cannot leave a disposable DB behind.
                docker_psql(
                    user, args.maintenance_db,
                    f'DROP DATABASE IF EXISTS "{database}"',
                )
            except Exception:
                if restored:
                    raise


if __name__ == "__main__":
    main()
