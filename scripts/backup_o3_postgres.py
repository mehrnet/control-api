#!/usr/bin/env python3
"""Create, verify, and retain PostgreSQL custom-format O3 backups."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tarfile
from datetime import datetime, timezone
from pathlib import Path


def run(command: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, env=env, text=True, capture_output=True, check=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    parser.add_argument("--postgres-dsn", default=os.getenv("O3_DATABASE_URL"))
    parser.add_argument("--retain", type=int, default=7)
    parser.add_argument("--schema", default="public")
    parser.add_argument("--certificates", type=Path)
    args = parser.parse_args()
    if not args.postgres_dsn:
        raise SystemExit("postgres_dsn or O3_DATABASE_URL is required")
    args.destination.mkdir(parents=True, exist_ok=True)
    args.destination.chmod(0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    temporary = args.destination / f".o3-{stamp}.dump.tmp"
    output = args.destination / f"o3-{stamp}.dump"
    env = dict(os.environ)

    run([
        "pg_dump", "--dbname", args.postgres_dsn, "--format=custom",
        "--compress=6", "--no-owner", "--no-privileges", "--schema", args.schema,
        "--file", str(temporary),
    ], env=env)
    listing = run(["pg_restore", "--list", str(temporary)], env=env)
    if "TABLE DATA" not in listing.stdout:
        temporary.unlink(missing_ok=True)
        raise SystemExit("pg_restore verification found no table data")
    temporary.replace(output)
    output.chmod(0o600)
    manifest = output.with_suffix(".dump.verified.json")
    manifest.write_text(json.dumps({
        "backup": output.name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "format": "postgresql-custom",
        "compression": 6,
        "schema": args.schema,
        "backup_bytes": output.stat().st_size,
        "restore_catalog_verified": True,
    }, separators=(",", ":")) + "\n")
    manifest.chmod(0o600)

    certificate_output = None
    if args.certificates and args.certificates.is_dir():
        certificate_output = args.destination / f"o3-certificates-{stamp}.tar.gz"

        def safe_certificate_files(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
            parts = Path(info.name).parts
            if any(part in {"logs", "work"} for part in parts):
                return None
            if info.name.endswith(".tmp") or Path(info.name).name.startswith("cf-"):
                return None
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            return info

        with tarfile.open(certificate_output, "w:gz") as archive:
            archive.add(args.certificates, arcname="certificates", recursive=True,
                        filter=safe_certificate_files)
        certificate_output.chmod(0o600)

    for stale in sorted(args.destination.glob("o3-*.dump"), reverse=True)[max(1, args.retain):]:
        stale.unlink()
        stale.with_suffix(".dump.verified.json").unlink(missing_ok=True)
    for stale in sorted(args.destination.glob("o3-certificates-*.tar.gz"), reverse=True)[max(1, args.retain):]:
        stale.unlink()
    print(output)
    if certificate_output:
        print(certificate_output)


if __name__ == "__main__":
    main()
