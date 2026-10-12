#!/usr/bin/env python3
"""Create a consistent compressed O3 SQLite backup with bounded retention."""

from __future__ import annotations

import argparse
import gzip
import json
import shutil
import sqlite3
import tarfile
from datetime import datetime, timezone
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("database", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--retain", type=int, default=7)
    parser.add_argument("--certificates", type=Path)
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=True)
    args.destination.chmod(0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    temporary = args.destination / f".o3-{stamp}.sqlite3.tmp"
    output = args.destination / f"o3-{stamp}.sqlite3.gz"

    source = sqlite3.connect(f"file:{args.database}?mode=ro", uri=True)
    target = sqlite3.connect(temporary)
    try:
        source.backup(target)
        if target.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("backup integrity check failed")
    finally:
        target.close()
        source.close()

    with temporary.open("rb") as raw, gzip.open(output, "wb", compresslevel=6) as compressed:
        shutil.copyfileobj(raw, compressed, length=1024 * 1024)
    temporary.unlink()
    output.chmod(0o600)
    manifest = output.with_suffix(output.suffix + ".verified.json")
    manifest.write_text(json.dumps({
        "backup": output.name,
        "source": str(args.database.resolve()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "integrity_check": "ok",
        "source_bytes": args.database.stat().st_size,
        "backup_bytes": output.stat().st_size,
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
            archive.add(
                args.certificates, arcname="certificates", recursive=True,
                filter=safe_certificate_files,
            )
        certificate_output.chmod(0o600)

    backups = sorted(args.destination.glob("o3-*.sqlite3.gz"), reverse=True)
    for stale in backups[max(args.retain, 1):]:
        stale.unlink()
        stale.with_suffix(stale.suffix + ".verified.json").unlink(missing_ok=True)
    certificate_backups = sorted(
        args.destination.glob("o3-certificates-*.tar.gz"), reverse=True
    )
    for stale in certificate_backups[max(args.retain, 1):]:
        stale.unlink()
    print(output)
    if certificate_output:
        print(certificate_output)


if __name__ == "__main__":
    main()
