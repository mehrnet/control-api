#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path


def maintain(path: Path, args: argparse.Namespace) -> dict[str, object]:
    result: dict[str, object] = {"database": str(path), "ok": False}
    db = sqlite3.connect(path, timeout=args.busy_timeout_seconds)
    try:
        db.execute(f"PRAGMA busy_timeout={int(args.busy_timeout_seconds * 1000)}")
        db.execute("PRAGMA optimize")
        passive = tuple(db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone())
        page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
        pages = int(db.execute("PRAGMA page_count").fetchone()[0])
        free = int(db.execute("PRAGMA freelist_count").fetchone()[0])
        auto_vacuum = int(db.execute("PRAGMA auto_vacuum").fetchone()[0])
        wal_path = Path(f"{path}-wal")
        wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
        checkpoint_mode, checkpoint = "passive", passive
        if passive[0] == 0 and wal_bytes >= args.truncate_wal_min_bytes:
            checkpoint = tuple(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone())
            checkpoint_mode = "truncate"
        reclaimable = free * page_size
        ratio = free / pages if pages else 0
        compacted, mode = False, "none"
        needs_compaction = reclaimable >= args.vacuum_min_bytes and ratio >= args.vacuum_ratio
        if needs_compaction and auto_vacuum == 2:
            db.execute(f"PRAGMA incremental_vacuum({max(1, args.incremental_pages)})")
            compacted, mode = True, "incremental"
        elif needs_compaction and args.allow_full_vacuum:
            db.execute("VACUUM")
            compacted, mode = True, "full"
        result.update({
            "ok": True, "pages": pages, "free_pages": free,
            "reclaimable_bytes": reclaimable, "free_ratio": round(ratio, 4),
            "wal_bytes_before": wal_bytes, "checkpoint_mode": checkpoint_mode,
            "checkpoint_busy": int(checkpoint[0]), "checkpoint_log_pages": int(checkpoint[1]),
            "checkpointed_pages": int(checkpoint[2]), "auto_vacuum": auto_vacuum,
            "vacuumed": compacted, "vacuum_mode": mode,
            "full_vacuum_required": bool(needs_compaction and auto_vacuum != 2),
        })
    except (sqlite3.Error, OSError) as exc:
        result["error"] = str(exc)
    finally:
        db.close()
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Safely maintain live O3 SQLite databases")
    parser.add_argument("--database", required=True, action="append", type=Path)
    parser.add_argument("--busy-timeout-seconds", type=float, default=3.0)
    parser.add_argument("--truncate-wal-min-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--vacuum-ratio", type=float, default=0.30)
    parser.add_argument("--vacuum-min-bytes", type=int, default=256 * 1024 * 1024)
    parser.add_argument("--allow-full-vacuum", action="store_true")
    parser.add_argument("--strict", action="store_true",
                        help="Exit non-zero when a busy database is skipped")
    parser.add_argument("--incremental-pages", type=int, default=8192)
    args = parser.parse_args()
    reports = [maintain(path, args) for path in args.database]
    print(json.dumps({"databases": reports}, separators=(",", ":")))
    if args.strict and not all(report["ok"] for report in reports):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
