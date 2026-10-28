#!/usr/bin/env python3
"""Lightweight PostgreSQL maintenance for O3's high-churn hop table."""

from __future__ import annotations

import json
import os
import subprocess


def psql(sql: str) -> str:
    user = os.environ.get("POSTGRES_USER", "o3")
    database = os.environ.get("POSTGRES_DB", "o3")
    completed = subprocess.run(
        ["docker", "exec", "o3-postgres", "psql", "-U", user, "-d", database,
         "-v", "ON_ERROR_STOP=1", "-Atqc", sql],
        text=True, capture_output=True, check=True,
    )
    return completed.stdout.strip()


def main() -> None:
    raw = psql(
        "SELECT coalesce(n_live_tup,0),coalesce(n_dead_tup,0) "
        "FROM pg_stat_user_tables WHERE relname='access_log_hop_5s'"
    )
    if not raw:
        raise SystemExit("access_log_hop_5s is missing")
    live, dead = (int(value) for value in raw.split("|", 1))
    vacuumed = dead >= 10_000 and dead / max(1, live + dead) >= 0.20
    if vacuumed:
        psql("VACUUM (ANALYZE) access_log_hop_5s")
    print(json.dumps({"table": "access_log_hop_5s", "live": live,
                      "dead": dead, "vacuumed": vacuumed}, separators=(",", ":")))


if __name__ == "__main__":
    main()
