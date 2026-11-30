"""Deliver durable quota batches from the controller to the panel host."""

import fcntl
import json
import os
import sqlite3
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE_DIR = Path(os.environ.get("O3_SHARED_NODE_STATE_DIR", str(ROOT)))
CONFIG_ROOT = Path(os.environ.get("O3_SHARED_NODE_CONFIG_DIR", str(ROOT / "config")))


def deliver(db, panel):
    rows = [dict(row) for row in db.execute("""
        SELECT id,user_id,observed_at_ms,bytes,interval_start_ms FROM quota_outbox
        WHERE panel=? AND delivered_at_ms IS NULL ORDER BY observed_at_ms,id LIMIT 1000
    """, (panel,))]
    if not rows:
        return
    for row in rows:
        if row["interval_start_ms"] is None:
            del row["interval_start_ms"]
    command = [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=5", "-o", "IdentitiesOnly=yes",
        "-i", os.environ.get("O3_QUOTA_SSH_KEY", str(STATE_DIR / "quota-ssh-key")),
        os.environ["O3_QUOTA_HOST"], panel,
    ]
    result = subprocess.run(command, input=json.dumps(rows), text=True, capture_output=True,
                            timeout=110, check=True)
    response = json.loads(result.stdout)
    expected = [row["id"] for row in rows]
    if response["ids"] != expected:
        raise ValueError("receipt acknowledgement differs from requested batch")
    with db:
        db.executemany("UPDATE quota_outbox SET delivered_at_ms=? WHERE id=?", [
            (time.time_ns() // 1_000_000, key) for key in expected
        ])
    print(f"{panel}: delivered={len(rows)} quota_bytes={response['applied_bytes']} "
          f"reset_review_bytes={response.get('reset_review_bytes', 0)}", flush=True)


def main():
    os.umask(0o077)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    STATE_DIR.chmod(0o700)
    enabled = json.loads((CONFIG_ROOT / "quota-enabled.json").read_text())
    def send(panel):
        try:
            with closing(sqlite3.connect(STATE_DIR / "shadow-usage.db", timeout=10)) as db:
                db.row_factory = sqlite3.Row
                deliver(db, panel)
            return True
        except (OSError, ValueError, KeyError, subprocess.SubprocessError, sqlite3.Error) as exc:
            print(f"{panel}: quota delivery failed ({type(exc).__name__})", flush=True)
            return False

    with (STATE_DIR / "quota-delivery.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with ThreadPoolExecutor(max_workers=1) as pool:
            return int(not all(list(pool.map(send, enabled))))


if __name__ == "__main__":
    raise SystemExit(main())
