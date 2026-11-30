"""Forward finalized controller minutes to the canonical meter with replay."""

import fcntl
import json
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from state import atomic_json

ROOT = Path(__file__).resolve().parent
STATE_DIR = Path(os.environ.get("O3_SHARED_NODE_STATE_DIR", str(ROOT)))
ORIGINAL_PANELS = {"pilot-marzyar", "pilot-pasarguard"}


def read_cursors(path, starts):
    saved = json.loads(path.read_text()) if path.exists() else {}
    if isinstance(saved, list):
        minute, panel = saved
        saved = {name: minute if name <= panel else minute - 60 for name in ORIGINAL_PANELS}
    return {panel: max(start - 60, saved.get(panel, start - 60)) for panel, start in starts.items()}


def main():
    os.umask(0o077)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    STATE_DIR.chmod(0o700)
    checkpoint = STATE_DIR / "billing-published.json"
    with (STATE_DIR / "billing-publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cutover = json.loads((STATE_DIR / "billing-cutover.json").read_text())
        starts = cutover.get("starts")
        if starts is None:
            starts = {name: cutover["start"] for name in cutover.get("panels", ORIGINAL_PANELS)}
        cursors = read_cursors(checkpoint, starts)
        with closing(sqlite3.connect(STATE_DIR / "shadow-usage.db")) as db:
            db.row_factory = sqlite3.Row
            rows = [
                dict(row) for panel, cursor in cursors.items() for row in db.execute("""
                    SELECT panel,minute,up,down FROM minute_receipts WHERE panel=? AND minute>?
                    ORDER BY minute LIMIT 16
                """, (panel, cursor))
            ]
        containers = subprocess.check_output(
            ["docker", "ps", "--format", "{{.Names}}"], text=True,
        ).splitlines()
        if "o3-web-green" not in containers:
            raise RuntimeError("production o3-web-green container is not running")
        runner = "o3-web-green"
        with (ROOT / "canonical_usage.py").open() as importer:
            script = importer.read()
        payload = json.dumps({"starts": starts, "rows": rows})
        result = subprocess.run(
            ["docker", "exec", "-i", runner, "python", "-c", script],
            input=payload, text=True, capture_output=True, timeout=30,
        )
        if result.returncode:
            message = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "import rejected"
            raise RuntimeError(message)
        accepted = json.loads(result.stdout)["accepted"]
        if rows or not checkpoint.exists():
            for row in rows:
                cursors[row["panel"]] = row["minute"]
            atomic_json(checkpoint, cursors)
        print(f"Shared minutes published={accepted}, replayed={len(rows)-accepted}", flush=True)


if __name__ == "__main__":
    main()
