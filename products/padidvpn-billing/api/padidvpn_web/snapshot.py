import json
import time
from pathlib import Path

SNAPSHOT = Path("/var/lib/padidvpn/bot/owner-stats.json")


def read_snapshot():
    value = json.loads(SNAPSHOT.read_text())
    if time.time() * 1000 - value["generated_ms"] > 180_000:
        raise ValueError("snapshot expired")
    return value
