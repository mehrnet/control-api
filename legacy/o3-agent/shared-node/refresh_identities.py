"""Fetch panel database identities through a restricted SSH command."""

import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from state import atomic_json

CONFIG_ROOT = Path(os.environ.get("O3_SHARED_NODE_CONFIG_DIR", "/opt/o3-controller/data/shared-node-fleet"))
STATE_DIR = Path(os.environ.get("O3_SHARED_NODE_STATE_DIR", "/var/lib/o3-shared-node-fleet"))
PANELS = ("aex", "kovira-lite", "netping", "netping-hybrid")


def fetch(panel):
    result = subprocess.run([
        "ssh", "-i", os.environ.get("O3_SHARED_IDENTITY_KEY", "/opt/o3-controller/shared-node-fleet/identity-ssh-key"),
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=8", os.environ.get("O3_SHARED_IDENTITY_HOST", "root@195.234.126.201"), panel,
    ], capture_output=True, timeout=60, check=True)
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError("panel identities must be a mapping")
    return panel, value


def main():
    os.umask(0o077)
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Keep the previous complete set if any panel read fails.
    with ThreadPoolExecutor(max_workers=2) as pool:
        identities = dict(pool.map(fetch, PANELS))
    atomic_json(STATE_DIR / "marzyar-identities.json", {
        "observed_at": int(time.time()), "panels": identities,
    })
    print("refreshed Marzyar identities for", len(identities), "panels")


if __name__ == "__main__":
    main()
