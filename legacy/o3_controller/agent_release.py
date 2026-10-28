from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def load_agent_release(dist_root: Path, install_root: Path) -> dict[str, Any]:
    """Return the immutable agent release currently served by this replica.

    Production builds write release.json beside the two binaries.  The
    deterministic fallback keeps source checkouts and older images usable
    during a rolling controller upgrade.
    """
    manifest_path = dist_root / "release.json"
    if manifest_path.is_file():
        value = json.loads(manifest_path.read_text())
        if int(value.get("schema") or 0) != 1:
            raise RuntimeError("unsupported agent release manifest")
        release = str(value.get("release") or "")
        if len(release) != 64 or any(char not in "0123456789abcdef" for char in release):
            raise RuntimeError("invalid agent release identifier")
        return value

    paths = {
        "amd64": dist_root / "o3-agent-linux-amd64",
        "arm64": dist_root / "o3-agent-linux-arm64",
    }
    upgrade = install_root / "upgrade.sh"
    if not upgrade.is_file() or any(not path.is_file() for path in paths.values()):
        raise RuntimeError("agent release assets are incomplete")
    binaries = {
        architecture: hashlib.sha256(path.read_bytes()).hexdigest()
        for architecture, path in paths.items()
    }
    upgrade_sha256 = hashlib.sha256(upgrade.read_bytes()).hexdigest()
    release = hashlib.sha256(
        json.dumps(
            {"binaries": binaries, "upgrade_sha256": upgrade_sha256},
            sort_keys=True, separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return {
        "schema": 1, "release": release, "binaries": binaries,
        "upgrade_sha256": upgrade_sha256,
    }
