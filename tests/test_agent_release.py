import hashlib
import json
from pathlib import Path

import pytest

from o3_controller.agent_release import load_agent_release


def test_agent_release_fallback_is_deterministic(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    install = tmp_path / "install"
    dist.mkdir()
    install.mkdir()
    (dist / "o3-agent-linux-amd64").write_bytes(b"amd64")
    (dist / "o3-agent-linux-arm64").write_bytes(b"arm64")
    (install / "upgrade.sh").write_bytes(b"#!/bin/sh\n")
    first = load_agent_release(dist, install)
    second = load_agent_release(dist, install)
    assert first == second
    assert first["binaries"]["amd64"] == hashlib.sha256(b"amd64").hexdigest()
    assert len(first["release"]) == 64


def test_agent_release_rejects_invalid_manifest(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    install = tmp_path / "install"
    dist.mkdir()
    install.mkdir()
    (dist / "release.json").write_text(json.dumps({"schema": 2, "release": "x"}))
    with pytest.raises(RuntimeError, match="unsupported"):
        load_agent_release(dist, install)
