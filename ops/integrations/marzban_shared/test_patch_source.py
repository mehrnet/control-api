from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


PATCHER_PATH = Path(__file__).with_name("patch_source.py")
spec = importlib.util.spec_from_file_location("marzban_patch_source", PATCHER_PATH)
patcher = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(patcher)


def test_patcher_is_idempotent_and_installs_after_exporters(tmp_path):
    source = tmp_path / "share.py"
    source.write_text(
        "def generate_v2ray_links(): pass\n"
        "def process_inbounds_and_tags(): pass\n"
        "def generate_subscription(): pass\n"
    )

    patcher.patch(source)
    patched = source.read_text()
    patcher.patch(source)

    assert source.read_text() == patched
    assert patched.count(patcher.MARKER) == 1
    assert patched.rstrip().endswith("install_shared_render_hook(globals())")


def test_patcher_fails_closed_when_source_has_drifted(tmp_path):
    source = tmp_path / "share.py"
    source.write_text("def generate_subscription(): pass\n")

    with pytest.raises(SystemExit, match="unsupported Marzban"):
        patcher.patch(source)
