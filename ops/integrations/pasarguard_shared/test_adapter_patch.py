from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


PATCHER_PATH = Path(__file__).with_name("patch_source.py")
spec = importlib.util.spec_from_file_location("pasarguard_patch_source", PATCHER_PATH)
patcher = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(patcher)


def test_patcher_salts_cached_manifest_and_installs_hook_once(tmp_path):
    source = tmp_path / "share.py"
    source.write_text(
        "async def generate_subscription():\n"
        "    cache_key = make_sub_config_key(user, config_format, as_base64, randomize_order)\n"
        "    conf = make_config()\n"
        "    config = await process_inbounds_and_tags(\n"
    )

    patcher.patch(source)
    patched = source.read_text()
    patcher.patch(source)

    assert source.read_text() == patched
    assert patched.count("cache_manifest_signature()") == 1
    assert patched.count("install_shared_render_hook(conf, user)") == 1
    assert patched.index("install_shared_render_hook(conf, user)") < patched.index(
        "config = await process_inbounds_and_tags("
    )


def test_patcher_fails_closed_when_source_drifted(tmp_path):
    source = tmp_path / "share.py"
    source.write_text("async def generate_subscription():\n    return None\n")

    with pytest.raises(SystemExit, match="unsupported PasarGuard"):
        patcher.patch(source)


def test_hook_keeps_nested_renderer_indentation(tmp_path):
    source = tmp_path / "share.py"
    source.write_text("async def generate_subscription():\n"
                      "    async def render():\n"
                      "        config = await process_inbounds_and_tags(\n"
                      "            user,\n        )\n"
                      "        return config\n")
    patcher.patch(source)
    compile(source.read_text(), str(source), "exec")
    assert "        install_shared_render_hook(conf, user)\n        config =" in source.read_text()
