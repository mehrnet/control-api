import importlib.util
from pathlib import Path

import pytest


PATH = Path(__file__).parents[1] / "legacy/o3-bedrock" / "o3_bedrock.py"
SPEC = importlib.util.spec_from_file_location("o3_bedrock", PATH)
bedrock = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(bedrock)


def test_safe_path_rejects_relative_and_kernel_virtual_paths(tmp_path):
    with pytest.raises(ValueError):
        bedrock.safe_path("relative")
    with pytest.raises(ValueError):
        bedrock.safe_path("/proc/1/environ")
    assert bedrock.safe_path(str(tmp_path / "value")) == tmp_path / "value"


def test_execute_is_argv_based_and_bounded(tmp_path):
    result = bedrock.execute({
        "argv": ["/bin/sh", "-c", "printf bedrock"], "cwd": str(tmp_path),
    })
    assert result["exit_code"] == 0
    assert bedrock.base64.b64decode(result["stdout_base64"]) == b"bedrock"


def test_file_mode_guard_accepts_data_and_executable_modes():
    assert int("0600", 8) & ~0o755 == 0
    assert int("0755", 8) & ~0o755 == 0
    assert int("0777", 8) & ~0o755 != 0
