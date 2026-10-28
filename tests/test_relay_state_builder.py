import importlib.util
import json
import sqlite3
from pathlib import Path


def load_builder():
    path = Path(__file__).parents[1] / "legacy/o3-agent" / "tools" / "build_relay_state.py"
    spec = importlib.util.spec_from_file_location("o3_build_relay_state", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_acknowledged_desired_requires_exact_generation(tmp_path: Path) -> None:
    builder = load_builder()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE zone_plan_state(zone_id TEXT PRIMARY KEY,generation INTEGER)")
    db.execute("INSERT INTO zone_plan_state VALUES ('sv1', 42)")
    zone = tmp_path / "sv1"
    zone.mkdir()
    desired = {
        "version": 1, "generation": 42, "node_id": "sv1", "role": "physical",
        "routes": [{"public_port": 31101, "protocol": "both"}],
    }
    (zone / "desired.json").write_text(json.dumps(desired))

    assert builder.acknowledged_desired(db, tmp_path, "sv1") == desired

    desired["generation"] = 43
    (zone / "desired.json").write_text(json.dumps(desired))
    assert builder.acknowledged_desired(db, tmp_path, "sv1") is None


def test_acknowledged_desired_rejects_wrong_role(tmp_path: Path) -> None:
    builder = load_builder()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE zone_plan_state(zone_id TEXT PRIMARY KEY,generation INTEGER)")
    db.execute("INSERT INTO zone_plan_state VALUES ('relay1', 7)")
    zone = tmp_path / "relay1"
    zone.mkdir()
    (zone / "desired.json").write_text(json.dumps({
        "generation": 7, "node_id": "relay1", "role": "relay", "routes": [],
    }))
    assert builder.acknowledged_desired(db, tmp_path, "relay1") is None
