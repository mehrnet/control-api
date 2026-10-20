from __future__ import annotations

import json
from pathlib import Path

from o3_controller.drill_history import MAX_TAIL_BYTES, load_recovery_drills


def write_rows(path: Path, rows: list[object]) -> None:
    path.write_text("\n".join(
        value if isinstance(value, str) else json.dumps(value)
        for value in rows
    ) + "\n")


def test_recovery_drills_merge_latest_results_and_ignore_bad_lines(tmp_path: Path) -> None:
    failover = tmp_path / "failure.jsonl"
    control = tmp_path / "control.jsonl"
    write_rows(failover, [
        {"status": "failed", "finished_at": 10, "error": "gate failed"},
        "unfinished {",
        {"status": "passed", "finished_at": 30, "build_id": "abc"},
    ])
    write_rows(control, [{
        "status": "passed", "finished_at": "2026-10-20T00:00:20+00:00",
        "duration_ms": 42, "cleanup": "passed",
    }])

    result = load_recovery_drills({"api_failover": failover, "control_plane": control})

    assert result["latest"]["api_failover"]["build_id"] == "abc"
    assert result["latest"]["control_plane"]["cleanup"] == "passed"
    assert result["recent"][0]["kind"] == "control_plane"
    assert {row["kind"] for row in result["recent"]} == {
        "api_failover", "control_plane",
    }


def test_recovery_drill_reader_is_bounded_and_tolerates_missing_files(tmp_path: Path) -> None:
    path = tmp_path / "large.jsonl"
    with path.open("w", encoding="utf-8") as handle:
        handle.write("x" * MAX_TAIL_BYTES + "\n")
        for index in range(20):
            handle.write(json.dumps({"status": "passed", "finished_at": index}) + "\n")

    result = load_recovery_drills({
        "control_plane": path,
        "missing": tmp_path / "missing.jsonl",
    }, limit_per_kind=3)

    assert [row["finished_at"] for row in result["recent"]] == [19, 18, 17]
    assert result["latest"]["missing"] is None
