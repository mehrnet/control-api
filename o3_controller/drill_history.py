from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


MAX_TAIL_BYTES = 256 * 1024


def _read_jsonl_tail(path: Path, *, limit: int) -> list[dict[str, Any]]:
    """Read a bounded JSONL tail while tolerating partial or malformed lines."""
    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            offset = max(0, size - MAX_TAIL_BYTES)
            handle.seek(offset)
            data = handle.read(MAX_TAIL_BYTES)
    except OSError:
        return []

    if offset:
        # The first line may begin before the bounded window.
        _, separator, data = data.partition(b"\n")
        if not separator:
            return []

    rows: list[dict[str, Any]] = []
    for raw in data.splitlines():
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows[-limit:]


def load_recovery_drills(
    histories: dict[str, Path], *, limit_per_kind: int = 10,
) -> dict[str, Any]:
    """Return recent drill outcomes and a compact latest-result read model."""
    recent: list[dict[str, Any]] = []
    latest: dict[str, dict[str, Any] | None] = {}
    for kind, path in histories.items():
        rows = _read_jsonl_tail(path, limit=limit_per_kind)
        normalized = [{**row, "kind": kind} for row in rows]
        recent.extend(normalized)
        latest[kind] = normalized[-1] if normalized else None

    def timestamp(row: dict[str, Any]) -> float:
        value = row.get("finished_at") or row.get("started_at") or ""
        try:
            return float(value)
        except (TypeError, ValueError):
            try:
                return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
            except ValueError:
                return 0.0

    recent.sort(key=timestamp, reverse=True)
    return {
        "latest": latest,
        "recent": recent[:limit_per_kind * max(1, len(histories))],
    }
