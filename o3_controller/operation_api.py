"""Framework-neutral operation and reconciliation query helpers.

Keeping filtering and pagination here makes the HTTP routes composition-only
and gives workers, tests and future transports one contract.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any


OPERATION_STATUSES = {
    "running", "succeeded", "failed", "interrupted", "partial", "cancelled",
}
JOB_STATUSES = {"pending", "running", "succeeded", "dead", "blocked", "cancelled"}
JOB_LANES = {"edge", "node", "recovery", "panel", "maintenance"}


def _timestamp(value: str | None, name: str) -> str | None:
    if not value:
        return None
    try:
        datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    return str(value)


def operation_filters(**values: Any) -> dict[str, Any]:
    status = values.get("status")
    if status and status not in OPERATION_STATUSES:
        raise ValueError("invalid operation status")
    return {
        "status": status,
        "kind": str(values["kind"])[:120] if values.get("kind") else None,
        "panel_id": str(values["panel_id"])[:160] if values.get("panel_id") else None,
        "actor": str(values["actor"])[:160] if values.get("actor") else None,
        "reason": str(values["reason"])[:500] if values.get("reason") else None,
        "since": _timestamp(values.get("since"), "since"),
        "until": _timestamp(values.get("until"), "until"),
        "cursor": _timestamp(values.get("cursor"), "cursor"),
    }


def job_filters(**values: Any) -> dict[str, Any]:
    status, lane = values.get("status"), values.get("lane")
    if status and status not in JOB_STATUSES:
        raise ValueError("invalid reconciliation status")
    if lane and lane not in JOB_LANES:
        raise ValueError("invalid reconciliation lane")
    return {
        "status": status, "lane": lane,
        "kind": str(values["kind"])[:120] if values.get("kind") else None,
        "scope_id": str(values["scope_id"])[:200] if values.get("scope_id") else None,
        "actor": str(values["actor"])[:160] if values.get("actor") else None,
        "reason": str(values["reason"])[:500] if values.get("reason") else None,
        "since": _timestamp(values.get("since"), "since"),
        "until": _timestamp(values.get("until"), "until"),
        "cursor": _timestamp(values.get("cursor"), "cursor"),
    }
