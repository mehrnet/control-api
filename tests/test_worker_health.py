from datetime import datetime, timedelta, timezone

from o3_controller.app import evaluate_worker_freshness


def row(name: str, stamp: datetime) -> dict:
    return {"worker": name, "last_started_at": stamp.isoformat()}


def test_historical_workers_do_not_gate_readiness() -> None:
    now = datetime.now(timezone.utc)
    required = {
        "reconciliation-edge", "reconciliation-node",
        "reconciliation-panel", "reconciliation-maintenance",
    }
    rows = [row(name, now) for name in required]
    rows.extend([
        row("reconciliation", now - timedelta(days=1)),
        row("inventory-kovira", now - timedelta(hours=2)),
    ])

    fresh, missing = evaluate_worker_freshness(
        rows, required_workers=required,
        cadence={name: 90 for name in required}, now=now,
    )

    assert fresh is True
    assert missing == []
    legacy = next(item for item in rows if item["worker"] == "reconciliation")
    assert legacy["readiness_critical"] is False


def test_each_reconciliation_lane_is_required_and_age_checked() -> None:
    now = datetime.now(timezone.utc)
    required = {"reconciliation-edge", "reconciliation-node"}
    rows = [row("reconciliation-edge", now), row("reconciliation", now)]

    fresh, missing = evaluate_worker_freshness(
        rows, required_workers=required,
        cadence={name: 90 for name in required}, now=now,
    )

    assert fresh is False
    assert missing == ["reconciliation-node"]

    rows.append(row("reconciliation-node", now - timedelta(seconds=91)))
    fresh, missing = evaluate_worker_freshness(
        rows, required_workers=required,
        cadence={name: 90 for name in required}, now=now,
    )
    assert fresh is False
    assert missing == []
