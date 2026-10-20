"""Persistent monitoring and alerting for scheduled recovery drills."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .drill_history import load_recovery_drills


STATE_KEY = "recovery_drill_monitor_state"
DEFAULT_MAX_AGE_SECONDS = 8 * 24 * 60 * 60
DEFAULT_REMINDER_SECONDS = 24 * 60 * 60


def _row_timestamp(row: dict[str, Any] | None) -> float:
    if not row:
        return 0.0
    value = row.get("finished_at") or row.get("started_at")
    try:
        return float(value)
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            ).timestamp()
        except (TypeError, ValueError):
            return 0.0


def evaluate_recovery_drills(histories: dict[str, Path], *, now: float,
                             max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS
                             ) -> dict[str, dict[str, Any]]:
    latest = load_recovery_drills(histories, limit_per_kind=1)["latest"]
    result: dict[str, dict[str, Any]] = {}
    for kind, row in latest.items():
        timestamp = _row_timestamp(row)
        age_seconds = max(0, int(now - timestamp)) if timestamp else None
        status = str((row or {}).get("status") or "missing").lower()
        if row is None:
            reason = "missing"
        elif status != "passed":
            reason = "failed"
        elif age_seconds is None or age_seconds > max_age_seconds:
            reason = "stale"
        else:
            reason = None
        result[kind] = {
            "kind": kind,
            "healthy": reason is None,
            "reason": reason,
            "status": status,
            "age_seconds": age_seconds,
            "latest": row,
        }
    return result


def monitor_recovery_drills(store: Any, notifications: Any,
                            histories: dict[str, Path], *, now: float,
                            max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
                            reminder_seconds: int = DEFAULT_REMINDER_SECONDS,
                            ) -> dict[str, Any]:
    """Alert once per issue/recovery and periodically remind while unresolved."""
    checks = evaluate_recovery_drills(
        histories, now=now, max_age_seconds=max_age_seconds
    )
    previous = store.controller_setting(STATE_KEY, {})
    previous = previous if isinstance(previous, dict) else {}
    next_state: dict[str, Any] = {}
    notifications_sent = 0
    for kind, check in checks.items():
        old = previous.get(kind) if isinstance(previous.get(kind), dict) else {}
        active = not check["healthy"]
        old_active = bool(old.get("active"))
        last_alert_at = float(old.get("last_alert_at") or 0)
        signature = f"{check['reason']}:{check['status']}"
        should_alert = active and (
            not old_active
            or str(old.get("signature") or "") != signature
            or now - last_alert_at >= reminder_seconds
        )
        recovered = not active and old_active
        if should_alert or recovered:
            title = (
                "Recovery drill needs attention" if active
                else "Recovery drill recovered"
            )
            reason = str(check.get("reason") or "healthy")
            age = check.get("age_seconds")
            details = (
                f"Drill: {kind}\nState: {reason}\n"
                f"Last result: {check.get('status')}\n"
                f"Age: {age if age is not None else 'never'} seconds"
            )
            notifications.publish_system("system.recovery-drill", {
                "event_title": title,
                "step": "scheduled recovery drill",
                "status": "attention" if active else "healthy",
                "details": details,
            })
            notifications_sent += 1
            last_alert_at = now
        next_state[kind] = {
            "active": active,
            "signature": signature if active else "healthy",
            "last_alert_at": last_alert_at,
            "checked_at": now,
            "reason": check.get("reason"),
        }
    store.save_controller_setting(STATE_KEY, next_state)
    return {
        "healthy": all(row["healthy"] for row in checks.values()),
        "checks": checks,
        "notifications_sent": notifications_sent,
        "checked_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
    }
