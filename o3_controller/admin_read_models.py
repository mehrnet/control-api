"""Root-only operational read models kept out of the application composer."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


ACTIVE_INTENT_STATES = {"pending", "applying", "retiring"}
ATTENTION_INTENT_STATES = {"suspended", "degraded", "failed"}


def _timestamp_ms(value: Any) -> int:
    if value in (None, ""):
        return 0
    try:
        return int(datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        ).timestamp() * 1000)
    except (TypeError, ValueError):
        return 0


def build_intent_divergence(store: Any, *, now_ms: int | None = None,
                            stuck_after_ms: int = 10 * 60 * 1000) -> dict[str, Any]:
    """Build a bounded desired/applied host-state diagnostic projection."""
    now = int(now_ms if now_ms is not None else datetime.now(timezone.utc).timestamp() * 1000)
    panel_names = {panel.id: panel.name for panel in store.panel_configs()}
    items: list[dict[str, Any]] = []
    oldest_pending_age = 0
    for source in store.managed_host_intent_rows():
        row = dict(source)
        desired = bool(row.get("desired_managed"))
        applied = bool(row.get("applied_managed"))
        generation = int(row.get("generation") or 0)
        applied_generation = int(row.get("applied_generation") or 0)
        state = str(row.get("lifecycle_state") or ("applied" if applied else "pending"))
        timestamp = _timestamp_ms(row.get("updated_at") or row.get("requested_at"))
        age_ms = max(0, now - timestamp) if timestamp else 0
        diverged = desired != applied or generation != applied_generation
        active = state in ACTIVE_INTENT_STATES
        attention = state in ATTENTION_INTENT_STATES
        stuck = active and age_ms >= max(1, int(stuck_after_ms))
        if active:
            oldest_pending_age = max(oldest_pending_age, age_ms)
        if not (diverged or active or attention):
            continue
        panel_id = str(row.get("panel_id") or "")
        items.append({
            **row,
            "panel_id": panel_id,
            "panel_name": panel_names.get(panel_id, panel_id),
            "desired_managed": desired,
            "applied_managed": applied,
            "generation": generation,
            "applied_generation": applied_generation,
            "lifecycle_state": state,
            "age_ms": age_ms,
            "diverged": diverged,
            "stuck": stuck,
        })
    items.sort(key=lambda row: (
        not bool(row["stuck"]),
        str(row["lifecycle_state"]) not in ATTENTION_INTENT_STATES,
        -int(row["age_ms"]),
        str(row["panel_id"]),
        str(row.get("host_id") or ""),
    ))
    return {
        "summary": {
            "diverged": sum(bool(row["diverged"]) for row in items),
            "pending_applying": sum(
                row["lifecycle_state"] in ACTIVE_INTENT_STATES for row in items
            ),
            "suspended": sum(row["lifecycle_state"] == "suspended" for row in items),
            "degraded_failed": sum(
                row["lifecycle_state"] in {"degraded", "failed"} for row in items
            ),
            "stuck": sum(bool(row["stuck"]) for row in items),
            "oldest_pending_age_ms": oldest_pending_age,
        },
        "intents": items,
        "measured_at_ms": now,
        "stuck_after_ms": int(stuck_after_ms),
    }
