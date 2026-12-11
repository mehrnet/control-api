"""Construction of the root-only controller-system read model."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .drill_history import load_recovery_drills


def build_admin_system(
    *, store: Any, settings: Any, controller_host: Any,
    current_agent_release: Callable[[], dict[str, Any]],
    probe_dist_root: Path,
    panel_api_budget: Any,
    edge_lifecycle: Any, drill_data_root: Path,
) -> dict[str, Any]:
    storage = store.database_storage()
    operational_counters = store.operational_counters()
    queue_counter = operational_counters.get("queue") or {}
    queue_counts = queue_counter.get("counts") or {}
    release = store.agent_release_overview()
    release["controller_revision"] = settings.build_id
    try:
        release["served_agent_release"] = current_agent_release()["release"]
    except RuntimeError as exc:
        release["served_agent_release"] = None
        release["release_error"] = str(exc)
    return {
        "controller_host": controller_host.sample(),
        "workers": store.worker_health(),
        "operations": store.operations(limit=30, include_events=True),
        "queue": {
            "summary": {
                **queue_counts,
                "failed": int(queue_counts.get("failed", 0))
                + int(queue_counts.get("dead", 0))
                + int(queue_counts.get("blocked", 0)),
                "counts": queue_counts,
                "lanes": queue_counter.get("lanes", {}),
                "oldest_pending_age_ms": queue_counter.get(
                    "oldest_pending_age_ms", 0
                ),
                "measured_at": queue_counter.get("measured_at"),
            } if queue_counter else store.reconciliation_queue_summary(),
            "jobs": store.reconciliation_jobs(limit=100),
        },
        "storage": storage,
        "operational_counters": operational_counters,
        "operational_profiles": store.operational_profiles(),
        "release": release,
        "recovery_drills": load_recovery_drills({
            "api_failover": drill_data_root / "failure-drills.jsonl",
            "control_plane": drill_data_root / "control-plane-drills.jsonl",
        }),
    }
