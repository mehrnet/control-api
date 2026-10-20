"""Construction of the root-only controller-system read model."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from .drill_history import load_recovery_drills


def build_admin_system(
    *, store: Any, settings: Any, controller_host: Any,
    current_agent_release: Callable[[], dict[str, Any]],
    probe_dist_root: Path,
    panel_budget_state: Callable[[str], dict[str, Any]],
    panel_nonessential_deferred: Callable[[str], int],
    edge_lifecycle: Any, drill_data_root: Path,
) -> dict[str, Any]:
    storage = store.database_storage()
    operational_counters = store.operational_counters()
    queue_counter = operational_counters.get("queue") or {}
    queue_counts = queue_counter.get("counts") or {}
    inventory_counter = operational_counters.get("inventory") or {}
    release = store.agent_release_overview()
    release["controller_revision"] = settings.build_id
    try:
        release["served_agent_release"] = current_agent_release()["release"]
    except RuntimeError as exc:
        release["served_agent_release"] = None
        release["release_error"] = str(exc)
    probe_health = store.probe_observability(compact=False)
    probe_release: dict[str, Any] = {"desired_version": None, "vantages": []}
    try:
        probe_release.update(json.loads((probe_dist_root / "release.json").read_text()))
        probe_release["desired_version"] = probe_release.get("release")
    except (OSError, ValueError) as exc:
        probe_release["error"] = str(exc)
    probe_release["vantages"] = [
        {
            "vantage_id": row.get("vantage_id"), "name": row.get("name"),
            "current_version": (row.get("device") or {}).get("probe_version"),
            "desired_version": probe_release.get("desired_version"),
            "last_seen_at_ms": row.get("checked_at_ms"),
            "state": row.get("state"),
            "rollout_state": (
                (row.get("device") or {}).get("probe_release_state", {}).get("state")
                or ("current" if (row.get("device") or {}).get("probe_version")
                    == probe_release.get("desired_version") else "pending")
            ),
            "error": (row.get("device") or {}).get(
                "probe_release_state", {},
            ).get("error"),
            "spool": row.get("spool") or {},
        }
        for row in probe_health.get("vantage_comparison") or []
    ]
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
            "panels": queue_counter.get("panels")
            if queue_counter else store.panel_queue_summary(),
        },
        "panel_api_budget": {
            "slow_threshold_ms": settings.panel_slow_threshold_ms,
            "cooldown_seconds": settings.panel_slow_cooldown_seconds,
            "panels": [
                {"panel_id": panel.id, **panel_budget_state(panel.id),
                 "cooldown_remaining_ms": panel_nonessential_deferred(panel.id)}
                for panel in store.panel_configs()
            ],
        },
        "storage": storage,
        "operational_counters": operational_counters,
        "operational_profiles": store.operational_profiles(),
        "release": release,
        "probe_release": probe_release,
        "edge_promotions": store.edge_promotions(),
        "edge_promotion_policy": {
            "mode": edge_lifecycle.mode(),
            "enforced_routing_eligibility": settings.edge_promotion_enforced,
            "required_vantages": edge_lifecycle.policy.required_vantages,
            "required_rounds": edge_lifecycle.policy.required_rounds,
            "soak_seconds": edge_lifecycle.policy.soak_seconds,
        },
        "edge_promotion_decisions": store.edge_promotion_decisions(limit=30),
        "operator_route_overrides": store.operator_route_overrides(limit=30),
        "edge_incidents": store.edge_reachability_incidents(limit=30),
        "probe_vantage_incidents": store.probe_vantage_incidents(limit=30),
        "panel_freshness": inventory_counter.get("panels")
        if inventory_counter else store.panel_inventory_freshness(),
        "recovery_drills": load_recovery_drills({
            "api_failover": drill_data_root / "failure-drills.jsonl",
            "control_plane": drill_data_root / "control-plane-drills.jsonl",
        }),
    }
