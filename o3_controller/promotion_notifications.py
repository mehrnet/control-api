from __future__ import annotations

from typing import Any, Callable

from .route_impact_image import render_route_impact_error_png, render_route_impact_png


SystemPublisher = Callable[..., dict[str, Any]]


def publish_promotion_decision(
        *, store: Any, publish_system_step: SystemPublisher,
        decision: dict[str, Any], title: str, step: str, status: str,
        disposition: str | None = None, icon: str = "🧭") -> dict[str, Any]:
    """Render and publish every route-promotion decision through one contract.

    Callers provide only source-specific labels. Impact loading, detailed text,
    the before/after image, Telegram caption, and audit event are deliberately
    inseparable here so a new promotion source cannot accidentally emit the
    old text-only notification.
    """
    mode = str(decision.get("mode") or "dry-run")
    candidate_id = int(decision.get("candidate_plan_id") or 0)
    source_id = int(decision.get("source_plan_id") or 0)
    impact = store.route_plan_impact(candidate_id, source_id or None)
    impact_summary = impact.get("summary") or {}
    render_error = ""
    try:
        impact_png = render_route_impact_png(impact, mode=mode, status=status)
    except Exception as exc:
        render_error = f"{type(exc).__name__}: {str(exc)[:500]}"
        impact_png = render_route_impact_error_png(
            source_plan_id=source_id, candidate_plan_id=candidate_id,
            error=render_error,
        )
    if not impact_png:
        raise RuntimeError("route impact renderer returned an empty image")

    gates = decision.get("gates") or []
    gate_counts = {
        gate_status: sum(item.get("status") == gate_status for item in gates)
        for gate_status in ("passed", "pending", "failed")
    }
    failed_gates = [
        f"• {item.get('zone_id')} / {item.get('gate')}: {item.get('detail')}"
        for item in gates if item.get("status") == "failed"
    ][:8]
    details = [
        f"Mode: {mode}",
        f"Decision: {decision.get('id')}",
        f"Active plan: #{source_id or '—'}",
        f"Candidate plan: #{candidate_id or '—'}",
        f"Assignments affected: {decision.get('changed_assignments', 0)}",
        "Panels: " + (", ".join(decision.get("affected_panels") or []) or "none"),
        "Zones: " + (", ".join(decision.get("affected_zones") or []) or "none"),
        ("Readiness: "
         f"{gate_counts['passed']} passed · {gate_counts['pending']} pending · "
         f"{gate_counts['failed']} failed"),
        f"Decision state: {decision.get('status')}",
        f"Reason: {decision.get('rationale')}",
        ("Connection impact: "
         f"{impact_summary.get('rerouted', 0)} rerouted · "
         f"{impact_summary.get('ingress_changes', 0)} ingress moves · "
         f"{impact_summary.get('subscription_changes', 0)} subscription changes"),
        ("Customer effect: existing subscriptions stay unchanged; new connections "
         "use the candidate path after promotion."
         if not impact_summary.get("subscription_changes") else
         "Customer effect: one or more public endpoint leases change and require review."),
    ]
    if disposition:
        details.append(f"Operator ownership: {disposition}")
    if failed_gates:
        details.extend(["Failed readiness gates:", *failed_gates])
    if mode == "dry-run":
        details.append(
            "Action: observation only. No route, DNS, panel host, or active plan was changed."
        )
    if render_error:
        details.append(f"Visualization degraded: {render_error}")

    caption = (
        f"{icon} <b>O³ · {title}</b>\n"
        f"Current #{source_id or '—'} → Proposed #{candidate_id or '—'}\n"
        f"{impact_summary.get('changed', decision.get('changed_assignments', 0))} routes · "
        f"{impact_summary.get('panels_affected', len(decision.get('affected_panels') or []))} panels · "
        f"{impact_summary.get('subscription_changes', 0)} subscription changes\n"
        f"Status: {status}"
    )
    return publish_system_step(
        "system.routing.decision", title=title, step=step, status=status,
        details="\n".join(details)[:3900], icon=icon,
        telegram_photo_png=impact_png, telegram_caption=caption,
    )
