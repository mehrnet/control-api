from o3_controller import promotion_notifications


class ImpactStore:
    def __init__(self):
        self.calls = []

    def route_plan_impact(self, candidate_id, source_id):
        self.calls.append((candidate_id, source_id))
        return {
            "summary": {
                "changed": 4,
                "panels_affected": 2,
                "rerouted": 4,
                "ingress_changes": 3,
                "subscription_changes": 0,
            },
            "changes": [],
        }


def decision():
    return {
        "id": "decision-1",
        "mode": "dry-run",
        "source_plan_id": 12,
        "candidate_plan_id": 13,
        "changed_assignments": 4,
        "affected_panels": ["aex", "n9ne"],
        "affected_zones": ["sv3"],
        "status": "observed",
        "rationale": "candidate retained",
        "gates": [{
            "zone_id": "sv3", "gate": "probe", "required": True,
            "status": "passed", "detail": "healthy",
        }],
    }


def test_promotion_decision_builds_one_complete_photo_notification(monkeypatch):
    store = ImpactStore()
    rendered = []
    published = []

    def render(impact, *, mode, status):
        rendered.append((impact, mode, status))
        return b"png"

    def publish(event_type, **payload):
        published.append((event_type, payload))
        return {"status": "ok"}

    monkeypatch.setattr(promotion_notifications, "render_route_impact_png", render)
    result = promotion_notifications.publish_promotion_decision(
        store=store, publish_system_step=publish, decision=decision(),
        title="Panel-driven route promotion dry-run", step="inventory plan",
        status="observed",
    )

    assert result == {"status": "ok"}
    assert store.calls == [(13, 12)]
    assert len(rendered) == 1
    assert published[0][0] == "system.routing.decision"
    payload = published[0][1]
    assert payload["telegram_photo_png"] == b"png"
    assert "Current #12 → Proposed #13" in payload["telegram_caption"]
    assert "4 rerouted · 3 ingress moves" in payload["details"]
    assert "observation only" in payload["details"]


def test_promotion_decision_uses_an_observable_photo_fallback(monkeypatch):
    published = []

    def fail_render(*args, **kwargs):
        raise RuntimeError("renderer unavailable")

    monkeypatch.setattr(
        promotion_notifications, "render_route_impact_png", fail_render,
    )
    monkeypatch.setattr(
        promotion_notifications, "render_route_impact_error_png",
        lambda **kwargs: b"fallback-png",
    )
    promotion_notifications.publish_promotion_decision(
        store=ImpactStore(), publish_system_step=lambda *a, **kw: published.append(kw),
        decision=decision(), title="Decision", step="plan", status="observed",
    )
    assert published[0]["telegram_photo_png"] == b"fallback-png"
    assert "Visualization degraded: RuntimeError: renderer unavailable" in published[0]["details"]
