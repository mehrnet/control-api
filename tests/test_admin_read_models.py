from datetime import datetime, timezone

from o3_controller.admin_read_models import build_intent_divergence


class IntentStore:
    def panel_configs(self):
        return [type("Panel", (), {"id": "premium", "name": "Premium"})()]

    def managed_host_intent_rows(self):
        return [
            {
                "panel_id": "premium", "host_id": "de",
                "desired_managed": True, "applied_managed": False,
                "lifecycle_state": "applying", "generation": 4,
                "applied_generation": 3,
                "updated_at": "2026-10-20T00:00:00+00:00",
            },
            {
                "panel_id": "premium", "host_id": "nl",
                "desired_managed": True, "applied_managed": True,
                "lifecycle_state": "applied", "generation": 2,
                "applied_generation": 2,
                "updated_at": "2026-10-20T00:09:00+00:00",
            },
            {
                "panel_id": "premium", "host_id": "us",
                "desired_managed": True, "applied_managed": True,
                "lifecycle_state": "failed", "generation": 3,
                "applied_generation": 2, "last_error": "verification failed",
                "updated_at": "2026-10-20T00:08:00+00:00",
            },
        ]


def test_intent_divergence_excludes_converged_rows_and_marks_stuck_work():
    value = build_intent_divergence(
        IntentStore(),
        now_ms=int(datetime(2026, 10, 20, 0, 10, tzinfo=timezone.utc).timestamp() * 1000),
        stuck_after_ms=60_000,
    )
    assert [row["host_id"] for row in value["intents"]] == ["de", "us"]
    assert value["intents"][0]["panel_name"] == "Premium"
    assert value["intents"][0]["stuck"] is True
    assert value["summary"] == {
        "diverged": 2,
        "pending_applying": 1,
        "suspended": 0,
        "degraded_failed": 1,
        "stuck": 1,
        "oldest_pending_age_ms": 600000,
    }
