import json

from o3_controller.drill_monitor import monitor_recovery_drills


class MonitorStore:
    def __init__(self):
        self.settings = {}

    def controller_setting(self, key, default=None):
        return self.settings.get(key, default)

    def save_controller_setting(self, key, value):
        self.settings[key] = value


class Notifications:
    def __init__(self):
        self.events = []

    def publish_system(self, event_type, payload):
        self.events.append((event_type, payload))
        return {"deliveries": []}


def test_drill_monitor_alerts_failure_deduplicates_and_reports_recovery(tmp_path):
    api = tmp_path / "failure-drills.jsonl"
    control = tmp_path / "control-plane-drills.jsonl"
    api.write_text(json.dumps({"status": "failed", "finished_at": 100}) + "\n")
    control.write_text(json.dumps({"status": "passed", "finished_at": 100}) + "\n")
    store = MonitorStore()
    notifications = Notifications()
    histories = {"api_failover": api, "control_plane": control}

    first = monitor_recovery_drills(
        store, notifications, histories, now=200, max_age_seconds=1000,
    )
    assert first["healthy"] is False
    assert first["notifications_sent"] == 1
    assert len(notifications.events) == 1

    repeated = monitor_recovery_drills(
        store, notifications, histories, now=300, max_age_seconds=1000,
    )
    assert repeated["notifications_sent"] == 0

    api.write_text(json.dumps({"status": "passed", "finished_at": 350}) + "\n")
    recovered = monitor_recovery_drills(
        store, notifications, histories, now=400, max_age_seconds=1000,
    )
    assert recovered["healthy"] is True
    assert recovered["notifications_sent"] == 1
    assert notifications.events[-1][1]["status"] == "healthy"


def test_drill_monitor_alerts_when_a_scheduled_history_is_missing(tmp_path):
    store = MonitorStore()
    notifications = Notifications()
    report = monitor_recovery_drills(
        store, notifications, {"control_plane": tmp_path / "missing.jsonl"},
        now=100,
    )
    assert report["checks"]["control_plane"]["reason"] == "missing"
    assert report["notifications_sent"] == 1
