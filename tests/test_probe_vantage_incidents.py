from o3_controller.store import Store, next_probe_vantage_notification_ms


MINUTE = 60_000
HOUR = 60 * MINUTE
DAY = 24 * HOUR


def vantage_at(store: Store, created_at_ms: int = 0) -> None:
    store.create_probe_vantage(name="Hamrah Aval", vantage_id="hamrah-aval", primary=True)
    with store.connect() as db:
        db.execute(
            """UPDATE probe_vantages SET created_at_ms=?,updated_at_ms=?,last_seen_at_ms=?
               WHERE vantage_id='hamrah-aval'""",
            (created_at_ms, created_at_ms, created_at_ms),
        )


def test_probe_outage_claim_is_durable_and_follows_reminder_schedule(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    vantage_at(store)

    assert store.claim_probe_vantage_notifications(now_ms=5 * MINUTE - 1) == []
    first = store.claim_probe_vantage_notifications(now_ms=5 * MINUTE)
    assert len(first) == 1
    assert first[0]["action"] == "offline"
    incident_id = first[0]["incident_id"]
    assert store.claim_probe_vantage_notifications(now_ms=6 * MINUTE) == []

    store.acknowledge_probe_vantage_notification(
        incident_id, "offline", delivered=True, now_ms=5 * MINUTE
    )
    assert store.claim_probe_vantage_notifications(now_ms=3 * HOUR - 1) == []
    reminder = store.claim_probe_vantage_notifications(now_ms=3 * HOUR)
    assert reminder[0]["action"] == "reminder"
    store.acknowledge_probe_vantage_notification(
        incident_id, "reminder", delivered=True, now_ms=3 * HOUR
    )
    assert next_probe_vantage_notification_ms(0, 3 * HOUR) == 4 * HOUR
    assert next_probe_vantage_notification_ms(0, 24 * HOUR) == 36 * HOUR
    assert next_probe_vantage_notification_ms(0, 7 * DAY) == 8 * DAY


def test_failed_delivery_retries_without_advancing_and_recovery_is_recorded(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    vantage_at(store)
    action = store.claim_probe_vantage_notifications(now_ms=5 * MINUTE)[0]
    store.acknowledge_probe_vantage_notification(
        action["incident_id"], "offline", delivered=False,
        now_ms=5 * MINUTE, error="proxy unavailable",
    )
    assert store.claim_probe_vantage_notifications(now_ms=9 * MINUTE) == []
    retry = store.claim_probe_vantage_notifications(now_ms=10 * MINUTE)
    assert retry[0]["action"] == "offline"
    store.acknowledge_probe_vantage_notification(
        action["incident_id"], "offline", delivered=True, now_ms=10 * MINUTE
    )

    with store.connect() as db:
        db.execute(
            "UPDATE probe_vantages SET last_seen_at_ms=? WHERE vantage_id='hamrah-aval'",
            (11 * MINUTE,),
        )
    recovered = store.claim_probe_vantage_notifications(now_ms=11 * MINUTE)
    assert recovered[0]["action"] == "recovered"
    store.acknowledge_probe_vantage_notification(
        action["incident_id"], "recovered", delivered=True, now_ms=11 * MINUTE
    )
    incident = store.probe_vantage_incidents()[0]
    assert incident["state"] == "resolved"
    assert [event["event_type"] for event in incident["events"]] == [
        "detected", "notification_failed", "notified", "recovered",
    ]


def test_disabled_probe_does_not_open_an_incident(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    vantage_at(store)
    store.update_probe_vantage("hamrah-aval", enabled=False, primary=False)
    assert store.claim_probe_vantage_notifications(now_ms=DAY) == []
    assert store.probe_vantage_incidents() == []
