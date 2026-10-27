import asyncio
import json

import pytest
from o3_controller.app import create_app
from o3_controller.config import Settings
from o3_controller.notifications import (
    BACKEND_EVENT,
    DEFAULT_TEMPLATE,
    SYSTEM_EVENT,
    SYSTEM_PANEL_ID,
    NotificationError,
    NotificationService,
    TelegramClient,
    TelegramError,
    render_telegram_template,
    render_template,
    validate_destination,
)
from o3_controller.store import Store, utc_now


def seed_panel(store: Store) -> None:
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,name,base_url,verify_tls,timeout_seconds,
                enabled,deleted,created_at,updated_at)
               VALUES ('p',0,'Panel','https://panel.test',1,15,1,0,?,?)""",
            (now, now),
        )


def destination_data(**overrides):
    value = {
        "provider": "telegram",
        "event_type": "subscription.version.updated",
        "label": "Operations",
        "recipient": "-1001234567890",
        "secret": "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE",
        "template": DEFAULT_TEMPLATE,
        "enabled": True,
        "config": {},
    }
    value.update(overrides)
    return value


def api_request(app, method: str, path: str, body: dict | None = None):
    async def run():
        encoded = json.dumps(body).encode() if body is not None else b""
        headers = [(b"content-type", b"application/json")] if body is not None else []
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "https", "path": path, "raw_path": path.encode(),
            "query_string": b"", "root_path": "", "headers": headers,
            "client": ("127.0.0.1", 4000), "server": ("o3.test", 443),
        }
        received = False
        messages = []

        async def receive():
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": encoded, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            messages.append(message)

        await app(scope, receive, send)
        start = next(item for item in messages if item["type"] == "http.response.start")
        response = b"".join(
            item.get("body", b"") for item in messages if item["type"] == "http.response.body"
        )
        return start["status"], response

    return asyncio.run(run())


def test_destination_crud_never_returns_bot_token(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    saved = store.save_notification_destination("p", destination_data())
    assert saved["token_configured"] is True
    assert "secret" not in saved
    assert "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE" not in json.dumps(saved)

    updated = store.save_notification_destination(
        "p", destination_data(secret="", label="Admins"), saved["id"]
    )
    assert updated["label"] == "Admins"
    private = store.notification_destination("p", saved["id"], include_secret=True)
    assert private["secret"].startswith("123456789:")


def test_test_message_is_sent_deleted_and_logged(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    destination = store.save_notification_destination("p", destination_data())
    calls = []

    def factory(token):
        def transport(method, payload):
            calls.append((method, payload))
            if method == "sendMessage":
                return {"message_id": 44, "chat": {"id": -1001234567890}}
            return True
        return TelegramClient(token, transport=transport)

    result = NotificationService(store, telegram_factory=factory).test(
        "p", destination["id"]
    )
    assert result["status"] == "success"
    assert result["message_deleted"] is True
    assert [call[0] for call in calls] == ["sendMessage", "deleteMessage"]
    assert calls[1][1] == {"chat_id": "-1001234567890", "message_id": 44}
    logs = store.notification_delivery_logs("p")
    assert logs[0]["event_type"] == "notification.test"


def test_direct_message_is_validated_sent_silently_and_logged(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    destination = store.save_notification_destination("p", destination_data())
    calls = []

    def factory(token):
        def transport(method, payload):
            calls.append((method, payload))
            return {"message_id": 71, "chat": {"id": -1001234567890}}
        return TelegramClient(token, transport=transport)

    result = NotificationService(store, telegram_factory=factory).send_message(
        "p", destination["id"], "<b>Healthy</b>", disable_notification=True,
    )

    assert result["status"] == "success"
    assert calls[0][1]["disable_notification"] is True
    assert calls[0][1]["parse_mode"] == "HTML"
    assert store.notification_delivery_logs("p")[0]["event_type"] == "notification.message"


def test_topic_destination_is_persisted_and_used_for_tests_and_announcements(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    validated = validate_destination({
        "provider": "telegram", "label": "Forum topic",
        "chat_id": "-1003919045584", "message_thread_id": "42",
        "bot_token": "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE",
        "template": "{new_version}",
    })
    destination = store.save_notification_destination("p", validated)
    assert destination["message_thread_id"] == 42
    assert destination["config"] == {"message_thread_id": 42}
    calls = []

    def factory(token):
        def transport(method, payload):
            calls.append((method, payload))
            if method == "sendMessage":
                return {"message_id": 44, "chat": {"id": -1003919045584}}
            return True
        return TelegramClient(token, transport=transport)

    service = NotificationService(store, telegram_factory=factory)
    service.publish("p", "subscription.version.updated", {"new_version": "1.2"})
    service.test("p", destination["id"])
    sends = [payload for method, payload in calls if method == "sendMessage"]
    assert len(sends) == 2
    assert all(payload["message_thread_id"] == 42 for payload in sends)


@pytest.mark.parametrize("topic", [0, -1, "abc", "1.5", True])
def test_destination_validation_rejects_bad_topic_ids(topic):
    with pytest.raises(NotificationError, match="topic ID"):
        validate_destination(destination_data(message_thread_id=topic))


def test_general_topic_id_one_is_normalized_to_no_thread():
    validated = validate_destination(destination_data(message_thread_id=1))
    assert validated["config"] == {}


def test_failed_delete_marks_test_failed_and_keeps_audit_log(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    destination = store.save_notification_destination("p", destination_data())

    def factory(token):
        def transport(method, payload):
            if method == "sendMessage":
                return {"message_id": 9, "chat": {"id": -1001234567890}}
            raise RuntimeError("delete forbidden")
        return TelegramClient(token, transport=transport)

    with pytest.raises(NotificationError, match="delete forbidden"):
        NotificationService(store, telegram_factory=factory).test("p", destination["id"])
    logs = store.notification_delivery_logs("p")
    assert logs[0]["status"] == "failed"
    assert logs[0]["message_deleted"] is False
    public = store.notification_destination("p", destination["id"])
    assert public["last_test_status"] == "failed"


def test_publish_renders_version_event_and_logs_each_recipient(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    store.save_notification_destination(
        "p", destination_data(template="{panel_name}: {old_version} -> {new_version}\n{changes}")
    )
    sent = []

    def factory(token):
        def transport(method, payload):
            sent.append(payload["text"])
            return {"message_id": 7, "chat": {"id": -1001234567890}}
        return TelegramClient(token, transport=transport)

    report = NotificationService(store, telegram_factory=factory).publish(
        "p", "subscription.version.updated", {
            "panel_id": "p", "panel_name": "Premium", "old_version": "1.2",
            "new_version": "1.3", "changes": ["changed host DE", "added inbound SS"],
            "scan_id": 12, "updated_at": "now",
        }
    )
    assert report["deliveries"][0]["status"] == "success"
    assert sent == ["Premium: 1.2 -> 1.3\n• changed host DE\n• added inbound SS"]


def test_previous_announcement_can_be_replayed_to_only_its_destination(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    store.save_notification_destination(
        "p", destination_data(
            template="{panel_name}: {old_version} -> {new_version}",
            config={"message_thread_id": 42},
        )
    )
    sent = []

    def factory(token):
        def transport(method, payload):
            sent.append(payload)
            return {"message_id": len(sent), "chat": {"id": -1001234567890}}
        return TelegramClient(token, transport=transport)

    service = NotificationService(store, telegram_factory=factory)
    service.publish("p", "subscription.version.updated", {
        "panel_id": "p", "panel_name": "Premium",
        "old_version": "1.2", "new_version": "1.3",
    })
    source = store.notification_delivery_logs("p")[0]
    assert source["replayable"] is True

    replay = service.replay("p", source["id"])

    assert replay["status"] == "success"
    assert [item["text"] for item in sent] == [
        "Premium: 1.2 -> 1.3", "Premium: 1.2 -> 1.3",
    ]
    assert all(item["message_thread_id"] == 42 for item in sent)
    assert len(store.notification_delivery_logs("p")) == 2


def test_temporary_test_delivery_cannot_be_replayed(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    destination = store.save_notification_destination("p", destination_data())
    test_log = store.record_notification_delivery(
        store.notification_destination("p", destination["id"], include_secret=True),
        "notification.test", "success", {"test": True}, is_test=True,
    )
    with pytest.raises(NotificationError, match="cannot be replayed"):
        NotificationService(store).replay("p", test_log["id"])
    assert store.notification_delivery_logs("p")[0]["replayable"] is False


def test_custom_emoji_markup_becomes_utf16_telegram_entity(tmp_path):
    text, custom_ids = render_telegram_template(
        'A <tg-emoji emoji-id="5368324170671202286">🔄</tg-emoji> {new_version}',
        {"new_version": "1.1.1"},
    )

    assert text == 'A <tg-emoji emoji-id="5368324170671202286">🔄</tg-emoji> 1.1.1'
    assert custom_ids == ("5368324170671202286",)

    sent = []
    TelegramClient("token", transport=lambda method, payload: (
        sent.append(payload) or {
            "message_id": 7, "chat": {"id": 1}, "entities": [{
                "type": "custom_emoji", "offset": 2, "length": 2,
                "custom_emoji_id": custom_ids[0],
            }],
        }
    )).send("1", text, parse_mode="HTML", expected_custom_emoji_ids=custom_ids)
    assert sent[0]["parse_mode"] == "HTML"


def test_telegram_html_supports_formatting_and_escapes_variables():
    text, custom_ids = render_telegram_template(
        '<blockquote expandable><b>{panel_name}</b> &amp; <tg-spoiler>ready</tg-spoiler></blockquote>',
        {"panel_name": "A < B & C"},
    )

    assert text == (
        '<blockquote expandable><b>A &lt; B &amp; C</b> &amp; '
        '<tg-spoiler>ready</tg-spoiler></blockquote>'
    )
    assert custom_ids == ()


def test_telegram_html_rejects_unsupported_tags_and_attributes():
    with pytest.raises(NotificationError, match="unsupported Telegram HTML tag"):
        validate_destination(destination_data(template="<marquee>no</marquee>"))
    with pytest.raises(NotificationError, match="unsupported attribute"):
        validate_destination(destination_data(template='<b style="color:red">no</b>'))


def test_custom_emoji_delivery_detects_telegram_fallback():
    client = TelegramClient("token", transport=lambda method, payload: {
        "message_id": 7, "chat": {"id": -1001, "type": "channel"},
    })

    with pytest.raises(TelegramError, match="fallback emoji.*Fragment"):
        client.send("-1001", "⚡️", [{
            "type": "custom_emoji", "offset": 0, "length": 2,
            "custom_emoji_id": "5456140674028019486",
        }])


def test_destination_validation_rejects_malformed_custom_emoji():
    with pytest.raises(NotificationError, match="unclosed Telegram HTML tag"):
        validate_destination(destination_data(
            template='<tg-emoji emoji-id="5368324170671202286">🔄'
        ))


def test_all_scope_receives_subscription_and_backend_events(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    store.save_notification_destination("p", destination_data(event_type="*"))
    sent = []

    def factory(token):
        def transport(method, payload):
            sent.append(payload["text"])
            return {"message_id": len(sent), "chat": {"id": 8521821743}}
        return TelegramClient(token, transport=transport)

    service = NotificationService(store, telegram_factory=factory)
    service.publish("p", "subscription.version.updated", {"panel_name": "P"})
    service.publish("p", BACKEND_EVENT, {
        "panel_name": "P", "revision_kind": "Backend/Xray provision",
    })
    assert len(sent) == 2


def test_destination_validation_accepts_backend_and_all_scopes():
    base = {
        "provider": "telegram", "label": "Ops", "chat_id": "8521821743",
        "bot_token": "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE",
        "template": "{revision_kind}: {event_type}",
    }
    assert validate_destination({**base, "event_scope": "backend"})["event_type"] == BACKEND_EVENT
    assert validate_destination({**base, "event_scope": "all"})["event_type"] == "*"
    assert validate_destination({
        **base, "event_scope": "system", "template": "{message}"
    })["event_type"] == SYSTEM_EVENT


def test_system_events_use_global_destination_and_are_audited(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    destination = store.save_notification_destination(SYSTEM_PANEL_ID, {
        **destination_data(event_type=SYSTEM_EVENT), "template": "{message}",
    })
    sent = []

    def factory(token):
        def transport(method, payload):
            sent.append(payload["text"])
            return {"message_id": 71, "chat": {"id": 8521821743}}
        return TelegramClient(token, transport=transport)

    report = NotificationService(store, telegram_factory=factory).publish_system(
        "system.reachability.changed", {"message": "SSH blocked for sv2"}
    )
    assert report["deliveries"][0]["status"] == "success"
    assert sent == ["SSH blocked for sv2"]
    logs = store.notification_delivery_logs(SYSTEM_PANEL_ID)
    assert logs[0]["event_type"] == "system.reachability.changed"
    assert store.notification_destination(SYSTEM_PANEL_ID, destination["id"])["token_configured"]


def test_system_route_event_sends_png_with_short_caption_and_never_persists_bytes(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.save_notification_destination(SYSTEM_PANEL_ID, {
        **destination_data(event_type=SYSTEM_EVENT), "template": "{message}",
    })
    calls = []

    def factory(token):
        def transport(method, payload):
            calls.append((method, payload))
            return {"message_id": 72, "chat": {"id": 8521821743}}
        return TelegramClient(token, transport=transport)

    png = b"\x89PNG\r\n\x1a\nroute-impact"
    report = NotificationService(store, telegram_factory=factory).publish_system(
        "system.routing.decision", {
            "message": "long fallback",
            "_telegram_photo_png": png,
            "_telegram_caption": "<b>O³ route impact</b>\n2 routes · 0 subscription changes",
        },
    )

    assert report["deliveries"][0]["status"] == "success"
    assert calls[0][0] == "sendPhoto"
    assert calls[0][1]["photo"] == png
    assert "long fallback" not in calls[0][1]["caption"]
    stored = store.notification_delivery_logs(SYSTEM_PANEL_ID)[0]
    assert "_telegram_photo_png" not in json.dumps(stored)


def test_reachability_only_emits_confirmed_block_and_recovery_transitions(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_zone({
        "id": "sv1", "name": "Server 1", "role": "relay", "node_number": 1,
        "address": "192.0.2.1", "api_url": "http://192.0.2.1:30000", "api_token": "x",
    })
    failed = [{
        "zone_id": "sv1", "ssh_ok": False, "agent_ok": True,
        "path_ok": False, "path_authoritative": True, "error": "timeout",
    }]
    assert store.save_reachability("cellular-primary", 1, failed) == []
    assert store.save_reachability("cellular-primary", 2, failed) == []
    assert store.reachability()["sv1"]["path_ok"] is None
    blocked = store.save_reachability("cellular-primary", 3, failed)
    assert blocked[0]["zone_id"] == "sv1"
    assert blocked[0]["state"] == "blocked"
    assert blocked[0]["signal"] == "data-plane"
    assert blocked[0]["path_consecutive_failures"] == 3
    assert store.save_reachability("cellular-primary", 4, failed) == []
    healthy = [{
        "zone_id": "sv1", "ssh_ok": True, "agent_ok": True, "latency_ms": 12,
        "path_ok": True, "path_authoritative": True,
    }]
    assert store.save_reachability("cellular-primary", 5, healthy) == []
    assert store.save_reachability("cellular-primary", 6, healthy) == []
    assert store.reachability()["sv1"]["path_ok"] == 0
    recovered = store.save_reachability("cellular-primary", 7, healthy)
    assert recovered[0]["state"] == "recovered"
    assert recovered[0]["consecutive_successes"] == 3
    assert store.reachability()["sv1"]["path_consecutive_successes"] == 3

    # A fresh failure series must not emit duplicate quarantine transitions
    # before it reaches the threshold again.
    assert store.save_reachability("cellular-primary", 8, failed) == []
    assert store.save_reachability("cellular-primary", 9, failed) == []
    blocked_again = store.save_reachability("cellular-primary", 10, failed)
    assert [row["state"] for row in blocked_again] == ["blocked"]


def test_data_plane_failures_remain_consecutive_across_full_probe_cycles(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    failed = [{
        "zone_id": "edge-1", "ssh_ok": False, "agent_ok": True,
        "path_ok": False, "path_authoritative": True, "error": "timeout",
    }]

    # OpenWrt subscription checks take roughly six minutes.  Three complete
    # failed rounds must therefore confirm an incident instead of resetting
    # the path counter on every report.
    assert store.save_reachability("hamrah-aval", 1_000, failed) == []
    assert store.save_reachability("hamrah-aval", 361_000, failed) == []
    blocked = store.save_reachability("hamrah-aval", 721_000, failed)
    assert [row["state"] for row in blocked] == ["blocked"]
    assert blocked[0]["path_consecutive_failures"] == 3


def test_data_plane_failure_series_breaks_after_missing_probe_window(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    failed = [{
        "zone_id": "edge-1", "ssh_ok": False, "agent_ok": True,
        "path_ok": False, "path_authoritative": True,
    }]
    assert store.save_reachability("hamrah-aval", 1_000, failed) == []
    assert store.save_reachability("hamrah-aval", 361_000, failed) == []
    assert store.save_reachability("hamrah-aval", 1_262_000, failed) == []
    assert store.reachability("hamrah-aval")["edge-1"][
        "path_consecutive_failures"
    ] == 1


def test_cycle_sequence_not_wall_time_controls_path_continuity(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    failed = [{
        "zone_id": "edge-1", "ssh_ok": False, "agent_ok": True,
        "path_ok": False, "path_authoritative": True,
    }]

    def cycle(sequence, state="completed", boot="boot-a", uptime=1_000):
        return {
            "probe_contract_version": 3, "boot_id": boot,
            "cycle_id": f"{boot}:{sequence}", "cycle_sequence": sequence,
            "cycle_state": state, "cycle_started_uptime_ms": uptime - 500,
            "completed_uptime_ms": uptime if state == "completed" else 0,
            "reported_uptime_ms": uptime,
            "next_cycle_due_uptime_ms": uptime + 120_000,
        }

    first = store.record_probe_cycle("hamrah-aval", cycle(1, uptime=1_000))
    assert first["path_series_contiguous"] is False
    assert store.save_reachability(
        "hamrah-aval", 1_000, failed,
        path_series_contiguous=first["path_series_contiguous"],
    ) == []

    # A valid next cycle remains contiguous even hours later.
    second = store.record_probe_cycle("hamrah-aval", cycle(2, uptime=20_000_000))
    assert second["path_series_contiguous"] is True
    assert store.save_reachability(
        "hamrah-aval", 20_000_000, failed,
        path_series_contiguous=second["path_series_contiguous"],
    ) == []

    duplicate = store.record_probe_cycle("hamrah-aval", cycle(2, uptime=20_000_000))
    assert duplicate["process_evidence"] is False

    third = store.record_probe_cycle("hamrah-aval", cycle(3, uptime=40_000_000))
    blocked = store.save_reachability(
        "hamrah-aval", 40_000_000, failed,
        path_series_contiguous=third["path_series_contiguous"],
    )
    assert [row["state"] for row in blocked] == ["blocked"]


def test_cycle_gap_or_reboot_breaks_path_continuity(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    base = {
        "probe_contract_version": 3, "cycle_state": "completed",
        "cycle_started_uptime_ms": 500, "completed_uptime_ms": 1_000,
        "reported_uptime_ms": 1_000,
    }
    store.record_probe_cycle("hamrah-aval", {
        **base, "boot_id": "boot-a", "cycle_sequence": 1,
    })
    gap = store.record_probe_cycle("hamrah-aval", {
        **base, "boot_id": "boot-a", "cycle_sequence": 3,
    })
    assert gap["path_series_contiguous"] is False
    reboot = store.record_probe_cycle("hamrah-aval", {
        **base, "boot_id": "boot-b", "cycle_sequence": 1,
    })
    assert reboot["path_series_contiguous"] is False


def test_edge_incident_timeline_debounces_and_waits_for_stable_recovery(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_zone({
        "id": "edge-1", "name": "Edge 1", "role": "physical", "node_number": 1,
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:63003",
        "api_token": "x",
    })
    failed = [{
        "zone_id": "edge-1", "ssh_ok": False, "agent_ok": True,
        "path_ok": False, "path_authoritative": True, "error": "timeout",
    }]
    healthy = [{
        "zone_id": "edge-1", "ssh_ok": True, "agent_ok": True,
        "path_ok": True, "path_authoritative": True, "latency_ms": 24,
    }]

    actions = []
    for checked_at_ms in (1_000, 31_000, 61_000):
        transitions = store.save_reachability(
            "cellular-primary", checked_at_ms, failed,
        )
        actions.extend(store.update_edge_reachability_incidents(
            vantage_id="cellular-primary", checked_at_ms=checked_at_ms,
            results=failed, transitions=transitions, active_zone_ids={"edge-1"},
        ))
    assert [item["action"] for item in actions] == ["opened"]
    incident = store.edge_reachability_incidents(include_events=True)[0]
    assert incident["state"] == "open"
    assert incident["affected_live"] is True
    assert [event["event_type"] for event in incident["events"]] == [
        "failure_suspected", "failure_confirmed",
    ]

    # Three healthy checks satisfy route hysteresis, but the incident remains
    # recovering until the additional stability window has elapsed.
    for checked_at_ms in (91_000, 121_000, 151_000):
        transitions = store.save_reachability(
            "cellular-primary", checked_at_ms, healthy,
        )
        assert store.update_edge_reachability_incidents(
            vantage_id="cellular-primary", checked_at_ms=checked_at_ms,
            results=healthy, transitions=transitions, active_zone_ids={"edge-1"},
        ) == []
    assert store.edge_reachability_incidents()[0]["state"] == "recovering"

    resolved = []
    for checked_at_ms in (181_000, 211_000, 241_000, 271_000):
        transitions = store.save_reachability(
            "cellular-primary", checked_at_ms, healthy,
        )
        resolved.extend(store.update_edge_reachability_incidents(
            vantage_id="cellular-primary", checked_at_ms=checked_at_ms,
            results=healthy, transitions=transitions, active_zone_ids={"edge-1"},
        ))
    assert [item["action"] for item in resolved] == ["resolved"]
    incident = store.edge_reachability_incidents(include_events=True)[0]
    assert incident["state"] == "resolved"
    assert incident["active"] is False
    assert [event["event_type"] for event in incident["events"]] == [
        "failure_suspected", "failure_confirmed", "recovery_observed",
        "recovery_confirmed",
    ]


def test_edge_incident_transient_failure_is_retained_without_opening(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    failed = [{
        "zone_id": "edge-1", "path_ok": False, "path_authoritative": True,
        "ssh_ok": False, "agent_ok": True,
    }]
    healthy = [{
        "zone_id": "edge-1", "path_ok": True, "path_authoritative": True,
        "ssh_ok": True, "agent_ok": True,
    }]
    assert store.update_edge_reachability_incidents(
        vantage_id="cellular-primary", checked_at_ms=1_000, results=failed,
        transitions=[], active_zone_ids=set(),
    ) == []
    assert store.update_edge_reachability_incidents(
        vantage_id="cellular-primary", checked_at_ms=31_000, results=healthy,
        transitions=[], active_zone_ids=set(),
    ) == []
    incident = store.edge_reachability_incidents(include_events=True)[0]
    assert incident["state"] == "dismissed"
    assert incident["active"] is False
    assert [event["event_type"] for event in incident["events"]] == [
        "failure_suspected", "transient_cleared",
    ]


def test_edge_incident_adopts_a_block_confirmed_before_controller_upgrade(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    failed = [{
        "zone_id": "edge-1", "path_ok": False, "path_authoritative": True,
        "ssh_ok": False, "agent_ok": True,
    }]
    for checked_at_ms in (1_000, 31_000, 61_000):
        store.save_reachability("cellular-primary", checked_at_ms, failed)

    # Simulate the first report after deploying incident persistence: the
    # effective reachability state is already blocked, so no fresh transition
    # is emitted by save_reachability.
    transitions = store.save_reachability("cellular-primary", 91_000, failed)
    assert transitions == []
    actions = store.update_edge_reachability_incidents(
        vantage_id="cellular-primary", checked_at_ms=91_000, results=failed,
        transitions=transitions, active_zone_ids={"edge-1"},
    )
    assert [item["action"] for item in actions] == ["opened"]
    assert store.edge_reachability_incidents()[0]["state"] == "open"


def test_icmp_alone_is_diagnostic_and_only_data_plane_failure_blocks(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_zone({
        "id": "relay", "name": "Relay", "role": "relay", "node_number": 1,
        "address": "192.0.2.1", "api_url": "http://192.0.2.1:30000", "api_token": "x",
    })
    inconclusive = [{
        "zone_id": "relay", "ssh_ok": True, "agent_ok": True,
        "icmp_ok": False, "icmp_authoritative": False, "packet_loss_pct": 100,
    }]
    for stamp in range(1, 5):
        assert store.save_reachability("cellular-primary", stamp, inconclusive) == []
    assert store.reachability()["relay"]["icmp_consecutive_failures"] == 0

    isolated = [{**inconclusive[0], "icmp_authoritative": True}]
    assert store.save_reachability("cellular-primary", 5, isolated) == []
    assert store.save_reachability("cellular-primary", 6, isolated) == []
    assert store.save_reachability("cellular-primary", 7, isolated) == []
    failed_path = [{
        **isolated[0], "path_ok": False, "path_authoritative": True,
    }]
    assert store.save_reachability("cellular-primary", 8, failed_path) == []
    assert store.save_reachability("cellular-primary", 9, failed_path) == []
    blocked = store.save_reachability("cellular-primary", 10, failed_path)
    assert blocked[0]["state"] == "blocked"
    assert blocked[0]["signal"] == "data-plane"
    assert blocked[0]["packet_loss_pct"] == 100


def test_validation_rejects_unknown_variables_and_bad_recipients():
    with pytest.raises(NotificationError, match="unknown template"):
        validate_destination({
            "provider": "telegram", "label": "Ops", "chat_id": "@channel",
            "bot_token": "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE",
            "template": "{unknown}",
        })
    with pytest.raises(NotificationError, match="recipient"):
        validate_destination({
            "provider": "telegram", "label": "Ops", "chat_id": "not valid",
            "bot_token": "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE",
            "template": "{new_version}",
        })


def test_rendered_message_obeys_telegram_limit():
    with pytest.raises(NotificationError, match="4096"):
        render_template("{changes}", {"changes": ["x" * 4096]})


def test_panel_notification_api_redacts_secret_and_preserves_blank_edit(tmp_path):
    root = "00000000-0000-4000-8000-000000000123"
    database = tmp_path / "o3.sqlite3"
    app = create_app(Settings(
        root_uuid=root, database_path=database, scan_interval_seconds=0, panels=(),
        public_url="https://o3.test", controller_cidrs="127.0.0.1/32",
        telemetry_interval_seconds=3600, maintenance_interval_seconds=0,
    ))
    seed_panel(Store(database))
    token = "123456789:abcdefghijklmnopqrstuvwxyz_ABCDE"
    status, raw = api_request(app, "POST", f"/{root}/api/v1/panels/p/notifications", {
            "provider": "telegram", "label": "Ops", "bot_token": token,
            "chat_id": "@updates_channel", "template": "{old_version} → {new_version}",
            "enabled": True,
        })
    assert status == 200
    destination = json.loads(raw)["destination"]
    assert destination["token_configured"] is True
    assert token.encode() not in raw

    status, raw = api_request(
        app, "PUT", f"/{root}/api/v1/panels/p/notifications/{destination['id']}", {
            "provider": "telegram", "label": "Operators", "bot_token": "",
            "chat_id": "@updates_channel", "template": "{new_version}",
            "enabled": False,
        },
    )
    assert status == 200
    assert json.loads(raw)["destination"]["enabled"] is False
    assert Store(database).notification_destination(
        "p", destination["id"], include_secret=True
    )["secret"] == token

    status, raw = api_request(app, "GET", f"/{root}/api/v1/panels/p/notifications")
    assert status == 200
    assert token.encode() not in raw
