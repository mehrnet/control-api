import json

from o3_controller.config import PanelConfig
from o3_controller.store import Store, utc_now
from o3_controller.versioning import VersionBumpService, next_version_text


def test_version_text_uses_decimal_carry_and_preserves_label():
    assert next_version_text("اپدیت ورژن : 12.0.4 ⚡") == (
        "اپدیت ورژن : 12.0.5 ⚡", "12.0.5"
    )
    assert next_version_text("5.9") == ("6.0", "6.0")
    assert next_version_text("v9.9.9") == ("v10.0.0", "v10.0.0")
    assert next_version_text("") == ("v1.0", "v1.0")


def seed_panel(store: Store, version_host_id: str = "version") -> None:
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,name,base_url,version_host_id,verify_tls,
                timeout_seconds,enabled,deleted,created_at,updated_at)
               VALUES ('p',0,'Panel','https://panel.test',?,1,15,1,0,?,?)""",
            (version_host_id, now, now),
        )


def test_debounce_resets_and_survives_store_reopen(tmp_path):
    path = tmp_path / "o3.sqlite3"
    store = Store(path)
    seed_panel(store)
    assert store.schedule_version_bump("p", "first", debounce_seconds=120)
    first = store.panel_registry()[0]["version_state"]
    assert store.schedule_version_bump("p", "second", debounce_seconds=120)
    second = Store(path).panel_registry()[0]["version_state"]
    assert second["last_change_at_ms"] >= first["last_change_at_ms"]
    assert second["status"] == "pending"


def test_manual_bump_replaces_old_pending_window_and_only_claims_target(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    store.schedule_version_bump("p", "old detected change", scan_id=7, debounce_seconds=120)
    store.schedule_version_bump("p", "manual revision update", scan_id=8, debounce_seconds=0)

    class Client:
        remark = "Version 2.3"

        def __init__(self, config: PanelConfig):
            pass

        def host(self, host_id):
            return {"id": host_id, "remark": type(self).remark}

        def update_version_host(self, host_id, remark):
            type(self).remark = remark

    result = VersionBumpService(store, panel_factory=Client).process_due(panel_id="p")
    assert result["results"] == [{"panel_id": "p", "status": "bumped", "version": "2.4"}]
    state = store.panel_registry()[0]["version_state"]
    assert state["status"] == "idle"
    assert state["trigger_scan_id"] is None
    assert state["last_acknowledged_scan_id"] == 8
    assert state["last_version"] == "2.4"


def test_service_updates_selected_host_and_completes_state(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    store.schedule_version_bump("p", "routing", debounce_seconds=0)

    class Client:
        value = {"id": "version", "remark": "Build 5.0", "address": "v.test", "port": 1}

        def __init__(self, config: PanelConfig):
            pass

        def host(self, host_id):
            assert host_id == "version"
            return dict(self.value)

        def update_host(self, host_id, value):
            type(self).value = dict(value)

    result = VersionBumpService(store, panel_factory=Client).process_due()
    assert result["results"][0]["version"] == "5.1"
    assert Client.value["remark"] == "Build 5.1"
    assert store.panel_registry()[0]["version_state"]["status"] == "idle"


def test_deleted_revision_target_rebinds_to_unique_matching_version_host(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, version_host_id="deleted")
    store.schedule_version_bump("p", "routing", scan_id=1, debounce_seconds=0)
    now = utc_now()
    with store.connect() as db:
        db.execute("INSERT INTO scans(id,started_at,status) VALUES (1,?,'ok')", (now,))
        db.execute(
            "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
            (1, "p", "replacement", "Always update v2.3", "v.test", 443,
             "meta", json.dumps({"remark": "Always update v2.3"})),
        )
        db.execute(
            "UPDATE panel_version_state SET last_version='v2.3' WHERE panel_id='p'"
        )

    class Client:
        remark = "Always update v2.3"

        def __init__(self, config: PanelConfig):
            pass

        def host(self, host_id):
            assert host_id == "replacement"
            return {"id": host_id, "remark": type(self).remark}

        def update_version_host(self, host_id, remark):
            type(self).remark = remark

    result = VersionBumpService(store, panel_factory=Client).process_due()
    assert result["results"][0]["status"] == "bumped"
    assert result["results"][0]["version"] == "v2.4"
    panel = store.panel_registry()[0]
    assert panel["version_host_id"] == "replacement"
    assert panel["version_state"]["status"] == "idle"
    operation = store.operations(1)[0]
    assert any(event["stage"] == "version.target.recovered" for event in operation["events"])


def test_deleted_revision_target_without_unique_replacement_is_suspended(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, version_host_id="deleted")
    store.schedule_version_bump("p", "routing", scan_id=1, debounce_seconds=0)
    now = utc_now()
    with store.connect() as db:
        db.execute("INSERT INTO scans(id,started_at,status) VALUES (1,?,'ok')", (now,))
        db.execute(
            "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
            (1, "p", "ordinary", "Ordinary host", "v.test", 443,
             "meta", json.dumps({"remark": "Ordinary host"})),
        )

    class Client:
        def __init__(self, config: PanelConfig):
            raise AssertionError("a stale target must be stopped before panel access")

    service = VersionBumpService(store, panel_factory=Client)
    result = service.process_due()
    assert result["results"][0]["status"] == "blocked"
    assert store.panel_registry()[0]["version_state"]["status"] == "blocked"
    assert store.operations(1)[0]["status"] == "succeeded_with_warnings"
    assert service.process_due()["processed"] == 0


def test_successful_bump_publishes_reusable_version_event(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    store.schedule_version_bump("p", "manual routing repair", debounce_seconds=0)

    class Client:
        remark = "Build 3.7"

        def __init__(self, config: PanelConfig):
            pass

        def host(self, host_id):
            return {"id": host_id, "remark": type(self).remark}

        def update_version_host(self, host_id, remark):
            type(self).remark = remark

    class Notifier:
        events = []

        def publish(self, panel_id, event_type, payload):
            self.events.append((panel_id, event_type, payload))

    notifier = Notifier()
    VersionBumpService(store, panel_factory=Client, notifier=notifier).process_due()
    panel_id, event_type, payload = notifier.events[0]
    assert (panel_id, event_type) == ("p", "subscription.version.updated")
    assert payload["old_version"] == "3.7"
    assert payload["new_version"] == "3.8"
    assert payload["changes"] == ["manual routing repair"]


def test_target_activation_preserves_existing_version_as_baseline(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)

    class Client:
        updates = 0

        def __init__(self, config: PanelConfig):
            pass

        def host(self, host_id):
            return {"id": host_id, "remark": "Release 12.0.4"}

        def update_version_host(self, host_id, remark):
            type(self).updates += 1

    result = VersionBumpService(store, panel_factory=Client).synchronize_target("p")
    assert result == {"panel_id": "p", "status": "synchronized", "version": "12.0.4"}
    assert Client.updates == 0
    assert store.panel_registry()[0]["version_state"]["last_version"] == "12.0.4"


def test_target_activation_initializes_and_verifies_versionless_live_host(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)

    class Client:
        remark = "Always update"

        def __init__(self, config: PanelConfig):
            pass

        def host(self, host_id):
            return {"id": host_id, "remark": type(self).remark}

        def update_version_host(self, host_id, remark):
            type(self).remark = remark

    result = VersionBumpService(store, panel_factory=Client).synchronize_target("p")
    assert result == {"panel_id": "p", "status": "initialized", "version": "v1.0"}
    assert Client.remark == "Always update · v1.0"
    assert store.panel_registry()[0]["version_state"]["last_version"] == "v1.0"


def test_xui_inbound_can_be_selected_as_version_target(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, version_host_id="")
    now = utc_now()
    with store.connect() as db:
        db.execute("INSERT INTO scans(id,started_at,status) VALUES (1,?,'ok')", (now,))
        payload = json.dumps({"source_inbound_id": 26, "tag": "version", "inbound_number": "01"})
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "p", "xui", "3x-ui", "version", "0.0.0.0", 1234,
             "vless", "tcp", "none", payload),
        )

    panel = store.set_version_host("p", "xui-inbound:26")
    assert panel["version_host_id"] == "xui-inbound:26"


def test_remark_only_host_change_does_not_schedule_version(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    for scan_id, remark in ((1, "Version 1.0"), (2, "Version 1.1")):
        with store.connect() as db:
            now = utc_now()
            db.execute(
                "INSERT INTO scans(id,started_at,status) VALUES (?,?,?)",
                (scan_id, now, "running"),
            )
            db.execute(
                "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                (scan_id, "p", "Panel", "ok", "{}", None),
            )
            db.execute(
                "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
                (scan_id, "p", "version", remark, "v.test", 443, "meta",
                 json.dumps({"remark": remark, "address": "v.test", "port": 443})),
            )
        store.finish_scan(scan_id, "ok")
    assert store.panel_registry()[0]["version_state"] is None


def test_host_address_change_schedules_one_debounced_bump(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    for scan_id, address in ((1, "old.test"), (2, "new.test")):
        with store.connect() as db:
            now = utc_now()
            db.execute("INSERT INTO scans(id,started_at,status) VALUES (?,?,?)", (scan_id, now, "running"))
            db.execute("INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)", (scan_id, "p", "Panel", "ok", "{}", None))
            payload = json.dumps({"remark": "Node", "address": address, "port": 443})
            db.execute("INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
                       (scan_id, "p", "node", "Node", address, 443, "reality", payload))
        store.finish_scan(scan_id, "ok")
    state = store.panel_registry()[0]["version_state"]
    assert state["status"] == "pending"
    assert state["trigger_scan_id"] == 2


def test_degraded_inventory_does_not_schedule_false_removal(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    now = utc_now()
    with store.connect() as db:
        db.execute("INSERT INTO scans(id,started_at,status) VALUES (1,?,?)", (now, "running"))
        db.execute("INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)", (1, "p", "Panel", "ok", "{}", None))
        db.execute("INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
                   (1, "p", "node", "Node", "node.test", 443, "reality", "{}"))
    store.finish_scan(1, "ok")
    with store.connect() as db:
        db.execute("INSERT INTO scans(id,started_at,status) VALUES (2,?,?)", (now, "running"))
        db.execute("INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
                   (2, "p", "Panel", "degraded", "{}", "timeout"))
    store.finish_scan(2, "degraded", "timeout")
    assert store.panel_registry()[0]["version_state"] is None


def test_inbound_tag_only_rename_does_not_bump(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    for scan_id, tag in ((1, "Old display"), (2, "New display")):
        now = utc_now()
        payload = json.dumps({
            "client_fields_version": 1, "tag": tag, "port": 8443,
            "protocol": "vless",
            "streamSettings": {"network": "tcp", "security": "reality"},
        })
        with store.connect() as db:
            db.execute("INSERT INTO scans(id,started_at,status) VALUES (?,?,?)", (scan_id, now, "running"))
            db.execute("INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)", (scan_id, "p", "Panel", "ok", "{}", None))
            db.execute("INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       (scan_id, "p", "core", "Core", tag, "0.0.0.0", 8443,
                        "vless", "tcp", "reality", payload))
        store.finish_scan(scan_id, "ok")
    assert store.panel_registry()[0]["version_state"] is None


def test_client_visible_inbound_transport_change_schedules_bump(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store)
    for scan_id, server_name in ((1, "old.example"), (2, "new.example")):
        now = utc_now()
        payload = json.dumps({
            "client_fields_version": 1, "tag": "reality", "port": 8443,
            "protocol": "vless", "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {"serverNames": [server_name]},
            },
        })
        with store.connect() as db:
            db.execute("INSERT INTO scans(id,started_at,status) VALUES (?,?,?)", (scan_id, now, "running"))
            db.execute("INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)", (scan_id, "p", "Panel", "ok", "{}", None))
            db.execute("INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       (scan_id, "p", "core", "Core", "reality", "0.0.0.0", 8443,
                        "vless", "tcp", "reality", payload))
        store.finish_scan(scan_id, "ok")
    assert store.panel_registry()[0]["version_state"]["status"] == "pending"
