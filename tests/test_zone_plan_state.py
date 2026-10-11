from o3_controller.store import Store


def test_zone_plan_state_tracks_prepared_generation(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    assert store.zone_plan_is_current("sv1", 7) is False
    store.mark_zone_plan_current("sv1", 7, 123)
    assert store.zone_plan_is_current("sv1", 7) is True
    assert store.zone_plan_is_current("sv1", 8) is False


def test_zone_reconciliation_hashes_round_trip_and_are_preserved(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.mark_zone_plan_current(
        "sv1", 7, 123, desired_hash="desired", agent_hash="agent",
        registration_hash="registration", verified=True,
    )
    state = store.zone_reconciliation_state("sv1")
    assert state["desired_hash"] == "desired"
    assert state["agent_hash"] == "agent"
    assert state["registration_hash"] == "registration"
    assert state["last_verified_at"]

    store.mark_zone_plan_current("sv1", 8, 123)
    state = store.zone_reconciliation_state("sv1")
    assert state["plan_id"] == 8
    assert state["desired_hash"] == "desired"
    assert state["agent_hash"] == "agent"
    assert state["registration_hash"] == "registration"


def test_zone_inputs_advance_across_unchanged_scans_and_dirty_on_topology_change(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    first = store.begin_scan()
    store.finish_scan(first, "ok")
    store.mark_zone_plan_current(
        "sv1", 7, 123, desired_hash="desired", agent_hash="agent",
        source_scan_id=first, verified=True,
    )
    second = store.begin_scan()
    store.finish_scan(second, "ok")
    assert store.zone_reconcile_inputs_current("sv1", 7)

    with store.connect() as db:
        db.execute(
            """INSERT INTO changes
               (scan_id,panel_id,kind,resource_id,action,before_payload,after_payload,created_at)
               VALUES (?,?,?,?,?,?,?,datetime('now'))""",
            (second, "panel", "inbound", "core/tag", "updated", "{}", "{}"),
        )
    assert not store.zone_reconcile_inputs_current("sv1", 7)
    assert not store.zone_reconcile_inputs_current("sv1", 8)


def test_zone_inputs_ignore_volatile_panel_and_node_health(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    first = store.begin_scan()
    store.finish_scan(first, "ok")
    store.mark_zone_plan_current("sv1", 7, 123, source_scan_id=first, verified=True)
    second = store.begin_scan()
    store.finish_scan(second, "ok")
    with store.connect() as db:
        db.execute(
            """INSERT INTO changes
               (scan_id,panel_id,kind,resource_id,action,before_payload,after_payload,created_at)
               VALUES (?,?,?,?,?,?,?,datetime('now'))""",
            (second, "panel", "panel", "panel", "changed", "{}", "{}"),
        )
        db.execute(
            """INSERT INTO changes
               (scan_id,panel_id,kind,resource_id,action,before_payload,after_payload,created_at)
               VALUES (?,?,?,?,?,?,?,datetime('now'))""",
            (second, "panel", "node", "panel:1", "changed",
             '{"core_config_id":62,"status":"connecting"}',
             '{"core_config_id":62,"status":"connected"}'),
        )
    assert store.zone_reconcile_inputs_current("sv1", 7)

    with store.connect() as db:
        db.execute(
            """INSERT INTO changes
               (scan_id,panel_id,kind,resource_id,action,before_payload,after_payload,created_at)
               VALUES (?,?,?,?,?,?,?,datetime('now'))""",
            (second, "panel", "node", "panel:2", "added", None,
             '{"core_config_id":62}'),
        )
    assert not store.zone_reconcile_inputs_current("sv1", 7)
