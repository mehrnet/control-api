import json
import sqlite3
import time

import pytest

from o3_controller.store import Store, utc_now


def seed_panel(store: Store, panel_id: str, panel_number: int, slot: int) -> None:
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,o3_slot,o3_enabled,o3_state,name,base_url,
                verify_tls,timeout_seconds,enabled,deleted,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (panel_id, panel_number, slot, 1, "enabled", panel_id,
             f"https://{panel_id}.example", 1, 15, 1, 0, now, now),
        )


def test_panel_disable_releases_only_o3_slot(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "one", 0, 0)
    seed_panel(store, "two", 1, 1)

    changing = store.begin_panel_o3_change("one", False)
    assert changing["state"] == "disabling"
    assert changing["o3_slot"] == 0
    disabled = store.finish_panel_o3_change("one", False)
    assert disabled["state"] == "disabled"
    assert disabled["o3_slot"] is None
    assert disabled["panel_number"] == 0

    added = store.upsert_panel({
        "id": "three", "name": "three", "base_url": "https://three.example",
    })
    assert added["panel_number"] == 2
    assert added["o3_slot"] == 0
    assert store.panel_o3_scope("two")["o3_slot"] == 1


def test_disabled_panel_registrations_are_not_maintenance_desired(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "one", 0, 0)
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,address,role,api_url,api_token,enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("sv1", 1, "Server 1", "203.0.113.1", "server",
             "http://203.0.113.1:30000", "token", 1, now, now),
        )
        db.execute(
            """INSERT INTO o3_panel_node_registrations
               (panel_id,zone_id,container_name,remote_node_id,remote_name,
                management_port,updated_at)
               VALUES (?,?,?,?,?,?,?)""",
            ("one", "sv1", "o3-one", "42", "O3 Server 1 sv1", 30001, now),
        )
    assert store.desired_panel_node_ids() == {"one": {"42"}}

    store.begin_panel_o3_change("one", False)
    assert store.desired_panel_node_ids() == {}


def test_panel_node_health_excludes_inactive_server_registrations(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "one", 0, 0)
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        db.execute(
            "INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?)",
            (1, "one", "42", "node", "203.0.113.1", 62050, "connected", "{}"),
        )
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,address,role,api_url,api_token,enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("sv1", 1, "Server 1", "203.0.113.1", "physical",
             "http://203.0.113.1:63003", "token", 1, now, now),
        )
        db.execute(
            """INSERT INTO o3_panel_node_registrations
               (panel_id,zone_id,container_name,remote_node_id,remote_name,
                management_port,updated_at) VALUES (?,?,?,?,?,?,?)""",
            ("one", "sv1", "o3-one", "42", "O3 Server 1", 60001, now),
        )
        db.execute(
            """INSERT INTO route_plans
               (id,probe_run_id,scan_id,created_at,status,summary)
               VALUES (7,1,1,?,'active','{}')""",
            (now,),
        )
        db.execute(
            """INSERT INTO zone_plan_state(zone_id,plan_id,generation,updated_at)
               VALUES ('sv1',7,1,?)""",
            (now,),
        )
        payload = {
            "plan_id": 7,
            "data_plane_health": True,
            "configuration_match": True,
            "routing_map_health": True,
            "observability": {"panels": [{
                "panel_id": "one", "running": 1, "healthy": 1, "missing": 0,
            }]},
        }
        db.execute(
            """INSERT INTO controller_zone_current
               VALUES (?,?,?,?,?,?,?,?)""",
            ("sv1", int(time.time() * 1000), "stale", None, 0, 0, "timeout",
             json.dumps(payload)),
        )

    health = store.panel_registry()[0]["o3_node_health"]

    assert health["expected"] == 0
    assert health["reported_connected"] == 0
    assert health["connected"] == 0
    assert health["unavailable"] == 0
    assert health["stale_plan"] == 0


def test_panel_node_health_incident_requires_repeated_correlated_evidence(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "one", 0, 0)
    health = {
        "authoritative": True,
        "evidence": [{
            "zone_id": "sv1", "container_name": "o3-one",
            "remote_node_id": "42", "master_state": "connected",
            "agent_state": "online", "container_healthy": False,
            "data_plane_healthy": False, "generation_current": True,
            "diagnosis": "container_runtime_unhealthy",
        }],
    }

    first = store.record_panel_node_health_evidence("one", health, scan_id=10)
    second = store.record_panel_node_health_evidence("one", health, scan_id=11)

    assert first["confirmed"] == 0
    assert second["confirmed"] == 1
    assert second["incidents"][0]["event_type"] == (
        "node.health.container_runtime_unhealthy"
    )
    assert second["incidents"][0]["evidence"]["zone_id"] == "sv1"
    with store.connect() as db:
        incident = db.execute(
            "SELECT state,consecutive_observations FROM panel_inventory_incidents"
        ).fetchone()
    assert incident["state"] == "confirmed"
    assert incident["consecutive_observations"] == 2

    recovered = {"authoritative": True, "evidence": [{
        **health["evidence"][0], "container_healthy": True,
        "data_plane_healthy": True, "diagnosis": "healthy",
    }]}
    store.record_panel_node_health_evidence("one", recovered, scan_id=12)
    with store.connect() as db:
        incident = db.execute(
            "SELECT state,resolved_at_ms FROM panel_inventory_incidents"
        ).fetchone()
    assert incident["state"] == "resolved"
    assert incident["resolved_at_ms"] is not None


def test_missing_panel_registration_remains_visible_and_repairable(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "one", 0, 0)
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        db.execute(
            "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
            (1, "one", "Panel one", "ok", "{}", None),
        )
        db.execute(
            """INSERT INTO panel_inventory_heads
               (panel_id,source_scan_id,state,updated_at)
               VALUES ('one',1,'idle',?)""",
            (now,),
        )
        db.execute(
            """INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (1, "one", "core", "Core", "inbound", "0.0.0.0", 443,
             "vless", "tcp", "reality", "{}"),
        )
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,address,role,api_url,api_token,enabled,
                created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("sv1", 1, "Server 1", "203.0.113.1", "physical",
             "http://203.0.113.1:63003", "token", 1, now, now),
        )
        db.execute(
            """INSERT INTO controller_zone_current
               VALUES (?,?,?,?,?,?,?,?)""",
            ("sv1", int(time.time() * 1000), "connected", None, 0, 0, None,
             json.dumps({"configuration_match": True,
                         "routing_map_health": True,
                         "data_plane_health": True})),
        )
        db.execute(
            """INSERT INTO o3_management_port_allocations
               (zone_id,panel_id,container_name,channel,port,legacy_port,
                migration_state,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            ("sv1", "one", "o3-one", "service", 60001, 20001,
             "new_only", now, now),
        )

    registration = store.panel_node_registration_health("one")["one"]
    health = store.panel_registry()[0]["o3_node_health"]

    assert registration["authoritative"] is True
    assert registration["expected"] == 1
    assert registration["registered"] == 0
    assert registration["missing_zone_ids"] == ["sv1"]
    assert registration["repair_zone_ids"] == ["sv1"]
    assert health["expected"] == 1
    assert health["connected"] == 0
    assert health["unavailable"] == 1
    assert health["healthy"] is False


def test_restart_marks_interrupted_scope_transition_retryable(tmp_path):
    path = tmp_path / "o3.sqlite3"
    store = Store(path)
    seed_panel(store, "one", 0, 0)
    store.begin_panel_o3_change("one", False)

    recovered = Store(path)

    assert recovered.panel_o3_scope("one")["state"] == "error"


def test_reenable_never_moves_another_panel(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "one", 0, 0)
    seed_panel(store, "two", 1, 1)
    store.begin_panel_o3_change("one", False)
    store.finish_panel_o3_change("one", False)
    store.upsert_panel({"id": "three", "name": "three", "base_url": "https://three.example"})

    scope = store.begin_panel_o3_change("one", True)
    assert scope["o3_slot"] == 2
    assert store.panel_o3_scope("two")["o3_slot"] == 1
    assert store.panel_o3_scope("three")["o3_slot"] == 0


def test_effective_scope_filters_routing_inventory(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "panel", 12, 4)
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        for number, tag in enumerate(("one", "two")):
            db.execute(
                "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
                ("panel", "core", tag, number, now, now),
            )
            db.execute(
                "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (1, "panel", "core", "Main", tag, "0.0.0.0", 8000 + number,
                 "vless", "tcp", "reality", json.dumps({"tag": tag})),
            )
            db.execute(
                "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
                (1, "panel", str(number), tag, f"{tag}.example", 8000 + number,
                 tag, json.dumps({"is_disabled": False})),
            )

    inventory = store.routing_inventory()
    assert {row["tag"] for row in inventory["inbounds"]} == {"one", "two"}
    assert {row["o3_slot"] for row in inventory["inbounds"]} == {4}

    store.set_inbound_o3_enabled("panel", "core", "one", False)
    assert store.inbound_o3_scope("panel", "core", "one")["state"] == "disabling"
    store.finish_inbound_o3_change("panel", "core", "one", False)
    assert [row["tag"] for row in store.routing_inventory()["inbounds"]] == ["two"]
    overview = store.overview()
    first = next(row for row in overview["inbounds"] if row["tag"] == "one")
    assert first["o3_enabled"] is False
    assert first["o3_effective_enabled"] is False

    store.set_core_o3_enabled("panel", "core", False)
    assert store.core_o3_scope("panel", "core")["state"] == "disabling"
    store.finish_core_o3_change("panel", "core", False)
    assert store.routing_inventory()["inbounds"] == []


def test_overview_keeps_last_completed_generation_during_scan(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        db.execute(
            "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
            (1, "one", "Panel one", "ok", "{}", None),
        )
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (2,?,NULL,?)",
            (now, "running"),
        )
        db.execute(
            "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
            (2, "two", "Panel two", "ok", "{}", None),
        )

    overview = store.overview()

    assert overview["last_scan"]["id"] == 1
    assert [panel["panel_id"] for panel in overview["panels"]] == ["one"]


def test_disabling_scope_reports_managed_hosts(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    seed_panel(store, "panel", 0, 0)
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        db.execute("INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)", ("panel", "core", "tag", 1, now, now))
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "panel", "core", "Core", "tag", "0.0.0.0", 8443,
             "vless", "tcp", "reality", "{}"),
        )
        db.execute(
            "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
            (1, "panel", "host", "Host", "edge.example", 8443, "tag", "{}"),
        )
    store.save_managed_host("panel", "host", 1, {}, {}, [])
    affected = store.managed_hosts_in_scope("panel", "core", "tag")
    assert [(row["panel_id"], row["host_id"]) for row in affected] == [("panel", "host")]


def test_full_cluster_uses_next_priority_without_renumbering(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    for number in range(10):
        seed_panel(store, f"p{number}", number, number)
    created = store.upsert_panel(
        {"id": "overflow", "name": "overflow", "base_url": "https://overflow.example"}
    )
    assert created["o3_cluster_id"] == "A"
    assert created["o3_slot"] == 0
    assert [row["panel_number"] for row in store.panel_registry()[:10]] == list(range(10))


def test_existing_registry_migrates_without_changing_live_slots(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    now = utc_now()
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE panel_registry (
               panel_id TEXT PRIMARY KEY,panel_number INTEGER NOT NULL UNIQUE,
               name TEXT NOT NULL,base_url TEXT NOT NULL,username TEXT,password TEXT,
               api_token TEXT,verify_tls INTEGER NOT NULL DEFAULT 1,
               timeout_seconds REAL NOT NULL DEFAULT 15,enabled INTEGER NOT NULL DEFAULT 1,
               deleted INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)"""
        )
        db.execute(
            "INSERT INTO panel_registry VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("legacy", 7, "Legacy", "https://legacy.example", None, None, None,
             1, 15, 1, 0, now, now),
        )
    store = Store(path)
    scope = store.panel_o3_scope("legacy")
    assert scope == {
        "scope": "panel", "panel_id": "legacy", "panel_number": 7,
        "o3_slot": 7, "enabled": True, "effective_enabled": True,
        "state": "enabled",
    }
