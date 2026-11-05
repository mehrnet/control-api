import json
from datetime import datetime, timedelta, timezone

import pytest

from o3_controller.routing import (
    RoutingOrchestrator, _coalesced_group_keys, _zone_is_routable,
)
from o3_controller.store import Store, utc_now


def test_dns_dependencies_are_coalesced_transitively():
    keys = _coalesced_group_keys([
        {"public:a", "record:shared-a"},
        {"public:b", "record:shared-a", "record:shared-b"},
        {"public:c", "record:shared-b"},
        {"public:d"},
    ])
    assert keys[0] == keys[1] == keys[2]
    assert keys[3] != keys[0]


def test_known_stale_heartbeat_is_excluded_but_unseen_zone_is_allowed():
    now = datetime(2026, 10, 10, 3, 0, tzinfo=timezone.utc)
    assert _zone_is_routable({}, now)
    assert _zone_is_routable({"last_heartbeat_at": (now - timedelta(seconds=60)).isoformat()}, now)
    assert not _zone_is_routable({"last_heartbeat_at": (now - timedelta(minutes=10)).isoformat()}, now)
    assert not _zone_is_routable({"last_heartbeat_at": "not-a-date"}, now)


def test_route_movement_budget_suppresses_excess_healthy_churn(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    planner = RoutingOrchestrator(store)
    previous = {}
    proposed = []
    for index in range(20):
        key = ("panel", str(index))
        previous[key] = {
            "panel_id": "panel", "host_id": str(index),
            "relay_zone": "r1", "route_host": "old.example",
            "physical_zone": "sv1", "public_port": 31000 + index,
            "path_mode": "relay", "destination_type": "physical",
            "destination_address": None, "destination_port": 8000 + index,
            "latency_ms": 20, "loss_pct": 0, "score": 20,
        }
        proposed.append({
            **previous[key], "relay_zone": "r2", "route_host": "new.example",
            "physical_zone": "sv2", "score": 10,
        })
    report = planner._apply_movement_policy(
        proposed, previous, {"r1": {}, "r2": {}}, {"sv1": {}, "sv2": {}}
    )
    assert report["movement_budget"] == 2
    assert report["moves_allowed"] == 2
    assert report["moves_suppressed"] == 18
    assert sum(row["relay_zone"] == "r2" for row in proposed) == 2


def test_route_movement_policy_never_blocks_emergency_evacuation(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    planner = RoutingOrchestrator(store)
    old = {
        ("panel", "1"): {
            "panel_id": "panel", "host_id": "1", "relay_zone": "dead-relay",
            "route_host": "dead.example", "physical_zone": "dead-server",
            "public_port": 31001, "path_mode": "relay",
            "destination_type": "physical", "destination_address": None,
            "destination_port": 8001, "latency_ms": 99, "loss_pct": 100,
            "score": 999,
        }
    }
    proposed = [{
        **old[("panel", "1")], "relay_zone": "r1", "route_host": "live.example",
        "physical_zone": "sv1", "score": 10,
    }]
    report = planner._apply_movement_policy(
        proposed, old, {"r1": {}}, {"sv1": {}}
    )
    assert report["emergency_moves"] == 1
    assert proposed[0]["relay_zone"] == "r1"


def test_direct_fallback_to_relay_is_not_rate_limited(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    planner = RoutingOrchestrator(store)
    previous = {}
    proposed = []
    for index in range(20):
        key = ("panel", str(index))
        previous[key] = {
            "panel_id": "panel", "host_id": str(index),
            "relay_zone": "sv1", "route_host": "direct.example",
            "physical_zone": "sv1", "public_port": 31000 + index,
            "path_mode": "direct", "destination_type": "physical",
            "destination_address": None, "destination_port": 8000 + index,
            "latency_ms": 0, "loss_pct": 0, "score": 0,
        }
        proposed.append({
            **previous[key], "relay_zone": "r1", "route_host": "relay.example",
            "path_mode": "relay", "score": 10,
        })
    report = planner._apply_movement_policy(
        proposed, previous, {"r1": {}}, {"sv1": {}}
    )
    assert report["emergency_moves"] == 20
    assert report["moves_suppressed"] == 0
    assert all(row["path_mode"] == "relay" for row in proposed)


def test_stale_physical_zone_is_removed_from_new_plan(tmp_path):
    store, run_id = seed(tmp_path)
    before = RoutingOrchestrator(store).build_plan(run_id)["assignments"]
    stale = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET last_heartbeat_at=? WHERE zone_id='sv1'", (stale,))

    result = RoutingOrchestrator(store).build_plan(run_id)

    assert {row["physical_zone"] for row in result["assignments"]} == {"sv2"}
    assert result["plan"]["summary"]["physical_distribution"] == {"sv2": 12}
    old = {(row["panel_id"], row["host_id"]): row for row in before}
    for row in result["assignments"]:
        previous = old[(row["panel_id"], row["host_id"])]
        assert row["public_port"] == previous["public_port"]
        if previous["physical_zone"] == "sv2":
            assert row["route_host"] == previous["route_host"]


def test_candidate_plan_is_invisible_until_promoted_and_history_is_retained(tmp_path):
    store, run_id = seed(tmp_path)
    first = RoutingOrchestrator(store).build_plan(run_id)
    first_id = first["plan"]["id"]
    stale = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET last_heartbeat_at=? WHERE zone_id='sv1'", (stale,))

    candidate = RoutingOrchestrator(store).build_plan(run_id)
    candidate_id = candidate["plan"]["id"]

    assert candidate_id != first_id
    assert candidate["plan"]["status"] == "preview"
    assert store.routing_overview()["plan"]["id"] == first_id
    assert store.routing_overview(candidate_id)["plan"]["id"] == candidate_id
    assert store.promote_route_plan(candidate_id) == first_id
    overview = store.routing_overview()
    assert overview["plan"]["id"] == candidate_id
    for assignment in overview["assignments"]:
        assert assignment["edge_zone"] == assignment["relay_zone"]
        assert assignment["backend_zone"] == assignment["physical_zone"]
        expected_mode = (
            "external" if assignment["destination_type"] == "external"
            else "local" if assignment["path_mode"] == "direct"
            else "peer"
        )
        assert assignment["edge_mode"] == expected_mode
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM route_plans").fetchone()[0] == 2
        assert db.execute(
            "SELECT status FROM route_plans WHERE id=?", (first_id,)
        ).fetchone()[0] == "superseded"


def test_managed_endpoint_lease_survives_unmanagement(tmp_path):
    store, run_id = seed(tmp_path)
    plan = RoutingOrchestrator(store).build_plan(run_id)
    assignment = plan["assignments"][0]
    store.save_managed_host(
        "panel", assignment["host_id"], plan["plan"]["id"],
        {"address": ["edge.example"], "port": 8443},
        {"address": ["abcd.example"], "port": 35555},
        [{"public_name": "abcd.example", "desired_target": assignment["route_host"]}],
    )
    store.delete_managed_host("panel", assignment["host_id"])

    lease = store.endpoint_lease("panel", assignment["host_id"])
    assert lease["public_port"] == 35555
    assert lease["public_names"] == ["abcd.example"]

    rebuilt = RoutingOrchestrator(store).build_plan(run_id)
    row = next(
        item for item in rebuilt["assignments"]
        if item["host_id"] == assignment["host_id"]
    )
    assert row["public_port"] == 35555


def test_route_archives_are_immutable_and_rollback_preserves_endpoint_leases(tmp_path):
    store, run_id = seed(tmp_path)
    original = RoutingOrchestrator(store).build_plan(run_id)
    original_id = original["plan"]["id"]
    original_archive = store.route_plan_archive(original_id)
    assignment = original["assignments"][0]
    store.save_route_plan_config_snapshot(original_id, "relay1", {
        "version": 1, "generation": 7, "plan_id": original_id,
        "node_id": "relay1", "role": "relay", "network": {},
        "routes": [{"public_port": assignment["public_port"], "protocol": "tcp"}],
        "materials": [{"secret": "must-not-be-archived"}],
    })
    store.save_route_plan_config_snapshot(original_id, "relay1", {
        "version": 1, "generation": 8, "plan_id": original_id,
        "node_id": "relay1", "role": "relay", "network": {},
        "routes": [{"public_port": assignment["public_port"], "protocol": "tcp"}],
    })

    stale = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET last_heartbeat_at=? WHERE zone_id='sv1'", (stale,))
    replacement = RoutingOrchestrator(store).build_plan(run_id)
    store.promote_route_plan(replacement["plan"]["id"])
    active_assignment = next(
        row for row in replacement["assignments"]
        if row["panel_id"] == assignment["panel_id"] and row["host_id"] == assignment["host_id"]
    )

    candidate_id = store.clone_route_plan_for_rollback(original_id)
    candidate = store.routing_overview(candidate_id)
    restored = next(
        row for row in candidate["assignments"]
        if row["panel_id"] == assignment["panel_id"] and row["host_id"] == assignment["host_id"]
    )
    assert restored["physical_zone"] == assignment["physical_zone"]
    assert restored["relay_zone"] == assignment["relay_zone"]
    assert restored["public_port"] == active_assignment["public_port"]
    assert restored["route_host"] == assignment["route_host"]
    assert restored["addresses"] == active_assignment["addresses"]

    archive = store.route_plan_archive(original_id)
    assert archive["snapshot_sha256"] == original_archive["snapshot_sha256"]
    assert archive["snapshot"] == original_archive["snapshot"]
    assert archive["configs"][0]["config"]["generation"] == 7
    assert "materials" not in archive["configs"][0]["config"]
    history = store.route_plan_history()
    original_row = next(row for row in history["plans"] if row["id"] == original_id)
    assert original_row["config_revisions"] == 1
    assert original_row["configured_zones"] == 1
    assert original_row["snapshot_sha256"] == original_archive["snapshot_sha256"]


def test_rollback_health_does_not_treat_ssh_as_customer_path(tmp_path):
    store, run_id = seed(tmp_path)
    plan_id = RoutingOrchestrator(store).build_plan(run_id)["plan"]["id"]
    with store.connect() as db:
        db.execute(
            """UPDATE zone_reachability
               SET ssh_ok=0,agent_ok=1,consecutive_failures=3,
                   icmp_ok=1,icmp_authoritative=1,icmp_consecutive_failures=0
               WHERE vantage_id='cellular-primary' AND zone_id='relay1'"""
        )
    assert store.route_plan_is_healthy(plan_id)


def test_store_backfills_rendered_route_configs_without_secret_materials(tmp_path):
    store, run_id = seed(tmp_path)
    plan_id = RoutingOrchestrator(store).build_plan(run_id)["plan"]["id"]
    desired_dir = tmp_path / "desired" / "sv1"
    desired_dir.mkdir(parents=True)
    desired = {
        "version": 1,
        "generation": 123,
        "plan_id": plan_id,
        "node_id": "sv1",
        "role": "physical",
        "network": {"bridge": "o3"},
        "routes": [{"public_port": 31612, "target": "172.31.0.2:8397"}],
        "materials": [{"secret": "must-not-be-archived"}],
    }
    (desired_dir / "desired.json").write_text(json.dumps(desired))

    reopened = Store(tmp_path / "o3.sqlite3")
    archive = reopened.route_plan_archive(plan_id)
    assert len(archive["configs"]) == 1
    assert archive["configs"][0]["zone_id"] == "sv1"
    assert archive["configs"][0]["config"]["generation"] == 123
    assert "materials" not in archive["configs"][0]["config"]
    assert reopened.archive_rendered_route_configs() == 1
    assert len(reopened.route_plan_archive(plan_id)["configs"]) == 1


def test_draining_zone_is_manageable_but_excluded_from_new_routes(tmp_path):
    store, _ = seed(tmp_path)
    assert {row["zone_id"] for row in store.routable_zone_connections()} >= {"sv1", "sv2"}

    zone = store.set_zone_lifecycle("sv1", "draining", "operator requested drain")

    assert zone["enabled"] == 1
    assert zone["lifecycle_state"] == "draining"
    assert store.zone_connection("sv1") is not None
    assert "sv1" not in {row["zone_id"] for row in store.routable_zone_connections()}
    assert store.zone_record("sv1")["drain_started_at"]


def test_retired_zone_requires_dependency_cleanup_before_hard_delete(tmp_path):
    store, run_id = seed(tmp_path)
    plan = RoutingOrchestrator(store).build_plan(run_id)
    assert store.active_zone_dependencies("sv1")["assignments"]
    store.set_zone_lifecycle("sv1", "draining")
    store.set_zone_lifecycle("sv1", "drained")
    retired = store.set_zone_lifecycle("sv1", "retired")

    assert retired["enabled"] == 0
    assert store.zone_connection("sv1") is None
    assert store.zone_record("sv1")["lifecycle_state"] == "retired"
    assert store.active_zone_dependencies("sv1")["safe_to_delete"] is False


def seed(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,name,base_url,username,password,api_token,
                verify_tls,timeout_seconds,enabled,deleted,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("panel", 2, "Panel", "https://panel.test", None, None, "token", 1, 15, 1, 0, now, now),
        )
        for number in range(12):
            tag = f"inbound-{number}"
            db.execute(
                "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
                ("panel", "1", tag, number, now, now),
            )
            payload = json.dumps({"tag": tag, "panel_number": 2, "inbound_number": f"{number:02d}"})
            db.execute(
                "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (1, "panel", "1", "Main", tag, "0.0.0.0", 8000 + number,
                 "vless", "tcp", "reality", payload),
            )
            host_payload = json.dumps({"id": number + 1, "is_disabled": False})
            db.execute(
                "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
                (1, "panel", str(number + 1), f"Host {number + 1}",
                 f"edge{number // 2}.example.com", 8000 + number, tag, host_payload),
            )
        for index in range(1, 4):
            db.execute(
                """INSERT INTO o3_zones
                   (zone_id,node_number,name,role,address,api_url,api_token,enabled,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (f"relay{index}", None, f"Relay {index}", "relay", f"relay{index}.example.com",
                 f"http://192.0.2.{index}:30000", f"token-r{index}", 1, now, now),
            )
        for index in range(1, 3):
            db.execute(
                """INSERT INTO o3_zones
                   (zone_id,node_number,name,role,address,api_url,api_token,enabled,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (f"sv{index}", index, f"Physical {index}", "physical", f"sv{index}.example.com",
                 f"http://198.51.100.{index}:30000", f"token-s{index}", 1, now, now),
            )
    run_id = store.begin_probe_run(7, 1500)
    for relay in range(1, 4):
        for physical in range(1, 3):
            # Every relay prefers sv1, but the planner must still honor the
            # hard physical and per-pair concentration ceilings.
            latency = 10 + relay + physical * 10
            store.save_probe_result(run_id, f"relay{relay}", f"sv{physical}", {
                "sent": 7, "received": 7, "loss_pct": 0,
                "min_ms": latency - 1, "average_ms": latency,
                "median_ms": latency, "p95_ms": latency + 1, "max_ms": latency + 1,
            })
    store.finish_probe_run(run_id, "ok")
    return store, run_id


def test_balanced_route_plan(tmp_path):
    store, run_id = seed(tmp_path)
    result = RoutingOrchestrator(store).build_plan(run_id)
    summary = result["plan"]["summary"]
    assert len(result["assignments"]) == 12
    assert max(summary["physical_distribution"].values()) <= 6
    assert max(summary["relay_dns_distribution"].values()) <= 4
    assert summary["panel_relay_distribution"]["panel"] == {
        "relay1": 4, "relay2": 4, "relay3": 4,
    }
    for pair, count in summary["pair_distribution"].items():
        relay = pair.split("->", 1)[0]
        assert count <= summary["pair_limits"][relay]
    for assignment in result["assignments"]:
        digit = int(assignment["physical_zone"][-1])
        assert assignment["public_port"] == 30000 + digit * 1000 + 200 + assignment["inbound_number"]
        assert assignment["route_host"].startswith("route")


def test_removing_routes_does_not_reshuffle_healthy_existing_ingress(tmp_path):
    store, run_id = seed(tmp_path)
    first = RoutingOrchestrator(store).build_plan(run_id)["assignments"]
    previous = {
        (row["panel_id"], row["host_id"]):
            (row["relay_zone"], row["physical_zone"])
        for row in first
    }
    with store.connect() as db:
        for host_id in ("1", "2", "3"):
            row = db.execute(
                "SELECT payload FROM hosts WHERE panel_id='panel' AND host_id=?", (host_id,)
            ).fetchone()
            payload = json.loads(row[0])
            payload["is_disabled"] = True
            db.execute(
                "UPDATE hosts SET payload=? WHERE panel_id='panel' AND host_id=?",
                (json.dumps(payload), host_id),
            )

    second = RoutingOrchestrator(store).build_plan(run_id)["assignments"]
    assert len(second) == len(first) - 3
    for row in second:
        assert (row["relay_zone"], row["physical_zone"]) == previous[
            (row["panel_id"], row["host_id"])
        ]


def test_explicitly_managed_disabled_host_remains_promotion_ready(tmp_path):
    store, run_id = seed(tmp_path)
    with store.connect() as db:
        row = db.execute(
            "SELECT payload FROM hosts WHERE panel_id='panel' AND host_id='1'"
        ).fetchone()
        payload = json.loads(row[0])
        payload["is_disabled"] = True
        db.execute(
            "UPDATE hosts SET payload=? WHERE panel_id='panel' AND host_id='1'",
            (json.dumps(payload),),
        )
    store.request_managed_host_intents(
        "panel", ["1"], True, requested_by="operator",
        reason="keep disabled managed host promotion-ready",
    )

    result = RoutingOrchestrator(store).build_plan(run_id)

    assignment = next(
        row for row in result["assignments"]
        if row["panel_id"] == "panel" and row["host_id"] == "1"
    )
    assert assignment["route_host"]
    assert len(result["assignments"]) == 12


def test_plan_can_remove_every_o3_scope(tmp_path):
    store, run_id = seed(tmp_path)
    store.set_core_o3_enabled("panel", "1", False)
    result = RoutingOrchestrator(store).build_plan(run_id)
    assert result["assignments"] == []
    assert result["plan"]["summary"]["managed_hosts"] == 0


def test_native_subset_capacity_includes_existing_pinned_workload(tmp_path):
    store, run_id = seed(tmp_path)
    first = RoutingOrchestrator(store).build_plan(run_id)
    assert len(first["assignments"]) == 12
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,name,base_url,panel_type,external_target,external_slot,xui_node_mode,
                xui_node_zone_ids,verify_tls,timeout_seconds,enabled,deleted,
                created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("native", 8, "Native", "https://native.test", "xui",
             "198.51.100.9", 4, "native", json.dumps(["sv1"]),
             1, 15, 1, 0, now, now),
        )
        for number in range(2):
            tag = f"native-{number}"
            db.execute(
                "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
                ("native", "xui", tag, number + 1, now, now),
            )
            db.execute(
                "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (1, "native", "xui", "3x-ui", tag, "0.0.0.0", 9000 + number,
                 "vless", "tcp", "reality", json.dumps({"tag": tag})),
            )
            db.execute(
                "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
                (1, "native", str(number + 1), f"Native {number + 1}",
                 f"native{number}.example.com", 9000 + number, tag,
                 json.dumps({"is_disabled": False})),
            )
        db.execute(
            "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
            ("native", "xui", "reserved", 3, now, now),
        )
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "native", "xui", "3x-ui", "reserved", "0.0.0.0", 2053,
             "vless", "tcp", "tls", json.dumps({"tag": "reserved"})),
        )
        db.execute(
            "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
            (1, "native", "3", "Reserved", "reserved.example.com", 2053,
                "reserved", json.dumps({"is_disabled": False})),
            )
        db.execute(
            """INSERT INTO o3_panel_node_registrations
               (zone_id,panel_id,container_name,remote_node_id,remote_name,
                management_port,updated_at)
               VALUES (?,?,?,?,?,?,?)""",
            ("sv1", "native", "o3-p8-native-xui", "1", "O3 sv1", 60011, now),
        )
    for relay in range(1, 4):
        store.save_probe_result(run_id, f"relay{relay}", "external:native:03", {
            "sent": 7, "received": 7, "loss_pct": 0,
            "min_ms": 20, "average_ms": 21, "median_ms": 21,
            "p95_ms": 22, "max_ms": 22,
        })

    candidate = RoutingOrchestrator(store).build_plan(run_id)
    native = [row for row in candidate["assignments"] if row["panel_id"] == "native"]
    assert len(native) == 3
    assert {row["physical_zone"] for row in native if row["host_id"] != "3"} == {"sv1"}
    reserved = next(row for row in native if row["host_id"] == "3")
    assert reserved["destination_type"] == "external"
    assert reserved["physical_zone"] == "external:native"
    assert reserved["destination_port"] == 2053
    assert candidate["plan"]["summary"]["physical_limit"] == 8


def test_degraded_panel_scan_cannot_withdraw_active_routes(tmp_path):
    store, run_id = seed(tmp_path)
    active = RoutingOrchestrator(store).build_plan(run_id)
    assert len(active["assignments"]) == 12
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status,error) VALUES (2,?,?,?,?)",
            (now, now, "degraded", "panel: temporary API failure"),
        )
        db.execute(
            """INSERT INTO panel_snapshots
               (scan_id,panel_id,name,status,payload,error) VALUES (?,?,?,?,?,?)""",
            (2, "panel", "Panel", "degraded", "{}", "temporary API failure"),
        )

    with pytest.raises(ValueError, match="refusing route loss from degraded inventory"):
        store.save_route_plan(run_id, 2, [], {"managed_hosts": 0})

    assert store.routing_overview()["plan"]["id"] == active["plan"]["id"]
    assert len(store.routing_overview()["assignments"]) == 12


def test_managed_host_keeps_public_port_without_pinning_legacy_physical_digit(tmp_path):
    store, run_id = seed(tmp_path)
    store.save_managed_host(
        "panel", "1", 1,
        {"id": 1, "address": ["edge0.example.com"], "port": 8000},
        {"id": 1, "address": ["edge0.example.com"], "port": 32200},
        [{
            "managed_zone_id": "zone", "managed_record_id": "record",
            "desired_target": "route1.o3.w4r.app", "public_name": "edge0.example.com",
            "original_record": {"type": "A", "name": "edge0.example.com",
                                "content": "192.0.2.1", "ttl": 1},
        }],
    )

    result = RoutingOrchestrator(store).build_plan(run_id)
    assignment = next(row for row in result["assignments"] if row["host_id"] == "1")
    assert assignment["relay_zone"] == "relay1"
    assert assignment["physical_zone"] == "sv1"
    assert assignment["public_port"] == 32200


def test_draining_physical_backend_moves_under_stable_public_port(tmp_path):
    store, run_id = seed(tmp_path)
    first = RoutingOrchestrator(store).build_plan(run_id)
    assignment = next(row for row in first["assignments"] if row["host_id"] == "1")
    leased_port = assignment["public_port"]
    old_physical = assignment["physical_zone"]
    store.save_managed_host(
        "panel", "1", 1,
        {"id": 1, "address": ["edge0.example.com"], "port": 8000},
        {"id": 1, "address": ["edge0.example.com"], "port": leased_port},
        [{
            "managed_zone_id": "zone", "managed_record_id": "record",
            "desired_target": assignment["route_host"],
            "public_name": "edge0.example.com",
            "original_record": {"type": "A", "name": "edge0.example.com",
                                "content": "192.0.2.1", "ttl": 1},
        }],
    )

    store.set_zone_lifecycle(old_physical, "draining", "operator requested drain")
    second = RoutingOrchestrator(store).build_plan(run_id)
    replacement = next(row for row in second["assignments"] if row["host_id"] == "1")

    assert replacement["physical_zone"] != old_physical
    assert replacement["public_port"] == leased_port


def test_physical_route_binding_keeps_managed_host_direct(tmp_path):
    store, run_id = seed(tmp_path)
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET enabled=0 WHERE role='relay'")
    store.set_route_binding(6, "sv2")
    store.save_managed_host(
        "panel", "1", 1,
        {"id": 1, "address": ["edge0.example.com"], "port": 8000},
        {"id": 1, "address": ["edge0.example.com"], "port": 32200},
        [{
            "managed_zone_id": "zone", "managed_record_id": "record",
            "desired_target": "route1.o3.w4r.app", "public_name": "edge0.example.com",
            "original_record": {"type": "A", "name": "edge0.example.com",
                                "content": "192.0.2.1", "ttl": 1},
        }],
    )

    result = RoutingOrchestrator(store).build_plan(run_id)
    assignment = next(row for row in result["assignments"] if row["host_id"] == "1")
    assert assignment["physical_zone"] == "sv2"
    assert assignment["path_mode"] == "direct"
    assert assignment["route_host"] == "route6.o3.w4r.app"
    assert assignment["public_port"] == 32200
    assert result["plan"]["summary"]["direct_distribution"]["sv2"] == result["plan"]["summary"]["physical_distribution"]["sv2"]


def test_direct_routes_are_consumed_per_panel_before_reuse(tmp_path):
    store, run_id = seed(tmp_path)
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET enabled=0 WHERE role='relay'")
    bindings = [(1, "sv1"), (2, "sv2"), (3, "sv1"), (4, "sv2")]
    for number, target in bindings:
        store.set_route_binding(number, target)

    result = RoutingOrchestrator(store).build_plan(run_id)
    distribution = result["plan"]["summary"]["panel_route_distribution"]["panel"]
    assert set(distribution) == {f"route{number}.o3.w4r.app" for number, _ in bindings}
    assert max(distribution.values()) - min(distribution.values()) <= 1
    targets = dict(bindings)
    for assignment in result["assignments"]:
        route_number = int(assignment["route_host"].split("route", 1)[1].split(".", 1)[0])
        expected = targets[route_number]
        assert assignment["physical_zone"] == expected
        digit = int(expected[-1])
        assert assignment["public_port"] == 30000 + digit * 1000 + 200 + assignment["inbound_number"]


def test_explicit_direct_rebalance_introduces_new_healthy_capacity(tmp_path):
    store, run_id = seed(tmp_path)
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET enabled=0 WHERE role='relay'")
    store.set_route_binding(1, "sv1")
    store.set_route_binding(2, "sv2")
    planner = RoutingOrchestrator(store)
    first = planner.build_plan(run_id)
    assert {row["relay_zone"] for row in first["assignments"]} == {"sv1", "sv2"}

    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,enabled,
                created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("sv3", 3, "Physical 3", "physical", "sv3.example.com",
             "http://198.51.100.3:30000", "token-s3", 1, now, now),
        )
    store.set_route_binding(3, "sv3")

    pinned = planner.build_plan(run_id)
    assert pinned["plan"]["id"] == first["plan"]["id"]
    assert not any(row["relay_zone"] == "sv3" for row in pinned["assignments"])

    candidate = planner.build_plan(run_id, rebalance=True)
    assert candidate["plan"]["id"] != first["plan"]["id"]
    assert candidate["plan"]["summary"]["rebalance_requested"] is True
    assert candidate["plan"]["summary"]["moves_allowed"] > 0
    assert any(row["relay_zone"] == "sv3" for row in candidate["assignments"])


def test_strict_replacement_preserves_endpoints_and_unrelated_topology(tmp_path):
    store, run_id = seed(tmp_path)
    with store.connect() as db:
        db.execute("UPDATE o3_zones SET enabled=0 WHERE role='relay'")
        db.execute("UPDATE o3_zones SET node_alias='old1' WHERE zone_id='sv1'")
        db.execute("UPDATE o3_zones SET node_alias='stay' WHERE zone_id='sv2'")
        now = utc_now()
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,node_alias,name,role,address,api_url,api_token,
                enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("sv3", 3, "new1", "Physical 3", "physical", "sv3.example.com",
             "http://198.51.100.3:30000", "token-s3", 1, now, now),
        )
    store.set_route_binding(1, "sv1")
    store.set_route_binding(2, "sv2")
    store.set_route_binding(3, "sv3")
    original = RoutingOrchestrator(store).build_plan(run_id)
    source_id = int(original["plan"]["id"])
    original_rows = {
        (row["panel_id"], row["host_id"]): row for row in original["assignments"]
    }

    candidate = RoutingOrchestrator(store).build_replacement_plan(
        {"sv1": "sv3"}, source_plan_id=source_id,
    )

    assert candidate["plan"]["status"] == "preview"
    assert candidate["plan"]["summary"]["subscription_endpoint_changes"] == 0
    assert candidate["plan"]["summary"]["preserved_endpoint_leases"] is True
    assert "sv1" not in {row["relay_zone"] for row in candidate["assignments"]}
    for row in candidate["assignments"]:
        old = original_rows[(row["panel_id"], row["host_id"])]
        assert row["addresses"] == old["addresses"]
        assert row["public_port"] == old["public_port"]
        if old["relay_zone"] == "sv1":
            assert row["relay_zone"] == "sv3"
            assert row["physical_zone"] == "sv3"
            assert row["route_host"] == "n-new1.o3.w4r.app"
        else:
            for field in (
                "relay_zone", "physical_zone", "route_host", "path_mode",
                "destination_type", "destination_address", "destination_port",
                "destination_slot",
            ):
                assert row[field] == old[field]


def test_strict_replacement_rejects_role_change(tmp_path):
    store, run_id = seed(tmp_path)
    source = RoutingOrchestrator(store).build_plan(run_id)
    with pytest.raises(ValueError, match="changes role"):
        RoutingOrchestrator(store).build_replacement_plan(
            {"relay1": "sv1"}, source_plan_id=int(source["plan"]["id"]),
        )


def test_operator_excluded_zone_is_not_routable():
    assert _zone_is_routable({
        "enabled": 1, "edge_enabled": 0, "lifecycle_state": "active",
        "provision_state": "ready", "role": "physical",
    }) is False


def test_managed_ingress_cannot_retire_while_its_backend_has_customer_routes(tmp_path):
    store, run_id = seed(tmp_path)
    RoutingOrchestrator(store).build_plan(run_id)
    store.save_controller_setting('managed_relay_dependencies', {'external-ingress':['sv1']})
    physical = store.active_zone_dependencies('sv1')
    relay = store.active_zone_dependencies('external-ingress')
    assert physical['managed_ingress_relays'] == ['external-ingress']
    assert relay['managed_ingress_backends'] == ['sv1']
    assert relay['assignments']
    assert {r['physical_zone'] for r in relay['assignments']} == {'sv1'}
    assert not relay['safe_to_retire'] and not relay['safe_to_delete']
    assert store.active_zone_dependencies('unrelated')['safe_to_delete']
