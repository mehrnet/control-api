from o3_controller.store import Store


def test_route_plan_refreshes_only_for_forwarding_inventory_changes(tmp_path):
    store = Store(tmp_path / "o3.db")
    store.upsert_panel({
        "id": "panel", "name": "Panel", "base_url": "https://panel.example.com",
    })

    first = store.begin_scan()
    store.save_panel(first, {"id": "panel", "name": "Panel"}, {
        "panel": {},
        "cores": [{
            "id": "1", "name": "Core", "inbounds": [{
                "tag": "reality", "listen": "0.0.0.0", "port": 8443,
                "protocol": "vless", "network": "tcp", "security": "reality",
            }],
        }],
        "hosts": [{
            "id": "1", "remark": "Reality", "address": "edge.example.com",
            "port": 8443, "inbound_tag": "reality",
        }],
        "errors": [],
    })
    store.finish_scan(first, "ok")
    assert store.route_plan_needs_refresh(first)
    assert store.route_plan_changed_panels(first) == ["panel"]

    store.save_route_plan(1, first, [], {})
    assert not store.route_plan_needs_refresh(first)

    unchanged = store.begin_scan()
    store.save_panel(unchanged, {"id": "panel", "name": "Panel"}, {
        "panel": {},
        "cores": [{
            "id": "1", "name": "Core", "inbounds": [{
                "tag": "reality", "listen": "0.0.0.0", "port": 8443,
                "protocol": "vless", "network": "tcp", "security": "reality",
            }],
        }],
        "hosts": [{
            "id": "1", "remark": "Reality", "address": "edge.example.com",
            "port": 8443, "inbound_tag": "reality",
        }],
        "errors": [],
    })
    store.finish_scan(unchanged, "ok")
    assert not store.route_plan_needs_refresh(unchanged)
    assert store.route_plan_changed_panels(unchanged) == []

    changed = store.begin_scan()
    store.save_panel(changed, {"id": "panel", "name": "Panel"}, {
        "panel": {},
        "cores": [{
            "id": "1", "name": "Core", "inbounds": [
                {"tag": "reality", "listen": "0.0.0.0", "port": 8443,
                 "protocol": "vless", "network": "tcp", "security": "reality"},
                {"tag": "shadow", "listen": "0.0.0.0", "port": 8390,
                 "protocol": "shadowsocks", "network": "tcp", "security": "none"},
            ],
        }],
        "hosts": [
            {"id": "1", "remark": "Reality", "address": "edge.example.com",
             "port": 8443, "inbound_tag": "reality"},
            {"id": "2", "remark": "SS", "address": "edge.example.com",
             "port": 8390, "inbound_tag": "shadow"},
        ],
        "errors": [],
    })
    store.finish_scan(changed, "ok")
    assert store.route_plan_needs_refresh(changed)
    assert store.route_plan_changed_panels(changed) == ["panel"]


def test_equivalent_route_plan_reuses_id_and_advances_evaluation(tmp_path):
    store = Store(tmp_path / "o3.db")
    assignments = [{
        "panel_id": "p", "host_id": "1", "addresses": ["b.test", "a.test"],
        "inbound_tag": "de", "core_id": "1", "inbound_number": 1,
        "relay_zone": "relay1", "route_host": "route1.o3.w4r.app",
        "physical_zone": "sv1", "public_port": 31101, "score": 1.0,
    }]
    first = store.save_route_plan(1, 10, assignments, {"score": 1})
    reordered = [{**assignments[0], "addresses": ["a.test", "b.test"], "score": 999.0}]
    second = store.save_route_plan(2, 11, reordered, {"score": 999})

    assert second == first
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM route_plans").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM route_assignments").fetchone()[0] == 1
        plan = db.execute("SELECT * FROM route_plans WHERE id=?", (first,)).fetchone()
    assert plan["last_evaluated_scan_id"] == 11
    assert plan["last_evaluated_probe_run_id"] == 2


def test_route_plan_impact_explains_backend_and_endpoint_changes(tmp_path):
    store = Store(tmp_path / "o3.db")
    common = {
        "panel_id": "p", "host_id": "1", "addresses": ["stable.example"],
        "inbound_tag": "de", "core_id": "1", "inbound_number": 1,
        "relay_zone": "edge-a", "route_host": "edge-a.internal",
        "physical_zone": "node-a", "public_port": 31101, "score": 1.0,
    }
    first = store.save_route_plan(1, 10, [common], {})
    second = store.save_route_plan(2, 11, [{
        **common, "physical_zone": "node-b",
    }], {})

    impact = store.route_plan_impact(second)
    assert impact["baseline_plan"]["id"] == first
    assert impact["summary"] == {
        "assignments_before": 1,
        "assignments_after": 1,
        "changed": 1,
        "unchanged": 0,
        "rerouted": 1,
        "added": 0,
        "removed": 0,
        "endpoint_changes": 0,
        "subscription_changes": 0,
        "panels_affected": 1,
        "ingress_changes": 0,
    }
    assert impact["changes"][0]["connection_effect"] == "new_connections_change_backend"
    assert impact["changes"][0]["before"]["path"]["backend"] == "node-a"
    assert impact["changes"][0]["after"]["path"]["backend"] == "node-b"

    third = store.save_route_plan(3, 12, [{
        **common, "addresses": ["changed.example"], "public_port": 31102,
    }], {})
    endpoint_impact = store.route_plan_impact(third, first)
    assert endpoint_impact["summary"]["subscription_changes"] == 1
    assert endpoint_impact["changes"][0]["kind"] == "endpoint_changed"
    assert endpoint_impact["changes"][0]["connection_effect"] == "subscription_update_required"


def test_relay_dependencies_only_include_physical_destinations(tmp_path):
    store = Store(tmp_path / "o3.db")
    common = {
        "panel_id": "p", "addresses": ["edge.test"], "core_id": "1",
        "inbound_number": 1, "route_host": "route1.o3.w4r.app",
        "public_port": 31101, "score": 1.0,
    }
    plan_id = store.save_route_plan(1, 10, [
        {**common, "host_id": "1", "inbound_tag": "one", "relay_zone": "relay1",
         "physical_zone": "sv1"},
        {**common, "host_id": "2", "inbound_tag": "two", "relay_zone": "relay1",
         "physical_zone": "sv2"},
        {**common, "host_id": "3", "inbound_tag": "three", "relay_zone": "relay2",
         "physical_zone": "external:kovira", "destination_type": "external"},
    ], {})

    assert store.relay_route_dependencies(plan_id) == {"relay1": {"sv1", "sv2"}}
    assert store.relay_route_dependencies() == {"relay1": {"sv1", "sv2"}}
