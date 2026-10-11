import json

from o3_controller.egress import compact_core, project_egress, resolve_bindings
from o3_controller.store import Store


def xray_core(tag: str, outbound_tag: str, address: str = "179.61.227.187") -> dict:
    return {
        "id": "main",
        "name": "Main",
        "config": {
            "inbounds": [{"tag": tag, "listen": "0.0.0.0", "port": 8443,
                           "protocol": "vless", "settings": {"clients": [{"id": "secret-client"}]}}],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": outbound_tag, "protocol": "socks", "settings": {"servers": [{
                    "address": address, "port": 60327,
                    "users": [{"user": "secret-user", "pass": "secret-pass"}],
                }]}},
            ],
            "routing": {"rules": [{"type": "field", "inboundTag": [tag],
                                      "outboundTag": outbound_tag}]},
        },
    }


def test_core_projection_excludes_clients_credentials_and_private_material():
    core = xray_core("de", "DE-OUT")
    core["config"]["inbounds"][0]["streamSettings"] = {
        "network": "tcp", "security": "reality",
        "realitySettings": {"privateKey": "secret-private-key"},
    }

    compact = compact_core(core)
    serialized = json.dumps(compact)

    assert compact["egress"]["outbounds"][1]["targets"] == [
        {"address": "179.61.227.187", "port": 60327, "network": "tcp"}
    ]
    for secret in ("secret-client", "secret-user", "secret-pass", "secret-private-key"):
        assert secret not in serialized


def test_core_projection_keeps_only_shadowsocks_transport_network():
    core = xray_core("ss", "direct")
    core["config"]["inbounds"][0].update({
        "protocol": "shadowsocks",
        "settings": {
            "network": "TCP,UDP",
            "clients": [{"password": "secret", "method": "chacha20-poly1305"}],
        },
    })

    compact = compact_core(core)
    inbound = compact["config"]["inbounds"][0]

    assert inbound["settings"] == {"network": "tcp,udp"}
    assert "clients" not in inbound["settings"]


def test_resolution_is_conservative_for_every_supported_path():
    config = {
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
            {"tag": "one", "protocol": "socks", "settings": {"servers": [{"address": "one.test", "port": 1}]}},
            {"tag": "many", "protocol": "socks", "settings": {"servers": [{"address": "a.test", "port": 1}, {"address": "b.test", "port": 2}]}},
        ],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["fixed"], "outboundTag": "one"},
            {"type": "field", "inboundTag": ["policy"], "domain": ["example.test"], "outboundTag": "one"},
            {"type": "field", "inboundTag": ["balanced"], "balancerTag": "pool"},
            {"type": "field", "inboundTag": ["blocked"], "outboundTag": "blocked"},
            {"type": "field", "inboundTag": ["many"], "outboundTag": "many"},
            {"type": "field", "inboundTag": ["missing"], "outboundTag": "absent"},
        ]},
    }
    egress = project_egress(config)
    rows = {row["inbound_tag"]: row for row in resolve_bindings(
        ["fixed", "default", "policy", "balanced", "blocked", "many", "missing"], egress
    )}

    assert rows["fixed"]["resolution"] == "deterministic"
    assert rows["default"]["resolution"] == "default"
    assert rows["policy"]["resolution"] == "policy"
    assert rows["balanced"]["resolution"] == "balanced"
    assert rows["blocked"]["resolution"] == "blocked"
    assert rows["many"]["resolution"] == "multi_target"
    assert rows["missing"]["resolution"] == "unknown"


def test_global_conditional_rule_is_policy_routed_not_default_freedom():
    egress = project_egress({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "proxy", "protocol": "socks", "settings": {"servers": [
                {"address": "proxy.test", "port": 1080},
            ]}},
        ],
        "routing": {"rules": [
            {"type": "field", "domain": ["example.test"], "outboundTag": "proxy"},
        ]},
    })

    binding = resolve_bindings(["reality"], egress)[0]

    assert binding["resolution"] == "policy"
    assert binding["primary_outbound_tag"] is None
    assert binding["candidate_outbound_tags"] == ["proxy"]


def test_global_deterministic_rule_applies_to_every_inbound():
    egress = project_egress({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "proxy", "protocol": "socks", "settings": {"servers": [
                {"address": "proxy.test", "port": 1080},
            ]}},
        ],
        "routing": {"rules": [
            {"type": "field", "outboundTag": "proxy"},
        ]},
    })

    bindings = resolve_bindings(["reality", "shadowsocks"], egress)

    assert [row["resolution"] for row in bindings] == ["deterministic", "deterministic"]
    assert [row["primary_outbound_tag"] for row in bindings] == ["proxy", "proxy"]


def test_rule_order_stops_after_first_unconditional_match_and_global_balancer_is_safe():
    deterministic_first = project_egress({
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["reality"], "outboundTag": "direct"},
            {"type": "field", "domain": ["example.test"], "outboundTag": "missing"},
        ]},
    })
    balanced = project_egress({
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"type": "field", "balancerTag": "pool"}]},
    })

    first = resolve_bindings(["reality"], deterministic_first)[0]
    global_balancer = resolve_bindings(["reality"], balanced)[0]

    assert first["resolution"] == "deterministic"
    assert first["primary_outbound_tag"] == "direct"
    assert global_balancer["resolution"] == "balanced"
    assert global_balancer["primary_outbound_tag"] is None


def test_global_rules_obey_xray_order_against_inbound_specific_rules():
    outbounds = [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "proxy", "protocol": "socks", "settings": {"servers": [
            {"address": "proxy.test", "port": 1080},
        ]}},
    ]
    global_first = project_egress({
        "outbounds": outbounds,
        "routing": {"rules": [
            {"type": "field", "outboundTag": "proxy"},
            {"type": "field", "inboundTag": ["reality"], "outboundTag": "direct"},
        ]},
    })
    inbound_first = project_egress({
        "outbounds": outbounds,
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["reality"], "outboundTag": "direct"},
            {"type": "field", "outboundTag": "proxy"},
        ]},
    })

    assert resolve_bindings(["reality"], global_first)[0]["primary_outbound_tag"] == "proxy"
    assert resolve_bindings(["reality"], inbound_first)[0]["primary_outbound_tag"] == "direct"


def test_global_conditional_balancer_is_balanced_not_freedom():
    egress = project_egress({
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [
            {"type": "field", "domain": ["example.test"], "balancerTag": "pool"},
        ]},
    })

    binding = resolve_bindings(["reality"], egress)[0]

    assert binding["resolution"] == "balanced"
    assert binding["primary_outbound_tag"] is None
    assert "conditional" in binding["reason"]


def test_shared_endpoint_keeps_distinct_panel_core_aliases_and_plan_scan_alignment(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    for panel_id, name in (("premium", "premium"), ("sanly", "sanly")):
        store.upsert_panel({"id": panel_id, "name": name, "base_url": f"https://{panel_id}.test"})
    scan_id = store.begin_scan()
    store.save_panel(scan_id, {"id": "premium", "name": "premium"},
                     {"cores": [compact_core(xray_core("de", "DE-OUT"))], "errors": []})
    store.save_panel(scan_id, {"id": "sanly", "name": "sanly"},
                     {"cores": [compact_core(xray_core("fr", "FR-EXIT"))], "errors": []})
    store.finish_scan(scan_id, "ok")
    assignments = []
    for panel_id, tag, port, host_id in (("premium", "de", 31501, "1"),
                                         ("sanly", "fr", 31602, "2")):
        assignments.append({
            "panel_id": panel_id, "host_id": host_id, "remark": tag,
            "addresses": [f"{tag}.test"], "inbound_tag": tag, "core_id": "main",
            "inbound_number": 1, "relay_zone": "relay1", "route_host": "route1.test",
            "physical_zone": "sv1", "public_port": port, "path_mode": "relay",
            "score": 1.0,
        })
    plan_id = store.save_route_plan(1, scan_id, assignments, {})

    # A newer scan must not be mixed into the active plan's read model.
    newer = store.begin_scan()
    store.save_panel(newer, {"id": "premium", "name": "premium"},
                     {"cores": [compact_core(xray_core("de", "NEW-OUT", "192.0.2.99"))], "errors": []})
    store.finish_scan(newer, "ok")
    result = store.configured_egress()

    assert result["plan_id"] == plan_id
    assert result["scan_id"] == scan_id
    endpoint = next(item for item in result["endpoints"] if item["title"] == "179.61.227.187:60327")
    assert {(ref["outbound_tag"], ref["panel_name"]) for ref in endpoint["references"]} == {
        ("DE-OUT", "premium"), ("FR-EXIT", "sanly")
    }
    assert sorted(endpoint["route_keys"]) == ["premium|31501", "sanly|31602"]
    assert len(result["route_destinations"]) == len({row["route_key"] for row in result["route_destinations"]}) == 2


def test_old_scan_without_egress_uses_one_unknown_destination_per_route(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel({"id": "legacy", "name": "Legacy", "base_url": "https://legacy.test"})
    scan_id = store.begin_scan()
    store.save_panel(scan_id, {"id": "legacy", "name": "Legacy"}, {"errors": []})
    store.finish_scan(scan_id, "ok")
    store.save_route_plan(1, scan_id, [{
        "panel_id": "legacy", "host_id": "1", "remark": "legacy", "addresses": ["legacy.test"],
        "inbound_tag": "legacy", "core_id": "main", "inbound_number": 1,
        "relay_zone": "relay1", "route_host": "route1.test", "physical_zone": "sv1",
        "public_port": 31101, "path_mode": "relay", "score": 1.0,
    }], {})

    result = store.configured_egress()

    assert result["coverage"] == {"routes": 1, "resolved_routes": 0, "unknown_routes": 1,
                                  "inventory_available": False}
    assert result["route_destinations"][0]["endpoint_id"] == "unknown:sv1"


def test_policy_routes_share_one_compact_destination_card(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel({"id": "premium", "name": "Premium Panel", "base_url": "https://premium.test"})
    scan_id = store.begin_scan()
    core = xray_core("one", "DE-OUT")
    core["config"]["inbounds"].append({
        "tag": "two", "listen": "0.0.0.0", "port": 8444, "protocol": "vless"
    })
    core["config"]["routing"]["rules"] = [{
        "type": "field", "ip": ["geoip:private"], "outboundTag": "DE-OUT"
    }]
    store.save_panel(scan_id, {"id": "premium", "name": "Premium Panel"},
                     {"cores": [compact_core(core)], "errors": []})
    store.finish_scan(scan_id, "ok")
    store.save_route_plan(1, scan_id, [{
        "panel_id": "premium", "host_id": str(index), "remark": tag,
        "addresses": [f"{tag}.test"], "inbound_tag": tag, "core_id": "main",
        "inbound_number": index, "relay_zone": "relay1", "route_host": "route1.test",
        "physical_zone": "sv1", "public_port": 31500 + index,
        "path_mode": "relay", "score": 1.0,
    } for index, tag in enumerate(("one", "two"), 1)], {})

    result = store.configured_egress()
    policy = [item for item in result["endpoints"] if item["kind"] == "policy"]

    assert len(policy) == 1
    assert policy[0]["endpoint_id"] == "policy:configured"
    assert sorted(policy[0]["route_keys"]) == ["premium|31501", "premium|31502"]
