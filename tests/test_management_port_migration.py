from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path
from datetime import datetime, timezone

import pytest

from o3_controller import management_ports
from o3_controller.store import Store, utc_now


ROOT = Path(__file__).parents[1]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_management_ports_are_stable_unique_and_reusable_between_servers(tmp_path: Path):
    module = load(
        "o3_build_physical_state",
        ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py",
    )
    db = sqlite3.connect(tmp_path / "o3.sqlite3")
    db.row_factory = sqlite3.Row
    first = module.allocate_management_ports(
        db, "server-a", "premium", "o3-premium", {"service": 21990, "xray-api": 21991},
    )
    repeated = module.allocate_management_ports(
        db, "server-a", "premium", "o3-premium", {"service": 21990, "xray-api": 21991},
    )
    second = module.allocate_management_ports(
        db, "server-a", "sanly", "o3-sanly", {"service": 21980},
    )
    other_server = module.allocate_management_ports(
        db, "server-b", "premium", "o3-premium", {"service": 22990},
    )
    assert first == repeated
    assert [first["service"]["port"], first["xray-api"]["port"]] == [60000, 60001]
    assert second["service"]["port"] == 60002
    assert other_server["service"]["port"] == 60000
    assert all(item["state"] == "dual" for item in first.values())


def test_registration_endpoint_comparison_includes_marzban_xray_api():
    module = load(
        "o3_register_nodes",
        ROOT / "legacy/o3-agent" / "tools" / "register_nodes.py",
    )
    body = {"address": "192.0.2.4", "port": 60000, "api_port": 60001}
    assert module.endpoint_matches(
        {"address": "192.0.2.4", "port": 60000, "api_port": 60001}, body,
    )
    assert not module.endpoint_matches(
        {"address": "192.0.2.4", "port": 60000, "api_port": 21991}, body,
    )


def test_node_health_rejects_reconnecting_and_accepts_legacy_api_without_state():
    assert management_ports._node_health({"status": "connected"}) == (True, "connected")
    assert management_ports._node_health({"status": "reconnecting"}) == (False, "reconnecting")
    assert management_ports._node_health({"id": 12}) == (True, "endpoint-retained")


def test_sqlite_timestamp_parser_uses_utc():
    parsed = management_ports._timestamp("2026-10-12 06:00:00")
    assert parsed == datetime(2026, 10, 12, 6, 0, tzinfo=timezone.utc)


def test_management_range_does_not_overlap_customer_clusters():
    customer = set(range(10000, 60000))
    management = set(range(60000, 63000))
    assert customer.isdisjoint(management)


def test_management_verifier_uses_direct_agent_address():
    assert management_ports._management_address({
        "address": "sv2.o3.w4r.app",
        "api_url": "http://65.109.183.146:30000",
    }) == "65.109.183.146"


def test_management_verifier_prefers_inventory_ipv4_and_rejects_dns_only():
    assert management_ports._management_address({
        "advertised_ipv4": "198.51.100.8",
        "observed_ipv4": "198.51.100.9",
        "api_url": "https://node.example.test:30000",
    }) == "198.51.100.9"
    with pytest.raises(RuntimeError, match="literal IPv4"):
        management_ports._management_address({
            "api_url": "https://node.example.test:30000",
            "address": "n-abcd.o3.w4r.app",
        })


def test_preserved_customer_port_wins_after_inbound_id_migration():
    module = load(
        "o3_build_physical_state_customer_ports",
        ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py",
    )
    # The PasarGuard inbound is now #31, but existing subscriptions still use
    # port 39203 from its former Marzban identity. Another formula listener
    # must not shadow an authoritative assignment.
    assert module.customer_route_ports(
        {30231, 31231, 32231}, {39203}, {30231, 39203},
    ) == [31231, 32231, 39203]


def test_native_xui_canary_builds_pinned_worker_and_keeps_external_route(
    tmp_path: Path, monkeypatch,
):
    module = load(
        "o3_build_physical_state_native_xui",
        ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py",
    )
    database = tmp_path / "o3.sqlite3"
    output = tmp_path / "desired"
    store = Store(database)
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO scans(id,started_at,finished_at,status)
               VALUES (1,?,?,?)""", (now, now, "ok"),
        )
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,o3_slot,o3_cell_id,o3_cluster_id,o3_cluster_slot,
                o3_enabled,o3_state,name,base_url,username,password,panel_type,
                external_target,external_slot,xui_node_mode,xui_node_zone_ids,verify_tls,timeout_seconds,
                enabled,deleted,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("kovira", 4, 4, "cell-1", "C", 4, 1, "enabled", "Kovira",
             "https://master.example/panel", "admin", "secret", "xui",
             "198.51.100.9", 4, "native-canary", json.dumps(["sv1"]),
             1, 15, 1, 0, now, now),
        )
        db.execute(
            "INSERT INTO panel_snapshots VALUES (?,?,?,?,?,?)",
            (1, "kovira", "Kovira", "ok", json.dumps({
                "panel": {"native_node": {"panel_version": "v3.9.0"}},
            }), None),
        )
        db.execute(
            "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
            ("kovira", "xui", "reality", 7, now, now),
        )
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "kovira", "xui", "3x-ui", "reality", "0.0.0.0", 8443,
             "vless", "tcp", "reality", json.dumps({"tag": "reality"})),
        )
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,cell_id,
                enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("sv1", 1, "Server 1", "physical", "192.0.2.10",
             "http://192.0.2.10:63003", "token", "cell-1", 1, now, now),
        )
    monkeypatch.setattr(sys, "argv", [
        str(ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py"),
        "--db", str(database), "--output", str(output), "--node-id", "sv1",
        "--node-name", "Server 1", "--node-domain", "n-test.o3.w4r.app",
        "--node-address", "192.0.2.10", "--node-digit", "1",
    ])
    module.main()

    desired = json.loads((output / "desired.json").read_text())
    registrations = json.loads((output / "registrations.json").read_text())
    by_name = {item["name"]: item for item in desired["containers"]}
    assert "o3-xui-postgres" in by_name
    worker = by_name["o3-p4-kovira-xui"]
    assert worker["image"] == "ghcr.io/mhsanaei/3x-ui:v3.9.0"
    assert worker["environment"]["XUI_DB_TYPE"] == "postgres"
    assert worker["entrypoint"] == "/bin/bash"
    assert registrations[0]["kind"] == "xui-native"
    assert registrations[0]["body"]["tlsVerifyMode"] == "pin"
    assert len(registrations[0]["body"]["pinnedCertSha256"]) == 64
    customer = [route for route in desired["routes"] if route.get("scope") != "management"]
    assert customer == [{
        "public_port": 34407, "protocol": "both", "destination_ip": "198.51.100.9",
        "destination_port": 8443, "mode": "relay", "panel_id": "kovira",
        "inbound_id": "07", "backend_id": "external:kovira", "core_id": "xui",
        "inbound_tag": "reality", "scope": "hop", "edge_accounted": False,
    }]

    # Canary placement is explicit. Other physical zones retain only the
    # external route and must not allocate worker/PostgreSQL resources.
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,cell_id,
                enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("sv2", 2, "Server 2", "physical", "192.0.2.20",
             "http://192.0.2.20:63003", "token", "cell-1", 1, now, now),
        )
    second_output = tmp_path / "desired-sv2"
    monkeypatch.setattr(sys, "argv", [
        str(ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py"),
        "--db", str(database), "--output", str(second_output), "--node-id", "sv2",
        "--node-name", "Server 2", "--node-domain", "n-second.o3.w4r.app",
        "--node-address", "192.0.2.20", "--node-digit", "2",
    ])
    module.main()
    second = json.loads((second_output / "desired.json").read_text())
    assert not any(item["name"] == "o3-xui-postgres" for item in second["containers"])
    assert not any(item["name"].endswith("-xui") for item in second["containers"])
    assert [route for route in second["routes"] if route.get("panel_id") == "kovira"] == customer

    # Promote the worker while retaining a master-local 2053 inbound. The
    # selected worker must not capture that public port, and the exact server
    # selected as its external ingress must keep forwarding it to the master.
    # Every other physical edge pre-stages the same exact route for DNS-only
    # failover, too.
    with store.connect() as db:
        db.execute(
            "UPDATE panel_registry SET xui_node_mode='native' WHERE panel_id='kovira'"
        )
        db.execute(
            "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
            ("kovira", "xui", "reserved", 8, now, now),
        )
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "kovira", "xui", "3x-ui", "reserved", "0.0.0.0", 2053,
             "vless", "tcp", "tls", json.dumps({"tag": "reserved"})),
        )
        db.execute(
            "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
            ("kovira", "xui", "info", 9, now, now),
        )
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "kovira", "xui", "3x-ui", "info", "0.0.0.0", 1234,
             "vless", "tcp", "none", json.dumps({
                 "tag": "info", "source_inbound_id": 99,
             })),
        )
        db.execute(
            "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
            (1, "kovira", "info", "Info", "127.0.0.1", 1234, "info", json.dumps({
                "address": ["127.0.0.1"], "_xui_routable": True,
                "_xui_inbound_ids": [99],
            })),
        )
        db.execute(
            "INSERT INTO probe_runs(id,started_at,status,samples,timeout_ms) "
            "VALUES (1,?,'ok',1,1000)", (now,),
        )
        db.execute(
            "INSERT INTO route_plans(id,probe_run_id,scan_id,created_at,status,summary) "
            "VALUES (1,1,1,?,'active','{}')", (now,),
        )
        db.execute(
            """INSERT INTO route_assignments
               (plan_id,panel_id,host_id,remark,addresses,inbound_tag,core_id,
                inbound_number,relay_zone,route_host,physical_zone,public_port,
                destination_type,destination_address,destination_port,path_mode,score)
               VALUES (1,'kovira','native','Native','[]','reality','xui',7,
                       'sv1','n-one.example','sv1',34407,'physical',NULL,8443,
                       'direct',1)"""
        )
        db.execute(
            """INSERT INTO route_assignments
               (plan_id,panel_id,host_id,remark,addresses,inbound_tag,core_id,
                inbound_number,relay_zone,route_host,physical_zone,public_port,
                destination_type,destination_address,destination_port,path_mode,score)
               VALUES (1,'kovira','reserved','Reserved','[]','reserved','xui',8,
                       'sv2','n-two.example','external:kovira',34408,'external',
                       '198.51.100.9',2053,'relay',1)"""
        )

    native_sv1 = tmp_path / "native-sv1"
    monkeypatch.setattr(sys, "argv", [
        str(ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py"),
        "--db", str(database), "--output", str(native_sv1), "--node-id", "sv1",
        "--node-name", "Server 1", "--node-domain", "n-test.o3.w4r.app",
        "--node-address", "192.0.2.10", "--node-digit", "1",
    ])
    module.main()
    selected = json.loads((native_sv1 / "desired.json").read_text())
    selected_customer = [
        route for route in selected["routes"]
        if route.get("panel_id") == "kovira" and route.get("scope") != "management"
    ]
    assert any(
        route["public_port"] == 34407 and route["destination_port"] == 8443
        and route["mode"] == "local" for route in selected_customer
    )
    assert any(
        route["public_port"] == 34408 and route["destination_port"] == 2053
        and route["mode"] == "relay" for route in selected_customer
    )
    assert not any(route["destination_port"] == 1234 for route in selected_customer)

    native_sv2 = tmp_path / "native-sv2"
    monkeypatch.setattr(sys, "argv", [
        str(ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py"),
        "--db", str(database), "--output", str(native_sv2), "--node-id", "sv2",
        "--node-name", "Server 2", "--node-domain", "n-second.o3.w4r.app",
        "--node-address", "192.0.2.20", "--node-digit", "2",
    ])
    module.main()
    external_ingress = json.loads((native_sv2 / "desired.json").read_text())
    assert [
        route for route in external_ingress["routes"]
        if route.get("panel_id") == "kovira"
    ] == [{
        "public_port": 34408, "protocol": "both",
        "destination_ip": "198.51.100.9", "destination_port": 2053,
        "mode": "relay", "panel_id": "kovira", "inbound_id": "08",
        "backend_id": "external:kovira", "core_id": "xui",
        "inbound_tag": "reserved", "scope": "hop", "edge_accounted": False,
    }]

    # The external assignment is also present on an otherwise unrelated
    # physical edge. DNS can therefore move the hostname without rebuilding
    # desired state first.
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,cell_id,
                enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("sv3", 3, "Server 3", "physical", "192.0.2.30",
             "http://192.0.2.30:63003", "token", "cell-1", 1, now, now),
        )
    native_sv3 = tmp_path / "native-sv3"
    monkeypatch.setattr(sys, "argv", [
        str(ROOT / "legacy/o3-agent" / "tools" / "build_physical_state.py"),
        "--db", str(database), "--output", str(native_sv3), "--node-id", "sv3",
        "--node-name", "Server 3", "--node-domain", "n-third.o3.w4r.app",
        "--node-address", "192.0.2.30", "--node-digit", "3",
    ])
    module.main()
    standby = json.loads((native_sv3 / "desired.json").read_text())
    assert any(
        route.get("panel_id") == "kovira"
        and route["public_port"] == 34408
        and route["destination_port"] == 2053
        and route["mode"] == "relay"
        for route in standby["routes"]
    )
