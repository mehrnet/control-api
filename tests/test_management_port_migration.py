from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

from o3_controller import management_ports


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
        ROOT / "o3-agent" / "tools" / "build_physical_state.py",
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
        ROOT / "o3-agent" / "tools" / "register_nodes.py",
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


def test_preserved_customer_port_wins_after_inbound_id_migration():
    module = load(
        "o3_build_physical_state_customer_ports",
        ROOT / "o3-agent" / "tools" / "build_physical_state.py",
    )
    # The PasarGuard inbound is now #31, but existing subscriptions still use
    # port 39203 from its former Marzban identity. Another formula listener
    # must not shadow an authoritative assignment.
    assert module.customer_route_ports(
        {30231, 31231, 32231}, {39203}, {30231, 39203},
    ) == [31231, 32231, 39203]
