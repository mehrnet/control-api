from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "o3-agent" / "tools" / "register_nodes.py"


def load_module():
    spec = importlib.util.spec_from_file_location("o3_register_nodes", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_owned_node_requires_o3_name_and_current_zone_address():
    module = load_module()
    assert module.is_owned_node(
        {"name": "O3 UK sv1 · core 62", "address": "sv1.o3.w4r.app.", "port": 21680},
        "sv1.o3.w4r.app",
    )
    assert not module.is_owned_node(
        {"name": "Original UK", "address": "sv1.o3.w4r.app", "port": 21680},
        "sv1.o3.w4r.app",
    )
    assert not module.is_owned_node(
        {"name": "O3 FI1 sv2", "address": "sv2.o3.w4r.app", "port": 22680},
        "sv1.o3.w4r.app",
    )


def test_live_audit_retires_untracked_owned_node_only(tmp_path, monkeypatch, capsys):
    module = load_module()
    database = tmp_path / "o3.sqlite3"
    registrations = tmp_path / "registrations.json"
    registrations.write_text("[]")
    db = sqlite3.connect(database)
    db.executescript(
        """
        CREATE TABLE o3_zones(zone_id TEXT, role TEXT, address TEXT);
        INSERT INTO o3_zones VALUES('sv1','physical','sv1.o3.w4r.app');
        CREATE TABLE panel_registry(
          panel_id TEXT, enabled INTEGER, deleted INTEGER, panel_type TEXT,
          api_token TEXT, username TEXT, password TEXT, base_url TEXT
        );
        INSERT INTO panel_registry VALUES('disabled-panel',1,0,'managed','','u','p','https://panel');
        """
    )
    db.commit()
    db.close()

    live_nodes = [
        {"id": 1, "name": "O3 UK sv1 · core 9", "address": "sv1.o3.w4r.app", "port": 21980},
        {"id": 2, "name": "Original UK", "address": "sv1.o3.w4r.app", "port": 62050},
        {"id": 3, "name": "O3 FI1 sv2 · core 9", "address": "sv2.o3.w4r.app", "port": 22980},
    ]
    deleted = []

    monkeypatch.setattr(module, "authenticate", lambda panel: "token")

    def fake_request(base, token, path, method="GET", value=None):
        if path == "/api/nodes":
            return {"nodes": list(live_nodes)}
        if method == "DELETE":
            deleted.append(path)
            return {}
        raise AssertionError((path, method, value))

    monkeypatch.setattr(module, "request", fake_request)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT), "--db", str(database), "--registrations", str(registrations),
            "--zone-id", "sv1", "--update-existing-by-name",
        ],
    )
    module.main()

    assert deleted == ["/api/node/1"]
    output = json.loads(capsys.readouterr().out)
    assert output == [{
        "panel_id": "disabled-panel", "container": "", "status": "orphan-retired", "node_id": "1"
    }]


def test_registration_reuses_one_panel_session_and_verifies_once(tmp_path, monkeypatch, capsys):
    module = load_module()
    database = tmp_path / "o3.sqlite3"
    registrations = tmp_path / "registrations.json"
    registrations.write_text(json.dumps([
        {"panel_id": "p", "container": "p-a", "kind": "pasarguard",
         "body": {"name": "O3 a", "address": "node.test", "port": 61001},
         "management_ports": []},
        {"panel_id": "p", "container": "p-b", "kind": "pasarguard",
         "body": {"name": "O3 b", "address": "node.test", "port": 61002},
         "management_ports": []},
    ]))
    db = sqlite3.connect(database)
    db.executescript(
        """
        CREATE TABLE o3_zones(zone_id TEXT, role TEXT, address TEXT);
        INSERT INTO o3_zones VALUES('sv1','physical','node.test');
        CREATE TABLE panel_registry(
          panel_id TEXT, enabled INTEGER, deleted INTEGER, panel_type TEXT,
          api_token TEXT, username TEXT, password TEXT, base_url TEXT
        );
        INSERT INTO panel_registry VALUES('p',1,0,'managed','','u','p','https://panel');
        """
    )
    db.commit()
    db.close()
    live_nodes = []
    auth_calls = []
    list_calls = []
    bulk_calls = []
    monkeypatch.setattr(module, "authenticate", lambda panel: auth_calls.append("auth") or "token")
    monkeypatch.setattr(module, "probe_management_ports", lambda *_: None)

    def fake_request(base, token, path, method="GET", value=None):
        if path == "/api/nodes":
            list_calls.append(path)
            return {"nodes": [dict(node) for node in live_nodes]}
        if path == "/api/node" and method == "POST":
            node = {**value, "id": len(live_nodes) + 1}
            live_nodes.append(node)
            return dict(node)
        if path == "/api/nodes/bulk/reconnect":
            bulk_calls.append(value)
            return {"count": len(value["ids"])}
        raise AssertionError((path, method, value))

    monkeypatch.setattr(module, "request", fake_request)
    monkeypatch.setattr(sys, "argv", [
        str(SCRIPT), "--db", str(database), "--registrations", str(registrations),
        "--zone-id", "sv1", "--update-existing-by-name",
    ])
    module.main()

    assert auth_calls == ["auth"]
    assert list_calls == ["/api/nodes", "/api/nodes"]
    assert bulk_calls == [{"ids": [1, 2]}]
    assert [item["status"] for item in json.loads(capsys.readouterr().out)] == ["created", "created"]
