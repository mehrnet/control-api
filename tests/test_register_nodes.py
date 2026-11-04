from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "legacy/o3-agent" / "tools" / "register_nodes.py"


def load_module():
    spec = importlib.util.spec_from_file_location("o3_register_nodes", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_native_xui_retirement_detaches_only_excluded_worker_inbounds():
    module = load_module()
    calls = []

    class Session:
        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            calls.append((path, method, value))
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 101, "nodeId": 7, "excludeFromSub": True},
                    {"id": 102, "nodeId": 8, "excludeFromSub": True},
                ]
            return None

    result = module.retire_xui_native_node(Session(), "7")

    assert result == {"node_id": "7", "inbounds_removed": [101]}
    assert calls == [
        ("/panel/api/inbounds/list", "GET", None),
        ("/panel/api/inbounds/del/101", "POST", {}),
        ("/panel/api/nodes/del/7", "POST", {}),
    ]


def test_native_xui_retirement_refuses_subscription_visible_inbounds():
    module = load_module()
    calls = []

    class Session:
        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            calls.append((path, method, value))
            return [{"id": 101, "nodeId": 7, "excludeFromSub": False}]

    try:
        module.retire_xui_native_node(Session(), "7")
    except RuntimeError as exc:
        assert "subscription-visible" in str(exc)
    else:
        raise AssertionError("unsafe native-node retirement was not rejected")
    assert calls == [("/panel/api/inbounds/list", "GET", None)]


def test_owned_node_uses_stable_zone_identity_not_mutable_address():
    module = load_module()
    assert module.is_owned_node(
        {"name": "o3-sv1-203.0.113.4 · core 62", "address": "203.0.113.4", "port": 21680},
        "sv1",
    )
    assert module.is_owned_node(
        {"name": "o3-sv1-198.51.100.8 · core 62", "address": "198.51.100.8", "port": 21680},
        "sv1",
    )
    assert not module.is_owned_node(
        {"name": "o3-sv10-198.51.100.8 · core 62", "address": "198.51.100.8", "port": 21680},
        "sv1",
    )


def test_node_slot_keeps_core_identity_while_ignoring_ipv4():
    module = load_module()
    assert module.node_slot("o3-sv1-203.0.113.4 · core 62") == module.node_slot(
        "o3-sv1-198.51.100.8 · core 62"
    )
    assert module.node_slot("o3-sv1-203.0.113.4 · core 1") != module.node_slot(
        "o3-sv1-198.51.100.8 · core 62"
    )


def test_management_probe_can_check_only_bootstrap_service(monkeypatch):
    module = load_module()
    attempted = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    def connect(endpoint, timeout):
        attempted.append(endpoint)
        if endpoint[1] == 60001:
            raise OSError("xray not provisioned yet")
        return Connection()

    monkeypatch.setattr(module.socket, "create_connection", connect)
    registration = {"management_ports": [
        {"channel": "service", "port": 60000},
        {"channel": "xray-api", "port": 60001},
    ]}
    module.probe_management_ports("192.0.2.1", registration, {"service"})
    assert attempted == [("192.0.2.1", 60000)]


def test_post_registration_probe_waits_for_xray_listener(monkeypatch):
    module = load_module()
    attempts = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    def connect(endpoint, timeout):
        attempts.append(endpoint)
        if len(attempts) < 3:
            raise OSError("starting")
        return Connection()

    monkeypatch.setattr(module.socket, "create_connection", connect)
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    module.wait_for_management_ports(
        "192.0.2.1",
        {"management_ports": [{"channel": "xray-api", "port": 60001}]},
        {"xray-api"}, timeout=1,
    )
    assert attempts == [("192.0.2.1", 60001)] * 3
    assert not module.is_owned_node(
        {"name": "Original UK", "address": "sv1.o3.w4r.app", "port": 21680},
        "sv1",
    )
    assert not module.is_owned_node(
        {"name": "O3 FI1 sv2", "address": "sv2.o3.w4r.app", "port": 22680},
        "sv1",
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
         "body": {"name": "o3-sv1-a", "address": "node.test", "port": 61001},
         "management_ports": []},
        {"panel_id": "p", "container": "p-b", "kind": "pasarguard",
         "body": {"name": "o3-sv1-b", "address": "node.test", "port": 61002},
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
        if path.startswith("/api/node/") and method == "PUT":
            node_id = int(path.rsplit("/", 1)[1])
            node = next(node for node in live_nodes if node["id"] == node_id)
            node.update(value)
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
    assert list_calls == ["/api/nodes", "/api/nodes", "/api/nodes"]
    assert bulk_calls == []
    assert [item["status"] for item in json.loads(capsys.readouterr().out)] == ["created", "created"]

    # Updating an existing PasarGuard node already makes the panel reconnect
    # it. A second explicit reconnect raced two Xray starts in production and
    # left the node in a permanent address-in-use loop.
    monkeypatch.setattr(sys, "argv", [
        str(SCRIPT), "--db", str(database), "--registrations", str(registrations),
        "--zone-id", "sv1", "--update-existing-by-name", "--force-update-existing",
    ])
    module.main()

    assert bulk_calls == []
    assert [item["status"] for item in json.loads(capsys.readouterr().out)] == ["updated", "updated"]


def test_native_xui_registration_mirrors_template_tests_and_enrolls(monkeypatch):
    module = load_module()
    calls = []
    master_inbounds = [
        {"id": 1, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
         "protocol": "vless", "remark": "local", "settings": "{}",
         "streamSettings": "{}", "sniffing": "{}", "tag": "in-443-tcp",
         "clientStats": [{"email": "user", "up": 10, "down": 20}]},
        {"id": 2, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 2053,
         "protocol": "vless", "tag": "in-2053-tcp"},
    ]
    worker_inbounds = []

    class Session:
        def __init__(self, base, *args):
            self.base = base

        def login(self):
            calls.append((self.base, "login"))

        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            calls.append((self.base, path, method, value, form))
            if path == "/panel/api/xray/":
                return {"xraySetting": {"outbounds": [{"protocol": "freedom"}]},
                        "outboundTestUrl": "https://probe.example/204"}
            if path == "/panel/api/setting/all":
                return ({"timeLocation": "UTC", "trafficDiff": 5}
                        if "master" in self.base else {"timeLocation": "Asia/Tehran", "trafficDiff": 5})
            if path == "/panel/api/setting/update":
                assert value["timeLocation"] == "UTC"
                return None
            if path == "/panel/api/setting/apiTokens/create":
                return {"token": "node-token"}
            if path == "/panel/api/nodes/list":
                return []
            if path == "/panel/api/nodes/test":
                assert value["apiToken"] == "node-token"
                assert value["tlsVerifyMode"] == "pin"
                return {"status": "online"}
            if path == "/panel/api/nodes/add":
                return {"id": 17}
            if path == "/panel/api/nodes/probe/17":
                return {"status": "online", "latencyMs": 12}
            if path == "/panel/api/inbounds/list":
                return master_inbounds if "master" in self.base else worker_inbounds
            if path == "/panel/api/hosts/list":
                return [{"inboundIds": [1], "hosts": ["edge.example.com:443"]}]
            if path == "/panel/api/inbounds/add":
                if "master" in self.base:
                    assert value["nodeId"] == 17
                    assert value["excludeFromSub"] is True
                    assert value["tag"] == ""
                    assert value["clientStats"] == []
                    created = {"id": 31, "nodeId": 17, "enable": True,
                               "port": 443, "protocol": "vless", "remark": "local",
                               "settings": "{}", "streamSettings": "{}", "sniffing": "{}",
                               "tag": "n17-in-443-tcp"}
                    master_inbounds.append(created)
                    return created
                assert "nodeId" not in value
                worker_inbounds.append({"id": 3, **value})
                return {"id": 3, "tag": value["tag"], "port": 443,
                        "protocol": "vless"}
            if path == "/panel/api/xray/update":
                assert form is True
                assert value["outboundTestUrl"] == "https://probe.example/204"
                return None
            if path == "/panel/api/server/restartXrayService":
                return None
            raise AssertionError(path)

    class DB:
        def __init__(self):
            self.statements = []

        def execute(self, sql, args=()):
            self.statements.append((sql, args))

    monkeypatch.setattr(module, "XUISession", Session)
    monkeypatch.setattr(module, "mark_management_switched", lambda *args: None)
    db = DB()
    result = module.reconcile_xui_native(
        db, "zone-1",
        {"panel_id": "kovira", "base_url": "https://master/panel", "username": "u",
         "password": "p", "api_token": ""},
        {"panel_id": "kovira", "container": "o3-kovira-xui",
         "worker": {"scheme": "https", "address": "192.0.2.10", "port": 60123,
                    "base_path": "/o3-node/", "username": "wu", "password": "wp"},
         "body": {"name": "O3 test", "address": "192.0.2.10", "port": 60123,
                  "tlsVerifyMode": "pin", "pinnedCertSha256": "abc"}},
    )
    assert result["status"] == "created"
    assert result["node_id"] == "17"
    assert result["inbound_sync"]["expected"] == 1
    assert result["inbound_sync"]["present"] == 1
    assert result["worker_sync"] == {"expected": 1, "present": 1, "created": [
        {"id": 3, "port": 443, "protocol": "vless", "tag": "n17-in-443-tcp"},
    ]}
    assert result["inbound_sync"]["reserved_skipped"] == [2053]
    assert any("o3_panel_node_registrations" in sql for sql, _ in db.statements)


def test_native_xui_registration_reuses_existing_node_inbounds(monkeypatch):
    module = load_module()
    add_calls = []

    class Session:
        def __init__(self, base, *args):
            self.base = base

        def login(self):
            pass

        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            if path == "/panel/api/setting/all":
                return {}
            if path == "/panel/api/xray/":
                return {}
            if path == "/panel/api/nodes/list":
                return [{"id": 4, "name": "O3 test", "address": "192.0.2.10",
                         "port": 60123}]
            if path == "/panel/api/nodes/probe/4":
                return {"status": "online"}
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 1, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                     "protocol": "vless", "settings": "{}", "streamSettings": "{}"},
                    {"id": 2, "nodeId": 4, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                     "protocol": "vless"},
                ]
            if path == "/panel/api/hosts/list":
                return [{"inboundIds": [1], "hosts": ["edge.example.com:443"]}]
            if path == "/panel/api/inbounds/add":
                add_calls.append(value)
                return {}
            if path == "/panel/api/server/restartXrayService":
                return None
            raise AssertionError(path)

    class DB:
        def execute(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(module, "XUISession", Session)
    monkeypatch.setattr(module, "mark_management_switched", lambda *args: None)
    result = module.reconcile_xui_native(
        DB(), "zone-1",
        {"panel_id": "kovira", "base_url": "https://master/panel", "username": "u",
         "password": "p", "api_token": ""},
        {"panel_id": "kovira", "container": "o3-kovira-xui",
         "worker": {"scheme": "https", "address": "192.0.2.10", "port": 60123,
                    "base_path": "/o3-node/", "username": "wu", "password": "wp"},
         "body": {"name": "O3 test", "address": "192.0.2.10", "port": 60123}},
    )
    assert add_calls == []
    assert result["inbound_sync"]["expected"] == 1
    assert result["inbound_sync"]["present"] == 1


def test_native_xui_force_update_resyncs_worker_without_recreating_inbounds(monkeypatch):
    module = load_module()
    add_calls = []
    update_calls = []

    class Session:
        def __init__(self, base, *args):
            self.base = base

        def login(self):
            pass

        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            if path in {"/panel/api/setting/all", "/panel/api/xray/"}:
                return {}
            if path == "/panel/api/nodes/list":
                return [{"id": 4, "name": "O3 test", "address": "192.0.2.10",
                         "port": 60123}]
            if path == "/panel/api/setting/apiTokens/create":
                return {"token": "node-sync-token"}
            if path == "/panel/api/nodes/test":
                return {"status": "online"}
            if path == "/panel/api/nodes/update/4":
                update_calls.append(value)
                return {"id": 4}
            if path == "/panel/api/nodes/probe/4":
                return {"status": "online"}
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 1, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                     "protocol": "vless", "settings": "{}", "streamSettings": "{}"},
                    {"id": 2, "nodeId": 4, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                     "protocol": "vless"},
                ]
            if path == "/panel/api/hosts/list":
                return [{"inboundIds": [1], "hosts": ["edge.example.com:443"]}]
            if path == "/panel/api/inbounds/add":
                add_calls.append(value)
                return {}
            if path == "/panel/api/server/restartXrayService":
                return None
            raise AssertionError(path)

    class DB:
        def execute(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(module, "XUISession", Session)
    monkeypatch.setattr(module, "mark_management_switched", lambda *args: None)
    result = module.reconcile_xui_native(
        DB(), "zone-1",
        {"panel_id": "kovira", "base_url": "https://master/panel", "username": "u",
         "password": "p", "api_token": ""},
        {"panel_id": "kovira", "container": "o3-kovira-xui",
         "worker": {"scheme": "https", "address": "192.0.2.10", "port": 60123,
                    "base_path": "/o3-node/", "username": "wu", "password": "wp"},
         "body": {"name": "O3 test", "address": "192.0.2.10", "port": 60123}},
        force_update_existing=True,
    )

    assert result["status"] == "updated"
    assert len(update_calls) == 1
    assert update_calls[0]["apiToken"] == "node-sync-token"
    assert add_calls == []


def test_native_xui_worker_rehydration_attaches_retained_clients_after_empty_create():
    module = load_module()
    calls = []

    class Session:
        def __init__(self, rows):
            self.rows = rows

        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            calls.append((path, method, value))
            if path == "/panel/api/inbounds/list":
                return self.rows
            if path == "/panel/api/inbounds/add":
                assert json.loads(value["settings"])["clients"] == []
                self.rows.append({"id": 77, "port": 443, "protocol": "vless"})
                return {"id": 77, "port": 443, "protocol": "vless", "tag": "worker-443"}
            if path == "/panel/api/clients/bulkAttach":
                assert value == {"emails": ["retained-client"], "inboundIds": [77]}
                return None
            raise AssertionError(path)

    master = Session([{
        "id": 31, "nodeId": 17, "port": 443, "protocol": "vless",
        "settings": json.dumps({"clients": [{"email": "retained-client"}]}),
        "streamSettings": "{}", "sniffing": "{}", "enable": True,
    }])
    worker = Session([])
    result = module.ensure_xui_worker_inbounds(
        master, worker, "17", [{"port": 443, "protocol": "vless"}],
    )

    assert result == {"expected": 1, "present": 1, "created": [{
        "id": 77, "port": 443, "protocol": "vless", "tag": "worker-443",
    }]}
    assert any(path == "/panel/api/clients/bulkAttach" for path, _, _ in calls)


def test_native_xui_registration_adopts_async_inbound_clone(monkeypatch):
    module = load_module()
    list_calls = 0

    class Session:
        def __init__(self, base, *args):
            self.base = base

        def login(self):
            pass

        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            nonlocal list_calls
            if path == "/panel/api/setting/all":
                return {}
            if path == "/panel/api/xray/":
                return {}
            if path == "/panel/api/nodes/list":
                return [{"id": 4, "name": "O3 test", "address": "192.0.2.10",
                         "port": 60123}]
            if path == "/panel/api/nodes/probe/4":
                return {"status": "online"}
            if path == "/panel/api/inbounds/list":
                list_calls += 1
                rows = [{"id": 1, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                         "protocol": "vless", "settings": "{}", "streamSettings": "{}"}]
                if list_calls > 1:
                    rows.append({"id": 2, "nodeId": 4, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                                 "protocol": "vless"})
                return rows
            if path == "/panel/api/hosts/list":
                return [{"inboundIds": [1], "hosts": ["edge.example.com:443"]}]
            if path == "/panel/api/inbounds/add":
                raise RuntimeError("port 443 already used by inbound #2")
            if path == "/panel/api/server/restartXrayService":
                return None
            raise AssertionError(path)

    class DB:
        def execute(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(module, "XUISession", Session)
    monkeypatch.setattr(module, "mark_management_switched", lambda *args: None)
    result = module.reconcile_xui_native(
        DB(), "zone-1",
        {"panel_id": "kovira", "base_url": "https://master/panel", "username": "u",
         "password": "p", "api_token": ""},
        {"panel_id": "kovira", "container": "o3-kovira-xui",
         "worker": {"scheme": "https", "address": "192.0.2.10", "port": 60123,
                    "base_path": "/o3-node/", "username": "wu", "password": "wp"},
         "body": {"name": "O3 test", "address": "192.0.2.10", "port": 60123}},
    )
    assert result["inbound_sync"]["expected"] == 1
    assert result["inbound_sync"]["present"] == 1


def test_native_xui_registration_skips_and_retires_informational_inbounds(monkeypatch):
    module = load_module()
    deleted = []

    class Session:
        def __init__(self, base, *args):
            self.base = base

        def login(self):
            pass

        def call(self, path, method="GET", value=None, form=False):
            if path.startswith("/panel/api/inbounds/update/"):
                return value
            if path == "/panel/api/setting/all":
                return {}
            if path == "/panel/api/xray/":
                return {}
            if path == "/panel/api/nodes/list":
                return [{"id": 4, "name": "O3 test", "address": "192.0.2.10",
                         "port": 60123}]
            if path == "/panel/api/nodes/probe/4":
                return {"status": "online"}
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 1, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                     "protocol": "vless"},
                    {"id": 9, "nodeId": None, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 1234,
                     "protocol": "vless"},
                    {"id": 2, "nodeId": 4, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 443,
                     "protocol": "vless"},
                    {"id": 10, "nodeId": 4, "sniffing": {"enabled": True, "metadataOnly": False, "routeOnly": True, "destOverride": ["http","tls","quic"]}, "enable": True, "port": 1234,
                     "protocol": "vless"},
                ]
            if path == "/panel/api/hosts/list":
                return [
                    {"inboundIds": [1], "hosts": ["edge.example.com:443"]},
                    {"inboundIds": [9], "hosts": ["127.0.0.1:1234"]},
                ]
            if path == "/panel/api/inbounds/del/10":
                deleted.append(10)
                return None
            if path == "/panel/api/server/restartXrayService":
                return None
            raise AssertionError(path)

    class DB:
        def execute(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(module, "XUISession", Session)
    monkeypatch.setattr(module, "mark_management_switched", lambda *args: None)
    result = module.reconcile_xui_native(
        DB(), "zone-1",
        {"panel_id": "kovira", "base_url": "https://master/panel", "username": "u",
         "password": "p", "api_token": ""},
        {"panel_id": "kovira", "container": "o3-kovira-xui",
         "worker": {"scheme": "https", "address": "192.0.2.10", "port": 60123,
                    "base_path": "/o3-node/", "username": "wu", "password": "wp"},
         "body": {"name": "O3 test", "address": "192.0.2.10", "port": 60123}},
    )
    assert deleted == [10]
    assert result["inbound_sync"]["expected"] == 1
    assert result["inbound_sync"]["retired"] == [
        {"id": 10, "port": 1234, "protocol": "vless"},
    ]
