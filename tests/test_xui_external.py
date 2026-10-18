import json
import time

import pytest

from o3_controller.client import XUIClient
from o3_controller.config import PanelConfig
from o3_controller.routing import RoutingOrchestrator
from o3_controller.store import Store, utc_now


def test_xui_inventory_uses_enabled_listener_matching_host_port():
    class Client(XUIClient):
        def authenticate(self):
            self.authenticated = True

        def get(self, path):
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 1, "tag": "reality", "remark": "Reality", "enable": True,
                     "listen": "", "port": 8443, "protocol": "vless",
                     "streamSettings": {"network": "tcp", "security": "reality"}},
                    {"id": 2, "tag": "old", "remark": "Old", "enable": False,
                     "port": 8444, "protocol": "vless"},
                ]
            if path == "/panel/api/hosts/list":
                return [{"groupId": "g1", "remark": "DE", "hosts": ["edge.example.com:443"],
                         "port": 8443, "inboundIds": [1], "isDisabled": False}]
            raise AssertionError(path)

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example/path",
        panel_type="xui", external_target="198.51.100.9", external_slot=4,
    ))
    result = client.scan()
    assert result["errors"] == []
    assert [row["tag"] for row in result["cores"][0]["config"]["inbounds"]] == ["reality"]
    assert result["hosts"][0]["address"] == ["edge.example.com"]
    assert result["hosts"][0]["inbound_tag"] == "reality"


def test_xui_inventory_is_read_only_and_does_not_route_native_worker_copies():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.repair_input = []

        def authenticate(self):
            self.authenticated = True

        def get(self, path):
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 1, "tag": "reality", "enable": True,
                     "nodeId": None, "excludeFromSub": False,
                     "port": 8443, "protocol": "vless"},
                    {"id": 31, "tag": "n7-reality", "enable": True,
                     "nodeId": 7, "excludeFromSub": True,
                     "port": 8443, "protocol": "vless"},
                    # A user-owned remote inbound is not an O3 worker copy.
                    {"id": 32, "tag": "custom", "enable": True,
                     "nodeId": 7, "excludeFromSub": False,
                     "port": 9443, "protocol": "vless"},
                ]
            if path == "/panel/api/hosts/list":
                return [{"groupId": "g1", "hosts": ["edge.example.com"],
                         "port": 8443, "inboundIds": [1], "isDisabled": False}]
            raise AssertionError(path)

        def repair_native_inbound_clients(self, inbounds):
            raise AssertionError("inventory scans must not mutate native clients")

        def native_node_template(self):
            return {"runtime_settings": {}, "source_setting_keys": [],
                    "xray_template": {}, "panel_version": "v1"}

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    result = client.scan()

    assert [row["tag"] for row in result["cores"][0]["config"]["inbounds"]] == [
        "reality", "custom",
    ]
    assert result["panel"]["inbounds"] == 2
    assert result["panel"]["native_client_sync"] == {"status": "deferred"}


def test_xui_native_template_excludes_panel_identity_and_secrets():
    class Client(XUIClient):
        def authenticate(self):
            self.authenticated = True

        def _post_read(self, path, value):
            if path == "/panel/api/setting/all":
                return {
                    "timeLocation": "UTC",
                    "restartXrayOnClientDisable": True, "webListen": "0.0.0.0",
                    "tgBotToken": "secret", "webCertFile": "/master/fullchain.pem",
                    "subPath": "/master-sub/", "panelGuid": "master-guid",
                }
            if path == "/panel/api/xray/":
                return {"xraySetting": {"outbounds": [{"tag": "direct", "protocol": "freedom"}]}}
            raise AssertionError(path)

        def _request(self, path, method="GET", value=None, accept="application/json"):
            assert path == "/"
            return '<script>window.X_UI_CUR_VER="v3.9.0"</script>'

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    template = client.native_node_template()
    assert template["runtime_settings"] == {
        "timeLocation": "UTC",
        "restartXrayOnClientDisable": True,
    }
    assert "tgBotToken" not in template["runtime_settings"]
    assert "panelGuid" not in template["runtime_settings"]
    assert template["xray_template"]["outbounds"][0]["protocol"] == "freedom"
    assert template["panel_version"] == "v3.9.0"


def test_xui_native_template_is_reused_for_short_lived_inventory_reads():
    class Client(XUIClient):
        calls = 0

        def authenticate(self):
            self.authenticated = True

        def _post_read(self, path, value):
            type(self).calls += 1
            return {} if path == "/panel/api/setting/all" else {"xraySetting": {}}

        def _request(self, path, method="GET", value=None, accept="application/json"):
            type(self).calls += 1
            return '<script>window.X_UI_CUR_VER="v3.10.2"</script>'

    config = PanelConfig(
        id="native-cache", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    )
    Client(config).native_node_template()
    Client(config).native_node_template()

    # One settings request, one Xray request, one version document; the second
    # inventory read must not make three more master-panel calls.
    assert Client.calls == 3


def test_xui_native_scan_reconciles_added_and_deleted_worker_clients():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.updates = []

        def _post(self, path, value):
            self.updates.append((path, value))
            return {}

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    desired = [
        {"email": "kept", "id": "one", "enable": True},
        {"email": "added", "id": "two", "enable": True},
    ]
    result = client.repair_native_inbound_clients([
        {"id": 1, "nodeId": None, "tag": "in-443-tcp", "port": 443,
         "protocol": "vless", "settings": {"clients": desired}},
        {"id": 31, "nodeId": 7, "tag": "n7-in-443-tcp", "port": 443,
         "protocol": "vless", "excludeFromSub": True,
         "settings": json.dumps({"clients": [
             {"email": "kept", "id": "one", "enable": True},
             {"email": "deleted", "id": "old", "enable": True},
         ]})},
        # A user-owned node inbound is intentionally outside O3 repair scope.
        {"id": 32, "nodeId": 7, "tag": "custom", "port": 8443,
         "protocol": "vless", "excludeFromSub": False,
         "settings": {"clients": []}},
    ])

    assert result == {"checked": 1, "updated": 1, "errors": []}
    assert client.updates == [
        ("/panel/api/clients/bulkDetach", {
            "emails": ["deleted"], "inboundIds": [31],
        }),
        ("/panel/api/clients/bulkAttach", {
            "emails": ["added"], "inboundIds": [31],
        }),
    ]


def test_xui_native_scan_replaces_changed_worker_client_in_bulk():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.updates = []

        def _post(self, path, value):
            self.updates.append((path, value))
            return {}

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    result = client.repair_native_inbound_clients([
        {"id": 1, "nodeId": None, "tag": "in-443-tcp", "port": 443,
         "protocol": "vless", "settings": {"clients": [
             {"email": "changed", "id": "one", "enable": False},
         ]}},
        {"id": 31, "nodeId": 7, "tag": "n7-in-443-tcp", "port": 443,
         "protocol": "vless", "excludeFromSub": True,
         "settings": {"clients": [
             {"email": "changed", "id": "one", "enable": True},
         ]}},
    ])

    assert result == {"checked": 1, "updated": 1, "errors": []}
    assert client.updates == [
        ("/panel/api/clients/bulkDetach", {
            "emails": ["changed"], "inboundIds": [31],
        }),
        ("/panel/api/clients/bulkAttach", {
            "emails": ["changed"], "inboundIds": [31],
        }),
    ]


def test_xui_native_scan_groups_identical_worker_client_repairs():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.updates = []

        def _post(self, path, value):
            self.updates.append((path, value))
            return {}

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    source = {"id": 1, "nodeId": None, "tag": "in-443", "port": 443,
              "protocol": "vless", "settings": {"clients": [
                  {"email": "new", "id": "one", "enable": True},
              ]}}
    workers = [
        {"id": inbound_id, "nodeId": node_id, "tag": f"n{node_id}-in-443",
         "port": 443, "protocol": "vless", "excludeFromSub": True,
         "settings": {"clients": []}}
        for inbound_id, node_id in ((31, 7), (41, 8), (51, 9))
    ]

    result = client.repair_native_inbound_clients([source, *workers])

    assert result == {"checked": 3, "updated": 3, "errors": []}
    assert client.updates == [
        ("/panel/api/clients/bulkAttach", {
            "emails": ["new"], "inboundIds": [31, 41, 51],
        }),
    ]


def test_xui_fingerprint_detects_source_client_changes_but_not_worker_drift():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.source_clients = [{"email": "first", "id": "one", "enable": True}]
            self.worker_clients = []

        def authenticate(self):
            return None

        def _inventory(self):
            return ([
                {"id": 1, "nodeId": None, "tag": "in-443", "port": 443,
                 "protocol": "vless", "settings": {"clients": self.source_clients}},
                {"id": 31, "nodeId": 7, "tag": "n7-in-443", "port": 443,
                 "protocol": "vless", "excludeFromSub": True,
                 "settings": {"clients": self.worker_clients}},
            ], [])

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    initial = client.fingerprint()
    client.worker_clients = [{"email": "worker-only", "id": "stale"}]
    assert client.fingerprint() == initial
    client.source_clients.append({"email": "new", "id": "two", "enable": True})
    assert client.fingerprint() != initial


def test_xui_native_scan_ignores_storage_timestamps_and_default_encoding():
    class Client(XUIClient):
        def _post(self, path, value):
            raise AssertionError((path, value))

    client = Client(PanelConfig(
        id="native", name="Native", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="native",
    ))
    result = client.repair_native_inbound_clients([
        {"id": 1, "nodeId": None, "tag": "in-443-tcp", "port": 443,
         "protocol": "vless", "settings": {"clients": [
             {"email": "same", "id": "one", "enable": True,
              "flow": "", "updated_at": 1},
         ]}},
        {"id": 31, "nodeId": 7, "tag": "n7-in-443-tcp", "port": 443,
         "protocol": "vless", "excludeFromSub": True,
         "settings": {"clients": [
             {"email": "same", "id": "one", "enable": True,
              "flow": None, "password": "generated-but-unused",
              "resetDay": 0, "updated_at": 2},
         ]}},
    ])

    assert result == {"checked": 1, "updated": 0, "errors": []}


def test_xui_external_scan_never_mutates_node_inbounds():
    class Client(XUIClient):
        def _post(self, path, value):
            raise AssertionError((path, value))

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example",
        panel_type="xui", xui_node_mode="external",
    ))
    assert client.repair_native_inbound_clients([
        {"id": 2, "nodeId": 9, "excludeFromSub": True,
         "settings": {"clients": [{"email": "stale"}]}},
    ]) == {"checked": 0, "updated": 0, "errors": []}


def test_panel_registry_accepts_native_xui_without_external_target(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,cell_id,
                enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("sv1", 1, "Server 1", "physical", "192.0.2.10",
             "http://192.0.2.10:63003", "token", "cell-1", 1, now, now),
        )
        db.execute(
            """INSERT INTO o3_panel_node_registrations
               (zone_id,panel_id,container_name,remote_node_id,remote_name,
                management_port,updated_at) VALUES (?,?,?,?,?,?,?)""",
            ("sv1", "native-xui", "worker", "1", "O3 worker", 60001, now),
        )
        db.execute(
            """INSERT INTO controller_zone_current
               (zone_id,status,collected_at_ms,observability_present,metering_present,
                payload_json) VALUES (?,?,?,?,?,?)""",
            ("sv1", "connected", int(time.time() * 1000), 1, 0,
             json.dumps({"observability": {"panels": [{
                 "panel_id": "native-xui", "running": 1, "healthy": 1, "missing": 0,
             }]}})),
        )
    panel = store.upsert_panel({
        "id": "native-xui", "name": "Native", "base_url": "https://panel.example",
        "panel_type": "xui", "xui_node_mode": "native",
        "xui_node_zone_ids": ["sv1"],
        "username": "admin", "password": "secret",
    })
    assert panel["xui_node_mode"] == "native"
    assert panel["external_target"] is None
    config = store.panel_config("native-xui")
    assert config is not None and config.xui_node_mode == "native"

    # Historical append-only placement could retain zones after their rows
    # were retired or deleted. Reconciliation must prune those old IDs.
    with store.connect() as db:
        db.execute(
            "UPDATE panel_registry SET xui_node_zone_ids=? WHERE panel_id=?",
            (json.dumps(["sv1", "retired-zone", "deleted-zone"]), "native-xui"),
        )

    store.upsert_zone({
        "id": "sv2", "node_number": 2, "name": "Server 2",
        "role": "physical", "address": "192.0.2.20",
        "api_url": "http://192.0.2.20:63003", "api_token": "token-2",
        "cell_id": "cell-1",
    })
    store.upsert_zone({
        "id": "warm-drained", "node_number": 3, "name": "Warm backup",
        "role": "physical", "address": "192.0.2.30",
        "api_url": "http://192.0.2.30:63003", "api_token": "token-3",
        "cell_id": "cell-1",
    })
    with store.connect() as db:
        db.execute(
            "UPDATE o3_zones SET lifecycle_state='drained' WHERE zone_id=?",
            ("warm-drained",),
        )
    assert store.ensure_native_xui_zone_membership("sv2") == ["native-xui"]
    assert store.ensure_native_xui_zone_membership("sv2") == []
    config = store.panel_config("native-xui")
    assert config is not None
    assert config.xui_node_zone_ids == ("sv1", "sv2")
    # Placement is recorded before rendering, but routing remains gated on a
    # successful native-node registration.
    assert store.native_xui_registered_zones() == {"native-xui": {"sv1"}}


def test_panel_registry_native_canary_preserves_external_route(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = utc_now()
    with store.connect() as db:
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,cell_id,
                enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("sv1", 1, "Server 1", "physical", "192.0.2.10",
             "http://192.0.2.10:63003", "token", "cell-1", 1, now, now),
        )
    panel = store.upsert_panel({
        "id": "canary-xui", "name": "Canary", "base_url": "https://panel.example",
        "panel_type": "xui", "xui_node_mode": "native-canary",
        "external_target": "198.51.100.9", "external_slot": 4,
        "xui_node_zone_ids": ["sv1"],
        "username": "admin", "password": "secret",
    })
    assert panel["xui_node_mode"] == "native-canary"
    assert panel["external_target"] == "198.51.100.9"
    assert panel["external_slot"] == 4
    assert panel["xui_node_zone_ids"] == ["sv1"]

    with pytest.raises(ValueError, match="registered before promotion"):
        store.upsert_panel({"xui_node_mode": "native"}, "canary-xui")


def test_xui_inventory_keeps_custom_hosts_without_unique_inbound():
    class Client(XUIClient):
        def authenticate(self):
            self.authenticated = True

        def get(self, path):
            if path == "/panel/api/inbounds/list":
                return [
                    {"id": 1, "tag": "one", "remark": "Inbound one", "enable": True,
                     "port": 8443, "protocol": "vless"},
                    {"id": 2, "tag": "two", "remark": "Inbound two", "enable": True,
                     "port": 8444, "protocol": "vless"},
                ]
            if path == "/panel/api/hosts/list":
                return [
                    {"groupId": "version", "remark": "v5.0",
                     "hosts": ["127.0.0.1:1234"], "port": 1234,
                     "inboundIds": [1, 2], "isDisabled": False},
                    {"groupId": "empty", "remark": "Announcement",
                     "hosts": [], "port": None, "inboundIds": [], "isDisabled": False},
                ]
            raise AssertionError(path)

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example/path",
        panel_type="xui", external_target="198.51.100.9", external_slot=4,
    ))
    result = client.scan()

    assert result["errors"] == []
    assert [row["id"] for row in result["hosts"]] == ["version", "empty"]
    assert result["hosts"][0]["remark"] == "v5.0"
    assert result["hosts"][0]["inbound_tag"] is None
    assert result["hosts"][0]["_xui_inbound_tags"] == ["one", "two"]
    assert result["hosts"][0]["_xui_routable"] is False
    assert result["hosts"][1]["address"] == []
    assert result["hosts"][1]["_xui_routable"] is False


def test_xui_host_can_read_and_update_unmatched_custom_group():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.group = {"groupId": "meta", "remark": "v1.0",
                          "hosts": ["127.0.0.1:1234"], "port": 1234,
                          "inboundIds": [], "isDisabled": False}

        def get(self, path):
            if path == "/panel/api/hosts/get/meta":
                return dict(self.group)
            if path == "/panel/api/inbounds/list":
                return [{"id": 1, "tag": "reality", "enable": True, "port": 8443}]
            if path == "/panel/api/hosts/list":
                return [dict(self.group)]
            raise AssertionError(path)

        def _post(self, path, value):
            self.group = dict(value)
            return []

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example",
        panel_type="xui", external_target="198.51.100.9", external_slot=4,
    ))
    assert client.host("meta")["inbound_tag"] is None
    updated = client.update_host("meta", {"port": 1235})
    assert updated["port"] == 1235
    assert client.group["hosts"] == ["127.0.0.1:1235"]


def test_xui_host_update_rewrites_group_and_embedded_host_ports():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.group = {
                "groupId": "g1", "remark": "DE",
                "hosts": ["edge.example.com:8443", "[2001:db8::1]:8443"],
                "port": 8443, "inboundIds": [1], "isDisabled": False,
            }

        def get(self, path):
            if path == "/panel/api/hosts/get/g1":
                return dict(self.group)
            if path == "/panel/api/inbounds/list":
                return [{"id": 1, "tag": "reality", "remark": "DE",
                         "enable": True, "port": 8443}]
            if path == "/panel/api/hosts/list":
                return [dict(self.group)]
            raise AssertionError(path)

        def _post(self, path, value):
            assert path == "/panel/api/hosts/update/g1"
            self.group = dict(value)
            return []

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example",
        panel_type="xui", external_target="198.51.100.9", external_slot=4,
    ))
    updated = client.update_host("g1", {"port": 30811})
    assert updated["port"] == 30811
    assert client.group["hosts"] == [
        "edge.example.com:30811", "[2001:db8::1]:30811",
    ]


def test_xui_version_update_changes_only_group_remark():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.group = {"groupId": "g1", "remark": "5.0", "hosts": ["v.test:443"],
                          "port": 443, "inboundIds": [1], "isDisabled": False}

        def get(self, path):
            if path == "/panel/api/hosts/get/g1":
                return dict(self.group)
            if path == "/panel/api/inbounds/list":
                return [{"id": 1, "tag": "meta", "enable": True, "port": 443}]
            raise AssertionError(path)

        def _post(self, path, value):
            self.group = dict(value)
            return []

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example",
        panel_type="xui", external_target="198.51.100.9", external_slot=4,
    ))
    client.update_version_host("g1", "5.1")
    assert client.group["remark"] == "5.1"
    assert client.group["hosts"] == ["v.test:443"]


def test_xui_version_update_can_target_one_inbound_in_a_shared_host_group():
    class Client(XUIClient):
        def __init__(self, config):
            super().__init__(config)
            self.inbounds = [
                {"id": 20, "tag": "info-title", "remark": "Info", "port": 8090},
                {"id": 26, "tag": "version-title", "remark": "Version 5.0", "port": 1234},
            ]

        def get(self, path):
            if path == "/panel/api/inbounds/list":
                return [dict(row) for row in self.inbounds]
            if path == "/panel/api/hosts/list":
                return [{"groupId": "info", "remark": "info", "inboundIds": [20, 26]}]
            raise AssertionError(path)

        def _post(self, path, value):
            assert path == "/panel/api/inbounds/update/26"
            assert value["id"] == 26
            self.inbounds[1] = dict(value)
            return value

    client = Client(PanelConfig(
        id="external", name="External", base_url="https://panel.example",
        panel_type="xui", external_target="198.51.100.9", external_slot=4,
    ))
    assert client.host("xui-inbound:26")["remark"] == "Version 5.0"
    client.update_version_host("xui-inbound:26", "Version 5.1")
    assert client.inbounds[0]["remark"] == "Info"
    assert client.inbounds[1]["remark"] == "Version 5.1"


def test_external_panel_is_planned_directly_to_relay_without_physical_zone(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = utc_now()
    with store.connect() as db:
        db.execute(
            "INSERT INTO scans(id,started_at,finished_at,status) VALUES (1,?,?,?)",
            (now, now, "ok"),
        )
        db.execute(
            """INSERT INTO panel_registry
               (panel_id,panel_number,name,base_url,panel_type,external_target,external_slot,
                verify_tls,timeout_seconds,enabled,deleted,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("external", 8, "External", "https://panel.example", "xui",
             "198.51.100.9", 4, 1, 15, 1, 0, now, now),
        )
        db.execute(
            "INSERT INTO inbound_registry VALUES (?,?,?,?,?,?)",
            ("external", "xui", "reality", 7, now, now),
        )
        payload = json.dumps({"tag": "reality", "panel_number": 8, "inbound_number": "07"})
        db.execute(
            "INSERT INTO inbounds VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (1, "external", "xui", "3x-ui", "reality", "0.0.0.0", 8443,
             "vless", "tcp", "reality", payload),
        )
        db.execute(
            "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?)",
            (1, "external", "group", "DE", "edge.example.com", 8443,
             "reality", json.dumps({"is_disabled": False})),
        )
        db.execute(
            """INSERT INTO o3_zones
               (zone_id,node_number,name,role,address,api_url,api_token,enabled,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("relay1", None, "Relay", "relay", "relay.example.com",
             "http://192.0.2.1:30000", "token", 1, now, now),
        )
    run_id = store.begin_probe_run(7, 1500)
    store.save_probe_result(run_id, "relay1", "external:external:07", {
        "sent": 7, "received": 7, "loss_pct": 0, "min_ms": 8,
        "average_ms": 9, "median_ms": 9, "p95_ms": 10, "max_ms": 10,
    })
    store.finish_probe_run(run_id, "ok")

    result = RoutingOrchestrator(store).build_plan(run_id)
    assignment = result["assignments"][0]
    assert assignment["destination_type"] == "external"
    assert assignment["physical_zone"] == "external:external"
    assert assignment["destination_address"] == "198.51.100.9"
    assert assignment["destination_port"] == 8443
    assert assignment["public_port"] == 34807
