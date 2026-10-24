from dataclasses import replace

from o3_controller.config import PanelConfig
from o3_controller import maintenance


def test_o3_node_name_contract_is_narrow():
    assert maintenance.is_o3_node({"name": "O3 Server 7 sv7"})
    assert maintenance.is_o3_node({"name": "O3 Server 7 sv7 · core 62"})
    assert maintenance.is_o3_node({"name": "O3 CCX23 sv10"})
    assert maintenance.is_o3_node({"name": "o3-sv10-203.0.113.17"})
    assert maintenance.is_o3_node({"name": "o3-sv10-203.0.113.17 · core 62"})
    assert maintenance.is_o3_node({"name": "O3 o3-sv10-203.0.113.17 · core 62"})
    assert not maintenance.is_o3_node({"name": "Original sv7"})
    assert not maintenance.is_o3_node({"name": "O3 custom node"})


def test_cleanup_removes_only_unowned_o3_nodes(monkeypatch):
    config = PanelConfig(
        id="panel", name="Panel", base_url="https://panel",
        username="admin", password="secret", verify_tls=False,
    )

    class Store:
        forgotten = []

        def desired_panel_node_ids(self):
            return {"panel": {"1"}}

        def panel_configs(self):
            return (config,)

        def forget_panel_node_registration(self, panel_id, node_id):
            self.forgotten.append((panel_id, node_id))

    class Client:
        deleted = []

        def __init__(self, value):
            assert value.timeout_seconds == 90

        def authenticate(self):
            pass

        def get(self, path):
            return [
                {"id": 1, "name": "O3 Server 1 sv1"},
                {"id": 2, "name": "O3 Old server sv4"},
                {"id": 3, "name": "Customer node"},
            ]

        def delete(self, path):
            self.deleted.append(path)

    monkeypatch.setattr(maintenance, "PanelClient", Client)
    store = Store()
    result = maintenance.cleanup_orphan_panel_nodes(store)
    assert result["status"] == "ok"
    assert Client.deleted == ["/api/node/2"]
    assert store.forgotten == [("panel", "2")]


def test_cleanup_can_be_scoped_to_one_panel(monkeypatch):
    configs = tuple(
        PanelConfig(
            id=panel_id, name=panel_id, base_url=f"https://{panel_id}",
            username="admin", password="secret", verify_tls=False,
        )
        for panel_id in ("target", "unrelated")
    )

    class Store:
        forgotten = []

        def desired_panel_node_ids(self):
            return {}

        def panel_configs(self):
            return configs

        def forget_panel_node_registration(self, panel_id, node_id):
            self.forgotten.append((panel_id, node_id))

    class Client:
        visited = []

        def __init__(self, value):
            self.panel_id = value.id

        def authenticate(self):
            self.visited.append(self.panel_id)

        def get(self, path):
            return []

    monkeypatch.setattr(maintenance, "PanelClient", Client)

    result = maintenance.cleanup_orphan_panel_nodes(Store(), {"target"})

    assert result["status"] == "ok"
    assert Client.visited == ["target"]


def test_cleanup_preserves_node_with_active_deterministic_zone_identity(monkeypatch):
    config = PanelConfig(
        id="panel", name="Panel", base_url="https://panel",
        username="admin", password="secret", verify_tls=False,
    )

    class Store:
        forgotten = []

        def desired_panel_node_ids(self):
            # A staged registration has not reached the durable ledger yet.
            return {}

        def zone_connections(self):
            return [{
                "zone_id": "node-51c01407", "role": "physical",
                "lifecycle_state": "active", "observed_ipv4": "167.233.212.152",
            }]

        def panel_configs(self):
            return (config,)

        def forget_panel_node_registration(self, panel_id, node_id):
            self.forgotten.append((panel_id, node_id))

    class Client:
        deleted = []

        def __init__(self, value):
            pass

        def authenticate(self):
            pass

        def get(self, path):
            return [{
                "id": 249,
                "name": "o3-node-51c01407-167.233.212.152 · core 1",
            }]

        def delete(self, path):
            self.deleted.append(path)

    monkeypatch.setattr(maintenance, "PanelClient", Client)
    store = Store()
    result = maintenance.cleanup_orphan_panel_nodes(store)

    assert result["status"] == "ok"
    assert Client.deleted == []
    assert store.forgotten == []


def test_cleanup_native_xui_removes_only_hidden_orphan_workers(monkeypatch):
    config = PanelConfig(
        id="kovira", name="Kovira", base_url="https://panel",
        username="admin", password="secret", verify_tls=False,
        panel_type="xui",
    )

    class Store:
        forgotten = []

        def desired_panel_node_ids(self):
            return {"kovira": {"12"}}

        def panel_configs(self):
            return (config,)

        def forget_panel_node_registration(self, panel_id, node_id):
            self.forgotten.append((panel_id, node_id))

    class Client:
        posted = []

        def authenticate(self):
            pass

        def get(self, path):
            if path.endswith("/nodes/list"):
                return [
                    {"id": 12, "name": "O3 node-current-192.0.2.12"},
                    {"id": 6, "name": "O3 Server 9 sv9"},
                    {"id": 99, "name": "Customer node"},
                ]
            return [
                {"id": 600, "nodeId": 6, "excludeFromSub": True},
                {"id": 9900, "nodeId": 99, "excludeFromSub": False},
            ]

        def _post(self, path, value):
            self.posted.append((path, value))

    client = Client()
    monkeypatch.setattr(maintenance, "panel_client", lambda value: client)

    store = Store()
    result = maintenance.cleanup_orphan_panel_nodes(store)

    assert result["status"] == "ok"
    assert client.posted == [
        ("/panel/api/inbounds/bulkDel", {"ids": [600]}),
        ("/panel/api/nodes/del/6", {}),
    ]
    assert store.forgotten == [("kovira", "6")]


def test_cleanup_native_xui_refuses_subscription_visible_inbounds(monkeypatch):
    config = PanelConfig(
        id="kovira", name="Kovira", base_url="https://panel",
        username="admin", password="secret", verify_tls=False,
        panel_type="xui",
    )

    class Store:
        forgotten = []

        def desired_panel_node_ids(self):
            return {"kovira": set()}

        def panel_configs(self):
            return (config,)

        def forget_panel_node_registration(self, panel_id, node_id):
            self.forgotten.append((panel_id, node_id))

    class Client:
        posted = []

        def authenticate(self):
            pass

        def get(self, path):
            if path.endswith("/nodes/list"):
                return [{"id": 6, "name": "O3 Server 9 sv9"}]
            return [{"id": 600, "nodeId": 6, "excludeFromSub": False}]

        def _post(self, path, value):
            self.posted.append((path, value))

    client = Client()
    monkeypatch.setattr(maintenance, "panel_client", lambda value: client)

    store = Store()
    result = maintenance.cleanup_orphan_panel_nodes(store)

    assert result["status"] == "partial"
    assert client.posted == []
    assert store.forgotten == []
    assert "subscription-visible" in result["failures"][0]["error"]
