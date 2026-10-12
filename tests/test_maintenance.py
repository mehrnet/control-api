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
