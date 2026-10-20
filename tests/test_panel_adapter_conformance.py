import json
from pathlib import Path

import pytest

from o3_controller.client import PanelClient, PanelError, XUIClient, marzban_host_id
from o3_controller.config import PanelConfig
from o3_controller.panel_adapters import PanelResourceAdapter, adapter_capabilities
from o3_controller.panel_protocols import BatchMutation, ResourceProjection, missing_capabilities


FIXTURE = json.loads((Path(__file__).parent / "fixtures/panels/conformance.json").read_text())


@pytest.mark.parametrize("adapter", ["marzban", "pasarguard", "xui"])
def test_adapter_capability_fixture(adapter):
    expected = FIXTURE["adapters"][adapter]
    actual = adapter_capabilities(adapter)
    assert actual["resources"] == expected["resources"]
    assert actual["batch_mutation"] == expected["batch"]


def test_resource_adapter_implements_projection_and_batch_protocols():
    assert not missing_capabilities(PanelResourceAdapter, ResourceProjection)
    assert not missing_capabilities(PanelResourceAdapter, BatchMutation)


def test_safe_projection_is_identical_for_managed_adapters():
    class Client(PanelClient):
        def get(self, path):
            return {"users": [FIXTURE["unsafe_user"]], "total": 1}

    for adapter in ("marzban", "pasarguard"):
        config = PanelConfig(id=adapter, name=adapter, base_url="https://panel.test")
        result = PanelResourceAdapter(Client(config, token="token"), adapter).list_resource(
            "users", {"limit": 50, "offset": 0},
        )
        row = result["items"][0]
        assert row == {"id": 7, "username": "alice", "status": "active", "used_traffic": 42}
        assert not ({"password", "token", "proxy_settings"} & set(row))


def test_unknown_adapter_and_resource_degrade_to_read_only_error():
    config = PanelConfig(id="unknown", name="unknown", base_url="https://panel.test")
    adapter = PanelResourceAdapter(PanelClient(config, token="token"), "unknown")
    assert adapter.capabilities["resources"] == []
    with pytest.raises(PanelError, match="unsupported resource"):
        adapter.list_resource("users", {})


class RecordingManagedClient(PanelClient):
    def __init__(self, panel_id="managed"):
        super().__init__(PanelConfig(
            id=panel_id, name=panel_id, base_url="https://panel.test",
        ), token="token")
        self.calls = []
        self.hosts = {
            marzban_host_id("de", 0): {"remark": "DE", "is_disabled": False},
        }

    def request_json(self, path, *, method="GET", value=None):
        self.calls.append((method, path, value))
        return {"count": len((value or {}).get("ids") or [1])}

    def put_json(self, path, value):
        self.calls.append(("PUT", path, value))
        return {"ok": True}

    def delete(self, path):
        self.calls.append(("DELETE", path, None))
        return {"ok": True}

    def read_hosts(self, host_ids):
        return {key: dict(self.hosts[key]) for key in host_ids if key in self.hosts}

    def bulk_update_hosts(self, hosts):
        self.calls.append(("PUT", "/api/hosts", hosts))
        self.hosts.update(hosts)
        return {"count": len(hosts)}

    def get(self, path):
        if path == "/api/hosts":
            return {"de": [{"remark": "DE", "is_disabled": False}]}
        raise AssertionError(path)


class RecordingXUIClient(XUIClient):
    def __init__(self):
        super().__init__(PanelConfig(
            id="xui", name="xui", base_url="https://panel.test",
            panel_type="xui", api_token="token",
        ))
        self.calls = []

    def _inventory(self):
        return ([{
            "id": 7, "enable": True, "settings": json.dumps({"clients": [
                {"email": "alice", "enable": True},
            ]}),
        }], [{"groupId": "edge-a", "isDisabled": False}])

    def _post(self, path, value):
        self.calls.append((path, value))
        return {"ok": True}


@pytest.mark.parametrize(
    "resource,action,path",
    [
        (resource, action, path)
        for resource, actions in FIXTURE["mutations"]["pasarguard"].items()
        for action, path in actions.items()
    ],
)
def test_pasarguard_complete_native_mutation_fixture(resource, action, path):
    client = RecordingManagedClient("pasarguard")
    result = PanelResourceAdapter(client, "pasarguard").batch_action(
        resource, action, [7, 7], {"reason": "fixture"},
    )
    assert result["batch_mode"] == "native"
    assert result["requested"] == 1
    assert client.calls == [("POST", path, {"reason": "fixture", "ids": [7]})]


@pytest.mark.parametrize("action", FIXTURE["mutations"]["marzban"]["users"])
def test_marzban_complete_user_mutation_fixture(action):
    client = RecordingManagedClient("marzban")
    result = PanelResourceAdapter(client, "marzban", max_workers=1).batch_action(
        "users", action, ["alice"],
    )
    assert result["batch_mode"] == "bounded"
    method, path, payload = client.calls[0]
    if action in {"enable", "disable"}:
        assert (method, path) == ("PUT", "/api/user/alice")
        assert payload["status"] == ("active" if action == "enable" else "disabled")
    elif action == "delete":
        assert (method, path) == ("DELETE", "/api/user/alice")
    else:
        expected = "reset" if action == "reset" else "revoke_sub"
        assert (method, path) == ("POST", f"/api/user/alice/{expected}")


@pytest.mark.parametrize("action", FIXTURE["mutations"]["marzban"]["hosts"])
def test_marzban_complete_host_mutation_fixture(action):
    client = RecordingManagedClient("marzban")
    host_id = marzban_host_id("de", 0)
    result = PanelResourceAdapter(client, "marzban").batch_action(
        "hosts", action, [host_id],
    )
    assert result["batch_mode"] == "document"
    assert client.calls[0][0:2] == ("PUT", "/api/hosts")


@pytest.mark.parametrize(
    "resource,action",
    [
        (resource, action)
        for resource, actions in FIXTURE["mutations"]["xui"].items()
        for action in actions
    ],
)
def test_xui_complete_serialized_mutation_fixture(resource, action):
    client = RecordingXUIClient()
    selected = {"users": "alice", "hosts": "edge-a", "inbounds": 7}[resource]
    result = PanelResourceAdapter(client, "xui").batch_action(
        resource, action, [selected],
    )
    assert result["batch_mode"] == "serialized"
    # Enable is already the seeded state; disable must produce exactly one
    # shared-state write while enable remains an idempotent no-op.
    assert len(client.calls) == (1 if action == "disable" else 0)
