import json
from pathlib import Path

import pytest

from o3_controller.client import PanelClient, PanelError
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
