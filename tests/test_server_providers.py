import json

import pytest

from o3_controller.server_providers import (
    GcoreCloudAdapter, HetznerCloudAdapter, HostkeyAdapter,
    ServerProviderError, ServerProviderRegistry,
)
from o3_controller.store import Store


class FakeAdapter:
    def __init__(self, token, project_id="", *, proxy_url=""):
        self.token = token
        self.project_id = project_id
        self.proxy_url = proxy_url

    def inventory(self):
        if self.token == "bad":
            raise ServerProviderError("denied")
        return {"projects": [{"id": self.project_id or "p", "name": "Project", "status": "active"}],
                "servers": [{"id": "s", "name": "Server", "status": "running", "addresses": ["192.0.2.1"]}]}


@pytest.fixture
def registry(tmp_path):
    store = Store(tmp_path / "test.sqlite3")
    return ServerProviderRegistry(store, {kind: FakeAdapter for kind in ("hetzner", "gcore", "hostkey")})


def test_crud_redacts_credentials_and_blank_update_preserves_token(registry):
    provider = registry.create({"name": "Production", "type": "hetzner", "api_token": "private"})
    assert provider["token_configured"] is True
    assert "private" not in json.dumps(provider)
    assert registry.token(provider["id"]) == "private"
    updated = registry.update(provider["id"], {"name": "Primary", "api_token": ""})
    assert updated["name"] == "Primary"
    assert registry.token(provider["id"]) == "private"
    registry.delete(provider["id"])
    assert registry.list() == []


def test_project_field_is_gcore_only_and_credentials_are_unique(registry):
    with pytest.raises(ValueError):
        registry.create({"name": "Wrong", "type": "hetzner", "api_token": "x", "project_id": "1"})
    registry.create({"name": "One", "type": "gcore", "api_token": "x", "project_id": "1"})
    with pytest.raises(ValueError):
        registry.create({"name": "Duplicate", "type": "gcore", "api_token": "x", "project_id": "1"})


def test_test_does_not_persist_inventory_but_sync_does(registry):
    provider = registry.create({"name": "Cloud", "type": "gcore", "api_token": "good", "project_id": "7"})
    result = registry.test(provider["id"])
    assert result["inventory"]["servers"][0]["name"] == "Server"
    assert registry.list()[0]["server_count"] == 0
    synced = registry.sync(provider["id"])
    assert synced["project_count"] == 1
    assert synced["server_count"] == 1
    assert synced["last_test_status"] == "ok"


def test_failed_test_records_safe_status(registry):
    provider = registry.create({"name": "Cloud", "type": "hostkey", "api_token": "bad"})
    with pytest.raises(ServerProviderError):
        registry.test(provider["id"])
    failed = registry.list()[0]
    assert failed["last_test_status"] == "failed"
    assert failed["last_test_error"] == "denied"


def test_failed_sync_preserves_last_inventory(registry):
    provider = registry.create({"name": "Cloud", "type": "hostkey", "api_token": "good"})
    registry.sync(provider["id"])
    registry.update(provider["id"], {"api_token": "bad"})
    with pytest.raises(ServerProviderError):
        registry.sync(provider["id"])
    failed = registry.list()[0]
    assert failed["server_count"] == 1
    assert failed["last_test_status"] == "failed"


def test_server_proxy_is_redacted_used_and_clearable(registry):
    provider = registry.create({
        "name": "Proxied", "type": "hetzner", "api_token": "private",
        "proxy_url": "https://user:secret@proxy.example:8443",
    })
    assert provider["proxy_configured"] is True
    assert provider["proxy_hint"] == "HTTPS · proxy.example:8443"
    assert "secret" not in json.dumps(provider)
    assert registry.secrets(provider["id"])["proxy_url"].endswith("@proxy.example:8443")
    assert registry._inventory(registry._row(provider["id"]))["projects"]
    cleared = registry.update(provider["id"], {"clear_proxy": True})
    assert cleared["proxy_configured"] is False


def test_hetzner_adapter_paginates_and_normalizes():
    calls = []
    def request(url, **kwargs):
        calls.append((url, kwargs))
        if "page=1" in url:
            return {"servers": [{"id": 1, "name": "h1", "status": "running",
                    "public_net": {"ipv4": {"ip": "192.0.2.2"}},
                    "server_type": {"name": "ccx23", "cores": 4, "memory": 16, "disk": 160}}],
                    "meta": {"pagination": {"next_page": 2}}}
        return {"servers": [], "meta": {"pagination": {"next_page": None}}}
    inventory = HetznerCloudAdapter("token", request).inventory()
    assert len(calls) == 2
    assert calls[0][1]["headers"]["Authorization"] == "Bearer token"
    assert inventory["servers"][0]["addresses"] == ["192.0.2.2"]


def test_gcore_uses_apikey_scheme_and_optional_project_filter():
    def request(url, **kwargs):
        assert kwargs["headers"]["Authorization"] == "apikey token"
        return {"results": [{"id": 1, "name": "A", "state": "ACTIVE"}, {"id": 2, "name": "B"}]}
    inventory = GcoreCloudAdapter("token", "2", request).inventory()
    assert [project["id"] for project in inventory["projects"]] == ["2"]


def test_hostkey_exchanges_key_and_uses_session_token():
    calls = []
    def request(url, **kwargs):
        calls.append((url, kwargs.get("form")))
        if url.endswith("auth.php"):
            return {"result": {"token": "session", "servers": [12]}}
        if url.endswith("projects.php"):
            return {"data": [{"id": 4, "name": "P"}]}
        if kwargs["form"]["action"] == "list":
            return {"result": "OK", "servers": [12]}
        return {"result": "OK", "server_data": {"id": 12, "status": "rent", "project_ids": [4], "type": "VPS"},
                "location": {"dc_location": "NL"}, "IP": [{"IP": "192.0.2.3"}]}
    inventory = HostkeyAdapter("api-key", request).inventory()
    assert calls[0][1]["key"] == "api-key"
    assert calls[1][1]["token"] == "session"
    assert calls[2][1] == {"action": "list", "token": "session"}
    assert calls[3][1]["action"] == "show"
    assert inventory["servers"][0]["addresses"] == ["192.0.2.3"]


def test_hostkey_retains_legacy_flat_expanded_response_support():
    def request(url, **kwargs):
        if url.endswith("auth.php"):
            return {"token": "session"}
        if url.endswith("projects.php"):
            return {"data": []}
        return {"servers": [{"id": 12, "name_server": "hk", "status": "rent",
                             "project_ids": [], "ip": [{"ip": "192.0.2.3"}]}]}

    inventory = HostkeyAdapter("api-key", request).inventory()
    assert inventory["servers"][0]["name"] == "hk"
    assert inventory["servers"][0]["addresses"] == ["192.0.2.3"]
