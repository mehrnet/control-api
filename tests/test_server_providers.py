import json

import pytest

from o3_controller.server_providers import (
    GcoreCloudAdapter, HetznerCloudAdapter, HostkeyAdapter, OpenStackAdapter,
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
    assert len(calls) == 3
    assert calls[-1][0].endswith("/server_types?per_page=50")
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


def test_openstack_application_credentials_discover_multiple_regions():
    auth_calls = []

    def request(url, **kwargs):
        if url.endswith("/auth/tokens"):
            auth_calls.append(kwargs["json_body"])
            return ({"token": {"project": {"id": "p1", "name": "Primary"}, "catalog": [{
                "type": "compute", "endpoints": [
                    {"interface": "public", "region_id": "DE", "url": "https://de.compute/v2.1/p1"},
                    {"interface": "public", "region_id": "FI", "url": "https://fi.compute/v2.1/p1"},
                    {"interface": "internal", "region_id": "DE", "url": "https://internal.compute/v2.1/p1"},
                ],
            }]}}, {"X-Subject-Token": "subject-token"})
        region = "DE" if url.startswith("https://de.") else "FI"
        return {"servers": [{"id": "same-id", "name": region, "status": "ACTIVE",
                             "addresses": {"public": [{"addr": f"192.0.2.{1 if region == 'DE' else 2}"}]}}]}

    adapter = OpenStackAdapter(
        {"auth_url": "https://identity.example/v3", "auth_type": "application_credential",
         "application_credential_id": "app-id", "interface": "public", "region_allowlist": []},
        {"application_credential_secret": "secret"}, request,
    )
    inventory = adapter.inventory()
    assert inventory["regions"] == ["DE", "FI"]
    assert len({server["id"] for server in inventory["servers"]}) == 2
    assert {server["project_id"] for server in inventory["servers"]} == {"DE:p1", "FI:p1"}
    credential = auth_calls[0]["auth"]["identity"]["application_credential"]
    assert credential == {"id": "app-id", "secret": "secret"}


def test_openstack_password_auth_and_region_allowlist():
    seen = {"urls": []}

    def request(url, **kwargs):
        seen["urls"].append(url)
        if url.endswith("/auth/tokens"):
            seen.update(kwargs["json_body"])
            return ({"token": {"project": {"id": "p1", "name": "Primary"}, "catalog": [{
                "type": "compute", "endpoints": [
                    {"interface": "public", "region_id": "DE", "url": "https://de.compute/v2.1/p1"},
                    {"interface": "public", "region_id": "FI", "url": "https://fi.compute/v2.1/p1"},
                ],
            }]}}, {"x-subject-token": "subject-token"})
        assert url.startswith("https://fi.compute")
        return {"servers": []}

    inventory = OpenStackAdapter(
        {"auth_url": "https://identity.example", "auth_type": "password", "username": "operator",
         "user_domain": "Default", "project_name": "service", "project_domain": "Default",
         "interface": "public", "region_allowlist": ["FI"]}, {"password": "private"}, request,
    ).inventory()
    assert inventory["regions"] == ["FI"]
    assert seen["urls"][0] == "https://identity.example/identity/v3/auth/tokens"
    assert seen["auth"]["identity"]["password"]["user"]["name"] == "operator"
    assert seen["auth"]["scope"]["project"]["name"] == "service"


def test_openstack_password_auth_discovers_single_project_after_bad_scope():
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/servers/detail"):
            return {"servers": []}
        if url.endswith("/auth/projects"):
            return {"projects": [{"id": "real-project", "name": "PCP-REAL"}]}
        auth = kwargs["json_body"]["auth"]
        if "scope" not in auth:
            return ({"token": {}}, {"X-Subject-Token": "unscoped"})
        if auth["scope"]["project"].get("id") == "real-project":
            return ({"token": {"project": {"id": "real-project", "name": "PCP-REAL"},
                     "catalog": [{"type": "compute", "endpoints": [{"interface": "public",
                     "region_id": "dc4-a", "url": "https://compute.example/v2.1/real-project"}]}]}},
                    {"X-Subject-Token": "scoped"})
        raise ServerProviderError("The request you have made requires authentication.")

    adapter = OpenStackAdapter(
        {"auth_url": "https://identity.example/identity/v3", "auth_type": "password",
         "username": "PCU-USER", "user_domain": "Default", "project_name": "PCU-USER",
         "project_domain": "Default", "interface": "public"}, {"password": "private"}, request,
    )
    inventory = adapter.inventory()
    assert inventory["projects"] == [{"id": "dc4-a:real-project", "project_id": "real-project",
                                      "name": "PCP-REAL", "region": "dc4-a", "status": "active"}]
    assert any(url.endswith("/auth/projects") for url, _ in calls)


def test_openstack_registry_stores_structured_credentials_and_tests_without_persisting(tmp_path):
    class OpenStackFake:
        def __init__(self, config, credentials, *, proxy_url=""):
            assert config["auth_url"] == "https://identity.example/v3"
            assert credentials["application_credential_secret"] == "secret"

        def inventory(self):
            return {"regions": ["DE", "FI"], "projects": [{"id": "p"}], "servers": [{"id": "s"}]}

        def catalog(self):
            return {"categories": [{"id": "servers", "label": "Servers"}],
                    "metrics": {"supported": False}}

    registry = ServerProviderRegistry(Store(tmp_path / "openstack.sqlite3"), {"openstack": OpenStackFake})
    draft = {"name": "Cloud", "type": "openstack", "auth_url": "https://identity.example/v3",
             "auth_type": "application_credential", "application_credential_id": "id",
             "application_credential_secret": "secret", "regions": ["DE", "FI"]}
    tested = registry.test_config(draft)
    assert tested["summary"] == {"regions": 2, "projects": 1, "servers": 1}
    assert registry.list() == []
    saved = registry.create(draft)
    assert saved["auth_type"] == "application_credential"
    assert "secret" not in json.dumps(saved)
    assert registry.secrets(saved["id"])["application_credential_secret"] == "secret"
    assert registry.catalog(saved["id"])["categories"][0]["id"] == "servers"


def test_hetzner_inventory_enriches_servers_with_location_price():
    def request(url, **kwargs):
        if "/server_types" in url:
            return {"server_types": [{"name": "ccx23", "prices": [{
                "location": "fsn1", "currency": "EUR",
                "price_hourly": {"gross": "0.1378"},
                "price_monthly": {"gross": "85.99"},
            }]}]}
        return {"servers": [{"id": 42, "name": "edge", "status": "running",
                 "datacenter": {"location": {"name": "fsn1", "country": "DE"}},
                 "server_type": {"name": "ccx23", "cores": 4, "memory": 16, "disk": 160},
                 "public_net": {"ipv4": {"ip": "192.0.2.42"}}}],
                "meta": {"pagination": {"next_page": None}}}

    server = HetznerCloudAdapter("token", request).inventory()["servers"][0]
    assert server["price_hourly"] == "0.1378"
    assert server["price_monthly"] == "85.99"
    assert server["currency"] == "EUR"
    assert server["country"] == "DE"


def test_hetzner_inventory_supports_top_level_location_and_embedded_price_fallback():
    def request(url, **kwargs):
        if "/server_types" in url:
            raise ServerProviderError("temporary pricing failure")
        return {"servers": [{"id": 43, "name": "edge-new", "status": "running",
                 "location": {"name": "nbg1", "country": "DE"}, "datacenter": None,
                 "server_type": {"name": "cx23", "cores": 2, "memory": 4, "disk": 40,
                                 "prices": [{"location": "nbg1", "currency": "EUR",
                                             "price_hourly": {"gross": "0.0100"},
                                             "price_monthly": {"gross": "6.00"}}]},
                 "public_net": {"ipv4": {"ip": "192.0.2.43"}}}],
                "meta": {"pagination": {"next_page": None}}}

    server = HetznerCloudAdapter("token", request).inventory()["servers"][0]
    assert server["location"] == "nbg1"
    assert server["country"] == "DE"
    assert server["price_hourly"] == "0.0100"
    assert server["price_monthly"] == "6.00"
    assert server["currency"] == "EUR"


def test_hostkey_actions_login_for_each_operation_and_use_eq_contract():
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs.get("form") or {}))
        if url.endswith("/auth.php"):
            return {"result": {"token": "short-session"}}
        return {"result": "OK", "callback": "job"}

    adapter = HostkeyAdapter("key", request)
    adapter.action("server.reboot", {"resource_id": "19"})
    adapter.action("server.rename", {"resource_id": "19", "name": "edge-19"})
    assert [form["action"] for url, form in calls if url.endswith("/auth.php")] == ["login", "login"]
    assert calls[1][1] == {"action": "reboot", "token": "short-session", "id": "19"}
    assert calls[3][1] == {"action": "rename_server", "token": "short-session", "id": "19", "server_name": "edge-19"}


def test_hetzner_capability_actions_are_whitelisted():
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs))
        return {"action": {"status": "running"}}

    adapter = HetznerCloudAdapter("token", request)
    adapter.action("server.reboot", {"resource_id": "42"})
    assert calls[0][0].endswith("/servers/42/actions/reboot")
    assert calls[0][1]["method"] == "POST"
    with pytest.raises(ServerProviderError):
        adapter.action("account.delete", {})
