import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from o3_controller.server_providers import (
    GcoreCloudAdapter, GcoreHostingAdapter, HetznerCloudAdapter, HostkeyAdapter,
    NetlenAdapter, OpenStackAdapter, ServerProviderError, ServerProviderRegistry,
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


def test_ip_hold_policy_is_owned_by_each_provider_account(registry):
    first = registry.create({
        "name": "Primary", "type": "hetzner", "api_token": "first",
        "ip_hold_hours": 2,
    })
    second = registry.create({
        "name": "Backup", "type": "hetzner", "api_token": "second",
        "ip_hold_hours": 9,
    })

    assert registry.ip_hold_policy(first["id"])["hours"] == 2
    assert registry.ip_hold_policy(second["id"])["hours"] == 9
    assert registry.ip_hold_policy()["hours"] == registry.DEFAULT_IP_HOLD_HOURS

    registry.save_ip_hold_policy(first["id"], 4)
    assert registry.ip_hold_policy(first["id"])["hours"] == 4
    assert registry.ip_hold_policy(second["id"])["hours"] == 9

    first_hold = registry.hold_ip(first["id"], "192.0.2.11")
    second_hold = registry.hold_ip(second["id"], "192.0.2.12")
    first_until = datetime.fromisoformat(first_hold["held_until"])
    second_until = datetime.fromisoformat(second_hold["held_until"])
    first_delta = first_until - datetime.fromisoformat(first_hold["created_at"])
    second_delta = second_until - datetime.fromisoformat(second_hold["created_at"])
    assert first_delta == timedelta(hours=4)
    assert second_delta == timedelta(hours=9)

    updated = registry.update(first["id"], {"ip_hold_hours": 7})
    assert updated["ip_hold_hours"] == 7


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
                    "ingoing_traffic": 1234, "outgoing_traffic": 5678,
                    "included_traffic": 20_000,
                    "server_type": {"name": "ccx23", "cores": 4, "memory": 16, "disk": 160}}],
                    "meta": {"pagination": {"next_page": 2}}}
        return {"servers": [], "meta": {"pagination": {"next_page": None}}}
    inventory = HetznerCloudAdapter("token", request).inventory()
    assert len(calls) == 3
    assert calls[-1][0].endswith("/pricing")
    assert calls[0][1]["headers"]["Authorization"] == "Bearer token"
    assert inventory["servers"][0]["addresses"] == ["192.0.2.2"]
    assert inventory["servers"][0]["provider_traffic"] == {
        "ingress_bytes": 1234,
        "egress_bytes": 5678,
        "included_egress_bytes": 20_000,
        "source": "hetzner_inventory",
        "scope": "provider_billing_counter",
    }


def test_hetzner_ip_recovery_excludes_held_and_avoided_addresses(tmp_path):
    calls = []

    class Adapter:
        def __init__(self, token, request=None, *, proxy_url=""):
            self.requested = request

        def inventory(self):
            return {"projects": [], "servers": [{
                "id": "42", "name": "edge", "status": "running",
                "location": "fsn1", "addresses": ["192.0.2.10"],
            }]}

        def resources(self, category):
            assert category == "floating_ips"
            return [
                {"id": 1, "ip": "65.109.240.77", "home_location": "fsn1"},
                {"id": 2, "ip": "192.0.2.11", "home_location": "fsn1"},
            ]

        def action(self, action, data):
            calls.append((action, data))
            return {"floating_ip": {"id": data.get("floating_ip_id", 3), "ip": "192.0.2.12"}}

    registry = ServerProviderRegistry(Store(tmp_path / "ip-recovery.sqlite3"), {"hetzner": Adapter})
    provider = registry.create({"name": "Hetzner", "type": "hetzner", "api_token": "token"})
    registry.hold_ip(provider["id"], "192.0.2.11", server_id="42", hours=6, reason="blocked")
    result = registry.find_and_assign_floating_ip(provider["id"], {
        "server_id": "42", "preferred_locations": ["fsn1"],
        "avoid_prefixes": ["65."], "assign": True,
    })
    assert result["address"] == "192.0.2.12"
    assert result["created"] is True
    assert calls[0][0] == "floating_ip.create"
    assert calls[1][0] == "floating_ip.assign"


def test_native_ip_rotation_defaults_to_a_non_mutating_preview(tmp_path):
    calls = []

    class Adapter:
        def __init__(self, token, request=None, *, proxy_url=""):
            pass

        def inventory(self):
            return {"projects": [], "servers": [{
                "id": "42", "name": "edge", "status": "running",
                "location": "fsn1", "addresses": ["192.0.2.10"],
            }]}

        def resources(self, category):
            assert category == "primary_ips"
            return [{"id": 99, "ip": "192.0.2.10", "assignee_id": "42"}]

        def action(self, action, data):
            calls.append((action, data))
            return {}

    registry = ServerProviderRegistry(Store(tmp_path / "native-preview.sqlite3"), {"hetzner": Adapter})
    provider = registry.create({"name": "Hetzner", "type": "hetzner", "api_token": "token"})
    registry.sync(provider["id"])
    result = registry.rotate_native_ip(provider["id"], {
        "server_id": "42", "preferred_locations": ["fsn1"],
    })
    assert result["status"] == "dry-run"
    assert result["old_address"] == "192.0.2.10"
    assert result["old_ip_id"] == "99"
    assert calls == []


def test_gcore_uses_apikey_scheme_and_optional_project_filter():
    def request(url, **kwargs):
        assert kwargs["headers"]["Authorization"] == "apikey token"
        return {"results": [{"id": 1, "name": "A", "state": "ACTIVE"}, {"id": 2, "name": "B"}]}
    inventory = GcoreCloudAdapter("token", "2", request).inventory()
    assert [project["id"] for project in inventory["projects"]] == ["2"]


def test_netlen_inventory_paginates_hydrates_and_normalizes():
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs))
        assert kwargs["headers"]["Authorization"] == "Bearer token"
        if "/servers?" in url:
            return {"data": [{"id": "NET1", "name": "edge", "status": "active",
                              "specs": {"cpu_cores": 4, "ram_mb": 8192, "storage_gb": 80},
                              "billing": {"amount": "25.00", "currency": "USD", "cycle": "monthly"}}],
                    "meta": {"pagination": {"total_pages": 1}}}
        if url.endswith("/servers/NET1"):
            return {"data": {"id": "NET1", "name": "edge", "power_state": "running",
                              "location_id": 3, "os": "ubuntu-24.04",
                              "specs": {"cpu_cores": 4, "ram_mb": 8192, "storage_gb": 80},
                              "network": {"ipv4": {"address": "192.0.2.40"}},
                              "plan": {"name": "VPS-4"},
                              "billing": {"amount": "25.00", "currency": "USD", "cycle": "monthly"}}}
        if url.endswith("/locations"):
            return {"data": [{"id": 3, "name": "Istanbul", "country_code": "TR"}]}
        raise AssertionError(url)

    server = NetlenAdapter("token", request).inventory()["servers"][0]
    assert server["status"] == "running"
    assert server["addresses"] == ["192.0.2.40"]
    assert server["memory_gb"] == 8
    assert server["location"] == "Istanbul"
    assert server["country"] == "TR"
    assert server["price_monthly"] == "25.00"
    assert len(calls) == 3


def test_netlen_actions_use_rest_contract_and_controller_idempotency_key():
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs))
        return {"data": {"id": "NET2", "status": "pending"}}

    adapter = NetlenAdapter("token", request)
    adapter.action("server.create", {"name": "edge", "location_id": "3", "plan_id": "6",
                                     "os_version_id": "4", "password": "Secret!1",
                                     "_idempotency_key": "request-1"})
    assert calls[0][1]["headers"]["Idempotency-Key"] == "request-1"
    assert calls[0][1]["json_body"]["plan_id"] == 6
    assert "_idempotency_key" not in calls[0][1]["json_body"]
    adapter.action("server.rename", {"resource_id": "NET2", "name": "renamed"})
    assert calls[1][1]["method"] == "PATCH"
    adapter.action("server.reboot", {"resource_id": "NET2"})
    assert calls[2][0].endswith("/servers/NET2/actions/reboot")


def test_gcore_hosting_authenticates_with_isp_session_and_discovers_modules():
    calls = []

    def request(url, **kwargs):
        form = kwargs["form"]
        calls.append(form)
        if form["func"] == "auth":
            assert form["username"] == "operator"
            assert form["password"] == "private"
            return {"doc": {"auth": "session-token"}}
        assert form["auth"] == "session-token"
        if form["func"] == "vds":
            return {"doc": {"elem": [{"id": "41", "name": "vm-41", "status": "on",
                                        "ip": "192.0.2.41", "datacenter": "Luxembourg"}]}}
        return {"doc": {"elem": []}}

    inventory = GcoreHostingAdapter(
        {"manager_url": "https://hosting.gcore.com/billmgr", "username": "operator"},
        {"password": "private"}, request,
    ).inventory()
    assert [call["func"] for call in calls] == ["auth", "vds", "dedic"]
    assert inventory["servers"][0]["addresses"] == ["192.0.2.41"]
    assert inventory["servers"][0]["metadata"]["manager"] == "BILLmanager"


def test_gcore_hosting_registry_uses_structured_credentials(tmp_path):
    class Adapter:
        def __init__(self, config, credentials, *, proxy_url=""):
            assert config["manager_url"] == "https://hosting.example/billmgr"
            assert config["username"] == "operator"
            assert credentials["password"] == "private"

        def inventory(self):
            return {"projects": [], "servers": []}

    registry = ServerProviderRegistry(Store(tmp_path / "gcore.sqlite3"), {"gcore_hosting": Adapter})
    provider = registry.create({"name": "Hosting", "type": "gcore_hosting",
                                "manager_url": "https://hosting.example/billmgr",
                                "username": "operator", "password": "private"})
    assert provider["username"] == "operator"
    assert provider["credential_kind"] == "password"
    assert "private" not in json.dumps(provider)
    assert registry.test(provider["id"])["inventory"] == {"projects": [], "servers": []}
    assert registry.secrets(provider["id"])["password"] == "private"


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
    assert inventory["servers"][0]["status"] == "active"
    assert inventory["servers"][0]["metadata"]["raw_status"] == "rent"


def test_hostkey_retains_legacy_flat_expanded_response_support():
    def request(url, **kwargs):
        if url.endswith("auth.php"):
            return {"token": "session"}
        if url.endswith("projects.php"):
            return {"data": []}
        if kwargs["form"]["action"] == "show":
            raise ServerProviderError("detail unavailable")
        return {"servers": [{"id": 12, "name_server": "hk", "status": "rent",
                             "project_ids": [], "ip": [{"ip": "192.0.2.3"}]}]}

    inventory = HostkeyAdapter("api-key", request).inventory()
    assert inventory["servers"][0]["name"] == "hk"
    assert inventory["servers"][0]["addresses"] == ["192.0.2.3"]


def test_hostkey_normalizes_documented_hardware_and_vendor_status():
    def request(url, **kwargs):
        if url.endswith("auth.php"):
            return {"result": {"token": "session"}}
        if url.endswith("projects.php"):
            return {"data": []}
        if kwargs["form"]["action"] == "list":
            return {"servers": [{"id": 12, "status": 7}]}
        return {
            "server_data": {"id": 12, "hostname": "edge-12", "status": "rent", "type": "VPS"},
            "hardware": {"cpu": 4, "ram": 8192, "hdd": 500},
            "location": {"dc_name": "Amsterdam", "dc_location": "NL"},
            "IP": [{"IP": "192.0.2.12"}],
        }

    server = HostkeyAdapter("api-key", request).inventory()["servers"][0]
    assert server == {
        "id": "12", "name": "edge-12", "status": "active", "project_ids": [],
        "location": "NL", "country": "NL", "type": "VPS", "cpu": 4,
        "memory_gb": 8, "disk_gb": 500, "addresses": ["192.0.2.12"],
        "metadata": {"raw_status": "rent"},
    }


def test_hostkey_normalizes_exact_production_detail_shape():
    server = HostkeyAdapter._normalized_server({
        "server_data": {
            "id": 27, "hostname": "hostkey-edge", "status": "rent",
            "hwconfig": "2 vCore/4GB/60GB NVMe", "is_owner": "Rent",
            "emergency": {"active": False},
        },
        "hardware": {
            "cpu_count": 2, "cpu_cores": 2, "ram": 4, "hdd": 60,
            "config": "2 vCore/4GB/60GB NVMe", "components": [],
        },
    })
    assert server["status"] == "active"
    assert server["cpu"] == 2
    assert server["memory_gb"] == 4
    assert server["disk_gb"] == 60
    assert server["metadata"]["raw_status"] == "rent"
    assert server["metadata"]["hardware_config"] == "2 vCore/4GB/60GB NVMe"


@pytest.mark.parametrize(("raw", "expected"), [
    ("power_off", "stopped"), ("suspended", "suspended"),
    ("installing", "provisioning"), ("failed", "error"),
    (42, "unknown"), ("vendor-internal-state", "unknown"),
])
def test_hostkey_status_mapping_is_stable_and_retains_raw_value(raw, expected):
    server = HostkeyAdapter._normalized_server({"id": 9, "status": raw})
    assert server["status"] == expected
    assert server["metadata"]["raw_status"] == str(raw)


def test_hostkey_normalizes_nested_and_string_hardware_forms():
    server = HostkeyAdapter._normalized_server({
        "server_data": {"id": 14, "status": "online", "hardware": {
            "cpu": {"cores": "8"}, "ram_gb": "32 GB",
            "disks": [{"size": "500 GB"}, {"size": "500 GB"}],
        }},
    })
    assert server["cpu"] == 8
    assert server["memory_gb"] == 32
    assert server["disk_gb"] == 1000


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


def test_openstack_resolves_flavor_reference_into_common_hardware_fields():
    calls = []

    def request(url, **kwargs):
        calls.append(url)
        if url.endswith("/auth/tokens"):
            return ({"token": {"project": {"id": "p1", "name": "Primary"}, "catalog": [{
                "type": "compute", "endpoints": [{"interface": "public", "region_id": "dc4-a",
                                                    "url": "https://compute.example/v2.1/p1"}],
            }]}}, {"X-Subject-Token": "subject-token"})
        if url.endswith("/flavors/detail"):
            return {"flavors": [{"id": "flavor-2", "name": "a2-ram4-disk20-perf1",
                                  "vcpus": 2, "ram": 4096, "disk": 20}]}
        return {"servers": [{"id": "vm-1", "name": "worker", "status": "ACTIVE",
                             "flavor": {"id": "flavor-2"}, "addresses": {}}]}

    server = OpenStackAdapter(
        {"auth_url": "https://identity.example/v3", "auth_type": "application_credential",
         "application_credential_id": "app-id", "interface": "public"},
        {"application_credential_secret": "secret"}, request,
    ).inventory(flavor_cache={"dc4-a": [{
        "id": "flavor-2", "name": "a2-ram4-disk20-perf1",
        "vcpus": 2, "ram": 4096, "disk": 20,
    }]})["servers"][0]
    assert server["type"] == "a2-ram4-disk20-perf1"
    assert server["cpu"] == 2
    assert server["memory_gb"] == 4
    assert server["disk_gb"] == 20
    assert not any(url.endswith("/flavors/detail") for url in calls)


def test_openstack_flavors_are_refreshed_in_background_and_served_from_cache(tmp_path):
    calls = []
    flavor = {"id": "flavor-2", "name": "a2-ram4-disk20-perf1", "vcpus": 2,
              "ram": 4096, "disk": 20, "extra_specs": {"performance": "1"}}

    def request(url, **kwargs):
        calls.append(url)
        if url.endswith("/auth/tokens"):
            return ({"token": {"project": {"id": "p1", "name": "Primary"}, "catalog": [{
                "type": "compute", "endpoints": [{"interface": "public", "region_id": "dc4-a",
                                                     "url": "https://compute.example/v2.1/p1"}],
            }]}}, {"X-Subject-Token": "subject-token"})
        if url.endswith("/flavors/detail"):
            return {"flavors": [flavor]}
        if url.endswith("/servers/detail"):
            return {"servers": [{"id": "vm-1", "name": "worker", "status": "ACTIVE",
                                  "flavor": {"id": "flavor-2"}, "addresses": {}}]}
        raise AssertionError(url)

    registry = ServerProviderRegistry(Store(tmp_path / "cache.sqlite3"))
    provider = registry.create({
        "name": "Cloud", "type": "openstack", "auth_url": "https://identity.example/v3",
        "auth_type": "application_credential", "application_credential_id": "id",
        "application_credential_secret": "secret",
    })
    adapter = OpenStackAdapter(
        {"auth_url": "https://identity.example/v3", "auth_type": "application_credential",
         "application_credential_id": "id", "interface": "public"},
        {"application_credential_secret": "secret"}, request,
    )
    registry._adapter_for_row = lambda row: adapter

    report = registry.refresh_due_openstack_flavors(force=True)
    assert report["refreshed"] == [provider["id"]]
    assert sum(url.endswith("/flavors/detail") for url in calls) == 1
    cached = registry.resources(provider["id"], "flavors")
    assert cached["resources"] == [{**flavor, "region": "dc4-a"}]
    assert cached["cache"]["stale"] is False
    assert registry.list()[0]["inventory"]["servers"][0]["memory_gb"] == 4

    before = list(calls)
    second = registry.refresh_due_openstack_flavors()
    assert second["skipped"] == [provider["id"]]
    assert registry.resources(provider["id"], "flavors")["resources"] == [{**flavor, "region": "dc4-a"}]
    assert calls == before


def test_openstack_failed_flavor_refresh_preserves_last_good_cache(tmp_path):
    registry = ServerProviderRegistry(Store(tmp_path / "stale.sqlite3"))
    provider = registry.create({
        "name": "Cloud", "type": "openstack", "auth_url": "https://identity.example/v3",
        "auth_type": "application_credential", "application_credential_id": "id",
        "application_credential_secret": "secret",
    })
    now = datetime.now(timezone.utc)
    with registry.store.connect() as db:
        db.execute("""INSERT INTO server_provider_resource_cache
            (provider_id,resource_type,payload_json,fetched_at,expires_at)
            VALUES (?,?,?,?,?)""", (
                provider["id"], "openstack.flavors",
                json.dumps({"regions": {"dc4-a": [{"id": "f1", "vcpus": 4}]}}),
                now.isoformat(), (now - timedelta(seconds=1)).isoformat(),
            ))

    class FailingOpenStack(OpenStackAdapter):
        def refresh_flavors(self):
            raise ServerProviderError("temporary flavor outage")

    registry._adapter_for_row = lambda row: FailingOpenStack({}, {})
    report = registry.refresh_due_openstack_flavors(force=True)
    assert report["failures"][0]["provider_id"] == provider["id"]
    cached = registry._resource_cache(provider["id"], "openstack.flavors")
    assert cached["payload"] == {"regions": {"dc4-a": [{"id": "f1", "vcpus": 4}]}}
    assert cached["stale"] is True
    assert cached["last_error"] == "temporary flavor outage"


def test_provisioning_resources_are_demand_cached_for_one_minute(tmp_path):
    class CatalogAdapter:
        resource_calls = 0
        catalog_calls = 0

        def __init__(self, token, *, proxy_url=""):
            pass

        def inventory(self):
            return {"projects": [], "servers": []}

        def catalog(self):
            type(self).catalog_calls += 1
            return {"categories": [{"id": "plans", "label": "Plans"}]}

        def resources(self, category):
            type(self).resource_calls += 1
            return [{"id": "plan-1", "name": "Plan 1"}]

    registry = ServerProviderRegistry(Store(tmp_path / "demand.sqlite3"), {"hostkey": CatalogAdapter})
    provider = registry.create({"name": "Cloud", "type": "hostkey", "api_token": "secret"})

    first_catalog = registry.catalog(provider["id"], provisioning=True)
    second_catalog = registry.catalog(provider["id"], provisioning=True)
    first_plans = registry.resources(provider["id"], "plans")
    second_plans = registry.resources(provider["id"], "plans")
    assert first_catalog["categories"] == second_catalog["categories"]
    assert first_plans["resources"] == second_plans["resources"]
    assert CatalogAdapter.catalog_calls == 1
    assert CatalogAdapter.resource_calls == 1
    assert first_plans["cache"]["stale"] is False
    with registry.store.connect() as db:
        db.execute("""UPDATE server_provider_resource_cache SET expires_at=?
            WHERE provider_id=? AND resource_type='provisioning.resource.plans'""",
            ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), provider["id"]))
    registry.resources(provider["id"], "plans")
    assert CatalogAdapter.resource_calls == 2


def test_failed_provisioning_refresh_retains_payload_but_refuses_stale_order_data(tmp_path):
    class CatalogAdapter:
        fail = False

        def __init__(self, token, *, proxy_url=""):
            pass

        def inventory(self):
            return {"projects": [], "servers": []}

        def catalog(self):
            if self.fail:
                raise ServerProviderError("provider unavailable")
            return {"categories": [{"id": "plans", "label": "Plans"}]}

        def resources(self, category):
            if self.fail:
                raise ServerProviderError("provider unavailable")
            return [{"id": "plan-1", "name": "Plan 1"}]

    registry = ServerProviderRegistry(Store(tmp_path / "retained.sqlite3"), {"hostkey": CatalogAdapter})
    provider = registry.create({"name": "Cloud", "type": "hostkey", "api_token": "secret"})
    registry.resources(provider["id"], "plans")
    registry.catalog(provider["id"], provisioning=True)
    with registry.store.connect() as db:
        db.execute("UPDATE server_provider_resource_cache SET expires_at=? WHERE provider_id=?",
                   ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), provider["id"]))
    CatalogAdapter.fail = True

    with pytest.raises(ServerProviderError, match="provider unavailable"):
        registry.resources(provider["id"], "plans")
    with pytest.raises(ServerProviderError, match="provider unavailable"):
        registry.catalog(provider["id"], provisioning=True)
    retained = registry._resource_cache(provider["id"], "provisioning.resource.plans")
    assert registry._cache_value(retained) == [{"id": "plan-1", "name": "Plan 1"}]
    assert retained["last_error"] == "provider unavailable"
    # Ordinary provider browsing retains its last contract even though it is
    # too old to authorize a new order.
    assert registry.catalog(provider["id"])["categories"][0]["id"] == "plans"


def test_concurrent_provisioning_requests_share_one_refresh(tmp_path):
    class SlowAdapter:
        calls = 0
        guard = threading.Lock()

        def __init__(self, token, *, proxy_url=""):
            pass

        def inventory(self):
            return {"projects": [], "servers": []}

        def resources(self, category):
            with self.guard:
                type(self).calls += 1
            time.sleep(0.2)
            return [{"id": "shared-plan"}]

    registry = ServerProviderRegistry(Store(tmp_path / "single-flight.sqlite3"), {"hostkey": SlowAdapter})
    provider = registry.create({"name": "Cloud", "type": "hostkey", "api_token": "secret"})
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(
            lambda _: registry.resources(provider["id"], "presets"), range(6),
        ))
    assert SlowAdapter.calls == 1
    assert all(result["resources"] == [{"id": "shared-plan"}] for result in results)


def test_hostkey_catalog_resources_use_documented_list_endpoints():
    calls = []

    def request(url, **kwargs):
        calls.append((url, kwargs.get("form") or {}))
        if url.endswith("/auth.php"):
            return {"result": {"token": "session"}}
        if url.endswith("/locations.php"):
            return {"locations": [{"id": 1, "name": "Amsterdam", "code": "NL"}]}
        if url.endswith("/presets.php"):
            return {"presets": [{"id": 2, "name": "vm.v3-pico", "available": 5}]}
        if url.endswith("/os.php"):
            return {"os_list": [{"id": 3, "name": "Ubuntu 24.04"}]}
        raise AssertionError(url)

    adapter = HostkeyAdapter("key", request)
    assert adapter.resources("locations")[0]["code"] == "NL"
    assert adapter.resources("presets")[0]["available"] == 5
    assert adapter.resources("operating_systems")[0]["name"] == "Ubuntu 24.04"
    list_calls = [form for url, form in calls if not url.endswith("/auth.php")]
    assert all(form == {"action": "list", "token": "session"} for form in list_calls)


def test_openstack_uses_embedded_flavor_dimensions_when_catalog_is_unavailable():
    adapter = OpenStackAdapter({}, {}, lambda *args, **kwargs: {})

    def request(url, **kwargs):
        if url.endswith("/flavors/detail"):
            raise ServerProviderError("flavor policy denied")
        return {"servers": [{"id": "vm-2", "name": "worker", "status": "ACTIVE",
                             "flavor": {"original_name": "historic-medium", "vcpus": 4,
                                        "ram": 8192, "disk": 80}, "addresses": {}}]}

    adapter.request = request
    server = adapter._compute_servers("token", {"region": "RegionOne", "url": "https://compute"},
                                      {"id": "p1"})[0]
    assert (server["type"], server["cpu"], server["memory_gb"], server["disk_gb"]) == (
        "historic-medium", 4, 8, 80,
    )


def test_openstack_preserves_availability_zone_and_resolves_provider_country():
    def request(url, **kwargs):
        return {"servers": [{
            "id": "vm-ch", "name": "geneva", "status": "ACTIVE",
            "OS-EXT-AZ:availability_zone": "dc4-a", "addresses": {},
        }]}

    adapter = OpenStackAdapter(
        {"auth_url": "https://api.pub2.infomaniak.cloud/v3"}, {}, request,
    )
    server = adapter._compute_servers(
        "token", {"region": "dc4-a", "url": "https://nova.pub2.infomaniak.cloud/v2.1"},
        {"id": "project"},
    )[0]
    assert server["region"] == "dc4-a"
    assert server["availability_zone"] == "dc4-a"
    assert server["location"] == "dc4-a"
    assert server["country"] == "CH"


def test_openstack_keeps_region_as_location_for_default_nova_zone():
    def request(url, **kwargs):
        return {"servers": [{
            "id": "vm-default", "status": "ACTIVE",
            "OS-EXT-AZ:availability_zone": "nova", "addresses": {},
        }]}

    server = OpenStackAdapter({}, {}, request)._compute_servers(
        "token", {"region": "RegionOne", "url": "https://compute.example/v2.1"},
        {"id": "project"},
    )[0]
    assert server["availability_zone"] == "nova"
    assert server["location"] == "RegionOne"
    assert server["country"] == ""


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
        if "/pricing" in url:
            return {"pricing": {"currency": "USD", "vat_rate": "20.000000",
                "server_types": [{"name": "ccx23", "prices": [{
                "location": "fsn1",
                "price_hourly": {"gross": "0.1378"},
                "price_monthly": {"net": "71.66", "gross": "85.99"},
            }]}]}}
        return {"servers": [{"id": 42, "name": "edge", "status": "running",
                 "datacenter": {"location": {"name": "fsn1", "country": "DE"}},
                 "server_type": {"name": "ccx23", "cores": 4, "memory": 16, "disk": 160},
                 "public_net": {"ipv4": {"ip": "192.0.2.42"}}}],
                "meta": {"pagination": {"next_page": None}}}

    inventory = HetznerCloudAdapter("token", request).inventory()
    server = inventory["servers"][0]
    assert server["price_hourly"] == "0.1378"
    assert server["price_monthly"] == "85.99"
    assert server["price_net_monthly"] == "71.66"
    assert server["price_gross_monthly"] == "85.99"
    assert server["currency"] == "USD"
    assert server["vat_rate"] == "20.000000"
    assert server["price_source"] == "current_catalog"
    assert server["legacy_price_available"] is False
    assert server["country"] == "DE"
    assert inventory["pricing"] == {
        "currency": "USD", "vat_rate": "20.000000",
        "source": "hetzner_pricing_api", "price_scope": "current_catalog",
        "legacy_price_available": False, "available": True,
    }


def test_hetzner_inventory_supports_top_level_location_and_embedded_price_fallback():
    def request(url, **kwargs):
        if "/pricing" in url:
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
    assert server["vat_rate"] is None
    assert server["price_source"] == "current_catalog"


def test_hetzner_missing_pricing_does_not_guess_currency():
    def request(url, **kwargs):
        if "/pricing" in url:
            raise ServerProviderError("pricing unavailable")
        return {"servers": [{
            "id": 44, "name": "edge-no-price", "status": "running",
            "location": {"name": "fsn1", "country": "DE"},
            "server_type": {"name": "cx23", "cores": 2, "memory": 4, "disk": 40},
            "public_net": {},
        }], "meta": {"pagination": {"next_page": None}}}

    inventory = HetznerCloudAdapter("token", request).inventory()
    server = inventory["servers"][0]
    assert server["price_monthly"] is None
    assert server["currency"] is None
    assert inventory["pricing"]["available"] is False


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


def test_server_resources_use_cached_metrics_without_upstream_requests(tmp_path):
    class NeverCalledAdapter:
        calls = 0

        def __init__(self, token, *, proxy_url=""):
            type(self).calls += 1
            raise AssertionError("ordinary server reads must not construct a provider adapter")

    registry = ServerProviderRegistry(Store(tmp_path / "cached-metrics.sqlite3"), {"hetzner": NeverCalledAdapter})
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "secret"})
    now = datetime.now(timezone.utc)
    metric = {"rx_bytes_per_second": 1024, "tx_bytes_per_second": 512,
              "rx_bytes_total": 4096, "tx_bytes_total": 2048,
              "sampled_at": now.isoformat(), "source": "hetzner", "stale": False,
              "series": {"network.0.bandwidth.in": {"points": [{"timestamp": 1, "value": 1024}]}}}
    with registry.store.connect() as db:
        db.execute("UPDATE server_providers SET inventory_json=? WHERE id=?", (
            json.dumps({"servers": [{"id": "42", "name": "edge", "status": "running",
                                      "addresses": ["192.0.2.42"]}], "projects": []}), provider["id"]))
        db.execute("""INSERT INTO server_provider_resource_cache
            (provider_id,resource_type,payload_json,fetched_at,expires_at)
            VALUES (?,?,?,?,?)""", (
            provider["id"], registry.METRICS_CACHE_KEY, json.dumps({"servers": {"42": metric}}),
            now.isoformat(), (now + timedelta(minutes=5)).isoformat(),
        ))

    servers = registry.resources(provider["id"], "servers")
    metrics = registry.resources(provider["id"], "metrics")
    detail = registry.server_metrics(provider["id"], "42")
    assert NeverCalledAdapter.calls == 0
    assert servers["resources"][0]["network_metrics"]["rx_bytes_per_second"] == 1024
    assert "series" not in servers["resources"][0]["network_metrics"]
    assert detail["metrics"]["series"]
    assert metrics["cache"]["mode"] == "retained"
    assert metrics["resources"][0]["series"]


def test_hetzner_background_metrics_use_retained_inventory_and_preserve_last_good(tmp_path):
    calls = []
    fail = False

    def request(url, **kwargs):
        calls.append(url)
        if fail:
            raise ServerProviderError("temporary metrics outage")
        assert "/servers/42/metrics?" in url
        return {"metrics": {"start": "2026-10-13T00:00:00+00:00",
                            "end": "2026-10-14T00:00:00+00:00", "time_series": {
            "network.0.bandwidth.in": {"values": [[1000, "1024"], [1300, "2048"]]},
            "network.0.bandwidth.out": {"values": [[1000, "512"], [1300, "768"]]},
            "network.0.pps.in": {"values": [[1000, "999"]]},
        }}}

    registry = ServerProviderRegistry(Store(tmp_path / "hetzner-metrics.sqlite3"))
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "secret"})
    with registry.store.connect() as db:
        db.execute("UPDATE server_providers SET inventory_json=? WHERE id=?", (
            json.dumps({"servers": [{"id": "42", "name": "edge", "status": "running",
                                      "addresses": ["192.0.2.42"]}], "projects": []}), provider["id"]))
    registry._adapter_for_row = lambda row: HetznerCloudAdapter("secret", request)

    report = registry.refresh_due_metrics(force=True)
    assert report["refreshed"] == [provider["id"]]
    assert len(calls) == 1
    assert not any("per_page" in url or url.endswith("/pricing") for url in calls)
    metric = registry.resources(provider["id"], "servers")["resources"][0]["network_metrics"]
    assert metric["rx_bytes_per_second"] == 2048
    assert metric["tx_bytes_per_second"] == 768
    assert metric["rx_bytes_total"] == 1024 * 300
    assert metric["tx_bytes_total"] == 512 * 300

    fail = True
    failed = registry.refresh_due_metrics(force=True)
    assert failed["failures"][0]["provider_id"] == provider["id"]
    retained = registry.resources(provider["id"], "servers")["resources"][0]["network_metrics"]
    assert retained["rx_bytes_per_second"] == 2048
    assert retained["stale"] is True


def test_unambiguous_o3_agent_telemetry_overrides_provider_cache(tmp_path):
    registry = ServerProviderRegistry(Store(tmp_path / "agent-metrics.sqlite3"))
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "secret"})
    now = datetime.now(timezone.utc)
    sampled_ms = int(now.timestamp() * 1000)
    with registry.store.connect() as db:
        db.execute("UPDATE server_providers SET inventory_json=? WHERE id=?", (
            json.dumps({"servers": [{"id": "42", "name": "edge", "status": "running",
                                      "addresses": ["192.0.2.42"]}], "projects": []}), provider["id"]))
        db.execute("""INSERT INTO o3_zones
            (zone_id,node_alias,name,role,address,api_url,api_token,enabled,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""", (
            "zone-42", "edge-42", "Edge 42", "physical", "192.0.2.42",
            "http://192.0.2.42:63003", "token", 1, now.isoformat(), now.isoformat(),
        ))
        db.execute("""INSERT INTO zone_telemetry_samples
            (zone_id,collected_at_ms,sampled_at_ms,online,rx_bytes_total,tx_bytes_total,
             rx_bytes_per_second,tx_bytes_per_second,uptime_seconds)
            VALUES (?,?,?,?,?,?,?,?,?)""", (
            "zone-42", sampled_ms, sampled_ms, 1, 9000, 4000, 3000, 1200, 86400,
        ))
    server = registry.resources(provider["id"], "servers")["resources"][0]
    metric = server["network_metrics"]
    assert metric["source"] == "o3-agent"
    assert metric["rx_bytes_per_second"] == 3000
    assert server["o3_node"]["zone_id"] == "zone-42"
    assert server["o3_node"]["alias"] == "edge-42"
    assert server["o3_node"]["status"] == "connected"
    assert server["o3_node"]["telemetry_state"] == "fresh"
    assert server["o3_node"]["uptime_seconds"] == 86400


def test_o3_node_match_is_omitted_for_ambiguous_provider_addresses(tmp_path):
    registry = ServerProviderRegistry(Store(tmp_path / "ambiguous-agent.sqlite3"))
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "secret"})
    now = datetime.now(timezone.utc)
    sampled_ms = int(now.timestamp() * 1000)
    servers = [
        {"id": "one", "name": "one", "addresses": ["203.0.113.9"]},
        {"id": "two", "name": "two", "addresses": ["203.0.113.9"]},
    ]
    with registry.store.connect() as db:
        db.execute("UPDATE server_providers SET inventory_json=? WHERE id=?", (
            json.dumps({"servers": servers, "projects": []}), provider["id"]))
        db.execute("""INSERT INTO o3_zones
            (zone_id,node_alias,name,role,address,api_url,api_token,enabled,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""", (
            "zone-shared", "shared", "Shared", "physical", "203.0.113.9",
            "http://203.0.113.9:63003", "token", 1, now.isoformat(), now.isoformat(),
        ))
        db.execute("""INSERT INTO zone_telemetry_samples
            (zone_id,collected_at_ms,sampled_at_ms,online)
            VALUES (?,?,?,?)""", ("zone-shared", sampled_ms, sampled_ms, 1))

    resources = registry.resources(provider["id"], "servers")["resources"]
    assert all("o3_node" not in server for server in resources)


def test_provisioning_claim_rechecks_freshness_after_competing_refresh(tmp_path):
    registry = ServerProviderRegistry(Store(tmp_path / 'fresh-claim.sqlite3'), {'hostkey': FakeAdapter})
    provider = registry.create({'name': 'Cloud', 'type': 'hostkey', 'api_token': 'secret'})
    resource = 'provisioning.resource.presets'
    assert registry._claim_resource_refresh(provider['id'], resource, only_if_stale=True)
    with registry.store.connect() as db:
        db.execute('''UPDATE server_provider_resource_cache SET expires_at=?,refreshing_until=NULL
            WHERE provider_id=? AND resource_type=?''',
            ((datetime.now(timezone.utc)+timedelta(seconds=60)).isoformat(),provider['id'],resource))
    # A caller whose stale read preceded publication must not claim another load.
    assert not registry._claim_resource_refresh(provider['id'], resource, only_if_stale=True)
    # Explicit metrics refreshes retain their forced-refresh behavior.
    assert registry._claim_resource_refresh(provider['id'], resource)
