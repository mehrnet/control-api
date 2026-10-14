from __future__ import annotations

from pathlib import Path
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from o3_controller.server_contracts import (
    ServerContractError, ServerContractRegistry, contract_fields, load_server_contract,
)
from o3_controller.server_providers import (
    OpenStackAdapter, ServerProviderConflictError, ServerProviderError,
    ServerProviderRegistry,
)
from o3_controller.server_providers import ServerProviderValidationError
from o3_controller.store import Store


ROOT = Path(__file__).resolve().parents[1]


def test_bundled_contracts_normalize_deterministically():
    registry = ServerContractRegistry()
    first = registry.get("hetzner")
    second = registry.get("hetzner")
    assert first == second
    assert first is not second
    create = next(action for action in first["actions"] if action["id"] == "server.create")
    fields = {field["key"]: field for field in contract_fields(create)}
    assert first["version"] == 1
    assert fields["server_type"]["option_source"]["source"] == "server_types"
    assert fields["ssh_keys"]["type"] == "multiselect"
    assert fields["ssh_keys"]["actions"][0]["action"] == "ssh_key.import"


def test_toggle_defaults_and_conditions_are_normalized_to_booleans(tmp_path):
    path = tmp_path / "toggle.xml"
    path.write_text("""<contract version='1' provider='hetzner'>
      <action id='server.create'><form>
        <field key='enabled' type='toggle' default='false' />
        <field key='name' type='text'><visible-when field='enabled' equals='true' /></field>
      </form></action>
    </contract>""")
    action = load_server_contract(path)["actions"][0]
    fields = {field["key"]: field for field in contract_fields(action)}
    assert fields["enabled"]["default"] is False
    assert fields["name"]["visible_when"]["equals"] is True


@pytest.mark.parametrize("condition", [
    "<visible-when field='missing' equals='yes' />",
    "<required-when field='missing' equals='yes' />",
    "<options source='plans' depends-on='missing' />",
])
def test_contract_rejects_missing_field_references(tmp_path, condition):
    field_type = "select" if condition.startswith("<options") else "text"
    path = tmp_path / "reference.xml"
    path.write_text(f"""<contract version='1' provider='hetzner'>
      <action id='server.create'><form><field key='name' type='{field_type}'>
        {condition}</field></form></action></contract>""")
    with pytest.raises(ServerContractError, match="references missing field"):
        load_server_contract(path)


@pytest.mark.parametrize(("xml", "message"), [
    ("<contract version='1' provider='hetzner'><script /></contract>", "Unsupported contract node"),
    ("<contract version='1' provider='hetzner' evil='1'></contract>", "unsupported attribute"),
    ("""<contract version='1' provider='hetzner'><action id='server.create'><form>
        <field key='name' type='text' pattern='[' /></form></action></contract>""", "Invalid pattern"),
    ("""<contract version='1' provider='hetzner'><action id='server.create'><form>
        <field key='name' type='text'><link href='javascript:alert(1)'>Help</link></field>
        </form></action></contract>""", "HTTPS"),
    ("""<contract version='1' provider='hetzner'><action id='server.create'><form>
        <field key='name' type='text'/><field key='name' type='text'/>
        </form></action></contract>""", "Duplicate field"),
    ("""<contract version='1' provider='hetzner'><action id='server.create'><form>
        <field key='name'><hint>Plain <b>text</b> only</hint></field>
        </form></action></contract>""", "plain text only"),
    ("""<contract version='1' provider='hetzner'><action id='server.create'><form>
        <grid columns='many'><field key='name'/></grid>
        </form></action></contract>""", "Grid columns must be an integer"),
    ("""<contract version='1' provider='hetzner'>
        <action id='server.create'><form><field key='key'>
          <action-link action='key.import' select='id' label='Import'/>
        </field></form></action>
        <action id='key.import' result-selectors='name'><form><field key='name'/></form></action>
        </contract>""", "selects undeclared result"),
])
def test_invalid_contract(xml, message, tmp_path):
    path = tmp_path / "bad.xml"
    path.write_text(xml)
    with pytest.raises(ServerContractError, match=message):
        load_server_contract(path)


class ContractAdapter:
    actions: list[tuple[str, dict]] = []
    resource_calls: list[str] = []

    def __init__(self, token, project_id="", *, proxy_url=""):
        pass

    def inventory(self):
        return {"projects": [], "servers": [], "regions": ["eu-1"]}

    def catalog(self):
        return {"categories": [{"id": "servers", "label": "Servers", "actions": []},
                               {"id": "plans", "label": "Plans"}]}

    def resources(self, category):
        self.resource_calls.append(category)
        return [{"id": "small", "name": "Small", "region": "eu-1"}]

    def action(self, action, data):
        self.actions.append((action, data))
        return {"server": {"id": "new-server"}}


@pytest.fixture
def contract_registry(tmp_path):
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "hetzner.xml").write_text("""<?xml version='1.0'?>
      <contract version='3' provider='hetzner'>
        <action id='server.create' label='Create Server'>
          <form><grid columns='2'>
            <field key='name' label='Name' type='text' required='true' pattern='^[a-z]+$' />
            <field key='plan' label='Plan' type='select' required='true'>
              <options source='plans' value='id' label='{name}' group='region' depends-on='region' />
              <action-link action='plan.import' source='plans' select='id' label='Import plan' />
            </field>
            <field key='region' label='Region' type='text' required='true' />
            <field key='advanced' label='Advanced' type='toggle' default='false' />
            <field key='note' label='Note' type='text'>
              <required-when field='advanced' equals='true' />
            </field>
          </grid></form>
        </action>
        <action id='plan.import' label='Import plan' result-selectors='id'>
          <form><field key='name' label='Name' type='text' required='true' /></form>
        </action>
      </contract>""")
    ContractAdapter.actions = []
    ContractAdapter.resource_calls = []
    registry = ServerProviderRegistry(
        Store(tmp_path / "contracts.sqlite3"), {"hetzner": ContractAdapter},
        contracts=ServerContractRegistry(contracts),
    )
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "token"})
    return registry, provider


def test_provisioning_catalog_hydrates_symbolic_options_and_caches(contract_registry):
    registry, provider = contract_registry
    catalog = registry.catalog(provider["id"], provisioning=True)
    create = next(action for action in catalog["categories"][0]["actions"]
                  if action["id"] == "server.create")
    fields = {field["key"]: field for field in contract_fields(create)}
    assert create["contract_version"] == 3
    assert fields["plan"]["options"] == [{"value": "small", "label": "Small", "group": "eu-1"}]
    registry.catalog(provider["id"], provisioning=True)
    assert ContractAdapter.resource_calls == ["plans"]


@pytest.mark.parametrize(("payload", "message"), [
    ({"plan": "small", "region": "eu-1"}, "Name is required"),
    ({"name": "BAD", "plan": "small", "region": "eu-1"}, "invalid format"),
    ({"name": "edge", "plan": "large", "region": "eu-1"}, "unavailable selection"),
    ({"name": "edge", "plan": "small", "region": "eu-1", "surprise": True}, "Unknown field"),
])
def test_contract_validation_rejects_before_provider_action(contract_registry, payload, message):
    registry, provider = contract_registry
    with pytest.raises(ServerProviderError, match=message):
        registry.action(provider["id"], "server.create", payload)
    assert ContractAdapter.actions == []


def test_validation_error_exposes_field_association(contract_registry):
    registry, provider = contract_registry
    with pytest.raises(ServerProviderValidationError) as caught:
        registry.action(provider["id"], "server.create", {
            "name": "BAD", "plan": "small", "region": "eu-1",
        })
    assert caught.value.field_errors == {"name": "Name has an invalid format"}


def test_toggle_values_and_boolean_conditions_are_consistent_on_backend(contract_registry):
    registry, provider = contract_registry
    registry.action(provider["id"], "server.create", {
        "name": "edge", "plan": "small", "region": "eu-1", "advanced": "false",
    })
    assert ContractAdapter.actions[-1][1]["advanced"] is False
    with pytest.raises(ServerProviderValidationError) as caught:
        registry.action(provider["id"], "server.create", {
            "name": "edge", "plan": "small", "region": "eu-1", "advanced": True,
        })
    assert caught.value.field_errors == {"note": "Note is required"}


def test_contract_validation_calls_adapter_with_clean_payload(contract_registry):
    registry, provider = contract_registry
    result = registry.action(provider["id"], "server.create", {
        "provider_id": provider["id"], "name": "edge", "plan": "small", "region": "eu-1",
    })
    assert result["status"] == "accepted"
    assert ContractAdapter.actions == [("server.create", {
        "name": "edge", "plan": "small", "region": "eu-1",
    })]


def test_action_link_source_drives_cache_invalidation(contract_registry):
    registry, provider = contract_registry
    registry.catalog(provider["id"], provisioning=True)
    before = registry._resource_cache(provider["id"], "provisioning.resource.plans")
    assert before["expires_at"]
    registry.action(provider["id"], "plan.import", {"name": "next"})
    after = registry._resource_cache(provider["id"], "provisioning.resource.plans")
    assert after["expires_at"] is None


def test_idempotency_replays_completed_mutation_without_duplicate(contract_registry):
    registry, provider = contract_registry
    payload = {"name": "edge", "plan": "small", "region": "eu-1"}
    first = registry.action(
        provider["id"], "server.create", payload, idempotency_key="create-edge-1",
    )
    second = registry.action(
        provider["id"], "server.create", payload, idempotency_key="create-edge-1",
    )
    assert first["status"] == "accepted"
    assert second["replayed"] is True
    assert len(ContractAdapter.actions) == 1


def test_idempotency_rejects_same_key_with_different_payload(contract_registry):
    registry, provider = contract_registry
    registry.action(provider["id"], "server.create", {
        "name": "edge", "plan": "small", "region": "eu-1",
    }, idempotency_key="create-edge-2")
    with pytest.raises(ServerProviderConflictError, match="different payload"):
        registry.action(provider["id"], "server.create", {
            "name": "other", "plan": "small", "region": "eu-1",
        }, idempotency_key="create-edge-2")
    assert len(ContractAdapter.actions) == 1


def test_concurrent_duplicate_mutation_executes_upstream_once(tmp_path):
    class SlowAdapter(ContractAdapter):
        calls = 0
        lock = threading.Lock()

        def catalog(self):
            return {"categories": [{"id": "servers", "label": "Servers", "actions": []}]}

        def action(self, action, data):
            with self.lock:
                type(self).calls += 1
            time.sleep(0.12)
            return {"server": {"id": "srv-concurrent", "name": data["name"]}}

    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "hetzner.xml").write_text("""<contract version='1' provider='hetzner'>
      <action id='server.create'><form><field key='name' required='true'/></form></action>
    </contract>""")
    registry = ServerProviderRegistry(
        Store(tmp_path / "concurrent.sqlite3"), {"hetzner": SlowAdapter},
        contracts=ServerContractRegistry(contracts),
    )
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "token"})
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(
            registry.action, provider["id"], "server.create", {"name": "edge"},
            idempotency_key="concurrent-create",
        ) for _ in range(2)]
        results = [future.result() for future in futures]
    assert SlowAdapter.calls == 1
    assert sum(bool(result.get("replayed")) for result in results) == 1


def test_post_mutation_refresh_failure_returns_accepted_warning(contract_registry, monkeypatch):
    registry, provider = contract_registry

    def fail_refresh(*_args, **_kwargs):
        raise RuntimeError("cache unavailable")

    monkeypatch.setattr(registry, "_invalidate_action_sources", fail_refresh)
    result = registry.action(
        provider["id"], "plan.import", {"name": "next"},
        idempotency_key="import-plan-warning",
    )
    assert result["status"] == "accepted"
    assert "cache unavailable" in result["refresh_warning"]
    assert ContractAdapter.actions == [("plan.import", {"name": "next"})]


def test_created_server_is_immediately_visible_as_provisioning(contract_registry):
    registry, provider = contract_registry
    result = registry.action(provider["id"], "server.create", {
        "name": "edge", "plan": "small", "region": "eu-1",
    }, idempotency_key="immediate-server")
    resources = registry.resources(provider["id"], "servers")["resources"]
    assert result["refresh_pending"] is True
    assert result["provisional_server"]["id"] == "new-server"
    assert resources[0]["id"] == "new-server"
    assert resources[0]["provisioning"] is True


def test_missing_action_link_category_disables_creation_visibly(tmp_path):
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "hetzner.xml").write_text("""<contract version='1' provider='hetzner'>
      <action id='server.create'><form><field key='name' type='text'>
        <action-link action='helper.run' source='missing_keys' label='Add key' />
      </field></form></action>
      <action id='helper.run'><form><field key='value' type='text' /></form></action>
    </contract>""")
    registry = ServerProviderRegistry(
        Store(tmp_path / "missing.sqlite3"), {"hetzner": ContractAdapter},
        contracts=ServerContractRegistry(contracts),
    )
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "token"})
    catalog = registry.catalog(provider["id"])
    create = next(action for category in catalog["categories"]
                  for action in category.get("actions") or [] if action["id"] == "server.create")
    assert create["enabled"] is False
    assert create["disabled_reason"].endswith("missing_keys")


def test_optional_option_source_is_hidden_without_disabling_create(tmp_path):
    class NoNetworkAdapter(ContractAdapter):
        resource_calls = []

        def catalog(self):
            return {"categories": [{"id": "servers", "label": "Servers", "actions": []}]}

        def resources(self, category):
            type(self).resource_calls.append(category)
            raise AssertionError("optional absent source must not be loaded")

    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "hetzner.xml").write_text("""<contract version='1' provider='hetzner'>
      <action id='server.create'><form>
        <field key='name' required='true'/>
        <field key='network' type='select'>
          <options source='networks' optional='true'/>
        </field>
      </form></action>
    </contract>""")
    registry = ServerProviderRegistry(
        Store(tmp_path / "optional.sqlite3"), {"hetzner": NoNetworkAdapter},
        contracts=ServerContractRegistry(contracts),
    )
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "token"})
    catalog = registry.catalog(provider["id"], provisioning=True)
    create = next(action for category in catalog["categories"]
                  for action in category.get("actions") or [] if action["id"] == "server.create")
    fields = {field["key"]: field for field in contract_fields(create)}
    assert create["enabled"] is True
    assert fields["network"]["available"] is False
    assert NoNetworkAdapter.resource_calls == []


def test_openstack_hydration_reuses_one_auth_and_service_catalog():
    auth_calls = 0
    token_data = {"catalog": [
        {"type": "compute", "endpoints": [
            {"interface": "public", "region": "eu-1", "url": "https://compute.example/v2"},
        ]},
        {"type": "image", "endpoints": [
            {"interface": "public", "region": "eu-1", "url": "https://image.example"},
        ]},
        {"type": "network", "endpoints": [
            {"interface": "public", "region": "eu-1", "url": "https://network.example"},
        ]},
    ]}

    def request(url, **_kwargs):
        if url.endswith("/flavors/detail"):
            return {"flavors": [{"id": "small", "name": "Small"}]}
        if url.endswith("/v2/images"):
            return {"images": [{"id": "ubuntu", "name": "Ubuntu"}]}
        if url.endswith("/v2.0/networks"):
            return {"networks": [{"id": "net", "name": "Public"}]}
        return {"keypairs": []}

    adapter = OpenStackAdapter(
        {"auth_url": "https://identity.example", "interface": "public"}, {}, request=request,
    )

    def authenticate():
        nonlocal auth_calls
        auth_calls += 1
        return "token", token_data

    adapter._auth = authenticate
    adapter.catalog()
    with ThreadPoolExecutor(max_workers=3) as pool:
        values = list(pool.map(adapter.resources, ["flavors", "images", "networks"]))
    assert auth_calls == 1
    assert all(values)


def test_provisioning_option_sources_hydrate_concurrently_with_a_bound(tmp_path):
    class ParallelAdapter(ContractAdapter):
        active = 0
        maximum = 0
        lock = threading.Lock()

        def catalog(self):
            return {"categories": [
                {"id": "servers", "label": "Servers", "actions": []},
                *({"id": value, "label": value.title()} for value in ("plans", "images", "keys")),
            ]}

        def resources(self, category):
            with self.lock:
                type(self).active += 1
                type(self).maximum = max(type(self).maximum, type(self).active)
            try:
                time.sleep(0.04)
                return [{"id": f"{category}-1", "name": category}]
            finally:
                with self.lock:
                    type(self).active -= 1

    contracts = tmp_path / "contracts"
    contracts.mkdir()
    fields = "".join(
        f"<field key='{source}' type='select'><options source='{source}' /></field>"
        for source in ("plans", "images", "keys")
    )
    (contracts / "hetzner.xml").write_text(
        f"<contract version='1' provider='hetzner'><action id='server.create'>"
        f"<form><grid columns='3'>{fields}</grid></form></action></contract>"
    )
    registry = ServerProviderRegistry(
        Store(tmp_path / "parallel.sqlite3"), {"hetzner": ParallelAdapter},
        contracts=ServerContractRegistry(contracts),
    )
    provider = registry.create({"name": "Cloud", "type": "hetzner", "api_token": "token"})
    registry.catalog(provider["id"], provisioning=True)
    assert ParallelAdapter.maximum >= 2
    assert ParallelAdapter.maximum <= 3


def test_unsupported_provider_contract_keeps_disabled_create_button(tmp_path):
    registry = ServerProviderRegistry(Store(tmp_path / "unsupported.sqlite3"), {"gcore": ContractAdapter})
    provider = registry.create({"name": "Cloud", "type": "gcore", "api_token": "token"})
    catalog = registry.catalog(provider["id"])
    create = next(action for category in catalog["categories"]
                  for action in category.get("actions") or [] if action["id"] == "server.create")
    assert create["enabled"] is False
    assert "not implemented" in create["disabled_reason"]
