from o3_controller.config import PanelConfig
from o3_controller.panel_contracts import build_panel_contract, panel_adapter, safe_permissions


def config(panel_type: str = "managed") -> PanelConfig:
    return PanelConfig(id="panel", name="Panel", base_url="https://panel.example", panel_type=panel_type)


def test_adapter_detection_uses_explicit_xui_and_scan_marker():
    assert panel_adapter(config("xui")) == "xui"
    assert panel_adapter(config(), {"adapter": "pasarguard"}) == "pasarguard"
    assert panel_adapter(config(), {"adapter": "marzban"}) == "marzban"
    assert panel_adapter(config(), {"panel": {"role": "admin"}}) == "marzban"


def test_resource_icons_are_complete_and_semantically_distinct():
    expected = {
        "overview": "overview",
        "monitoring": "activity",
        "users": "users",
        "inbounds": "inbounds",
        "nodes": "nodes",
        "routing": "routing",
        "traffic": "traffic",
        "access": "access",
        "logs": "logs",
        "settings": "settings",
    }
    for adapter, snapshot in (
        ("marzban", {"adapter": "marzban"}),
        ("managed", {"adapter": "pasarguard"}),
    ):
        resources = {
            item["id"]: item["icon"]
            for item in build_panel_contract(config(adapter), snapshot)["resources"]
        }
        assert resources == expected
        assert len(set(resources.values())) == len(resources)

    xui_resources = {
        item["id"]: item["icon"]
        for item in build_panel_contract(config("xui"), {})["resources"]
    }
    assert xui_resources == {key: value for key, value in expected.items() if key != "nodes"}


def test_retained_resources_declare_source_freshness_columns_and_status_vocabulary():
    contract = build_panel_contract(config(), {"adapter": "marzban"})
    resources = {row["id"]: row for row in contract["resources"]}
    for resource_id in ("routing", "nodes", "inbounds"):
        resource = resources[resource_id]
        assert resource["source"] == "controller_inventory"
        assert resource["freshness"] is True
        assert resource["columns"]
        assert {"applied", "degraded", "failed", "suspended"} <= set(
            resource["status_vocabulary"]
        )
    assert resources["users"]["source"] == "upstream"
    assert resources["users"]["freshness"] is False


def test_permission_projection_is_sanitized_and_defaults_to_deny():
    unknown = safe_permissions({"username": "admin", "password": "never-return-this"})
    assert unknown == {
        "mode": "unknown", "authoritative": False, "granted": [], "scopes": {},
        "role_name": None, "source": "unavailable",
    }
    scoped = safe_permissions({
        "username": "operator",
        "role": {"name": "support", "permissions": {
            "hosts": {"read": True, "update": False},
            "users": {"read": {"scope": 2}},
        }},
        "permission_overrides": {"hosts.update": True, "user_limit": 100},
        "api_token": "secret",
    })
    assert scoped["authoritative"] is True
    assert scoped["granted"] == ["hosts.read", "users.read"]
    assert scoped["scopes"] == {"users.read": 2}
    assert scoped["role_name"] == "support"
    assert "api_token" not in scoped and "username" not in scoped


def test_contract_omits_managed_nodes_for_external_panel_and_exposes_safe_adapter_actions():
    contract = build_panel_contract(config("xui"), {})
    resources = {resource["id"]: resource for resource in contract["resources"]}
    assert contract["adapter"] == "xui"
    assert "nodes" not in resources
    assert resources["users"]["access"] == "write"
    assert resources["users"]["operations"] == ["read", "enable", "disable"]
    assert resources["users"]["batch_mode"] == "serialized"
    assert contract["permissions"] == {
        "mode": "adapter-auth", "authoritative": True, "granted": ["*"],
        "scopes": {}, "role_name": "authenticated session", "source": "adapter_session",
    }
    hosts = next(action for action in contract["actions"] if action["id"] == "hosts.manage")
    assert hosts["authority"] == "upstream" and hosts["enabled"] is True
    actions = {action["id"]: action for action in contract["actions"]}
    assert actions["users.disable"]["batch_mode"] == "serialized"
    assert actions["inbounds.enable"]["enabled"] is True
    assert {"traffic", "logs"} <= set(resources)
    assert resources["traffic"]["access"] == "read"
    assert resources["logs"]["access"] == "read"


def test_pasarguard_contract_exposes_controller_owned_o3_actions_separately():
    contract = build_panel_contract(config(), {
        "adapter": "pasarguard",
        "panel": {"role": {"name": "admin", "permissions": {
            "hosts": {"update": True}, "users": {"read": {"scope": 2}},
        }}},
    })
    resources = {resource["id"]: resource for resource in contract["resources"]}
    assert contract["permissions"]["granted"] == ["hosts.update", "users.read"]
    assert contract["permissions"]["role_name"] == "admin"
    assert resources["nodes"]["operations"] == ["read", "o3.toggle", "profiles.manage"]
    action_ids = {action["id"] for action in contract["actions"]}
    assert {"o3.panel.toggle", "o3.core.toggle", "o3.inbound.toggle", "profiles.manage"} <= action_ids
    controller_actions = [action for action in contract["actions"] if action["authority"] == "controller"]
    assert all(action["authority"] == "controller" for action in controller_actions)
    hosts = next(action for action in contract["actions"] if action["id"] == "hosts.manage")
    assert hosts == {"id": "hosts.manage", "resource": "routing", "enabled": True,
                     "authority": "upstream", "reason": None}
    actions = {action["id"]: action for action in contract["actions"]}
    assert actions["users.enable"]["enabled"] is False
    assert actions["hosts.disable"]["enabled"] is True
    assert actions["hosts.disable"]["batch_mode"] == "native"


def test_external_contract_disables_managed_runtime_actions_with_reasons():
    contract = build_panel_contract(config("xui"), {"panel": {"is_sudo": True}})
    actions = {action["id"]: action for action in contract["actions"]}
    for action_id in ("o3.panel.toggle", "o3.core.toggle", "o3.inbound.toggle", "profiles.manage"):
        assert actions[action_id]["enabled"] is False
        assert actions[action_id]["reason"]


def test_pasarguard_owner_wildcard_and_nested_admin_shapes_are_authoritative():
    owner = safe_permissions({"role": {"name": "owner", "permissions": {"*": {"*": True}}}})
    assert owner["authoritative"] is True
    assert owner["role_name"] == "owner"
    assert owner["granted"] == ["*"]

    admin = safe_permissions({"role": {"name": "admin", "permissions": {
        "hosts": {"read": True, "update": True},
        "users": {"read": {"scope": 2}, "delete": False},
    }}})
    assert admin["granted"] == ["hosts.read", "hosts.update", "users.read"]
    assert admin["scopes"] == {"users.read": 2}


def test_pasarguard_denied_host_update_is_read_only_and_default_denied():
    contract = build_panel_contract(config(), {
        "adapter": "pasarguard",
        "panel": {"role": {"name": "support", "permissions": {
            "hosts": {"read": True, "update": False},
        }}},
    })
    routing = next(resource for resource in contract["resources"] if resource["id"] == "routing")
    hosts = next(action for action in contract["actions"] if action["id"] == "hosts.manage")
    assert routing["access"] == "read"
    assert routing["operations"] == ["read"]
    assert "hosts.update" in routing["reason"]
    assert hosts["authority"] == "upstream" and hosts["enabled"] is False


def test_unknown_permission_metadata_does_not_become_authoritative():
    projected = safe_permissions({
        "role": "admin",
        "permissions": {"hosts.update": True},
        "permission_overrides": {"hosts.update": True},
    })
    assert projected["authoritative"] is False
    assert projected["granted"] == []


def test_marzban_explicit_sudo_grants_wildcard_host_management():
    contract = build_panel_contract(config("marzban"), {
        "adapter": "marzban", "panel": {"is_sudo": True, "username": "admin"},
    })
    assert contract["permissions"]["mode"] == "superuser"
    assert contract["permissions"]["granted"] == ["*"]
    hosts = next(action for action in contract["actions"] if action["id"] == "hosts.manage")
    assert hosts["enabled"] is True and hosts["authority"] == "upstream"
