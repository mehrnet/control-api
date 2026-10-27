from pathlib import Path

from control_api.flows import FlowRepository, FlowService, build_module_catalog
from o3_controller.store import Store


def principal(account_id: str = "account-a", *, root: bool = False):
    return {
        "account_id": account_id,
        "role": "root" if root else "operator",
        "capabilities": ["admin"] if root else [
            "panels", "panels:admin", "flows", "flows:admin",
        ],
    }


def catalog_for(value):
    connections = [
        {
            "id": "panel:a", "module": "panels", "name": "Panel A", "kind": "marzban",
            "metadata": {
                "actions": ["panel.scan", "users.disable"],
                "resources": [{"id": "users", "access": "write"}],
            },
        },
    ]
    if value.get("role") == "root":
        connections.append({
            "id": "compute:root", "module": "compute",
            "name": "Root cloud", "kind": "hetzner",
        })
    return build_module_catalog(principal=value, connections=connections)


def definition(name: str = "Panel health"):
    return {
        "name": name,
        "description": "Read retained panel state without mutating it.",
        "trigger": {"module": "core", "operation": "manual", "config": {}},
        "steps": [{
            "id": "inventory",
            "module": "panels",
            "operation": "inventory.read",
            "connection_id": "panel:a",
            "depends_on": [],
            "config": {},
        }],
    }


def service(tmp_path: Path) -> FlowService:
    store = Store(tmp_path / "flows.sqlite3")
    return FlowService(FlowRepository(store.connect), catalog_for)


def test_catalog_filters_root_connections_from_scoped_account() -> None:
    scoped = catalog_for(principal())
    assert {module["id"] for module in scoped["modules"]} == {"core", "panels"}
    assert [connection["id"] for connection in scoped["connections"]] == ["panel:a"]

    root = catalog_for(principal(root=True))
    assert "compute" in {module["id"] for module in root["modules"]}
    assert {connection["id"] for connection in root["connections"]} == {
        "panel:a", "compute:root",
    }


def test_catalog_filters_modules_and_mutations_by_explicit_scope() -> None:
    value = principal()
    value["capabilities"] = ["panels", "flows", "flows:admin"]
    catalog = build_module_catalog(principal=value, connections=[
        {"id": "panel:a", "module": "panels", "name": "Panel A"},
        {"id": "domain:a", "module": "domains", "name": "DNS A"},
    ])
    assert {module["id"] for module in catalog["modules"]} == {"core", "panels"}
    panels = next(module for module in catalog["modules"] if module["id"] == "panels")
    assert {operation["id"] for operation in panels["operations"]} == {
        "inventory.read", "resource.read",
    }
    assert [connection["id"] for connection in catalog["connections"]] == ["panel:a"]


def test_flow_versions_are_account_scoped_and_dry_runs_never_execute(tmp_path: Path) -> None:
    flows = service(tmp_path)
    account_a = principal()
    account_b = principal("account-b")
    created = flows.create(account_a, definition())
    assert created["status"] == "draft"
    assert created["current_version"] == 1
    assert flows.get(account_b, created["flow_id"]) is None

    updated = flows.update(account_a, created["flow_id"], definition("Renamed"))
    assert updated is not None
    assert updated["current_version"] == 2
    assert updated["name"] == "Renamed"

    published = flows.set_status(account_a, created["flow_id"], "published")
    assert published is not None
    assert published["status"] == "published"
    run = flows.dry_run(account_a, created["flow_id"], {"reason": "operator preview"})
    assert run is not None
    assert run["mode"] == "dry-run"
    assert run["plan"]["summary"] == {"steps": 1, "reads": 1, "mutations": 0}
    assert flows.repository.runs("account-a", created["flow_id"])[0]["run_id"] == run["run_id"]


def test_flow_validation_rejects_unavailable_module_and_connection(tmp_path: Path) -> None:
    flows = service(tmp_path)
    value = definition()
    value["steps"][0].update({
        "module": "compute",
        "operation": "instances.power",
        "connection_id": "compute:root",
    })
    result = flows.validate(principal(), value)
    assert result["valid"] is False
    assert {error["path"] for error in result["errors"]} == {
        "steps[0].operation", "steps[0].connection_id",
    }


def test_mutations_are_visible_but_remain_plans(tmp_path: Path) -> None:
    flows = service(tmp_path)
    value = definition()
    value["steps"][0]["operation"] = "scan.request"
    created = flows.create(principal(), value)
    run = flows.dry_run(principal(), created["flow_id"])
    assert run is not None
    assert run["plan"]["steps"][0]["status"] == "would_execute"
    assert run["plan"]["summary"]["mutations"] == 1


def test_account_capabilities_are_persisted_as_explicit_scopes(tmp_path: Path) -> None:
    store = Store(tmp_path / "accounts.sqlite3")
    store.upsert_panel({
        "id": "panel-a", "name": "Panel A", "base_url": "https://panel.test",
        "username": "admin", "password": "secret",
    })
    created = store.create_control_account(
        account_id="account-a", name="Account A", role="operator",
        secret_hash="hash", panel_ids=["panel-a"],
        capabilities=["panels", "operations", "flows:admin"],
    )
    assert created["capabilities"] == ["flows", "flows:admin", "operations", "panels"]
    assert store.control_account("account-a")["capabilities"] == created["capabilities"]


def test_condition_branches_are_structured_and_reference_earlier_steps(tmp_path: Path) -> None:
    flows = service(tmp_path)
    value = definition()
    value["steps"].extend([
        {
            "id": "is_down", "module": "core", "operation": "compare",
            "depends_on": ["inventory"],
            "config": {
                "left": {"ref": "inventory.output.status"},
                "operator": "eq", "right": "down",
            },
        },
        {
            "id": "rescan", "module": "panels", "operation": "scan.request",
            "connection_id": "panel:a", "depends_on": ["is_down"],
            "when": {"step": "is_down", "equals": True}, "config": {},
        },
    ])
    assert flows.validate(principal(), value)["valid"] is True
    created = flows.create(principal(), value)
    run = flows.dry_run(principal(), created["flow_id"])
    assert run is not None
    assert run["plan"]["steps"][2]["when"] == {"step": "is_down", "equals": True}
