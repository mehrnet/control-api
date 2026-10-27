from unittest.mock import Mock

import pytest

from control_api.flows.catalog import build_module_catalog
from control_api.flows.compute_operations import (
    ComputeFlowServices, register_compute_operations,
)
from control_api.flows.dns_operations import DNSFlowServices, register_dns_operations
from control_api.flows.executor import AwaitChild, OperationContext, OperationRegistry


def context(connection_id: str) -> OperationContext:
    return OperationContext(
        account_id="account-a", actor="account-a", operation_id="operation-a",
        run_id="run-a", step_id="step-a", connection_id=connection_id,
    )


def test_dns_records_read_is_bound_to_selected_provider_and_retained_zone() -> None:
    providers = Mock()
    providers.list.return_value = [{"id": "provider-a"}]
    providers.domains.return_value = [{
        "zone_id": "zone-a", "name": "example.test", "present": True,
    }]
    providers.records.return_value = [{
        "id": "record-a", "name": "edge.example.test", "type": "A",
        "content": "192.0.2.10",
    }]
    registry = OperationRegistry()
    register_dns_operations(registry, services=DNSFlowServices(
        store=Mock(), zone_dns=Mock(), providers=providers,
    ))

    result = registry.execute(
        "domains", "records.list", context("domain:provider-a"),
        {"zone_id": "zone-a"},
    )

    assert result == {
        "provider_id": "provider-a", "zone_id": "zone-a",
        "records": providers.records.return_value, "read_only": True,
    }
    providers.records.assert_called_once_with("provider-a", "zone-a")

    with pytest.raises(LookupError, match="Domain not found"):
        registry.execute(
            "domains", "records.list", context("domain:provider-a"),
            {"zone_id": "zone-b"},
        )
    with pytest.raises(ValueError, match="requires a domain connection"):
        registry.execute(
            "domains", "records.list", context("compute:provider-a"),
            {"zone_id": "zone-a"},
        )


def test_dns_record_flow_mutation_only_accepts_a_leased_child_job() -> None:
    providers = Mock()
    providers.list.return_value = [{"id": "provider-a"}]
    providers.domains.return_value = [{"zone_id": "zone-a", "present": True}]
    providers.validate_record.return_value = {
        "type": "A", "name": "edge", "content": "192.0.2.20",
    }
    store = Mock()
    store.operation_by_correlation.return_value = None
    store.start_operation.return_value = "operation-dns"
    store.enqueue_reconciliation.return_value = {
        "work_key": "domain-provider:record-create:provider-a:run-a:step-a",
        "generation": 1,
    }
    registry = OperationRegistry()
    register_dns_operations(registry, services=DNSFlowServices(
        store=store, zone_dns=Mock(), providers=providers,
    ))

    result = registry.execute(
        "domains", "records.upsert", context("domain:provider-a"),
        {"zone_id": "zone-a", "record": {
            "type": "A", "name": "edge", "content": "192.0.2.20",
        }},
    )

    assert isinstance(result, AwaitChild)
    assert result.work_key.startswith("domain-provider:record-create:provider-a:")
    store.enqueue_reconciliation.assert_called_once()
    providers.create_record.assert_not_called()


def test_compute_instances_read_is_bound_to_selected_provider() -> None:
    providers = Mock()
    providers.list.return_value = [{"id": "provider-a"}]
    providers.resources.return_value = {
        "category": "servers", "resources": [{
            "id": "server-a", "name": "Edge A", "status": "running",
        }], "count": 1, "cache": {"mode": "retained", "stale": False},
    }
    registry = OperationRegistry()
    register_compute_operations(registry, services=ComputeFlowServices(
        store=Mock(), server_providers=providers, execute_agent_command=Mock(),
    ))

    result = registry.execute(
        "compute", "instances.list", context("compute:provider-a"), {},
    )

    assert result["provider_id"] == "provider-a"
    assert result["instances"] == providers.resources.return_value["resources"]
    assert result["cache"]["stale"] is False
    providers.resources.assert_called_once_with("provider-a", "servers")

    providers.list.return_value = []
    with pytest.raises(ValueError, match="no longer exists"):
        registry.execute(
            "compute", "instances.list", context("compute:provider-a"), {},
        )


def test_provider_read_operations_are_executable_in_authorized_catalog() -> None:
    catalog = build_module_catalog(
        principal={
            "account_id": "root", "role": "root", "capabilities": ["admin"],
        },
        connections=[
            {"id": "domain:provider-a", "module": "domains"},
            {"id": "compute:provider-a", "module": "compute"},
            {"id": "server:server-a", "module": "servers"},
        ],
    )
    modules = {row["id"]: row for row in catalog["modules"]}
    operations = {
        module: {row["id"]: row for row in modules[module]["operations"]}
        for module in ("domains", "compute", "servers")
    }
    assert operations["domains"]["records.list"]["executable"] is True
    assert operations["compute"]["instances.list"]["executable"] is True
    assert operations["servers"]["status.read"]["executable"] is True
    assert operations["domains"]["records.upsert"]["executable"] is True
    assert operations["domains"]["records.delete"]["executable"] is True
    assert operations["servers"]["reconcile.request"]["executable"] is True
    assert operations["compute"]["instances.power"]["executable"] is True
    assert operations["compute"]["ipv4.rotate"]["executable"] is True
    assert operations["compute"]["floating-ip.allocate"]["executable"] is True


@pytest.mark.parametrize(
    ("operation", "config", "job_kind"),
    [
        ("instances.power", {"action": "server.reboot", "server_id": "server-a"},
         "compute.provider-action"),
        ("ipv4.rotate", {"server_id": "server-a", "confirm": True},
         "compute.native-ip-recovery"),
        ("floating-ip.allocate", {"server_id": "server-a"},
         "compute.floating-ip-recovery"),
    ],
)
def test_compute_mutations_only_accept_leased_child_jobs(
    operation, config, job_kind,
) -> None:
    providers = Mock()
    providers.list.return_value = [{"id": "provider-a"}]
    store = Mock()
    store.enqueue_reconciliation.return_value = {
        "work_key": f"compute:{operation}:provider-a:run-a:step-a",
        "generation": 2,
    }
    registry = OperationRegistry()
    register_compute_operations(registry, services=ComputeFlowServices(
        store=store, server_providers=providers, execute_agent_command=Mock(),
    ))

    result = registry.execute(
        "compute", operation, context("compute:provider-a"), config,
    )

    assert isinstance(result, AwaitChild)
    assert result.accepted["generation"] == 2
    assert store.enqueue_reconciliation.call_args.args[1] == job_kind
    providers.action.assert_not_called()
    providers.rotate_native_ip.assert_not_called()
    providers.find_and_assign_floating_ip.assert_not_called()


def test_compute_ip_flow_validation_requires_hetzner_location_and_safe_netplan() -> None:
    from control_api.flows.contracts import validate_definition

    principal = {"account_id": "root", "role": "root", "capabilities": ["admin"]}
    catalog = build_module_catalog(principal=principal, connections=[{
        "id": "compute:provider-a", "module": "compute", "kind": "hetzner",
        "metadata": {"actions": ["server.reboot"]},
    }])
    definition = {
        "name": "Allocate address",
        "trigger": {"module": "core", "operation": "manual", "config": {}},
        "steps": [{
            "id": "allocate", "module": "compute",
            "operation": "floating-ip.allocate",
            "connection_id": "compute:provider-a", "depends_on": [],
            "config": {"server_id": "server-a", "apply_netplan": True},
        }],
    }

    invalid = validate_definition(definition, catalog)
    assert {issue["path"] for issue in invalid["errors"]} >= {
        "steps[0].config.preferred_locations",
        "steps[0].config.zone_id",
        "steps[0].config.netplan_addresses",
    }
    definition["steps"][0]["config"].update({
        "preferred_locations": ["hel1"], "zone_id": "server-a",
        "netplan_addresses": ["192.0.2.10"],
    })
    assert validate_definition(definition, catalog)["valid"] is True
