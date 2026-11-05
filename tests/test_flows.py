import sqlite3
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from control_api.flows import (
    AwaitChild, ComputeFlowServices, DNSFlowServices, FlowExecutor, FlowRepository,
    FlowRunDeferred, FlowService, FlowTriggerRunner,
    MaintenanceFlowServices, NotificationFlowServices, OperationContext,
    OperationRegistry,
    PanelFlowServices, RadarFlowServices,
    RoutingFlowServices, ScopeFlowServices, ServerFlowServices, build_module_catalog,
    enqueue_routing_operation, register_controller_operations,
    InternalFlowEventBridge,
)
from control_api.flows.notification_operations import render_notification_text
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
            "metadata": {
                "actions": [
                    "server.poweron", "server.poweroff", "server.reboot",
                ],
            },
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


def test_public_operation_catalog_is_schema_driven() -> None:
    catalog = catalog_for(principal(root=True))
    operations = [
        operation
        for module in catalog["modules"]
        for operation in module["operations"]
    ]
    assert catalog["schema_version"] == 2
    assert operations
    assert all(isinstance(operation.get("fields"), list) for operation in operations)
    notification = next(
        operation for module in catalog["modules"] if module["id"] == "notifications"
        for operation in module["operations"] if operation["id"] == "message.send"
    )
    assert {field["key"] for field in notification["fields"]} == {
        "text", "variables", "parse_mode", "disable_notification",
    }


def test_notification_interpolation_escapes_html_and_rejects_missing_values() -> None:
    assert render_notification_text(
        "Server {{server}} is {{status}}", {"server": "<edge>", "status": "healthy"},
        parse_mode="HTML",
    ) == "Server &lt;edge&gt; is healthy"
    with pytest.raises(ValueError, match="missing: status"):
        render_notification_text("{{status}}", {}, parse_mode="plain")


def test_routing_intents_use_coalesced_edge_jobs() -> None:
    store = Mock()
    store.enqueue_reconciliation.return_value = {
        "work_key": "routing:rotate-aliases:panel-a", "generation": 3,
    }

    job = enqueue_routing_operation(
        store, "rotate-aliases", panel_id="panel-a",
        payload={"host_ids": ["host-a"]},
    )

    assert job["generation"] == 3
    store.enqueue_reconciliation.assert_called_once_with(
        "routing:rotate-aliases:panel-a",
        "routing.rotate-aliases",
        scope_type="panel",
        scope_id="panel-a",
        trigger="operator.alias-rotation",
        priority=110,
        payload={"host_ids": ["host-a"]},
        reason="operator requested managed-host alias rotation",
        lane="edge",
        exclusion_key="host-management:panel-a",
    )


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


def test_schedule_trigger_uses_one_durable_run_per_interval_slot(tmp_path: Path) -> None:
    store = Store(tmp_path / "schedule.sqlite3")
    repository = FlowRepository(store.connect)
    enqueued = []
    account = principal()
    flows = FlowService(
        repository, catalog_for,
        enqueue=lambda run: enqueued.append(run["run_id"]) or {
            "work_key": f"flow-run:{run['run_id']}"
        },
        principal_for_account=lambda account_id: (
            account if account_id == account["account_id"] else None
        ),
    )
    value = definition("Every minute")
    value["trigger"] = {
        "module": "core", "operation": "schedule",
        "config": {"every_seconds": 60, "offset_seconds": 5},
    }
    created = flows.create(account, value)
    flows.set_status(account, created["flow_id"], "published")
    runner = FlowTriggerRunner(flows, threading.Event())

    first = runner.tick(125_000)
    duplicate = runner.tick(129_000)
    second = runner.tick(185_000)

    assert first["dispatched"] == 1
    assert duplicate["duplicates"] == 1
    assert second["dispatched"] == 1
    assert len(enqueued) == 2
    runs = repository.runs(account["account_id"], created["flow_id"])
    assert {run["trigger_key"] for run in runs} == {
        "schedule:v1:125", "schedule:v1:185",
    }


def test_event_trigger_is_account_scoped_and_idempotent(tmp_path: Path) -> None:
    store = Store(tmp_path / "events.sqlite3")
    repository = FlowRepository(store.connect)
    enqueued = []
    account = principal()
    flows = FlowService(
        repository, catalog_for,
        enqueue=lambda run: enqueued.append(run["run_id"]) or {
            "work_key": f"flow-run:{run['run_id']}"
        },
        principal_for_account=lambda account_id: account,
    )
    value = definition("React to server health")
    value["trigger"] = {
        "module": "core", "operation": "event",
        "config": {"event": "server.unhealthy"},
    }
    created = flows.create(account, value)
    flows.set_status(account, created["flow_id"], "published")

    first = flows.emit_event(
        account, "server.unhealthy", {"server_id": "server-a"}, event_id="evt-1",
    )
    duplicate = flows.emit_event(
        account, "server.unhealthy", {"server_id": "server-a"}, event_id="evt-1",
    )

    assert len(first) == 1 and first[0].get("duplicate") is not True
    assert len(duplicate) == 1 and duplicate[0]["duplicate"] is True
    assert len(enqueued) == 1


def test_trigger_retries_queue_insertion_without_creating_a_second_run(tmp_path: Path) -> None:
    store = Store(tmp_path / "event-retry.sqlite3")
    repository = FlowRepository(store.connect)
    account = principal()
    attempts = 0

    def enqueue(run):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("queue unavailable")
        return {"work_key": f"flow-run:{run['run_id']}"}

    flows = FlowService(
        repository, catalog_for, enqueue=enqueue,
        principal_for_account=lambda account_id: account,
    )
    value = definition("Retry event")
    value["trigger"] = {
        "module": "core", "operation": "event",
        "config": {"event": "server.unhealthy"},
    }
    created = flows.create(account, value)
    flows.set_status(account, created["flow_id"], "published")

    with pytest.raises(RuntimeError, match="queue unavailable"):
        flows.emit_event(
            account, "server.unhealthy", {}, event_id="evt-retry",
        )
    result = flows.emit_event(
        account, "server.unhealthy", {}, event_id="evt-retry",
    )

    assert len(result) == 1 and result[0]["status"] == "queued"
    assert attempts == 2
    assert len(repository.runs(account["account_id"], created["flow_id"])) == 1


def test_failed_flow_run_retries_in_place_and_queued_run_can_cancel(tmp_path: Path) -> None:
    store = Store(tmp_path / "run-controls.sqlite3")
    repository = FlowRepository(store.connect)
    queued = []
    cancelled = []
    account = principal()
    flows = FlowService(
        repository, catalog_for,
        enqueue=lambda run: queued.append(run["run_id"]) or {
            "work_key": f"flow-run:{run['run_id']}"
        },
        principal_for_account=lambda account_id: account,
        cancel=lambda work_key: cancelled.append(work_key),
    )
    created = flows.create(account, definition("Run controls"))
    flows.set_status(account, created["flow_id"], "published")

    first = flows.run(account, created["flow_id"])
    assert first is not None
    repository.finish_run(first["run_id"], "failed", error="temporary")
    retried = flows.retry_run(account, created["flow_id"], first["run_id"])
    assert retried is not None and retried["run_id"] == first["run_id"]
    assert retried["resumed_steps"] is True

    second = flows.run(account, created["flow_id"])
    assert second is not None
    stopped = flows.cancel_run(account, created["flow_id"], second["run_id"])
    assert stopped is not None and stopped["status"] == "cancelled"
    assert cancelled == [f"flow-run:{second['run_id']}"]


def test_internal_event_bridge_is_account_scoped_and_best_effort(tmp_path: Path) -> None:
    store = Store(tmp_path / "internal-events.sqlite3")
    repository = FlowRepository(store.connect)
    account = principal()
    queued = []
    flows = FlowService(
        repository, catalog_for,
        enqueue=lambda run: queued.append(run["run_id"]) or {
            "work_key": f"flow-run:{run['run_id']}"
        },
        principal_for_account=lambda account_id: (
            account if account_id == account["account_id"] else None
        ),
    )
    value = definition("Controller failure")
    value["trigger"] = {
        "module": "core", "operation": "event",
        "config": {"event": "controller.job.failed"},
    }
    created = flows.create(account, value)
    flows.set_status(account, created["flow_id"], "published")
    bridge = InternalFlowEventBridge(flows, flows.principal_for_account)

    report = bridge.emit(
        "controller.job.failed", {"kind": "panel.scan"}, event_id="job-1",
        account_ids=[account["account_id"], "missing"],
    )
    duplicate = bridge.emit(
        "controller.job.failed", {"kind": "panel.scan"}, event_id="job-1",
        account_ids=[account["account_id"]],
    )

    assert report["matched_flows"] == 1
    assert duplicate["matched_flows"] == 1
    assert len(queued) == 1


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


def test_published_flow_executes_through_durable_queue_and_persists_steps(
        tmp_path: Path) -> None:
    store = Store(tmp_path / "execute.sqlite3")
    repository = FlowRepository(store.connect)
    queued = []
    flows = FlowService(repository, catalog_for, lambda run: queued.append(run) or {
        "work_key": f"flow-run:{run['run_id']}",
    })
    created = flows.create(principal(), definition())
    flows.set_status(principal(), created["flow_id"], "published")
    run = flows.run(principal(), created["flow_id"], {"request": "test"})
    assert run is not None
    assert run["status"] == "queued"
    assert queued[0]["run_id"] == run["run_id"]

    operations = OperationRegistry()
    operations.register(
        "panels", "inventory.read",
        lambda context, config: {
            "status": "healthy", "connection_id": context.connection_id,
        },
    )
    executor = FlowExecutor(
        repository, operations, catalog_for,
        lambda account_id: principal(account_id),
    )
    checkpoints = []
    result = executor.execute_run(
        run["run_id"], "operation-1",
        lambda phase, details: checkpoints.append((phase, details)),
    )
    assert result["steps"]["inventory"]["output"] == {
        "status": "healthy", "connection_id": "panel:a",
    }
    persisted = repository.run(run["run_id"])
    assert persisted is not None
    assert persisted["status"] == "complete"
    assert repository.step_runs(run["run_id"])[0]["status"] == "complete"
    assert any(phase == "flow-step" for phase, _ in checkpoints)


def test_delay_releases_worker_and_resumes_from_persisted_deadline(
        tmp_path: Path, monkeypatch) -> None:
    store = Store(tmp_path / "delay.sqlite3")
    repository = FlowRepository(store.connect)
    flows = FlowService(repository, catalog_for, lambda run: {"work_key": run["run_id"]})
    value = definition("Durable delay")
    value["steps"] = [{
        "id": "settle", "module": "core", "operation": "delay",
        "depends_on": [], "config": {"seconds": 10},
    }]
    created = flows.create(principal(), value)
    flows.set_status(principal(), created["flow_id"], "published")
    run = flows.run(principal(), created["flow_id"])
    executor = FlowExecutor(repository, OperationRegistry(), catalog_for, principal)
    clock = {"now": 1_000.0}
    monkeypatch.setattr("control_api.flows.executor.time.time", lambda: clock["now"])

    with pytest.raises(FlowRunDeferred) as deferred:
        executor.execute_run(run["run_id"], "op-delay", lambda *_: None)
    assert deferred.value.retry_after_ms == 10_000
    assert repository.run(run["run_id"])["status"] == "waiting"
    assert repository.step_runs(run["run_id"])[0]["status"] == "waiting"

    clock["now"] = 1_011.0
    result = executor.execute_run(run["run_id"], "op-delay-2", lambda *_: None)
    assert result["steps"]["settle"]["output"] == {"waited_seconds": 10.0}
    assert repository.run(run["run_id"])["status"] == "complete"


def test_child_operation_waits_and_propagates_terminal_result(tmp_path: Path) -> None:
    store = Store(tmp_path / "child.sqlite3")
    repository = FlowRepository(store.connect)
    flows = FlowService(repository, catalog_for, lambda run: {"work_key": run["run_id"]})
    value = definition("Panel mutation")
    value["steps"] = [{
        "id": "disable", "module": "panels", "operation": "resource.mutate",
        "connection_id": "panel:a", "depends_on": [],
        "config": {"action_id": "users.disable", "ids": ["user-a"]},
    }]
    created = flows.create(principal(), value)
    flows.set_status(principal(), created["flow_id"], "published")
    run = flows.run(principal(), created["flow_id"])
    operations = OperationRegistry()
    operations.register(
        "panels", "resource.mutate",
        lambda context, config: AwaitChild(
            "panel-action:a:test", accepted={"requested": len(config["ids"])},
        ),
    )
    child = {"status": "running", "result": {}}
    executor = FlowExecutor(
        repository, operations, catalog_for, principal,
        child_job=lambda _work_key: dict(child),
    )

    with pytest.raises(FlowRunDeferred):
        executor.execute_run(run["run_id"], "op-child", lambda *_: None)
    assert repository.step_runs(run["run_id"])[0]["status"] == "waiting"
    with pytest.raises(FlowRunDeferred):
        executor.execute_run(run["run_id"], "op-child-2", lambda *_: None)

    child.update({"status": "succeeded", "result": {"changed": 1}})
    result = executor.execute_run(run["run_id"], "op-child-3", lambda *_: None)
    output = result["steps"]["disable"]["output"]
    assert output["accepted"] == {"requested": 1}
    assert output["result"] == {"changed": 1}
    assert repository.step_runs(run["run_id"])[0]["status"] == "complete"


def test_registered_legacy_job_uses_generic_flow_operation_dispatch(tmp_path: Path) -> None:
    store = Store(tmp_path / "jobs.sqlite3")
    repository = FlowRepository(store.connect)
    operations = OperationRegistry()
    operations.register(
        "panels", "inventory.published",
        lambda context, payload: {
            "panel_id": payload["panel_id"], "work_key": context.job["work_key"],
        },
    )
    operations.bind_job_kind(
        "panel.inventory", "panels", "inventory.published",
    )
    executor = FlowExecutor(
        repository, operations, catalog_for,
        lambda account_id: principal(account_id),
    )
    handled, result = executor.dispatch_job({
        "kind": "panel.inventory", "work_key": "panel-inventory:a",
        "payload": {"panel_id": "a"},
    }, "operation-2", lambda phase, details: None)
    assert handled is True
    assert result == {"panel_id": "a", "work_key": "panel-inventory:a"}


def test_flow_repository_adds_execution_result_to_existing_run_table(tmp_path: Path) -> None:
    path = tmp_path / "old-flows.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE control_flow_runs (
               run_id TEXT PRIMARY KEY,flow_id TEXT NOT NULL,flow_version INTEGER NOT NULL,
               account_id TEXT NOT NULL,mode TEXT NOT NULL,status TEXT NOT NULL,
               input_json TEXT NOT NULL,plan_json TEXT NOT NULL,error TEXT,
               created_by TEXT NOT NULL,created_at TEXT NOT NULL,finished_at TEXT)"""
        )
    store = Store(path)
    FlowRepository(store.connect)
    with store.connect() as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(control_flow_runs)")}
    assert "result_json" in columns


def test_panel_background_jobs_are_dispatched_by_flow_registry(tmp_path: Path) -> None:
    store = Mock()
    store.panel_config.return_value = SimpleNamespace(
        id="a", name="Panel A", base_url="https://panel-a.test",
        panel_type="xui",
    )
    store.panel_registry.return_value = [{"panel_id":"a", "version_host_id":"revision-host"}]
    store.controller_setting.side_effect = lambda key, default=None: (
        0 if key in {
            "storage_accounting_last_ms", "last_route_rollback_drill_ms",
        } else "old"
    )
    store.reconciliation_job.return_value = {"checkpoint": {"scan_id": 17}}
    store.schedule_version_bump.return_value = True
    store.enqueue_reconciliation.side_effect = (
        lambda work_key, kind, **kwargs: {
            "work_key": work_key, "generation": 4,
        }
    )
    store.panel_node_registration_health.return_value = {
        "a": {"evidence": [{
            "zone_id": "server-a", "container_name": "panel-a",
            "diagnosis": "panel_node_disconnected", "agent_state": "online",
        }]},
    }
    store.record_panel_node_health_evidence.return_value = {
        "observed": 1, "confirmed": 0, "incidents": [],
    }
    store.publish_panel_inventory.return_value = {
        "scan_id": 17, "routing_changed": False, "held": False,
        "evidence": {},
    }
    enqueue_scan = Mock(return_value={"work_key": "panel:a", "generation": 2})
    record_budget = Mock()
    client = Mock()
    client.return_value.scan.return_value = {
        "hosts": [], "inbounds": [], "nodes": [], "errors": [],
    }
    client.return_value.fingerprint.return_value = "new"
    client.return_value.audit_native_inbound_clients.return_value = {
        "changed": 2, "errors": [],
    }
    execute_action = Mock(return_value={"status": "accepted"})
    reality_service = Mock()
    reality_service.apply.return_value = {
        "panel_id": "a", "mode": "dry-run", "tags": ["reality"],
    }
    host_workflow = Mock()
    host_workflow.run.return_value = {"status": "converged", "results": [{}]}
    versioning = Mock()
    versioning.process_due.return_value = {
        "results": [{"panel_id": "a", "status": "updated"}],
    }
    backend_versioning = Mock()
    backend_versioning.observe_all.return_value = {
        "observed": 1, "results": [{"panel_id": "a", "status": "idle"}],
    }
    backend_versioning.process_due.return_value = {
        "processed": 0, "results": [],
    }
    ensure_manifest = Mock()
    refresh_registrations = Mock(return_value={
        "registrations": 1,
        "verification": {
            "expected_generation": 7,
            "expected_plan_id": 11,
            "items": [{"container_name": "panel-a", "core": 1}],
        },
    })
    verify_registrations = Mock(return_value={
        "panel_id": "a", "zone_id": "server-a", "status": "healthy",
    })
    certificates = Mock()
    certificates.issue.return_value = {"status": "issued"}
    cleanup_orphans = Mock(return_value={"removed": 2, "failures": []})
    store.prune_operations.return_value = 2
    store.prune_reconciliation_jobs.return_value = 3
    store.prune_inventory.return_value = {"scans": 4, "inventory_rows": 5}
    store.prune_event_journals.return_value = {
        "notification_delivery_logs": 6, "certificate_events": 7,
    }
    store.prune_probe_observability.return_value = {
        "reports": 8, "subscription_results": 9, "subscription_latest": 10,
    }
    store.refresh_storage_accounting.return_value = {
        "status": "refreshed", "bytes": 1024,
    }
    enqueue_infrastructure_dns = Mock(return_value={
        "work_key": "dns:infrastructure",
    })
    server_providers = Mock()
    server_providers.refresh_due_openstack_flavors.return_value = {
        "refreshed": 1, "failures": [],
    }
    server_providers.refresh_due_metrics.return_value = {
        "refreshed": 2, "failures": [],
    }
    server_providers.sync.return_value = {
        "id": "provider-a", "last_synced_at": "2026-10-27T00:00:00+00:00",
    }
    server_providers.action.return_value = {
        "status": "accepted", "action": "server.reboot",
    }
    server_providers.find_and_assign_floating_ip.return_value = {
        "status": "assigned", "address": "203.0.113.20",
        "floating_ip_id": "floating-a", "created": False,
    }
    server_providers.rotate_native_ip.return_value = {
        "status": "dry-run", "old_address": "203.0.113.10",
        "execution_log": [],
    }
    notification_service = Mock()
    monitor_recovery_drills = Mock(return_value={
        "healthy": True, "notifications_sent": 0,
        "checks": {
            "api_failover": {
                "healthy": True, "reason": "fresh", "age_seconds": 60,
            },
        },
    })
    publish_system_step = Mock(return_value={
        "deliveries": [{"status": "success"}],
    })
    store.claim_probe_vantage_notifications.return_value = [{
        "incident_id": "incident-a", "action": "recovered",
        "vantage_id": "mci", "vantage_name": "MCI",
        "outage_started_at_ms": 0,
    }]
    radar_importer = Mock()
    radar_importer.run.return_value = {"enabled": True, "imported": 4}
    server_record = {
        "zone_id": "server-a", "role": "physical", "node_number": 1,
        "api_token": "agent-token", "api_url": "https://server-a.test",
        "lifecycle_state": "active",
    }
    store.zone_connections.return_value = [
        server_record,
        {"zone_id": "server-b", "role": "physical"},
    ]
    store.route_bindings.return_value = [{"route_number": 7}]
    store.zone_connection.side_effect = lambda zone_id: (
        server_record if zone_id == "server-a" else None
    )
    store.upsert_zone.side_effect = lambda data, zone_id: data
    zone_dns = Mock()
    zone_dns.sync_many.return_value = {
        "records": [{"name": "edge.example"}], "failures": [],
    }
    zone_dns.sync.return_value = [{"name": "server.example"}]
    zone_dns.sync_route.return_value = [{"name": "route.example"}]
    domain_providers = Mock()
    domain_providers.discover.return_value = [{
        "zone_id": "zone-a", "name": "example.test", "present": True,
    }]
    domain_providers.create_record.return_value = {
        "id": "record-a", "name": "edge.example.test",
    }
    apply_endpoint = Mock()
    classify_server = Mock(return_value={
        "zone_id": "server-a", "status": "ready", "role": "physical",
    })
    dispatch_agent_update = Mock(return_value={
        "status": "current", "transport": "agent-webhook",
    })
    ensure_server_manifest = Mock()
    verify_server_current = Mock(return_value={
        "zone_id": "server-a", "status": "verified-clean",
    })
    reconcile_server = Mock(return_value={"status": "converged"})
    server_routing_digit = Mock(return_value=None)
    routing = Mock()
    routing.build_plan.return_value = {"plan": {"id": 12}}
    routing.build_replacement_plan.return_value = {"plan": {"id": 14}}
    routing.run_probes.return_value = {"run_id": 21, "status": "complete"}
    managed_hosts = Mock()
    managed_hosts.reconcile_diversity.return_value = {"status": "converged"}
    managed_hosts.migrate_legacy_aliases.return_value = {
        "status": "ok", "migrated_hosts": 2,
    }
    managed_hosts.rotate_additive_aliases.return_value = {
        "status": "ok", "rotated_hosts": 2, "new_aliases": 2,
    }
    job_context = SimpleNamespace(work_key=None, phase=None)
    suspend_server_runtime = Mock(return_value={"status": "stopped"})
    retire_registrations = Mock(return_value={"removed": 1})
    cleanup_server_orphans = Mock(return_value={"removed": 1, "failures": []})
    cleanup_scope_orphans = Mock(return_value={"removed": 1, "failures": []})
    execute_agent_command = Mock()
    read_agent_status = Mock(return_value={
        "node_id": "server-a", "version": "v1.2.3", "status": "ok",
    })
    write_agent_file = Mock()
    blob_spool = Mock()
    edge_lifecycle = Mock()
    edge_lifecycle.evaluate_candidate.return_value = {
        "id": "decision-a", "gates": [],
    }
    store.rollback_plan_preview.return_value = {
        "active_plan_id": 12, "healthy": True,
    }
    store.route_plan_archive.return_value = {
        "healthy": True, "snapshot_sha256": "abc123",
    }
    store.edge_promotion_decision.return_value = {
        "id": "decision-a", "status": "ready", "candidate_plan_id": 13,
        "source_plan_id": 12, "plan": {"target_zones": ["server-a"]},
        "gates": [],
    }
    store.update_edge_promotion_decision.side_effect = (
        lambda decision_id, status, **kwargs: {
            "id": decision_id, "status": status,
        }
    )
    store.clone_route_plan_for_rollback.return_value = 13
    store.active_route_plan_id.return_value = 13
    store.route_plan_history.return_value = {
        "plans": [{"id": 11, "healthy": True}, {"id": 13, "healthy": True}],
    }
    store.active_operator_route_override.return_value = None
    store.routing_overview.side_effect = lambda plan_id=None: {
        "plan": {"id": plan_id or 12}, "assignments": [],
    }
    operations = OperationRegistry()
    radar_monitoring_setting = Mock(return_value={"enabled": True})
    sync_radar_monitoring = Mock(return_value={
        "dry_run": True, "actions": [{"action": "create_group"}],
    })
    register_controller_operations(
        operations,
        panels=PanelFlowServices(
            store=store,
            retained_inventory=Mock(),
            enqueue_panel_scan=enqueue_scan,
            api_budget=SimpleNamespace(
                nonessential_deferred=lambda panel_id: 0,
                record=record_budget,
            ),
            panel_client=client,
            execute_panel_action=execute_action,
            host_workflow=host_workflow,
            operation_event=Mock(),
            versioning=versioning,
            backend_versioning=backend_versioning,
            settings=SimpleNamespace(
                observation_only=True,
                scan_interval_seconds=300,
                panel_slow_threshold_ms=1_000,
            ),
            fleet_manifest_lock=threading.Lock(),
            ensure_fleet_manifest_current=ensure_manifest,
            refresh_node_registrations=refresh_registrations,
            verify_node_registrations=verify_registrations,
            snapshot_lock=threading.Lock(),
            inventory_scan_guard=threading.Lock(),
            reality_service=reality_service,
        ),
        maintenance=MaintenanceFlowServices(
            store=store,
            settings=SimpleNamespace(
                inventory_detailed_hours=72, inventory_archive_days=30,
            ),
            certificates=certificates,
            server_providers=server_providers,
            notification_service=notification_service,
            drill_histories={"api_failover": Path("failure-drills.jsonl")},
            monitor_recovery_drills_impl=monitor_recovery_drills,
            publish_system_step=publish_system_step,
            cleanup_orphan_panel_nodes=cleanup_orphans,
            enqueue_infrastructure_dns=enqueue_infrastructure_dns,
            radar_importer=radar_importer,
            blob_spool=blob_spool,
            radar_setting_key="radar.monitoring.integration.v1",
            radar_monitoring_setting=radar_monitoring_setting,
            sync_radar_monitoring=sync_radar_monitoring,
        ),
        dns=DNSFlowServices(
            store=store, zone_dns=zone_dns, providers=domain_providers,
        ),
        servers=ServerFlowServices(
            store=store,
            default_management_port=63001,
            apply_reported_endpoint=apply_endpoint,
            classify_auto_server=classify_server,
            dispatch_agent_update=dispatch_agent_update,
            settings=SimpleNamespace(),
            ensure_fleet_manifest_current=ensure_server_manifest,
            verify_server_current=verify_server_current,
            reconcile_server=reconcile_server,
            zone_dns=zone_dns,
            routing_digit=server_routing_digit,
            routing_lock=threading.Lock(),
            routing=routing,
            job_context=job_context,
            host_management_lock=threading.Lock(),
            managed_hosts=managed_hosts,
            suspend_server_runtime=suspend_server_runtime,
            retire_node_registrations=retire_registrations,
            cleanup_orphan_panel_nodes=cleanup_server_orphans,
            execute_agent_command=execute_agent_command,
            read_agent_status=read_agent_status,
            write_agent_file=write_agent_file,
            blob_spool=blob_spool,
        ),
        scopes=ScopeFlowServices(
            store=store,
            routing=routing,
            managed_hosts=managed_hosts,
            cleanup_orphan_panel_nodes=cleanup_scope_orphans,
            enqueue_panel_scan=enqueue_scan,
        ),
        routing=RoutingFlowServices(
            store=store,
            routing=routing,
            edge_lifecycle=edge_lifecycle,
            managed_hosts=managed_hosts,
            routing_lock=threading.Lock(),
            host_management_lock=threading.Lock(),
            system_remediation_lock=threading.Lock(),
            job_context=job_context,
            operation_event=Mock(),
            publish_system_step=publish_system_step,
            publish_promotion_decision=Mock(return_value={"status": "sent"}),
            apply_promotion_decision=Mock(return_value={"status": "converged"}),
        ),
        compute=ComputeFlowServices(
            store=store,
            server_providers=server_providers,
            execute_agent_command=Mock(),
        ),
        notifications=NotificationFlowServices(
            store=store, notification_service=notification_service,
        ),
        radar=RadarFlowServices(
            load_setting=Mock(return_value={"enabled": False}),
            client_factory=Mock(),
            current_config_probes=Mock(),
        ),
    )
    repository = FlowRepository(Store(tmp_path / "panel-jobs.sqlite3").connect)
    executor = FlowExecutor(
        repository, operations, catalog_for,
        lambda account_id: principal(account_id),
    )

    server_status = operations.execute(
        "servers", "status.read",
        OperationContext(
            account_id="root", actor="root", operation_id="operation",
            run_id="run", step_id="status",
            connection_id="server:server-a",
        ),
        {},
    )
    assert server_status == {
        "server_id": "server-a",
        "status": {
            "node_id": "server-a", "version": "v1.2.3", "status": "ok",
        },
    }
    read_agent_status.assert_called_once_with(server_record)

    def dispatch(kind: str):
        return executor.dispatch_job({
            "kind": kind, "work_key": f"{kind}:a", "claimed_generation": 1,
            "scope_id": "a", "payload": {"panel_id": "a"},
        }, "operation", lambda phase, details: None)

    handled, scan = dispatch("panel.scan")
    assert handled and scan == {"panel_id": "a", "scan_id": 17}
    handled, provider_sync = executor.dispatch_job({
        "kind": "compute.provider-sync", "work_key": "compute:sync:provider-a:key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {"provider_id": "provider-a", "idempotency_key": "key"},
    }, "operation", lambda phase, details: None)
    assert handled and provider_sync["status"] == "synchronized"
    server_providers.sync.assert_called_once_with("provider-a")
    handled, provider_action = executor.dispatch_job({
        "kind": "compute.provider-action",
        "work_key": "compute:action:provider-a:reboot-key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {
            "provider_id": "provider-a", "action": "server.reboot",
            "data": {"server_id": "server-a"},
            "idempotency_key": "reboot-key",
        },
    }, "operation", lambda phase, details: None)
    assert handled and provider_action["status"] == "accepted"
    server_providers.action.assert_called_once_with(
        "provider-a", "server.reboot", {"server_id": "server-a"},
        idempotency_key="reboot-key",
    )
    handled, floating = executor.dispatch_job({
        "kind": "compute.floating-ip-recovery",
        "work_key": "compute:floating-ip:provider-a:floating-key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {
            "provider_id": "provider-a", "idempotency_key": "floating-key",
            "data": {"server_id": "server-a", "apply_netplan": False},
        },
    }, "operation", lambda phase, details: None)
    assert handled and floating["address"] == "203.0.113.20"
    server_providers.find_and_assign_floating_ip.assert_called_once_with(
        "provider-a", {"server_id": "server-a", "apply_netplan": False},
    )
    handled, native = executor.dispatch_job({
        "kind": "compute.native-ip-recovery",
        "work_key": "compute:native-ip:provider-a:native-key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {
            "provider_id": "provider-a", "idempotency_key": "native-key",
            "data": {"server_id": "server-a", "dry_run": True},
        },
    }, "operation-native", lambda phase, details: None)
    assert handled and native["status"] == "dry-run"
    server_providers.rotate_native_ip.assert_called_once_with(
        "provider-a", {"server_id": "server-a", "dry_run": True},
        operation_id="operation-native",
    )
    handled, discovered = executor.dispatch_job({
        "kind": "domain-provider.discover",
        "work_key": "domain-provider:discover:provider-a:key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {"provider_id": "provider-a", "idempotency_key": "key"},
    }, "operation", lambda phase, details: None)
    assert handled and discovered["domains"][0]["zone_id"] == "zone-a"
    domain_providers.discover.assert_called_once_with("provider-a")
    handled, created_record = executor.dispatch_job({
        "kind": "domain-provider.record-create",
        "work_key": "domain-provider:record-create:provider-a:create-key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {
            "provider_id": "provider-a", "zone_id": "zone-a",
            "mutation": "create", "data": {
                "type": "A", "name": "edge.example.test",
                "content": "203.0.113.10",
            },
        },
    }, "operation", lambda phase, details: None)
    assert handled and created_record["status"] == "created"
    domain_providers.create_record.assert_called_once_with(
        "provider-a", "zone-a", {
            "type": "A", "name": "edge.example.test",
            "content": "203.0.113.10",
        },
    )
    handled, deleted_record = executor.dispatch_job({
        "kind": "domain-provider.record-delete",
        "work_key": "domain-provider:record-delete:provider-a:delete-key",
        "claimed_generation": 1, "scope_id": "provider-a",
        "payload": {
            "provider_id": "provider-a", "zone_id": "zone-a",
            "mutation": "delete", "record_id": "record-a",
        },
    }, "operation", lambda phase, details: None)
    assert handled and deleted_record["deleted"] is True
    domain_providers.delete_record.assert_called_once_with(
        "provider-a", "zone-a", "record-a",
    )
    notification_service.test.return_value = {"id": 44, "status": "success"}
    handled, tested_notification = executor.dispatch_job({
        "kind": "notification.test",
        "work_key": "notification:test:a:7:key",
        "claimed_generation": 1, "scope_id": "a:7",
        "payload": {"panel_id": "a", "destination_id": 7},
    }, "operation", lambda phase, details: None)
    assert handled and tested_notification["status"] == "delivered"
    notification_service.test.assert_called_once_with("a", 7)
    notification_service.replay.return_value = {"id": 45, "status": "success"}
    handled, replayed_notification = executor.dispatch_job({
        "kind": "notification.replay",
        "work_key": "notification:replay:a:44:key",
        "claimed_generation": 1, "scope_id": "a:44",
        "payload": {"panel_id": "a", "delivery_id": 44},
    }, "operation", lambda phase, details: None)
    assert handled and replayed_notification["status"] == "delivered"
    notification_service.replay.assert_called_once_with("a", 44)
    handled, health = executor.dispatch_job({
        "kind": "routing.health", "work_key": "routing.health:a",
        "claimed_generation": 1, "scope_id": "a",
        "payload": {"vantage_id": "mci", "transitions": [{"id": "one"}]},
    }, "operation", lambda phase, details: None)
    assert handled and health["status"] == "unchanged"
    assert health["affected_panel_ids"] == []
    handled, probes = executor.dispatch_job({
        "kind": "routing.probe", "work_key": "routing:probe",
        "claimed_generation": 1, "scope_id": "global",
        "payload": {"samples": 5, "timeout_ms": 900},
    }, "operation", lambda phase, details: None)
    assert handled and probes["run_id"] == 21
    handled, refresh = executor.dispatch_job({
        "kind": "routing.refresh", "work_key": "routing:refresh",
        "claimed_generation": 1, "scope_id": "global",
        "payload": {"samples": 5, "timeout_ms": 900},
    }, "operation", lambda phase, details: None)
    assert handled and refresh["probe"]["run_id"] == 21
    handled, managed = executor.dispatch_job({
        "kind": "routing.reconcile-managed",
        "work_key": "routing:reconcile-managed",
        "claimed_generation": 1, "scope_id": "managed-hosts", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and managed["status"] == "converged"
    handled, aliases = executor.dispatch_job({
        "kind": "routing.migrate-aliases",
        "work_key": "routing:migrate-aliases",
        "claimed_generation": 1, "scope_id": "managed-hosts", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and aliases["migrated_hosts"] == 2
    handled, rotated = executor.dispatch_job({
        "kind": "routing.rotate-aliases",
        "work_key": "routing:rotate-aliases:a",
        "claimed_generation": 1, "scope_id": "a",
        "payload": {
            "panel_id": "a", "host_ids": ["host-a", "host-b"],
            "mode": "retain", "actor_id": "account-a",
            "actor_role": "operator",
        },
    }, "operation", lambda phase, details: None)
    assert handled and rotated["rotated_hosts"] == 2
    handled, drill = executor.dispatch_job({
        "kind": "routing.rollback-drill",
        "work_key": "routing.rollback-drill:11",
        "claimed_generation": 1, "scope_id": "11",
        "payload": {"source_plan_id": 11},
    }, "operation", lambda phase, details: None)
    assert handled and drill["status"] == "ready"
    assert drill["dry_run"] is True
    assert drill["would_mutate"] == []
    for kind, payload, expected_plan in (
        ("routing.plan", {"panel_ids": ["a"]}, 12),
        ("routing.replan", {"rebalance": True}, 12),
        ("routing.replace", {"replacements": {"old": "new"}}, 14),
    ):
        handled, result = executor.dispatch_job({
            "kind": kind, "work_key": f"{kind}:a",
            "claimed_generation": 1, "scope_id": "a", "payload": payload,
        }, "operation", lambda phase, details: None)
        assert handled and result["plan"]["plan"]["id"] == expected_plan
    handled, rollback = executor.dispatch_job({
        "kind": "routing.rollback", "work_key": "routing.rollback:11",
        "claimed_generation": 1, "scope_id": "11",
        "payload": {"source_plan_id": 11},
    }, "operation", lambda phase, details: None)
    assert handled and rollback["candidate_plan_id"] == 13
    handled, promotion = executor.dispatch_job({
        "kind": "routing.promote", "work_key": "routing.promote:decision-a",
        "claimed_generation": 1, "scope_id": "decision-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and promotion["status"] == "promoted"
    handled, fingerprint = dispatch("panel.fingerprint")
    assert handled and fingerprint["changed"] is True
    assert fingerprint["scan_job"] == "panel:a"
    handled, audit = dispatch("panel.node-audit")
    assert handled and audit["panel_id"] == "a"
    assert audit["audit"]["observed"] == 1
    handled, xui = dispatch("panel.xui-client-audit")
    assert handled and xui["changed"] == 2
    handled, hosts = dispatch("host.manage")
    assert handled and hosts["status"] == "converged"
    handled, action = dispatch("panel.action")
    assert handled and action["status"] == "accepted"
    handled, reality = executor.dispatch_job({
        "kind": "panel.reality", "work_key": "panel-reality:a:key",
        "claimed_generation": 1, "scope_id": "a",
        "payload": {
            "panel_id": "a", "destination": "play.google.com",
            "server_name": "play.google.com", "tags": ["reality"],
            "dry_run": True,
        },
    }, "operation", lambda phase, details: None)
    assert handled and reality["mode"] == "dry-run"
    handled, version = executor.dispatch_job({
        "kind": "panel.version-bump", "work_key": "panel.version-bump:a",
        "claimed_generation": 1, "scope_id": "a",
        "payload": {"panel_id": "a", "scan_work_key": "panel:a"},
    }, "operation", lambda phase, details: None)
    assert handled and version["status"] == "updated"
    assert version["scan_id"] == 17
    handled, due_versions = executor.dispatch_job({
        "kind": "versions.process-due", "work_key": "versions:subscriptions:due",
        "claimed_generation": 1, "scope_id": "subscription-versions", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and due_versions["results"][0]["status"] == "updated"
    handled, observed_versions = executor.dispatch_job({
        "kind": "backend-versions.observe", "work_key": "versions:backend:observe",
        "claimed_generation": 1, "scope_id": "backend-versions", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and observed_versions["observed"] == 1
    handled, due_backend_versions = executor.dispatch_job({
        "kind": "backend-versions.process-due", "work_key": "versions:backend:due",
        "claimed_generation": 1, "scope_id": "backend-versions", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and due_backend_versions["processed"] == 0
    handled, repair = executor.dispatch_job({
        "kind": "panel.node-repair", "work_key": "panel.node-repair:a",
        "claimed_generation": 1, "scope_id": "a",
        "payload": {
            "panel_id": "a", "zone_id": "server-a",
            "container_name": "panel-a",
        },
    }, "operation", lambda phase, details: None)
    assert handled and repair["status"] == "staged"
    assert repair["verification_work_key"] == (
        "panel-node-verify:a:server-a:panel-a"
    )
    handled, verification = executor.dispatch_job({
        "kind": "panel.node-verify", "work_key": "panel.node-verify:a",
        "claimed_generation": 1, "scope_id": "a",
        "payload": {
            "panel_id": "a", "zone_id": "server-a",
            "expected_generation": 7, "expected_plan_id": 11,
            "items": [{"container_name": "panel-a", "core": 1}],
        },
    }, "operation", lambda phase, details: None)
    assert handled and verification["status"] == "healthy"
    store.panel_node_registration_health.return_value = {
        "a": {"evidence": [{
            "zone_id": "server-a", "container_name": "panel-a",
            "diagnosis": "healthy", "agent_state": "online",
        }]},
    }
    handled, superseded = executor.dispatch_job({
        "kind": "panel.node-repair", "work_key": "panel.node-repair:a",
        "claimed_generation": 2, "scope_id": "a",
        "payload": {
            "panel_id": "a", "zone_id": "server-a",
            "container_name": "panel-a",
        },
    }, "operation", lambda phase, details: None)
    assert handled and superseded["status"] == "superseded"
    handled, certificate = executor.dispatch_job({
        "kind": "certificate.issue", "work_key": "certificate:a:test.example",
        "claimed_generation": 1,
        "payload": {
            "panel_id": "a", "domain": "test.example", "force": True,
        },
    }, "operation", lambda phase, details: None)
    assert handled and certificate["status"] == "issued"
    handled, cleanup = executor.dispatch_job({
        "kind": "cleanup.orphans", "work_key": "cleanup:orphans",
        "claimed_generation": 1, "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and cleanup["removed"] == 2
    handled, housekeeping = executor.dispatch_job({
        "kind": "maintenance.housekeeping", "work_key": "maintenance:housekeeping",
        "claimed_generation": 1, "scope_id": "maintenance",
        "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and housekeeping["status"] == "queued"
    assert housekeeping["retention_job"] == "maintenance:retention"
    assert housekeeping["accounting_job"] == "maintenance:storage-accounting"
    handled, retention = executor.dispatch_job({
        "kind": "maintenance.retention", "work_key": "maintenance:retention",
        "claimed_generation": 1, "scope_id": "storage-retention", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and retention["status"] == "ok"
    assert retention["inventory"] == {"scans": 4, "inventory_rows": 5}
    handled, accounting = executor.dispatch_job({
        "kind": "maintenance.storage-accounting",
        "work_key": "maintenance:storage-accounting",
        "claimed_generation": 1, "scope_id": "storage-accounting", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and accounting["status"] == "refreshed"
    handled, audit_result = executor.dispatch_job({
        "kind": "maintenance.audit", "work_key": "maintenance:audit",
        "claimed_generation": 1, "scope_id": "maintenance-audit",
        "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and audit_result["status"] == "queued"
    assert audit_result["routing_job"] == "routing:plan"
    assert audit_result["dns_job"] == "dns:infrastructure"
    enqueue_infrastructure_dns.assert_called_once()
    handled, refreshed = executor.dispatch_job({
        "kind": "provider-cache.refresh", "work_key": "provider-cache:refresh",
        "claimed_generation": 1, "scope_id": "providers", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and refreshed["failures"] == []
    server_providers.refresh_due_openstack_flavors.assert_called_once_with()
    server_providers.refresh_due_metrics.assert_called_once_with()
    handled, monitored = executor.dispatch_job({
        "kind": "recovery-drills.monitor", "work_key": "recovery-drills:monitor",
        "claimed_generation": 1, "scope_id": "recovery-drills", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and monitored["healthy"] is True
    monitor_recovery_drills.assert_called_once()
    drill_call = monitor_recovery_drills.call_args
    assert drill_call.args == (
        store, notification_service,
        {"api_failover": Path("failure-drills.jsonl")},
    )
    assert isinstance(drill_call.kwargs["now"], float)
    handled, probe_notifications = executor.dispatch_job({
        "kind": "probe-availability.process",
        "work_key": "probe-availability:process",
        "claimed_generation": 1, "scope_id": "probe-availability", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and probe_notifications["actions"] == 1
    publish_system_step.assert_called_once()
    store.acknowledge_probe_vantage_notification.assert_called_once_with(
        "incident-a", "recovered", delivered=True, error=None,
    )
    handled, radar_import = executor.dispatch_job({
        "kind": "radar-monitoring.import",
        "work_key": "radar-monitoring:import",
        "claimed_generation": 1, "scope_id": "radar-monitoring", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and radar_import["imported"] == 4
    radar_importer.run.assert_called_once_with()
    handled, radar_sync = executor.dispatch_job({
        "kind": "radar-monitoring.sync",
        "work_key": "radar-monitoring:sync:request-a",
        "claimed_generation": 1, "scope_id": "radar-monitoring",
        "payload": {"dry_run": True},
    }, "operation", lambda phase, details: None)
    assert handled and radar_sync["dry_run"] is True
    assert len(radar_sync["actions"]) == 1
    radar_monitoring_setting.assert_called_once_with()
    sync_radar_monitoring.assert_called_once_with(
        {"enabled": True}, dry_run=True,
    )
    handled, rollback_schedule = executor.dispatch_job({
        "kind": "maintenance.rollback-drill.schedule",
        "work_key": "maintenance:rollback-drill",
        "claimed_generation": 1, "scope_id": "routing", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and rollback_schedule["status"] == "queued"
    assert rollback_schedule["source_plan_id"] == 11
    assert rollback_schedule["work_key"] == "routing:rollback-drill:11"
    handled, provider_dns = executor.dispatch_job({
        "kind": "provider.dns", "work_key": "dns-provider:o3",
        "claimed_generation": 1,
        "payload": {
            "zone_ids": ["server-a"], "route_numbers": [7],
        },
    }, "operation", lambda phase, details: None)
    assert handled and provider_dns["zone_ids"] == ["server-a"]
    handled, zone_result = executor.dispatch_job({
        "kind": "zone.dns", "work_key": "zone-dns:server-a",
        "claimed_generation": 1, "payload": {"zone_id": "server-a"},
    }, "operation", lambda phase, details: None)
    assert handled and zone_result["records"] == [{"name": "server.example"}]
    handled, route_result = executor.dispatch_job({
        "kind": "route.dns", "work_key": "route-dns:7",
        "claimed_generation": 1, "payload": {"route_number": 7},
    }, "operation", lambda phase, details: None)
    assert handled and route_result["route_number"] == 7
    handled, endpoint = executor.dispatch_job({
        "kind": "zone.ip-change", "work_key": "zone-ip:server-a",
        "claimed_generation": 1,
        "payload": {
            "zone_id": "server-a", "address": "192.0.2.10",
            "management_port": 63002, "boot_id": "boot-a",
        },
    }, "operation", lambda phase, details: None)
    assert handled and endpoint["server_id"] == "server-a"
    handled, classified = executor.dispatch_job({
        "kind": "zone.classify", "work_key": "zone-classify:server-a",
        "claimed_generation": 1, "scope_id": "server-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and classified["status"] == "ready"
    handled, release = executor.dispatch_job({
        "kind": "agent.release", "work_key": "agent-release:server-a",
        "claimed_generation": 1, "scope_id": "server-a",
        "payload": {"release": "release-a"},
    }, "operation", lambda phase, details: None)
    assert handled and release["status"] == "current"
    handled, reconciled = executor.dispatch_job({
        "kind": "zone.reconcile", "work_key": "zone:server-a",
        "claimed_generation": 1,
        "payload": {"zone_id": "server-a", "force_node_refresh": True},
    }, "operation", lambda phase, details: None)
    assert handled and reconciled["status"] == "converged"
    store.reachability.return_value = {}
    handled, audited = executor.dispatch_job({
        "kind": "zone.audit", "work_key": "zone-audit:server-a",
        "claimed_generation": 1, "scope_id": "server-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and audited["status"] == "verified-clean"
    verify_server_current.assert_called_once_with(store, server_record)
    verify_server_current.return_value = None
    handled, drift = executor.dispatch_job({
        "kind": "zone.audit", "work_key": "zone-audit:server-a",
        "claimed_generation": 2, "scope_id": "server-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and drift["status"] == "drift-confirmed"
    assert drift["work_key"] == "zone-reconcile:server-a"
    handled, transitioned = executor.dispatch_job({
        "kind": "zone.role-transition", "work_key": "zone-role:server-a",
        "claimed_generation": 1,
        "payload": {"zone_id": "server-a", "role": "relay"},
    }, "operation", lambda phase, details: None)
    assert handled and transitioned["status"] == "staged"
    store.zone_record.return_value = server_record
    store.routable_zone_connections.return_value = [
        {"zone_id": "server-b", "role": "physical", "node_number": 2},
    ]
    store.reachability.return_value = {}
    store.routes_targeting_zone.return_value = []
    store.route_bindings.return_value = []
    empty_dependencies = {
        "assignments": [], "route_bindings": [], "registrations": [],
        "safe_to_delete": True,
    }
    store.active_zone_dependencies.return_value = empty_dependencies
    store.set_zone_lifecycle.side_effect = (
        lambda zone_id, state, reason: {
            "zone_id": zone_id, "lifecycle_state": state, "reason": reason,
        }
    )
    handled, drained = executor.dispatch_job({
        "kind": "zone.drain", "work_key": "zone-drain:server-a",
        "claimed_generation": 1, "scope_id": "server-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and drained["zone"]["lifecycle_state"] == "drained"
    store.zone_record.return_value = {
        **server_record, "lifecycle_state": "drained",
    }
    handled, retired = executor.dispatch_job({
        "kind": "zone.retire", "work_key": "zone-retire:server-a",
        "claimed_generation": 1, "scope_id": "server-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and retired["zone"]["lifecycle_state"] == "retired"
    store.zone_record.return_value = {
        **server_record, "lifecycle_state": "retired",
    }
    zone_dns.delete.return_value = 2
    handled, deleted = executor.dispatch_job({
        "kind": "zone.delete", "work_key": "zone-delete:server-a",
        "claimed_generation": 1, "scope_id": "server-a", "payload": {},
    }, "operation", lambda phase, details: None)
    assert handled and deleted["deleted"] is True
    assert deleted["dns_records_deleted"] == 2
    execute_agent_command.return_value = {
        "status": "completed", "exit_code": 0,
    }
    handled, command = executor.dispatch_job({
        "kind": "server.command", "work_key": "server-command:server-a:key",
        "claimed_generation": 1, "scope_id": "server-a",
        "payload": {
            "zone_id": "server-a",
            "command": {"argv": ["systemctl", "is-active", "docker"]},
        },
    }, "operation", lambda phase, details: None)
    assert handled and command["status"] == "completed"
    blob_spool.read.return_value = b"payload"
    write_agent_file.return_value = {"status": "written"}
    handled, file_write = executor.dispatch_job({
        "kind": "server.file-write",
        "work_key": "server-file-write:server-a:key",
        "claimed_generation": 1, "scope_id": "server-a",
        "payload": {
            "zone_id": "server-a", "blob_id": "a" * 48,
            "path": "/etc/example.conf", "mode": "0600",
            "sha256": "b" * 64, "size": 7,
        },
    }, "operation", lambda phase, details: None)
    assert handled and file_write["status"] == "written"
    blob_spool.delete.assert_called_once_with("a" * 48)
    store.current_zones.return_value = [
        {"zone_id": "server-a", "status": "connected"},
        {"zone_id": "server-b", "status": "connected"},
    ]
    handled, scope = executor.dispatch_job({
        "kind": "scope.change", "work_key": "scope:panel:a",
        "claimed_generation": 1,
        "payload": {
            "panel_id": "a", "scope_name": "panel:a", "enabled": False,
        },
    }, "operation", lambda phase, details: None)
    assert handled and scope["status"] == "queued"
    assert scope["servers"] == [
        "zone-reconcile:server-a", "zone-reconcile:server-b",
    ]
    handled, finalized = executor.dispatch_job({
        "kind": "scope.finalize", "work_key": "scope-finalize:panel:a",
        "claimed_generation": 1,
        "payload": {
            "panel_id": "a", "scope_name": "panel:a", "enabled": False,
        },
    }, "operation", lambda phase, details: None)
    assert handled and finalized["status"] == "converged"
    client.return_value.scan.assert_called_once_with()
    store.publish_panel_inventory.assert_called_once()
    store.save_controller_setting.assert_any_call("panel_fingerprint:a", "new")
    assert store.record_panel_node_health_evidence.call_count == 1
    host_workflow.run.assert_called_once_with("a", "operation")
    assert execute_action.call_args.kwargs["payload"] == {"panel_id": "a"}
    reality_service.apply.assert_called_once_with(
        "a", destination="play.google.com", server_name="play.google.com",
        tags={"reality"}, dry_run=True,
    )
    assert versioning.process_due.call_count == 2
    backend_versioning.observe_all.assert_called_once_with()
    backend_versioning.process_due.assert_called_once_with()
    ensure_manifest.assert_called_once()
    assert refresh_registrations.call_args.kwargs == {
        "force_existing": True,
        "panel_id": "a",
        "container_name": "panel-a",
        "operation_id": "operation",
        "defer_verification": True,
    }
    refresh_registrations.assert_called_once()
    assert verify_registrations.call_args.kwargs == {
        "expected_generation": 7,
        "expected_plan_id": 11,
        "items": [{"container_name": "panel-a", "core": 1}],
        "operation_id": "operation",
    }
    certificates.issue.assert_called_once_with("a", "test.example", force=True)
    cleanup_orphans.assert_called_once_with(store)
    zone_dns.sync_many.assert_called_once_with(
        [server_record], [7], workers=4,
    )
    assert zone_dns.sync.call_count == 2
    zone_dns.sync_route.assert_called_once_with(7)
    apply_endpoint.assert_called_once_with(
        "server-a", "192.0.2.10", 63002,
        {"machine_id_hash": "", "instance_id": "", "boot_id": "boot-a"},
    )
    classify_server.assert_called_once_with("server-a")
    dispatch_agent_update.assert_called_once_with("server-a", "release-a")
    store.set_agent_rollout.assert_called_with(
        "release-a", "server-a", "confirmed",
        transport="agent-webhook", observed_version="release-a",
    )
    ensure_server_manifest.assert_called_once()
    assert reconcile_server.call_count == 2
    server_routing_digit.assert_called_once_with(
        {"zone_id": "server-a", "role": "relay"}, "relay", 1,
    )
    assert routing.build_plan.call_count == 6
    assert routing.run_probes.call_count == 2
    assert managed_hosts.reconcile_diversity.call_count == 8
    managed_hosts.migrate_legacy_aliases.assert_called_once_with()
    managed_hosts.rotate_additive_aliases.assert_called_once_with(
        "a", host_ids={"host-a", "host-b"}, retain_previous=True,
    )
    suspend_server_runtime.assert_called_once()
    retire_registrations.assert_called_once()
    cleanup_server_orphans.assert_called_once_with(store, set())
    cleanup_scope_orphans.assert_called_once_with(store, {"a"})
    store.finish_panel_o3_change.assert_called_once_with(
        "a", False, error=False,
    )
