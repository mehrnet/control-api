from types import SimpleNamespace
from unittest.mock import Mock

from control_api.flows import (
    MaintenanceScheduleRunner,
    MaintenanceScheduleServices,
    PanelScheduleRunner,
    PanelScheduleServices,
)


class OneCycleStop:
    def __init__(self, stop_after: int = 1) -> None:
        self.waits = 0
        self.stop_after = stop_after

    def wait(self, seconds: float) -> bool:
        self.waits += 1
        return self.waits > self.stop_after

    def is_set(self) -> bool:
        return self.waits > self.stop_after


def runner(stop: OneCycleStop | None = None):
    store = Mock()
    store.panel_configs.return_value = [SimpleNamespace(id="panel-a")]
    store.due_panel_inventories.return_value = [{
        "panel_id": "panel-a", "state": "due",
    }]
    store.reconciliation_job_status.return_value = "succeeded"
    store.enqueue_reconciliation.return_value = {
        "work_key": "scheduled:panel-a",
    }
    enqueue = Mock(return_value={"work_key": "panel-scan:panel-a"})
    value = PanelScheduleRunner(PanelScheduleServices(
        store=store,
        settings=SimpleNamespace(
            deep_audit_interval_seconds=300,
            scan_interval_seconds=300,
        ),
        stop_event=stop or OneCycleStop(),
        enqueue_panel_scan=enqueue,
    ))
    return value, store, enqueue


def test_inventory_schedules_only_durable_panel_scan_jobs() -> None:
    value, store, enqueue = runner()
    value.inventory_audit()
    enqueue.assert_called_once_with(
        "panel-a",
        trigger="scheduled.deep-audit",
        reason="scheduled independent panel inventory audit",
        priority=15,
    )
    assert store.record_worker_health.call_args.args[0] == "scanner"


def test_freshness_turns_persisted_deadline_into_scan_job() -> None:
    value, store, enqueue = runner(OneCycleStop(stop_after=0))
    value.inventory_freshness()
    enqueue.assert_called_once_with(
        "panel-a",
        trigger="panel.freshness.due",
        reason="panel inventory freshness deadline elapsed",
        priority=45,
    )
    assert store.record_worker_health.call_args.args[0] == "panel-freshness"


def test_fingerprint_and_node_health_schedules_only_enqueue_typed_jobs() -> None:
    fingerprint, fingerprint_store, _ = runner()
    fingerprint.fingerprints()
    assert fingerprint_store.enqueue_reconciliation.call_args.args[:2] == (
        "panel-fingerprint:panel-a", "panel.fingerprint",
    )

    node_health, health_store, _ = runner()
    node_health.node_health()
    assert health_store.enqueue_reconciliation.call_args.args[:2] == (
        "panel-node-audit:panel-a", "panel.node-audit",
    )


def test_maintenance_scheduler_only_enqueues_typed_job() -> None:
    store = Mock()
    store.enqueue_reconciliation.return_value = {
        "work_key": "maintenance:housekeeping",
    }
    value = MaintenanceScheduleRunner(MaintenanceScheduleServices(
        store=store,
        settings=SimpleNamespace(maintenance_interval_seconds=60),
        stop_event=OneCycleStop(),
        enqueue_certificate=Mock(),
    ))
    value.maintenance()
    assert store.enqueue_reconciliation.call_args.args[:2] == (
        "maintenance:housekeeping", "maintenance.housekeeping",
    )


def test_maintenance_audit_scheduler_uses_persisted_cadence() -> None:
    store = Mock()
    store.controller_setting.return_value = 0
    store.enqueue_reconciliation.return_value = {
        "work_key": "maintenance:audit",
    }
    value = MaintenanceScheduleRunner(MaintenanceScheduleServices(
        store=store,
        settings=SimpleNamespace(
            maintenance_interval_seconds=60,
            deep_audit_interval_seconds=300,
        ),
        stop_event=OneCycleStop(stop_after=0),
        enqueue_certificate=Mock(),
    ))
    value.audit()
    assert store.enqueue_reconciliation.call_args.args[:2] == (
        "maintenance:audit", "maintenance.audit",
    )


def test_server_audit_scheduler_enqueues_one_leased_job_per_server() -> None:
    store = Mock()
    store.zone_connections.return_value = [
        {"zone_id": "server-a"}, {"zone_id": "server-b"},
    ]
    store.enqueue_reconciliation.side_effect = lambda key, kind, **kwargs: {
        "work_key": key,
    }
    value = MaintenanceScheduleRunner(MaintenanceScheduleServices(
        store=store,
        settings=SimpleNamespace(deep_audit_interval_seconds=300),
        stop_event=OneCycleStop(stop_after=0),
        enqueue_certificate=Mock(),
    ))
    value.server_audits()
    assert [call.args[:2] for call in store.enqueue_reconciliation.call_args_list] == [
        ("zone-audit:server-a", "zone.audit"),
        ("zone-audit:server-b", "zone.audit"),
    ]


def test_certificate_scheduler_only_enqueues_due_certificate_jobs() -> None:
    store = Mock()
    store.due_certificates.return_value = [{
        "panel_id": "panel-a", "domain": "panel.example",
    }]
    enqueue = Mock(return_value={"work_key": "certificate:panel-a"})
    value = MaintenanceScheduleRunner(MaintenanceScheduleServices(
        store=store,
        settings=SimpleNamespace(maintenance_interval_seconds=60),
        stop_event=OneCycleStop(),
        enqueue_certificate=enqueue,
    ))
    value.certificates()
    enqueue.assert_called_once_with("panel-a", "panel.example")


def test_platform_schedulers_only_enqueue_typed_jobs() -> None:
    for method, work_key, kind in (
        ("provider_cache", "provider-cache:refresh", "provider-cache.refresh"),
        ("recovery_drills", "recovery-drills:monitor", "recovery-drills.monitor"),
        (
            "probe_availability", "probe-availability:process",
            "probe-availability.process",
        ),
        (
            "radar_monitoring", "radar-monitoring:import",
            "radar-monitoring.import",
        ),
        ("orphan_cleanup", "cleanup:panel-nodes", "cleanup.orphans"),
        (
            "rollback_drill", "maintenance:rollback-drill",
            "maintenance.rollback-drill.schedule",
        ),
    ):
        store = Mock()
        store.enqueue_reconciliation.return_value = {"work_key": work_key}
        value = MaintenanceScheduleRunner(MaintenanceScheduleServices(
            store=store,
            settings=SimpleNamespace(
                maintenance_interval_seconds=60,
                deep_audit_interval_seconds=300,
            ),
            stop_event=OneCycleStop(stop_after=0),
            enqueue_certificate=Mock(),
        ))
        getattr(value, method)()
        assert store.enqueue_reconciliation.call_args.args[:2] == (work_key, kind)


def test_versioning_scheduler_enqueues_observation_and_due_jobs() -> None:
    store = Mock()
    store.enqueue_reconciliation.side_effect = lambda key, kind, **kwargs: {
        "work_key": key,
    }
    value = PanelScheduleRunner(PanelScheduleServices(
        store=store,
        settings=SimpleNamespace(
            deep_audit_interval_seconds=300,
            scan_interval_seconds=300,
        ),
        stop_event=OneCycleStop(),
        enqueue_panel_scan=Mock(),
    ))
    value.versioning()
    assert [call.args[:2] for call in store.enqueue_reconciliation.call_args_list] == [
        ("versions:subscriptions:due", "versions.process-due"),
        ("versions:backend:observe", "backend-versions.observe"),
        ("versions:backend:due", "backend-versions.process-due"),
    ]
    backend_observe = store.enqueue_reconciliation.call_args_list[1]
    backend_process = store.enqueue_reconciliation.call_args_list[2]
    assert backend_observe.kwargs["exclusion_key"] == "versions:backend"
    assert backend_process.kwargs["exclusion_key"] == "versions:backend"
    assert backend_process.kwargs["depends_on"] == ["versions:backend:observe"]
