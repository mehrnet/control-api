from types import SimpleNamespace
from unittest.mock import Mock

from control_api.flows import PanelScheduleRunner, PanelScheduleServices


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
