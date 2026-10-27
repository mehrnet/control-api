import time

import pytest

from control_api.flows import FlowRunDeferred
from o3_controller.job_runner import JobLeaseHeartbeat, execute_claimed_job
from o3_controller.reconcile import AgentRequestError
from o3_controller.store import LostJobLease, Store


class FakeStore:
    def __init__(self, failure=None):
        self.calls = 0
        self.failure = failure

    def renew_reconciliation_job_lease(self, *_args, **_kwargs):
        self.calls += 1
        if self.failure:
            raise self.failure


def test_lease_heartbeat_renews_and_stops():
    store = FakeStore()
    heartbeat = JobLeaseHeartbeat(store, {
        "work_key": "panel:test", "claim_token": "claim", "lease_epoch": 2,
    }, interval_seconds=0.01)
    heartbeat.interval_seconds = 0.01
    heartbeat.start(); time.sleep(0.035); heartbeat.close()
    assert store.calls >= 1
    heartbeat.assert_owned()


def test_lease_heartbeat_surfaces_definitive_loss():
    store = FakeStore(LostJobLease("lost"))
    heartbeat = JobLeaseHeartbeat(store, {
        "work_key": "panel:test", "claim_token": "claim", "lease_epoch": 2,
    }, interval_seconds=0.01)
    heartbeat.interval_seconds = 0.01
    heartbeat.start(); time.sleep(0.025); heartbeat.close()
    with pytest.raises(LostJobLease):
        heartbeat.assert_owned()


def test_claimed_job_runner_publishes_success_and_clears_context(tmp_path):
    store = Store(tmp_path / "o3.db")
    store.enqueue_reconciliation(
        "panel:test", "panel.scan", scope_type="panel", scope_id="p1",
        trigger="test", reason="runner test",
    )
    job = store.claim_reconciliation_job("panel")
    released = []
    assert execute_claimed_job(
        store, job, "panel", lambda claimed, operation: {"ok": True},
        on_release=lambda: released.append(True),
    ) is True
    assert store.reconciliation_job("panel:test")["status"] == "succeeded"
    assert store.operations()[0]["status"] == "succeeded"
    assert released == [True]


def test_claimed_job_runner_requeues_transient_agent_busy_without_attempt_cost(tmp_path):
    store = Store(tmp_path / "o3.db")
    store.enqueue_reconciliation(
        "zone:test", "zone.reconcile", scope_type="zone", scope_id="z1",
        trigger="test", reason="runner transient test",
    )
    job = store.claim_reconciliation_job("node")

    def busy(*_args):
        raise AgentRequestError(status=409, code="agent_busy", detail="busy",
                                transient=True, retry_after=0.25)

    assert execute_claimed_job(store, job, "node", busy) is True
    retained = store.reconciliation_job("zone:test")
    assert retained["status"] == "pending"
    assert retained["attempts"] == 0
    assert store.operations()[0]["status"] == "interrupted"


def test_claimed_flow_wait_releases_lease_without_attempt_cost(tmp_path):
    store = Store(tmp_path / "o3.db")
    store.enqueue_reconciliation(
        "flow-run:test", "flow.run", scope_type="flow", scope_id="flow-a",
        trigger="test", reason="durable wait test", lane="maintenance",
    )
    job = store.claim_reconciliation_job("maintenance")

    def wait(*_args):
        raise FlowRunDeferred(750, "waiting for child")

    assert execute_claimed_job(store, job, "maintenance", wait) is True
    retained = store.reconciliation_job("flow-run:test")
    assert retained["status"] == "pending"
    assert retained["attempts"] == 0
    assert store.operations()[0]["status"] == "waiting"
