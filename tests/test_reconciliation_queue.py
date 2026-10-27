import time

import pytest

from o3_controller.store import LostJobLease, Store, reconciliation_lane


def finish(store: Store, claimed: dict, *, error: str | None = None) -> str:
    return store.finish_reconciliation_job(
        claimed["work_key"], int(claimed["claimed_generation"]),
        claim_token=str(claimed["claim_token"]),
        lease_epoch=int(claimed["lease_epoch"]), error=error,
    )


def test_reconciliation_kinds_have_isolated_lanes():
    assert reconciliation_lane("routing.replace") == "edge"
    assert reconciliation_lane("zone.reconcile") == "node"
    assert reconciliation_lane("zone.audit") == "node"
    assert reconciliation_lane("panel.node-repair") == "recovery"
    assert reconciliation_lane("panel.node-verify") == "recovery"
    assert reconciliation_lane("panel.scan") == "panel"
    assert reconciliation_lane("panel.version-bump") == "panel"
    assert reconciliation_lane("routing.rollback-drill") == "edge"
    assert reconciliation_lane("panel.xui-client-audit") == "maintenance"
    assert reconciliation_lane("cleanup.orphans") == "maintenance"
    assert reconciliation_lane("maintenance.housekeeping") == "maintenance"
    assert reconciliation_lane("maintenance.retention") == "maintenance"
    assert reconciliation_lane("maintenance.storage-accounting") == "maintenance"
    assert reconciliation_lane("maintenance.audit") == "maintenance"
    assert reconciliation_lane("provider-cache.refresh") == "maintenance"
    assert reconciliation_lane("recovery-drills.monitor") == "maintenance"
    assert reconciliation_lane("probe-availability.process") == "maintenance"
    assert reconciliation_lane("radar-monitoring.import") == "maintenance"
    assert reconciliation_lane("maintenance.rollback-drill.schedule") == "maintenance"
    assert reconciliation_lane("versions.process-due") == "panel"
    assert reconciliation_lane("backend-versions.observe") == "panel"
    assert reconciliation_lane("backend-versions.process-due") == "panel"


def test_deferred_panel_mutation_commits_by_exact_generation(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    mutation = store.claim_panel_node_mutation(
        "p", "sv1", "core", generation=4, idempotency_key="idem",
        desired_hash="desired", owner="test",
    )
    assert mutation is not None
    assert store.transition_panel_node_mutation(
        mutation["mutation_key"], mutation["claim_token"], mutation["lease_epoch"],
        "staged", status="awaiting_verification", release=True,
    )
    assert not store.finalize_panel_node_mutation(
        mutation["mutation_key"], 3, "desired",
    )
    assert store.finalize_panel_node_mutation(
        mutation["mutation_key"], 4, "desired",
        verification={"customer_listeners": "healthy"},
    )


def test_lane_claim_never_takes_work_from_another_lane(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "panel:slow", "panel.scan", scope_type="panel", scope_id="slow",
        trigger="test", priority=999,
    )
    store.enqueue_reconciliation(
        "dns:urgent", "provider.dns", scope_type="provider", scope_id="cf",
        trigger="test", priority=1,
    )

    edge = store.claim_reconciliation_job("edge")
    panel = store.claim_reconciliation_job("panel")

    assert edge is not None and edge["work_key"] == "dns:urgent"
    assert panel is not None and panel["work_key"] == "panel:slow"


def test_panel_lane_serializes_each_panel_but_not_the_fleet(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    for key, kind, panel, priority in (
        ("fingerprint:a", "panel.fingerprint", "a", 100),
        ("scan:a", "panel.scan", "a", 90),
        ("scan:b", "panel.scan", "b", 80),
    ):
        store.enqueue_reconciliation(
            key, kind, scope_type="panel", scope_id=panel,
            trigger="test", priority=priority,
        )

    first = store.claim_reconciliation_job("panel")
    second = store.claim_reconciliation_job("panel")

    assert first is not None and first["work_key"] == "fingerprint:a"
    assert second is not None and second["work_key"] == "scan:b"
    assert store.claim_reconciliation_job("panel") is None

    finish(store, first)
    third = store.claim_reconciliation_job("panel")
    assert third is not None and third["work_key"] == "scan:a"


def test_manual_version_job_waits_for_its_fresh_inventory(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "panel-scan:a", "panel.scan", scope_type="panel", scope_id="a",
        trigger="operator.version-bump", priority=115,
    )
    store.enqueue_reconciliation(
        "panel-version-bump:a", "panel.version-bump", scope_type="panel", scope_id="a",
        trigger="operator.version-bump", priority=114,
        depends_on=["panel-scan:a"],
    )
    scan = store.claim_reconciliation_job("panel")
    assert scan is not None and scan["work_key"] == "panel-scan:a"
    assert store.claim_reconciliation_job("panel") is None
    finish(store, scan)
    version = store.claim_reconciliation_job("panel")
    assert version is not None and version["work_key"] == "panel-version-bump:a"


def test_mutation_scope_serializes_the_same_panel_across_lanes(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "scan:a", "panel.scan", scope_type="panel", scope_id="a",
        trigger="test", priority=100,
    )
    store.enqueue_reconciliation(
        "audit:a", "panel.xui-client-audit", scope_type="panel", scope_id="a",
        trigger="test", priority=100,
    )

    claimed = store.claim_reconciliation_job("panel")

    assert claimed is not None and claimed["work_key"] == "scan:a"
    assert store.claim_reconciliation_job("maintenance") is None
    finish(store, claimed)
    assert store.claim_reconciliation_job("maintenance")["work_key"] == "audit:a"


def enqueue(store: Store, address: str = "192.0.2.1"):
    return store.enqueue_reconciliation(
        "zone-ip:sv1", "zone.ip-change", scope_type="zone", scope_id="sv1",
        trigger="heartbeat", payload={"zone_id": "sv1", "address": address},
        reason=f"endpoint {address}", priority=100,
    )


def test_queue_coalesces_pending_events_and_keeps_latest_payload(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    first = enqueue(store)
    second = enqueue(store, "192.0.2.2")

    assert first["generation"] == 1
    assert second["generation"] == 2
    assert second["status"] == "pending"
    assert second["payload"]["address"] == "192.0.2.2"
    assert second["reasons"] == ["endpoint 192.0.2.1", "endpoint 192.0.2.2"]
    assert len(store.reconciliation_jobs()) == 1


def test_event_arriving_during_claim_is_requeued_after_completion(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    claimed = store.claim_reconciliation_job()
    assert claimed is not None
    assert claimed["status"] == "running"
    assert claimed["claimed_generation"] == 1

    updated = enqueue(store, "192.0.2.3")
    assert updated["status"] == "running"
    assert updated["generation"] == 2
    assert finish(store, claimed) == "pending"

    next_claim = store.claim_reconciliation_job()
    assert next_claim is not None
    assert next_claim["claimed_generation"] == 2
    assert next_claim["payload"]["address"] == "192.0.2.3"


def test_duplicate_event_during_claim_does_not_livelock_job(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    first = store.enqueue_reconciliation(
        "zone:sv1", "zone.reconcile", scope_type="zone", scope_id="sv1",
        trigger="agent.telemetry", payload={"zone_id": "sv1"},
        reason="agent plan is stale", priority=100,
    )
    claimed = store.claim_reconciliation_job()
    duplicate = store.enqueue_reconciliation(
        "zone:sv1", "zone.reconcile", scope_type="zone", scope_id="sv1",
        trigger="agent.telemetry", payload={"zone_id": "sv1"},
        reason="agent plan is stale", priority=100,
    )

    assert first["generation"] == 1
    assert claimed["claimed_generation"] == 1
    assert duplicate["status"] == "running"
    assert duplicate["generation"] == 1
    assert finish(store, claimed) == "succeeded"


def test_aged_work_outranks_fresh_high_priority_maintenance(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "panel-scan:kovira", "panel.scan", scope_type="panel",
        scope_id="kovira", trigger="inventory", priority=50,
    )
    with store.connect() as db:
        db.execute(
            "UPDATE reconciliation_jobs SET available_at_ms=? WHERE work_key=?",
            (int(time.time() * 1000) - 301_000, "panel-scan:kovira"),
        )
    store.enqueue_reconciliation(
        "zone:sv1", "zone.reconcile", scope_type="zone", scope_id="sv1",
        trigger="agent.telemetry", priority=100,
    )

    claimed = store.claim_reconciliation_job()

    assert claimed is not None
    assert claimed["work_key"] == "panel-scan:kovira"


def test_failed_jobs_back_off_and_eventually_dead_letter(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "zone:sv1", "zone.reconcile", scope_type="zone", scope_id="sv1",
        trigger="test", payload={"zone_id": "sv1"}, max_attempts=1,
    )
    claimed = store.claim_reconciliation_job()
    status = finish(store, claimed, error="offline")
    assert status == "dead"
    job = store.reconciliation_jobs()[0]
    assert job["status"] == "dead"
    assert job["error"] == "offline"


def test_running_jobs_recover_after_controller_restart(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    assert store.claim_reconciliation_job()["status"] == "running"

    assert store.recover_reconciliation_jobs() == 1
    recovered = store.claim_reconciliation_job()
    assert recovered is not None
    assert recovered["attempts"] == 2


def test_lease_heartbeat_extends_only_the_current_claim(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    claimed = store.claim_reconciliation_job()
    assert claimed is not None
    with store.connect() as db:
        before = db.execute(
            "SELECT lease_expires_at_ms FROM reconciliation_jobs WHERE work_key=?",
            (claimed["work_key"],),
        ).fetchone()[0]
    store.renew_reconciliation_job_lease(
        claimed["work_key"], claim_token=claimed["claim_token"],
        lease_epoch=claimed["lease_epoch"],
    )
    with store.connect() as db:
        after = db.execute(
            "SELECT lease_expires_at_ms FROM reconciliation_jobs WHERE work_key=?",
            (claimed["work_key"],),
        ).fetchone()[0]
    assert after >= before
    with pytest.raises(LostJobLease):
        store.renew_reconciliation_job_lease(
            claimed["work_key"], claim_token="wrong",
            lease_epoch=claimed["lease_epoch"],
        )


def test_idle_claim_does_not_wait_for_sqlite_writer_lock(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    writer = store.connect()
    writer.execute("BEGIN IMMEDIATE")
    started = time.monotonic()
    try:
        assert store.claim_reconciliation_job() is None
    finally:
        writer.rollback()
        writer.close()
    assert time.monotonic() - started < 1


def test_provider_jobs_union_resource_lists_while_coalescing(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    first = store.enqueue_reconciliation(
        "dns-provider:o3", "provider.dns", scope_type="provider", scope_id="o3",
        trigger="heartbeat", payload={"zone_ids": ["sv1"], "route_numbers": [1]},
    )
    second = store.enqueue_reconciliation(
        "dns-provider:o3", "provider.dns", scope_type="provider", scope_id="o3",
        trigger="heartbeat", payload={"zone_ids": ["sv2", "sv1"],
                                      "route_numbers": [2]},
    )

    assert first["generation"] == 1
    assert second["generation"] == 2
    assert second["payload"]["zone_ids"] == ["sv1", "sv2"]
    assert second["payload"]["route_numbers"] == [1, 2]

    claimed = store.claim_reconciliation_job()
    assert finish(store, claimed) == "succeeded"
    later = store.enqueue_reconciliation(
        "dns-provider:o3", "provider.dns", scope_type="provider", scope_id="o3",
        trigger="heartbeat", payload={"zone_ids": ["sv3"], "route_numbers": [3]},
    )
    assert later["payload"]["zone_ids"] == ["sv3"]
    assert later["payload"]["route_numbers"] == [3]


def test_panel_queue_summary_exposes_per_panel_backlog(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "scan:kovira", "panel.scan", scope_type="panel", scope_id="kovira",
        trigger="test", priority=1,
    )
    store.enqueue_reconciliation(
        "fingerprint:aex", "panel.fingerprint", scope_type="panel", scope_id="aex",
        trigger="test", priority=1,
    )
    claimed = store.claim_reconciliation_job("panel")
    summary = {row["panel_id"]: row for row in store.panel_queue_summary()}

    assert summary["kovira"]["pending"] + summary["kovira"]["running"] == 1
    assert summary["aex"]["pending"] + summary["aex"]["running"] == 1
    finish(store, claimed)


def test_dependencies_block_claim_until_prerequisite_succeeds(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "physical:sv1", "zone.reconcile", scope_type="zone", scope_id="sv1",
        trigger="test", priority=10,
    )
    store.enqueue_reconciliation(
        "relay:r1", "zone.reconcile", scope_type="zone", scope_id="r1",
        trigger="test", priority=100, depends_on=["physical:sv1"],
    )

    claimed = store.claim_reconciliation_job()
    assert claimed["work_key"] == "physical:sv1"
    finish(store, claimed)
    assert store.claim_reconciliation_job()["work_key"] == "relay:r1"


def test_cancel_and_operator_retry_are_durable(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    cancelled = store.cancel_reconciliation_job("zone-ip:sv1")
    assert cancelled["status"] == "cancelled"
    assert store.reconciliation_job_status("zone-ip:sv1") == "cancelled"
    assert store.reconciliation_job_status("missing") is None
    assert store.claim_reconciliation_job() is None

    retried = store.retry_reconciliation_job("zone-ip:sv1")
    assert retried["status"] == "pending"
    assert retried["attempts"] == 0
    assert store.claim_reconciliation_job()["work_key"] == "zone-ip:sv1"


def test_running_job_cannot_be_hidden_by_cancellation(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    claimed = store.claim_reconciliation_job()
    assert claimed is not None
    with pytest.raises(ValueError, match="cannot be cancelled safely"):
        store.cancel_reconciliation_job(claimed["work_key"])
    assert store.reconciliation_job_status(claimed["work_key"]) == "running"


def test_checkpoint_extends_lease_and_is_exposed(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    claimed = store.claim_reconciliation_job()
    previous_lease = claimed["lease_expires_at_ms"]
    store.checkpoint_reconciliation_job(
        claimed["work_key"], "physical-staging", {"completed": ["sv1"]},
        claim_token=str(claimed["claim_token"]),
        lease_epoch=int(claimed["lease_epoch"]),
    )
    current = store.reconciliation_jobs()[0]
    assert current["phase"] == "physical-staging"
    assert current["checkpoint"] == {"completed": ["sv1"]}
    assert current["lease_expires_at_ms"] >= previous_lease


def test_terminal_dependency_blocks_job_and_retry_unblocks_it(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.enqueue_reconciliation(
        "physical:sv1", "zone.reconcile", scope_type="zone", scope_id="sv1",
        trigger="test", max_attempts=1,
    )
    store.enqueue_reconciliation(
        "relay:r1", "zone.reconcile", scope_type="zone", scope_id="r1",
        trigger="test", depends_on=["physical:sv1"], priority=100,
    )
    physical = next(
        job for job in store.reconciliation_jobs() if job["work_key"] == "physical:sv1"
    )
    claimed = store.claim_reconciliation_job()
    assert claimed["work_key"] == physical["work_key"]
    finish(store, claimed, error="offline")

    assert store.claim_reconciliation_job() is None
    blocked = next(
        job for job in store.reconciliation_jobs() if job["work_key"] == "relay:r1"
    )
    assert blocked["status"] == "blocked"
    assert "physical:sv1:dead" in blocked["error"]

    store.retry_reconciliation_job("physical:sv1")
    dependent = next(
        job for job in store.reconciliation_jobs() if job["work_key"] == "relay:r1"
    )
    assert dependent["status"] == "pending"


def test_expired_job_lease_is_recovered(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    enqueue(store)
    claimed = store.claim_reconciliation_job()
    with store.connect() as db:
        db.execute(
            "UPDATE reconciliation_jobs SET lease_expires_at_ms=0 WHERE work_key=?",
            (claimed["work_key"],),
        )
    recovered = store.claim_reconciliation_job()
    assert recovered["work_key"] == claimed["work_key"]
    assert recovered["attempts"] == 2
    assert recovered["claim_token"] != claimed["claim_token"]
    assert recovered["lease_epoch"] > claimed["lease_epoch"]

    with pytest.raises(LostJobLease):
        finish(store, claimed)
    store.checkpoint_reconciliation_job(
        recovered["work_key"], "verified", {"ok": True},
        claim_token=str(recovered["claim_token"]),
        lease_epoch=int(recovered["lease_epoch"]),
    )
    assert finish(store, recovered) == "succeeded"
