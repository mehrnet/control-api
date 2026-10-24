import time

import pytest

from o3_controller.edge_lifecycle import EdgeLifecycleService, PromotionPolicy
from o3_controller.store import Store


def add_zone(store: Store, zone_id: str = "edge-1", node_number: int = 1) -> dict:
    return store.upsert_zone({
        "id": zone_id,
        "name": "Candidate edge",
        "role": "physical",
        "role_mode": "fixed",
        "node_number": node_number,
        "address": "192.0.2.10",
        "api_url": "http://192.0.2.10:63003",
        "api_token": "test-token",
    })


def test_unused_edge_is_discovered_and_not_eligible_when_enforced(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = EdgeLifecycleService(store)

    rows = service.bootstrap()
    candidate = next(row for row in rows if row["zone_id"] == "edge-1")

    assert candidate["state"] == "discovered"
    zone = store.routable_zone_connections()[0]
    assert EdgeLifecycleService.eligible(zone, enforced=False)
    assert not EdgeLifecycleService.eligible(zone, enforced=True)


def test_edge_transition_and_evidence_are_persisted(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = EdgeLifecycleService(
        store, PromotionPolicy(soak_seconds=60, evidence_ttl_seconds=30)
    )
    service.bootstrap()

    staging = service.transition("edge-1", "staging", operation_id="op-test")
    assert staging["state"] == "staging"
    service.observe_gate(
        "edge-1", "customer-port", True, vantage_id="hamrah-aval",
        probe_round=1, latency_ms=82.5, details={"port": 34109},
    )
    evidence = store.edge_promotion_evidence("edge-1")
    assert evidence[0]["status"] == "passed"
    assert evidence[0]["details"] == {"port": 34109}

    with pytest.raises(ValueError, match="invalid edge promotion transition"):
        service.transition("edge-1", "promoted")


def test_rotated_address_gets_a_new_fenced_promotion_generation(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = EdgeLifecycleService(store, PromotionPolicy(soak_seconds=0))
    service.bootstrap()

    candidate = service.begin_candidate(
        "edge-1", "198.51.100.20", operation_id="op-rotate",
    )
    assert candidate["generation"] == 2
    assert candidate["state"] == "staging"
    assert candidate["candidate_address"] == "198.51.100.20"
    assert candidate["operation_id"] == "op-rotate"

    service.transition("edge-1", "staged")
    service.transition("edge-1", "verifying")
    service.observe_gate(
        "edge-1", "agent-status", True, vantage_id="controller",
        probe_round=1,
    )
    service.transition("edge-1", "soaking")
    promoted = service.transition(
        "edge-1", "promoted",
        values={
            "active_address": "198.51.100.20",
            "candidate_address": None,
        },
    )
    assert promoted["state"] == "promoted"
    assert promoted["active_address"] == "198.51.100.20"
    with store.connect() as db:
        address = db.execute(
            "SELECT disposition FROM edge_address_history WHERE zone_id=? AND address=?",
            ("edge-1", "198.51.100.20"),
        ).fetchone()
    assert address["disposition"] == "active"


def test_stale_edge_generation_cannot_publish(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store)
    service = EdgeLifecycleService(store)
    service.bootstrap()
    first = service.begin_candidate("edge-1", "198.51.100.20")
    second = service.begin_candidate("edge-1", "198.51.100.21")

    assert second["generation"] == first["generation"] + 1
    with pytest.raises(ValueError, match="generation or state changed"):
        store.transition_edge_promotion(
            "edge-1", expected_generation=first["generation"],
            from_states={"staging"}, state="staged",
        )


def test_dry_run_candidate_retains_human_readable_decision(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "edge-1")
    add_zone(store, "edge-2", 2)
    service = EdgeLifecycleService(store, default_mode="dry-run")
    active = {
        "plan": {"id": 10},
        "assignments": [{
            "panel_id": "panel-a", "host_id": "host-1",
            "route_host": "n-old.o3.test", "relay_zone": "edge-1",
            "physical_zone": "edge-1", "public_port": 30101,
            "path_mode": "direct", "destination_type": "physical",
            "destination_port": 30101,
        }],
    }
    candidate = {
        "plan": {"id": 11},
        "assignments": [{
            "panel_id": "panel-a", "host_id": "host-1",
            "route_host": "n-new.o3.test", "relay_zone": "edge-2",
            "physical_zone": "edge-2", "public_port": 30101,
            "path_mode": "direct", "destination_type": "physical",
            "destination_port": 30101,
        }],
    }

    decision = service.evaluate_candidate(
        active, candidate, trigger="test.reachability",
    )

    assert decision["mode"] == "dry-run"
    assert decision["status"] == "observed"
    assert decision["changed_assignments"] == 1
    assert decision["affected_panels"] == ["panel-a"]
    assert decision["plan"]["source_zones"] == ["edge-1"]
    assert decision["plan"]["target_zones"] == ["edge-2"]
    assert decision["plan"]["changes"][0]["from"]["port"] == 30101
    assert store.edge_promotion_decision(decision["id"])["id"] == decision["id"]


def test_promotion_mode_is_runtime_configurable_and_persistent(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    service = EdgeLifecycleService(store, default_mode="dry-run")

    assert service.mode() == "dry-run"
    assert service.set_mode("approval") == "approval-required"
    assert EdgeLifecycleService(store).mode() == "approval-required"
    with pytest.raises(ValueError, match="promotion mode"):
        service.set_mode("unsafe-auto")


@pytest.mark.parametrize(("mode", "allowed", "failures", "expected"), [
    ("dry-run", True, [], "dry-run observation"),
    ("approval-required", True, [], "operator approval required"),
    ("guarded", False, [], "operator override active"),
    ("guarded", True, [{"gate": "probe"}], "readiness gates blocked promotion"),
])
def test_candidate_retention_reason_is_shared(mode, allowed, failures, expected):
    assert EdgeLifecycleService.retention_reason(
        mode=mode, automation_allowed=allowed,
        disposition="operator override active", failed_gates=failures,
    ) == expected


def test_operator_override_blocks_automation_until_protected_edge_fails(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    service = EdgeLifecycleService(store)
    override = store.create_operator_route_override(
        decision_id=None, plan_id=20, locked=False,
        reason="operator selected a known reachable edge", actor="root",
        protected_zones=["edge-2"], baseline={},
    )

    allowed, reason, current = service.automation_disposition([
        {"zone_id": "edge-1", "state": "blocked"},
    ])
    assert not allowed
    assert "operator override" in reason
    assert current["id"] == override["id"]

    allowed, reason, _ = service.automation_disposition([
        {"zone_id": "edge-2", "state": "blocked"},
    ])
    assert allowed
    assert "confirmed failure" in reason


def test_locked_operator_override_is_never_automatically_superseded(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    service = EdgeLifecycleService(store)
    store.create_operator_route_override(
        decision_id=None, plan_id=20, locked=True, reason="emergency pin",
        actor="root", protected_zones=["edge-2"], baseline={},
    )

    allowed, reason, _ = service.automation_disposition([
        {"zone_id": "edge-2", "state": "blocked"},
    ])
    assert not allowed
    assert "locked" in reason


def test_held_dry_run_plan_is_not_agent_desired_state(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    with store.connect() as db:
        db.execute(
            """INSERT INTO route_plans
               (id,probe_run_id,scan_id,created_at,status,summary,assignment_hash)
               VALUES (1,1,1,'2026-01-01T00:00:00+00:00','active','{}','a')"""
        )
        db.execute(
            """INSERT INTO route_plans
               (id,probe_run_id,scan_id,created_at,status,summary,assignment_hash)
               VALUES (2,1,1,'2026-01-01T00:01:00+00:00','preview','{}','b')"""
        )

    assert store.latest_route_plan_id() == 2
    store.hold_route_plan(2, reason="dry-run observation")
    assert store.latest_route_plan_id() == 1
    assert store.routing_overview(2)["plan"]["status"] == "observed"
    store.stage_held_route_plan(2)
    assert store.latest_route_plan_id() == 2


def save_path_report(store: Store, vantage_id: str, zone_id: str, *,
                     checked_at_ms: int, path_ok: bool) -> None:
    store.save_probe_vantage_report(
        vantage_id=vantage_id, checked_at_ms=checked_at_ms,
        state="healthy", authoritative=True, suppressed_reason=None,
        duration_ms=250, controller_latency_ms=50,
        payload={"results": [{
            "zone_id": zone_id, "path_ok": path_ok,
            "path_authoritative": True,
        }]},
    )


def test_candidate_readiness_counts_latest_independent_vantage_votes(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "edge-1")
    now_ms = int(time.time() * 1000)
    save_path_report(store, "hamrah-aval", "edge-1",
                     checked_at_ms=now_ms - 2_000, path_ok=True)
    save_path_report(store, "m15", "edge-1",
                     checked_at_ms=now_ms - 1_000, path_ok=True)
    # The newest report from a vantage replaces its older vote rather than
    # being counted as a third independent observer.
    save_path_report(store, "m15", "edge-1",
                     checked_at_ms=now_ms, path_ok=False)

    readiness = store.edge_candidate_readiness(["edge-1"], now_ms=now_ms)["edge-1"]

    assert readiness["authoritative_path_passes"] == 1
    assert readiness["authoritative_path_failures"] == 1
    assert readiness["authoritative_vantages"] == ["hamrah-aval", "m15"]


def test_candidate_readiness_requires_three_rounds_from_both_vantages(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "edge-1")
    service = EdgeLifecycleService(store)
    service.bootstrap()
    now_ms = int(time.time() * 1000)
    generation = int(store.edge_promotion("edge-1")["generation"])
    for vantage_id in ("hamrah-aval", "m15"):
        for round_number in range(3):
            store.record_edge_promotion_evidence(
                "edge-1", generation, "customer_path", "passed",
                vantage_id=vantage_id, probe_round=round_number,
                expires_at_ms=now_ms + 600_000,
            )

    readiness = store.edge_candidate_readiness(
        ["edge-1"], now_ms=now_ms,
    )["edge-1"]

    assert readiness["authoritative_path_passes"] == 2
    assert readiness["authoritative_path_failures"] == 0
    assert readiness["authoritative_vantages"] == ["hamrah-aval", "m15"]
    assert readiness["candidate_probe_rounds"]["hamrah-aval"]["passed"] == 3


def test_operator_override_outcome_requires_independent_vantage_agreement(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    add_zone(store, "edge-1")
    service = EdgeLifecycleService(store, PromotionPolicy(required_vantages=2))
    store.create_operator_route_override(
        decision_id=None, plan_id=20, locked=False, reason="operator emergency move",
        actor="root", protected_zones=["edge-1"], baseline={},
    )
    now_ms = int(time.time() * 1000)
    save_path_report(store, "hamrah-aval", "edge-1",
                     checked_at_ms=now_ms - 1_000, path_ok=True)

    override, changed = service.record_override_outcome([])
    assert changed
    assert override["last_outcome"] == "monitoring"

    save_path_report(store, "m15", "edge-1", checked_at_ms=now_ms, path_ok=True)
    override, changed = service.record_override_outcome([])
    assert changed
    assert override["last_outcome"] == "fixed"


def test_same_observed_route_plan_is_reused_without_becoming_desired_state(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    with store.connect() as db:
        db.execute(
            """INSERT INTO route_plans
               (id,probe_run_id,scan_id,created_at,status,summary,assignment_hash)
               VALUES (1,1,1,'2026-01-01T00:00:00+00:00','active','{}','active')"""
        )
    assignments = [{
        "panel_id": "panel-a", "host_id": "host-a", "public_port": 30101,
        "addresses": ["host.example"], "inbound_tag": "inbound-a", "core_id": "core-a",
        "inbound_number": 1, "relay_zone": "edge-1", "route_host": "route.example",
        "physical_zone": "edge-1", "score": 1.0,
    }]
    first = store.save_route_plan(1, 1, assignments, {})
    store.hold_route_plan(first, reason="dry-run observation")
    second = store.save_route_plan(2, 2, assignments, {})

    assert second == first
    assert store.latest_route_plan_id() == 1
