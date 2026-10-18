import pytest

from o3_controller.edge_lifecycle import EdgeLifecycleService, PromotionPolicy
from o3_controller.store import Store


def add_zone(store: Store, zone_id: str = "edge-1") -> dict:
    return store.upsert_zone({
        "id": zone_id,
        "name": "Candidate edge",
        "role": "physical",
        "role_mode": "fixed",
        "node_number": 1,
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
