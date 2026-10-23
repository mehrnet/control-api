from pathlib import Path

from o3_controller.store import Store


def test_panel_node_mutation_lease_is_fenced_and_idempotent(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    first = store.claim_panel_node_mutation(
        "n9ne", "sv1", "core-1", generation=41,
        idempotency_key="same-request", desired_hash="desired-a", owner="worker-a",
    )
    assert first is not None
    assert store.claim_panel_node_mutation(
        "n9ne", "sv1", "core-1", generation=42,
        idempotency_key="different-request", desired_hash="desired-b", owner="worker-b",
    ) is None

    assert store.transition_panel_node_mutation(
        first["mutation_key"], first["claim_token"], first["lease_epoch"],
        "recovered", status="committed", acknowledged_generation=41,
        acknowledged_hash="desired-a", release=True,
    )
    replay = store.claim_panel_node_mutation(
        "n9ne", "sv1", "core-1", generation=41,
        idempotency_key="same-request", desired_hash="desired-a", owner="worker-b",
    )
    assert replay is not None
    assert replay["replayed"] is True

    replacement = store.claim_panel_node_mutation(
        "n9ne", "sv1", "core-1", generation=42,
        idempotency_key="different-request", desired_hash="desired-b", owner="worker-b",
    )
    assert replacement is not None
    assert replacement["lease_epoch"] == first["lease_epoch"] + 1
    assert not store.transition_panel_node_mutation(
        first["mutation_key"], first["claim_token"], first["lease_epoch"],
        "recovered", status="committed", release=True,
    )
