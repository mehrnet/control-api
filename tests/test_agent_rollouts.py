from pathlib import Path

from o3_controller.store import Store


def seed_zone(store: Store, zone_id: str = "sv1") -> None:
    store.upsert_zone({
        "id": zone_id, "name": "Server 1", "role": "physical",
        "address": "192.0.2.10", "api_url": "http://192.0.2.10:63003",
        "api_token": "secret", "enabled": True,
    })


def test_agent_rollout_requires_heartbeat_confirmation(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    seed_zone(store)
    release = "a" * 64
    store.save_controller_setting("agent_release_queued", release)
    store.set_agent_rollout(release, "sv1", "queued")
    store.set_agent_rollout(release, "sv1", "accepted", transport="agent-webhook")

    before = store.agent_release_overview()
    assert before["counts"] == {"accepted": 1}
    assert before["complete"] is False

    store.observe_agent_version("sv1", release)
    after = store.agent_release_overview()
    assert after["counts"] == {"confirmed": 1}
    assert after["complete"] is True
    assert after["zones"][0]["agent_version"] == release


def test_agent_rollout_failure_and_deferred_state_survive_restart(tmp_path: Path) -> None:
    database = tmp_path / "o3.sqlite3"
    store = Store(database)
    seed_zone(store)
    release = "b" * 64
    store.save_controller_setting("agent_release_queued", release)
    store.set_agent_rollout(release, "sv1", "deferred")
    store.set_agent_rollout(release, "sv1", "failed", error="update failed")

    value = Store(database).agent_release_overview()
    assert value["counts"] == {"failed": 1}
    assert value["zones"][0]["error"] == "update failed"


def test_different_running_version_does_not_confirm_rollout(tmp_path: Path) -> None:
    store = Store(tmp_path / "o3.sqlite3")
    seed_zone(store)
    release = "c" * 64
    store.save_controller_setting("agent_release_queued", release)
    store.set_agent_rollout(release, "sv1", "accepted")

    store.observe_agent_version("sv1", "d" * 64)

    value = store.agent_release_overview()
    assert value["counts"] == {"accepted": 1}
    assert value["zones"][0]["agent_version"] == "d" * 64
