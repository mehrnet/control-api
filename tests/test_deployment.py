from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts import deploy_o3_blue_green as blue_green
from scripts import deploy_o3_from_git as git_deploy


def _blue_green_state():
    return {
        "active_slot": "blue", "previous_slot": "green",
        "build_id": "old-build", "previous_build_id": "older-build",
        "worker_active_slot": "blue", "worker_standby_slot": "green",
    }


def test_candidate_failure_never_switches_live_slot(monkeypatch):
    calls = []
    monkeypatch.setattr(blue_green, "preflight", lambda: {"database_ok": True})
    monkeypatch.setattr(blue_green, "state", _blue_green_state)
    monkeypatch.setattr(
        blue_green, "compose",
        lambda service, *args, **kwargs: calls.append(("compose", service, args)),
    )
    monkeypatch.setattr(
        blue_green, "smoke_test",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("bad candidate")),
    )
    monkeypatch.setattr(
        blue_green, "switch",
        lambda slot, standby=None: calls.append(("switch", slot, standby)),
    )

    with pytest.raises(RuntimeError, match="bad candidate"):
        blue_green.deploy("new-build")

    assert not [call for call in calls if call[0] == "switch"]
    assert ("compose", "o3-web-green", ("stop",)) in calls


def test_worker_failure_restores_web_and_old_worker(monkeypatch):
    calls = []
    monkeypatch.setattr(blue_green, "preflight", lambda: {"database_ok": True})
    monkeypatch.setattr(blue_green, "state", _blue_green_state)
    monkeypatch.setattr(blue_green, "compose", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(blue_green, "smoke_test", lambda *_args: {})
    monkeypatch.setattr(
        blue_green, "switch",
        lambda slot, standby=None: calls.append(("switch", slot, standby)),
    )

    def promote(build_id, **_kwargs):
        calls.append(("worker", build_id))
        if build_id == "new-build":
            raise RuntimeError("worker failed")
        return {"active_slot": "green", "standby_slot": "blue"}

    monkeypatch.setattr(blue_green, "promote_worker", promote)

    with pytest.raises(RuntimeError, match="worker failed"):
        blue_green.deploy("new-build")

    assert calls == [
        ("switch", "green", "blue"), ("worker", "new-build"),
        ("switch", "blue", "green"), ("worker", "old-build"),
    ]


def test_switch_validation_failure_restores_fragment(tmp_path, monkeypatch):
    fragment = tmp_path / "active.caddy"
    fragment.write_text("reverse_proxy http://127.0.0.1:30001\n")
    monkeypatch.setattr(blue_green, "FRAGMENT", fragment)
    calls = []

    def fail_validate(*args, **kwargs):
        calls.append(args)
        if args[:2] == ("caddy", "validate"):
            raise RuntimeError("invalid caddy")

    monkeypatch.setattr(blue_green, "run", fail_validate)

    with pytest.raises(RuntimeError, match="invalid caddy"):
        blue_green.switch("green")

    assert fragment.read_text() == "reverse_proxy http://127.0.0.1:30001\n"
    assert any(args[:3] == ("systemctl", "reload", "caddy") for args in calls)


def test_caddy_fragment_has_ordered_health_failover():
    value = blue_green.render_upstreams("green", "blue")

    assert value.startswith(
        "reverse_proxy http://127.0.0.1:30002 http://127.0.0.1:30001"
    )
    assert "lb_policy first" in value
    assert "health_uri /readyz" in value
    assert "lb_retry_match" in value
    assert "method GET HEAD OPTIONS" in value


def test_secondary_sync_failure_keeps_promoted_primary(monkeypatch):
    calls = []
    monkeypatch.setattr(blue_green, "preflight", lambda: {"database_ok": True})
    monkeypatch.setattr(blue_green, "state", _blue_green_state)
    monkeypatch.setattr(blue_green, "compose", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(blue_green, "smoke_test", lambda *_args: {})
    monkeypatch.setattr(
        blue_green, "switch",
        lambda slot, standby=None: calls.append((slot, standby)),
    )
    monkeypatch.setattr(
        blue_green, "promote_worker",
        lambda *_args, **_kwargs: {"active_slot": "green", "standby_slot": "blue"},
    )
    monkeypatch.setattr(
        blue_green, "synchronize_replica",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("standby failed")),
    )
    writes = []
    monkeypatch.setattr(blue_green, "atomic_write", lambda path, value: writes.append(value))

    result = blue_green.deploy("new-build")

    assert calls == [("green", "blue")]
    assert result["active_slot"] == "green"
    assert result["replicas_synchronized"] is False
    assert result["replica"]["status"] == "degraded"
    assert writes


def test_preflight_tolerates_one_worker_cadence(monkeypatch, tmp_path):
    for path in ("Dockerfile.o3", ".env.o3"):
        (tmp_path / path).write_text("")
    (tmp_path / "docker-compose.o3.yml").write_text("services: {}\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config/o3.yaml").write_text("")
    (tmp_path / "data").mkdir()
    monkeypatch.setattr(blue_green, "SOURCE", tmp_path)
    monkeypatch.setattr(blue_green, "ROOT", tmp_path)
    monkeypatch.setattr(blue_green, "COMPOSE", tmp_path / "docker-compose.o3.yml")
    monkeypatch.setattr(blue_green, "DATABASE", tmp_path / "data/o3.sqlite3")
    monkeypatch.setattr(blue_green, "state", _blue_green_state)
    monkeypatch.setattr(blue_green, "run", lambda *_args, **_kwargs: None)
    probes = []
    monkeypatch.setattr(
        blue_green, "probe",
        lambda slot, path="/readyz", attempts=30: probes.append(
            (slot, path, attempts)
        ) or {"ready": True},
    )
    monkeypatch.setattr(
        blue_green, "probe_url",
        lambda url, path, attempts=30: probes.append(
            (url, path, attempts)
        ) or {"ready": True, "leader": ":30003/" in url},
    )

    blue_green.preflight()

    assert probes == [
        ("blue", "/readyz", 5),
        ("http://127.0.0.1:30003/leaderz", "/leaderz", 1),
        ("http://127.0.0.1:30004/leaderz", "/leaderz", 1),
        ("http://127.0.0.1:30003/readyz", "/readyz", 15),
    ]


def test_worker_promotion_warms_contender_before_stopping_leader(monkeypatch):
    calls = []
    monkeypatch.setattr(
        blue_green, "compose",
        lambda service, *args, **kwargs: calls.append(("compose", service, args)),
    )

    def probe(url, path, attempts=30):
        calls.append(("probe", url, path))
        if path == "/readyz":
            return {"build_id": "new", "leader": True, "worker_state": "active"}
        return {"build_id": "new", "leader": False, "worker_state": "standby"}

    monkeypatch.setattr(blue_green, "probe_url", probe)

    result = blue_green.promote_worker(
        "new", current={"worker_active_slot": "blue"},
    )

    assert result["active_slot"] == "green"
    assert result["standby_slot"] == "blue"
    operational = [call for call in calls if not (
        call[0] == "probe" and call[2] == "/leaderz"
    )]
    assert operational[:3] == [
        ("compose", "o3-worker-green", ("up", "-d", "--no-deps")),
        ("probe", "http://127.0.0.1:30004/livez", "/livez"),
        ("compose", "o3-worker-blue", ("stop",)),
    ]


def test_worker_discovery_uses_live_leader_after_automatic_failover(monkeypatch):
    def probe(url, path, attempts=1):
        assert path == "/leaderz"
        if ":30003/" in url:
            return {"leader": True}
        raise RuntimeError("standby")

    monkeypatch.setattr(blue_green, "probe_url", probe)

    assert blue_green.discover_worker_active({"worker_active_slot": "green"}) == "blue"


def test_preflight_accepts_only_live_threaded_leader_during_readiness_migration(
    monkeypatch, tmp_path,
):
    for path in ("Dockerfile.o3", ".env.o3"):
        (tmp_path / path).write_text("")
    (tmp_path / "docker-compose.o3.yml").write_text("services: {}\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config/o3.yaml").write_text("")
    (tmp_path / "data").mkdir()
    monkeypatch.setattr(blue_green, "SOURCE", tmp_path)
    monkeypatch.setattr(blue_green, "ROOT", tmp_path)
    monkeypatch.setattr(blue_green, "COMPOSE", tmp_path / "docker-compose.o3.yml")
    monkeypatch.setattr(blue_green, "DATABASE", tmp_path / "data/o3.sqlite3")
    monkeypatch.setattr(blue_green, "state", _blue_green_state)
    monkeypatch.setattr(blue_green, "run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(blue_green, "probe", lambda *_args, **_kwargs: {"ready": True})

    def probe_url(url, path, attempts=30):
        if path == "/leaderz" and ":30003/" in url:
            return {"leader": True}
        if path == "/leaderz":
            raise RuntimeError("standby")
        raise RuntimeError("stale optional audit")

    monkeypatch.setattr(blue_green, "probe_url", probe_url)
    monkeypatch.setattr(
        blue_green, "fetch_json_allow_error",
        lambda _url: (503, {
            "leader": True, "http_ready": True,
            "threads": [{"name": "critical", "alive": True}],
        }),
    )

    result = blue_green.preflight()

    assert result["database_ok"] is True


def test_git_validation_failure_is_quarantined(tmp_path, monkeypatch):
    state_file = tmp_path / "state.json"
    release = tmp_path / "release"
    release.mkdir()
    revision = "a" * 40
    deployed = []
    monkeypatch.setattr(git_deploy, "STATE", state_file)
    monkeypatch.setattr(git_deploy, "checkout_release", lambda _revision: release)
    monkeypatch.setattr(
        git_deploy, "validate_release",
        lambda *_args: (_ for _ in ()).throw(RuntimeError("tests failed")),
    )
    monkeypatch.setattr(
        git_deploy, "deploy_release",
        lambda *_args, **_kwargs: deployed.append(True),
    )

    with pytest.raises(RuntimeError, match="tests failed"):
        git_deploy.sync(revision=revision)

    value = json.loads(state_file.read_text())
    assert value["status"] == "failed"
    assert value["failed_revision"] == revision
    assert deployed == []


def test_known_failed_git_revision_is_not_retried(tmp_path, monkeypatch):
    revision = "b" * 40
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({"failed_revision": revision}))
    monkeypatch.setattr(git_deploy, "STATE", state_file)
    monkeypatch.setattr(
        git_deploy, "checkout_release",
        lambda _revision: (_ for _ in ()).throw(AssertionError("must not retry")),
    )

    assert git_deploy.sync(revision=revision) == {
        "status": "known-failed", "revision": revision,
    }


def test_successful_git_deploy_records_exact_revision(tmp_path, monkeypatch):
    revision = "c" * 40
    previous = "d" * 40
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({"deployed_revision": previous}))
    release = tmp_path / "release"
    release.mkdir()
    current = []
    monkeypatch.setattr(git_deploy, "STATE", state_file)
    monkeypatch.setattr(git_deploy, "checkout_release", lambda _revision: release)
    monkeypatch.setattr(git_deploy, "validate_release", lambda *_args: None)
    monkeypatch.setattr(
        git_deploy, "prepare_agent_release",
        lambda *_args: {"release": "e" * 64},
    )
    monkeypatch.setattr(git_deploy, "deploy_release", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(git_deploy, "point_current", lambda path: current.append(path))
    monkeypatch.setattr(git_deploy, "prune_releases", lambda *_args: None)

    result = git_deploy.sync(revision=revision)

    assert result["status"] == "deployed"
    assert result["deployed_revision"] == revision
    assert result["previous_revision"] == previous
    assert current == [release]


def test_local_git_inbox_trusts_only_its_exact_path(tmp_path, monkeypatch):
    inbox = tmp_path / "incoming.git"
    inbox.mkdir()
    monkeypatch.setattr(git_deploy, "REMOTE", str(inbox))

    env = git_deploy.git_env()

    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == "safe.directory"
    assert env["GIT_CONFIG_VALUE_0"] == str(inbox.resolve())
