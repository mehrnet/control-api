from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from ops.scripts import deploy_o3_blue_green as blue_green
from ops.scripts import deploy_o3_from_git as git_deploy
from ops.scripts import verify_control_plane_recovery as control_recovery


def _blue_green_state():
    return {
        "active_slot": "blue", "previous_slot": "green",
        "build_id": "old-build", "previous_build_id": "older-build",
        "worker_active_slot": "blue", "worker_standby_slot": "green",
    }


def test_runtime_config_path_is_independent_from_source_layout(monkeypatch, tmp_path):
    runtime = tmp_path / "runtime"
    monkeypatch.setattr(blue_green, "ROOT", runtime)

    environment = blue_green.compose_env()

    assert environment["O3_CONFIG_FILE"] == str(runtime / "config/o3.yaml")
    assert "/ops/" not in environment["O3_CONFIG_FILE"]


def test_synthetic_control_plane_drill_never_mutates_customer_resources():
    result = control_recovery.drill()
    assert result["status"] == "passed"
    assert result["customer_mutations"] == 0
    assert set(result["checks"].values()) == {"passed"}
    assert result["cleanup"] == "passed"


def test_control_plane_drill_bootstraps_repository_import_path():
    source = Path(control_recovery.__file__).read_text()
    assert 'Path(__file__).resolve().parents[2]' in source
    assert 'PROJECT_ROOT / "legacy"' in source
    assert source.index('sys.path[:0]') < source.index(
        'from o3_controller.store import Store'
    )


def test_scheduled_control_plane_drill_runs_in_the_runtime_container():
    unit = (Path(__file__).parents[1] / "ops/deploy/o3-failure-drill.service").read_text()
    assert "docker exec o3-web-blue python" in unit
    assert "--history /app/data/control-plane-drills.jsonl" in unit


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


def test_failure_drill_exercises_api_failover_and_worker_standby(monkeypatch):
    calls = []
    monkeypatch.setattr(blue_green, "preflight", lambda: {"database_ok": True})
    monkeypatch.setattr(blue_green, "state", _blue_green_state)
    monkeypatch.setattr(
        blue_green, "smoke_test",
        lambda slot, build: calls.append(("smoke", slot, build)) or {"ready": True},
    )
    monkeypatch.setattr(
        blue_green, "drain",
        lambda slot, enabled, **_kwargs: calls.append(("drain", slot, enabled)) or {"drained": enabled},
    )
    monkeypatch.setattr(blue_green, "discover_worker_active", lambda _state: "blue")
    monkeypatch.setattr(
        blue_green, "compose",
        lambda service, *args, **_kwargs: calls.append(("compose", service, args)),
    )

    def probe_url(url, _path, attempts=30):
        calls.append(("probe", url, attempts))
        if ":30004" in url:
            return {"leader": False, "build_id": "old-build"}
        return {"leader": True, "build_id": "old-build"}

    monkeypatch.setattr(blue_green, "probe_url", probe_url)
    reports = []
    monkeypatch.setattr(blue_green, "record_drill", reports.append)

    result = blue_green.failure_drill()

    assert result["status"] == "passed"
    assert result["api_failover"]["status"] == "passed"
    assert result["worker_standby_recovery"]["status"] == "passed"
    assert ("drain", "blue", True) in calls
    assert ("drain", "blue", False) in calls
    assert ("compose", "o3-worker-green", ("stop",)) in calls
    assert reports[-1]["status"] == "passed"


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
    assert "health_status 2xx" in value
    assert "max_fails 1" in value
    assert "unhealthy_status" not in value  # A per-endpoint 503 must not eject a healthy replica.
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
    (tmp_path / "config").mkdir(parents=True)
    (tmp_path / "config/o3.yaml").write_text("")
    (tmp_path / "data").mkdir()
    monkeypatch.setattr(blue_green, "SOURCE", tmp_path)
    monkeypatch.setattr(blue_green, "ROOT", tmp_path)
    monkeypatch.setattr(blue_green, "COMPOSE", tmp_path / "docker-compose.o3.yml")
    monkeypatch.setattr(blue_green, "DATABASE", tmp_path / "data/o3.sqlite3")
    monkeypatch.setattr(blue_green, "DATABASE_URL", "")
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


def test_preflight_accepts_verified_postgres_backup(monkeypatch, tmp_path):
    for path in ("Dockerfile.o3", ".env.o3"):
        (tmp_path / path).write_text("")
    (tmp_path / "docker-compose.o3.yml").write_text("services: {}\n")
    (tmp_path / "config").mkdir(parents=True)
    (tmp_path / "config/o3.yaml").write_text("")
    (tmp_path / "data").mkdir()
    backups = tmp_path / "backups"
    backups.mkdir()
    backup = backups / "o3-20261017T000000Z.dump"
    backup.write_bytes(b"postgres-backup")
    backup.with_suffix(".dump.verified.json").write_text(json.dumps({
        "backup": backup.name,
        "format": "postgresql-custom",
        "backup_bytes": backup.stat().st_size,
        "restore_catalog_verified": True,
    }))
    monkeypatch.setattr(blue_green, "SOURCE", tmp_path)
    monkeypatch.setattr(blue_green, "ROOT", tmp_path)
    monkeypatch.setattr(blue_green, "COMPOSE", tmp_path / "docker-compose.o3.yml")
    monkeypatch.setattr(blue_green, "DATABASE", tmp_path / "data/o3.sqlite3")
    monkeypatch.setattr(blue_green, "DATABASE_URL", "postgresql://o3:test@db/o3")
    monkeypatch.setattr(blue_green, "BACKUP_DIR", backups)
    monkeypatch.setattr(blue_green, "BACKUP_MAX_AGE_SECONDS", 10**9)
    monkeypatch.setattr(blue_green, "state", _blue_green_state)

    def command(*args, **kwargs):
        stdout = "1\n" if args and args[0] == "psql" else ""
        return type("Result", (), {"stdout": stdout, "stderr": "", "returncode": 0})()

    monkeypatch.setattr(blue_green, "run", command)
    monkeypatch.setattr(blue_green, "probe", lambda *_args, **_kwargs: {"ready": True})
    monkeypatch.setattr(
        blue_green, "probe_url",
        lambda url, path, attempts=30: {
            "ready": True,
            "leader": ":30003/" in url,
        },
    )

    result = blue_green.preflight()

    assert result["database_ok"] is True
    assert result["backup"] == str(backup)


def test_runtime_database_url_reads_storage_dsn_from_runtime_env(monkeypatch, tmp_path):
    monkeypatch.setattr(blue_green, "ROOT", tmp_path)
    monkeypatch.setattr(blue_green, "DATABASE_URL", "")
    (tmp_path / ".env.o3").write_text(
        "IGNORED=value\nO3_STORAGE_DATABASE_URL='postgresql://o3:test@db/o3'\n"
    )

    assert blue_green.runtime_database_url() == "postgresql://o3:test@db/o3"


def test_public_health_url_uses_tls_valid_runtime_origin(monkeypatch, tmp_path):
    monkeypatch.setattr(blue_green, "ROOT", tmp_path)
    monkeypatch.delenv("O3_PUBLIC_HEALTH_URL", raising=False)
    monkeypatch.delenv("O3_PUBLIC_URL", raising=False)
    (tmp_path / ".env.o3").write_text(
        "O3_PUBLIC_URL=https://controller.example.test/app/\n"
    )

    assert blue_green.public_health_url() == (
        "https://controller.example.test/app/readyz"
    )


def test_public_health_url_prefers_explicit_drill_endpoint(monkeypatch):
    monkeypatch.setenv(
        "O3_PUBLIC_HEALTH_URL", "https://health.example.test/custom-ready"
    )

    assert blue_green.public_health_url() == (
        "https://health.example.test/custom-ready"
    )


def test_worker_promotion_warms_contender_before_stopping_leader(monkeypatch):
    calls = []
    monkeypatch.setattr(
        blue_green, "compose",
        lambda service, *args, **kwargs: calls.append(("compose", service, args)),
    )

    def probe(url, path, attempts=30):
        calls.append(("probe", url, path))
        if path == "/leaderz":
            blue_stopped = ("compose", "o3-worker-blue", ("stop",)) in calls
            is_green = str(blue_green.WORKER_PORTS["green"]) in url
            leader = blue_stopped if is_green else not blue_stopped
            return {
                "build_id": "new", "leader": leader,
                "worker_state": "active" if leader else "standby",
            }
        return {"build_id": "new", "leader": False, "worker_state": "standby"}

    monkeypatch.setattr(blue_green, "probe_url", probe)
    monkeypatch.setattr(
        blue_green, "fetch_json_allow_error",
        lambda _url: (503, {
            "build_id": "new", "leader": True, "worker_state": "active",
            "http_ready": True, "ready": False,
            "threads": [{"name": "telemetry", "alive": True}],
        }),
    )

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


def test_worker_promotion_waits_for_threads_after_leadership(monkeypatch):
    monkeypatch.setattr(blue_green, "compose", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(blue_green, "discover_worker_active", lambda _current: "blue")
    monkeypatch.setattr(blue_green, "time", type("Clock", (), {"sleep": staticmethod(lambda _delay: None)}))

    def probe(_url, path, attempts=30):
        return {
            "build_id": "new", "leader": path == "/leaderz",
            "worker_state": "active" if path == "/leaderz" else "standby",
        }

    samples = iter([
        (503, {"build_id": "new", "leader": True, "http_ready": True,
               "threads": []}),
        (200, {"build_id": "new", "leader": True, "http_ready": True,
               "ready": True,
               "threads": [{"name": "telemetry", "alive": True}]}),
    ])
    monkeypatch.setattr(blue_green, "probe_url", probe)
    monkeypatch.setattr(blue_green, "fetch_json_allow_error", lambda _url: next(samples))

    result = blue_green.promote_worker(
        "new", current={"worker_active_slot": "blue"},
    )

    assert result["leader"]["threads"][0]["alive"] is True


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
    (tmp_path / "config").mkdir(parents=True)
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
    monkeypatch.setattr(git_deploy, "reconcile_systemd_units", lambda _path: {})
    monkeypatch.setattr(git_deploy, "prune_releases", lambda *_args: None)

    result = git_deploy.sync(revision=revision)

    assert result["status"] == "deployed"
    assert result["deployed_revision"] == revision
    assert result["previous_revision"] == previous
    assert current == [release]


def test_immutable_controller_image_is_verified_and_tagged(monkeypatch):
    revision = "1" * 40
    digest = "sha256:" + "a" * 64
    calls = []
    monkeypatch.setattr(git_deploy, "OCI_IMAGE", "ghcr.io/mehrnet/control-api")

    def fake_run(*args, **kwargs):
        calls.append(args)
        stdout = revision + "\n"
        if args[:5] == ("docker", "image", "inspect", "--format", "{{json .RepoDigests}}"):
            stdout = json.dumps([f"ghcr.io/mehrnet/control-api@{digest}"])
        return type("Result", (), {"stdout": stdout, "returncode": 0})()

    monkeypatch.setattr(git_deploy, "run", fake_run)
    image = git_deploy.prepare_controller_image(revision)

    assert image == f"o3-controller:{revision}"
    assert calls[0] == ("docker", "pull", f"ghcr.io/mehrnet/control-api:{revision}")
    assert calls[2] == (
        "docker", "pull", f"ghcr.io/mehrnet/control-api@{digest}",
    )
    assert calls[3] == (
        "docker", "tag", f"ghcr.io/mehrnet/control-api@{digest}", image,
    )


def test_controller_image_builds_exact_revision_when_artifact_delivery_fails(
        tmp_path, monkeypatch):
    revision = "9" * 40
    release = tmp_path / "release"
    release.mkdir()
    calls = []
    monkeypatch.setattr(git_deploy, "OCI_IMAGE", "")
    monkeypatch.setattr(
        git_deploy, "download_controller_artifact",
        lambda _revision: (_ for _ in ()).throw(RuntimeError("artifact quota exceeded")),
    )

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        stdout = revision + "\n" if args[:3] == ("docker", "image", "inspect") else ""
        return type("Result", (), {"stdout": stdout, "returncode": 0})()

    monkeypatch.setattr(git_deploy, "run", fake_run)

    image = git_deploy.prepare_controller_image(revision, release)

    assert image == f"o3-controller:{revision}"
    build, options = calls[0]
    assert build[:6] == (
        "docker", "build", "-f", "Dockerfile.o3", "--target", "runtime",
    )
    assert f"O3_GIT_REVISION={revision}" in build
    assert f"org.opencontainers.image.revision={revision}" in build
    assert options["cwd"] == release


def test_deploy_uses_prebuilt_image_without_local_build(tmp_path, monkeypatch):
    release = tmp_path / "release"
    (release / "ops/scripts").mkdir(parents=True)
    (release / "ops/scripts/deploy_o3_blue_green.py").write_text("# deployment runner\n")
    revision = "2" * 40
    calls = []
    monkeypatch.setattr(
        git_deploy, "prepare_controller_image",
        lambda _revision, _release=None: f"o3-controller:{revision}",
    )
    monkeypatch.setattr(
        git_deploy, "controller_image_digest", lambda _image: "sha256:" + "b" * 64,
    )
    monkeypatch.setattr(
        git_deploy, "run",
        lambda *args, **kwargs: (
            calls.append((args, kwargs))
            or type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        ),
    )

    git_deploy.deploy_release(release, revision, dry_run=False)

    args, options = calls[0]
    assert "--no-build" in args
    assert options["env"]["O3_IMAGE"] == f"o3-controller:{revision}"
    assert options["env"]["O3_IMAGE_DIGEST"] == "sha256:" + "b" * 64


def test_deploy_preserves_blue_green_failure_details(tmp_path, monkeypatch):
    release = tmp_path / "release"
    (release / "ops/scripts").mkdir(parents=True)
    (release / "ops/scripts/deploy_o3_blue_green.py").write_text("# runner\n")
    revision = "3" * 40
    monkeypatch.setattr(
        git_deploy, "prepare_controller_image",
        lambda _revision, _release=None: f"o3-controller:{revision}",
    )
    monkeypatch.setattr(git_deploy, "controller_image_digest", lambda _image: "digest")
    monkeypatch.setattr(
        git_deploy, "run",
        lambda *_args, **_kwargs: type("Result", (), {
            "returncode": 1,
            "stdout": "",
            "stderr": "RuntimeError: missing persistent config",
        })(),
    )

    with pytest.raises(RuntimeError, match="missing persistent config"):
        git_deploy.deploy_release(release, revision, dry_run=False)


def test_local_git_inbox_trusts_only_its_exact_path(tmp_path, monkeypatch):
    inbox = tmp_path / "incoming.git"
    inbox.mkdir()
    monkeypatch.setattr(git_deploy, "REMOTE", str(inbox))

    env = git_deploy.git_env()

    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == "safe.directory"
    assert env["GIT_CONFIG_VALUE_0"] == str(inbox.resolve())


def test_changed_runner_hands_off_before_validation(tmp_path, monkeypatch):
    revision = "e" * 40
    release = tmp_path / "release"
    (release / "ops/scripts").mkdir(parents=True)
    (release / "ops/scripts/deploy_o3_from_git.py").write_text("# newer\n")
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(git_deploy, "STATE", state_file)
    monkeypatch.setattr(git_deploy, "checkout_release", lambda _revision: release)
    monkeypatch.setattr(git_deploy, "runner_changed", lambda _release: True)
    monkeypatch.setattr(
        git_deploy, "handoff_to_release",
        lambda path, target, **options: {
            "status": "deployed", "revision": target,
            "release": str(path), "options": options,
        },
    )
    monkeypatch.setattr(
        git_deploy, "validate_release",
        lambda *_args: (_ for _ in ()).throw(AssertionError("parent must not validate")),
    )

    result = git_deploy.sync(revision=revision, skip_tests=True)

    assert result["status"] == "deployed"
    assert result["revision"] == revision
    assert result["options"]["skip_tests"] is True


def test_release_runner_supports_new_and_legacy_layouts(tmp_path):
    modern = tmp_path / "modern"
    modern_runner = modern / "ops/scripts/deploy_o3_from_git.py"
    modern_runner.parent.mkdir(parents=True)
    modern_runner.write_text("# modern\n")
    assert git_deploy.release_runner(modern) == modern_runner

    legacy = tmp_path / "legacy"
    legacy_runner = legacy / "scripts/deploy_o3_from_git.py"
    legacy_runner.parent.mkdir(parents=True)
    legacy_runner.write_text("# legacy\n")
    assert git_deploy.release_runner(legacy) == legacy_runner


def test_legacy_runner_bridge_executes_canonical_status(tmp_path):
    root = Path(__file__).parents[1]
    bridge = root / "scripts/deploy_o3_from_git.py"
    environment = os.environ.copy()
    environment["O3_GIT_DEPLOY_HOME"] = str(tmp_path / "deploy")

    completed = subprocess.run(
        [sys.executable, str(bridge), "status"], cwd=root, env=environment,
        check=True, capture_output=True, text=True,
    )

    assert json.loads(completed.stdout) == {}


def test_systemd_units_are_reconciled_atomically(tmp_path, monkeypatch):
    release = tmp_path / "release"
    deploy = release / "ops/deploy"
    deploy.mkdir(parents=True)
    units = tmp_path / "systemd"
    units.mkdir()
    monkeypatch.setattr(git_deploy, "SYSTEMD_DIR", units)
    monkeypatch.setattr(git_deploy, "validate_systemd_units", lambda _release: None)
    for name in git_deploy.MANAGED_UNITS:
        (deploy / name).write_text("new " + name)
        (units / name).write_text("old " + name)

    previous = git_deploy.reconcile_systemd_units(release)

    assert all((units / name).read_text() == "new " + name
               for name in git_deploy.MANAGED_UNITS)
    git_deploy.restore_systemd_units(previous)
    assert all((units / name).read_text() == "old " + name
               for name in git_deploy.MANAGED_UNITS)


def test_generated_release_artifacts_do_not_make_retry_worktree_dirty():
    status = "\n".join((
        " M legacy/o3-agent/dist/o3-agent-linux-amd64",
        "?? legacy/o3-agent/dist/release.json",
        "?? ops/tools/xray-probe-go/dist/o3-cellular-probe-linux-armv7",
        "?? ops/tools/xray-probe-go/dist/release.json",
    ))

    assert git_deploy.release_worktree_unexpected_changes(status) == []


def test_unexpected_release_worktree_edit_still_blocks_retry():
    assert git_deploy.release_worktree_unexpected_changes(
        " M legacy/o3_controller/reconcile.py\n?? accidental.txt"
    ) == [" M legacy/o3_controller/reconcile.py", "?? accidental.txt"]


def test_corrupt_cached_agent_binary_forces_rebuild(tmp_path, monkeypatch):
    release = tmp_path / "release"
    install = release / "legacy/o3-agent" / "install"
    destination = release / "legacy/o3-agent" / "dist"
    install.mkdir(parents=True)
    destination.mkdir(parents=True)
    for name in ("upgrade.sh", "o3-agent.service", "o3-zram", "o3-zram.service",
                 "docker-o3.conf", "99-o3-network.conf"):
        (install / name).write_bytes(name.encode())
    build_root = tmp_path / "builds"
    release_id = "f" * 64
    cache = build_root / release_id
    cache.mkdir(parents=True)
    (cache / "o3-agent-linux-amd64").write_bytes(b"corrupt")
    (cache / "o3-agent-linux-arm64").write_bytes(b"arm-old")
    (cache / "release.json").write_text(json.dumps({
        "schema": 1, "release": release_id,
        "binaries": {"amd64": "0" * 64, "arm64": "1" * 64},
    }))
    monkeypatch.setattr(git_deploy, "AGENT_BUILDS", build_root)
    monkeypatch.setattr(git_deploy, "agent_source_release", lambda _revision: release_id)
    builds = []

    def fake_run(*args, **_kwargs):
        builds.append(args)
        (destination / "o3-agent-linux-amd64").write_bytes(b"amd-new")
        (destination / "o3-agent-linux-arm64").write_bytes(b"arm-new")

    monkeypatch.setattr(git_deploy, "run", fake_run)
    result = git_deploy.prepare_agent_release(release, "a" * 40)

    assert builds
    assert f"{release / 'legacy/o3-agent'}:/src" in builds[0]
    assert result["binaries"]["amd64"] == git_deploy.sha256_file(
        destination / "o3-agent-linux-amd64"
    )
    assert result["assets"]["upgrade.sh"] == git_deploy.sha256_file(
        install / "upgrade.sh"
    )


def test_host_deployment_reports_exact_commit_status(tmp_path, monkeypatch):
    history = tmp_path / "history.jsonl"
    calls = []
    monkeypatch.setattr(git_deploy, "HISTORY", history)
    monkeypatch.setenv("O3_GITHUB_STATUS_TOKEN", "status-token")
    monkeypatch.setattr(
        git_deploy, "_json_request",
        lambda url, payload, headers, timeout=10: calls.append(
            (url, payload, headers, timeout)
        ) or {},
    )
    revision = "1" * 40

    git_deploy.report_deployment({
        "status": "failed", "failed_revision": revision,
        "active_revision": "2" * 40, "gate": "candidate-smoke",
        "error": "candidate did not become ready",
    })

    assert calls[0][0].endswith("/statuses/" + revision)
    assert calls[0][1]["state"] == "failure"
    assert calls[0][1]["context"] == "o3/production-host"
    recorded = json.loads(history.read_text().splitlines()[0])
    assert recorded["gate"] == "candidate-smoke"


@pytest.mark.parametrize(("status", "silent"), (
    ("deployed", True),
    ("failed", False),
    ("degraded", False),
))
def test_deployment_telegram_only_silences_success(
    tmp_path, monkeypatch, status, silent,
):
    calls = []
    monkeypatch.setattr(git_deploy, "HISTORY", tmp_path / "history.jsonl")
    monkeypatch.delenv("O3_GITHUB_STATUS_TOKEN", raising=False)
    monkeypatch.setenv("O3_DEPLOY_TELEGRAM_BOT_TOKEN", "bot-token")
    monkeypatch.setenv("O3_DEPLOY_TELEGRAM_CHAT_ID", "123")
    monkeypatch.setattr(
        git_deploy, "_json_request",
        lambda url, payload, headers, timeout=10: calls.append(
            (url, payload, headers, timeout)
        ) or {},
    )

    git_deploy.report_deployment({
        "status": status,
        "revision": "1" * 40,
        "deployed_revision": "1" * 40 if status == "deployed" else "2" * 40,
    }, telegram=True)

    assert len(calls) == 1
    assert calls[0][0].endswith("/sendMessage")
    assert calls[0][1]["disable_notification"] is silent
