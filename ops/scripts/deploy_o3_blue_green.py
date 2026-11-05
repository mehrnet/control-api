#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Iterator


# Runtime state is deliberately separate from source code. Git deployments run
# this script from an immutable release worktree while every release mounts the
# same production config and data directories.
SOURCE = Path(os.getenv("O3_SOURCE_ROOT", Path(__file__).resolve().parents[2]))
ROOT = Path(os.getenv("O3_DEPLOY_ROOT", "/opt/o3-controller"))
STATE = ROOT / "data/deployment-state.json"
LOCK = ROOT / "data/deployment.lock"
FRAGMENT = Path(os.getenv("O3_CADDY_FRAGMENT", "/etc/caddy/o3-active.caddy"))
SITE_FRAGMENT = Path(os.getenv(
    "O3_CADDY_SITE_FRAGMENT", "/etc/caddy/o3-api-sites.caddy"
))
SITE_FRAGMENT_SOURCE = SOURCE / "ops/deploy/o3-api-sites.caddy"
COMPOSE = SOURCE / "docker-compose.o3.yml"
DATABASE = Path(os.getenv("O3_DATABASE", ROOT / "data/o3.sqlite3"))
BACKUP_DIR = Path(os.getenv("O3_BACKUP_DIR", "/var/backups/o3-controller"))
BACKUP_MAX_AGE_SECONDS = int(os.getenv("O3_BACKUP_MAX_AGE_SECONDS", "129600"))
DATABASE_URL = str(
    os.getenv("O3_STORAGE_DATABASE_URL") or os.getenv("O3_DATABASE_URL") or ""
).strip()
PORTS = {"blue": 30001, "green": 30002}
WORKER_PORTS = {"blue": 30003, "green": 30004, "legacy": 30003}
PROJECT = os.getenv("O3_COMPOSE_PROJECT", "o3-controller")
DRILL_HISTORY = ROOT / "data/failure-drills.jsonl"


def runtime_config_path() -> Path:
    """Return the persistent config path, independent of source layout."""
    return ROOT / "config/o3.yaml"


def runtime_environment() -> dict[str, str]:
    """Read the production env file without mutating the deployer's process."""
    environment = ROOT / ".env.o3"
    values: dict[str, str] = {}
    try:
        lines = environment.read_text().splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'\"")
    return values


def runtime_database_url() -> str:
    if DATABASE_URL:
        return DATABASE_URL
    values = runtime_environment()
    return str(
        values.get("O3_STORAGE_DATABASE_URL")
        or values.get("O3_DATABASE_URL")
        or ""
    ).strip()


def public_health_url() -> str:
    """Return a TLS-valid public readiness URL for the Caddy failover drill."""
    explicit = str(os.getenv("O3_PUBLIC_HEALTH_URL") or "").strip()
    if explicit:
        return explicit
    values = runtime_environment()
    base = str(
        os.getenv("O3_PUBLIC_URL") or values.get("O3_PUBLIC_URL")
        or "https://control-api.mehrnet.com"
    ).strip().rstrip("/") + "/"
    return urllib.parse.urljoin(base, "readyz")


def run(*args: str, check: bool = True,
        env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, check=False, text=True, capture_output=True, env=env)
    if check and result.returncode:
        details = (result.stderr or result.stdout or "no command output").strip()
        raise RuntimeError(f"command failed ({' '.join(args)}): {details}")
    return result


def state() -> dict[str, object]:
    try:
        value = json.loads(STATE.read_text())
        if value.get("active_slot") in PORTS:
            return value
    except (OSError, ValueError):
        pass
    return {
        "active_slot": "blue", "previous_slot": "green",
        "build_id": "unknown", "previous_build_id": "unknown",
    }


def atomic_write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


def synchronize_caddy_site_fragment() -> None:
    """Keep API hostnames deployment-managed without owning the full Caddyfile."""
    if not SITE_FRAGMENT_SOURCE.is_file():
        raise RuntimeError(f"missing Caddy site fragment: {SITE_FRAGMENT_SOURCE}")
    # Unit tests and developer workstations intentionally have no system Caddy
    # directory. Production preflight validates Caddy immediately afterwards.
    if not SITE_FRAGMENT.parent.is_dir():
        return
    desired = SITE_FRAGMENT_SOURCE.read_text(encoding="utf-8")
    current = SITE_FRAGMENT.read_text(encoding="utf-8") if SITE_FRAGMENT.exists() else ""
    if current != desired:
        atomic_write(SITE_FRAGMENT, desired)


def latest_verified_backup(pattern: str) -> Path | None:
    """Return the newest backup with a matching verification manifest."""
    candidates = sorted(BACKUP_DIR.glob(pattern), key=lambda item: item.stat().st_mtime)
    for backup_path in reversed(candidates):
        manifest_path = backup_path.with_suffix(backup_path.suffix + ".verified.json")
        try:
            manifest = json.loads(manifest_path.read_text())
        except (OSError, ValueError):
            continue
        if (
            manifest.get("backup") == backup_path.name
            and bool(manifest.get("restore_catalog_verified", True))
            and int(manifest.get("backup_bytes") or backup_path.stat().st_size)
            == backup_path.stat().st_size
        ):
            return backup_path
    return None


@contextlib.contextmanager
def deployment_lock(*, blocking: bool = False) -> Iterator[None]:
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    handle = LOCK.open("a+")
    flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
    try:
        try:
            fcntl.flock(handle.fileno(), flags)
        except BlockingIOError as exc:
            raise RuntimeError("another O3 deployment is already running") from exc
        handle.seek(0)
        handle.truncate()
        handle.write(json.dumps({"pid": os.getpid(), "started_at": int(time.time())}) + "\n")
        handle.flush()
        yield
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def probe(slot: str, path: str = "/readyz", attempts: int = 30) -> dict:
    return probe_url(f"http://127.0.0.1:{PORTS[slot]}{path}", path, attempts)


def probe_url(url: str, path: str, attempts: int = 30) -> dict:
    error: Exception | None = None
    for _ in range(attempts):
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                value = json.load(response)
                if response.status == 200 and (path != "/readyz" or value.get("ready")):
                    return value
        except Exception as exc:  # expected while a candidate starts
            error = exc
        time.sleep(1)
    raise RuntimeError(f"health probe failed for {url}: {error}")


def fetch_json_allow_error(url: str) -> tuple[int, dict]:
    """Read a local diagnostic body even when readiness intentionally returns 503."""
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read())
        except (ValueError, TypeError) as parse_error:
            raise RuntimeError(f"invalid diagnostic response from {url}") from parse_error


def render_upstreams(primary: str, standby: str | None = None) -> str:
    # Endpoint backpressure (e.g. full raw archive) is not replica failure.
    # Active readiness probes and transport failures determine availability.
    upstreams = [f"http://127.0.0.1:{PORTS[primary]}"]
    if standby and standby != primary:
        upstreams.append(f"http://127.0.0.1:{PORTS[standby]}")
    return (
        "reverse_proxy " + " ".join(upstreams) + " {\n"
        "\tlb_policy first\n"
        "\thealth_uri /readyz\n"
        "\thealth_interval 3s\n"
        "\thealth_timeout 2s\n"
        "\thealth_status 2xx\n"
        "\tfail_duration 10s\n"
        "\tmax_fails 1\n"
        "\tlb_try_duration 2s\n"
        "\tlb_try_interval 100ms\n"
        "\tlb_retry_match {\n"
        "\t\tmethod GET HEAD OPTIONS\n"
        "\t}\n"
        "}\n"
    )


def switch(slot: str, standby: str | None = None) -> None:
    previous = FRAGMENT.read_text() if FRAGMENT.exists() else ""
    atomic_write(FRAGMENT, render_upstreams(slot, standby))
    try:
        run("caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile")
        run("systemctl", "reload", "caddy")
        probe(slot, attempts=5)
    except Exception:
        atomic_write(FRAGMENT, previous)
        run("systemctl", "reload", "caddy", check=False)
        raise


def deployment_token() -> str:
    for key in ("O3_DEPLOY_TOKEN", "O3_ACCOUNT_SECRET"):
        value = str(os.getenv(key) or "").strip()
        if value:
            return value
    environment = ROOT / ".env.o3"
    if environment.exists():
        values = {}
        for raw in environment.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip("'\"")
        return str(values.get("O3_DEPLOY_TOKEN") or values.get("O3_ACCOUNT_SECRET") or "")
    return ""


def drain(slot: str, *, enabled: bool, required: bool = True) -> dict[str, object]:
    token = deployment_token()
    if not token:
        if required:
            raise RuntimeError("O3_DEPLOY_TOKEN or O3_ACCOUNT_SECRET is required for draining")
        return {"supported": False, "reason": "token unavailable"}
    url = (
        f"http://127.0.0.1:{PORTS[slot]}/internal/deployment/drain"
        f"?enabled={'true' if enabled else 'false'}&timeout_seconds=30"
    )
    request = urllib.request.Request(
        url, method="POST", headers={"X-O3-Deploy-Token": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=35) as response:
            value = json.load(response)
    except urllib.error.HTTPError as exc:
        if not required and exc.code in {404, 405}:
            return {"supported": False, "status": exc.code}
        raise RuntimeError(f"could not {'start' if enabled else 'stop'} drain for {slot}: {exc}") from exc
    if enabled and not value.get("drained"):
        raise RuntimeError(f"replica {slot} did not drain active requests")
    return {"supported": True, **value}


def compose_env(build_id: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if build_id:
        env["O3_BUILD_ID"] = build_id
        env.setdefault("O3_IMAGE", f"o3-controller:{build_id}")
    env.update({
        "O3_ENV_FILE": str(ROOT / ".env.o3"),
        "O3_CONFIG_FILE": str(runtime_config_path()),
        "O3_DATA_DIR": str(ROOT / "data"),
    })
    return env


def compose(service: str, *extra: str, build_id: str | None = None) -> None:
    subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), *extra, service],
        cwd=SOURCE, env=compose_env(build_id), check=True,
    )


def discover_worker_active(current: dict[str, object]) -> str:
    """Prefer the live flock owner over deployment metadata after failover."""
    leaders: list[str] = []
    for slot in ("blue", "green"):
        try:
            value = probe_url(
                f"http://127.0.0.1:{WORKER_PORTS[slot]}/leaderz",
                "/leaderz", attempts=1,
            )
            if value.get("leader"):
                leaders.append(slot)
        except Exception:
            continue
    if len(leaders) > 1:
        raise RuntimeError("multiple worker replicas report leadership")
    if leaders:
        return leaders[0]
    configured = str(current.get("worker_active_slot") or "legacy")
    return configured if configured in WORKER_PORTS else "legacy"


def preflight(*, require_runtime: bool = True) -> dict[str, object]:
    synchronize_caddy_site_fragment()
    missing = [str(item) for item in (
        COMPOSE, SOURCE / "Dockerfile.o3", ROOT / ".env.o3",
        runtime_config_path(), ROOT / "data",
    ) if not item.exists()]
    if missing:
        raise RuntimeError("deployment files are missing: " + ", ".join(missing))
    usage = shutil.disk_usage(ROOT)
    database_bytes = DATABASE.stat().st_size if DATABASE.exists() else 0
    minimum_free = max(2 * 1024 ** 3, min(8 * 1024 ** 3, database_bytes * 2))
    if usage.free < minimum_free:
        raise RuntimeError(
            f"insufficient deployment headroom: {usage.free} bytes free; "
            f"{minimum_free} required"
        )
    database_ok = True
    backup = None
    backup_age_seconds = None
    database_url = runtime_database_url()
    if database_url:
        check = run("psql", database_url, "-Atqc", "SELECT 1")
        database_ok = check.stdout.strip() == "1"
        if not database_ok:
            raise RuntimeError("PostgreSQL availability check failed")
        backup_path = latest_verified_backup("o3-*.dump")
        if backup_path is None:
            raise RuntimeError(
                f"no integrity-checked PostgreSQL backup exists in {BACKUP_DIR}"
            )
        backup_age_seconds = max(0, int(time.time() - backup_path.stat().st_mtime))
        if backup_age_seconds > BACKUP_MAX_AGE_SECONDS:
            raise RuntimeError(
                f"latest database backup is {backup_age_seconds}s old; "
                f"maximum is {BACKUP_MAX_AGE_SECONDS}s"
            )
        backup = str(backup_path)
    elif DATABASE.exists():
        connection = sqlite3.connect(f"file:{DATABASE}?mode=ro", uri=True, timeout=5)
        try:
            database_ok = connection.execute("SELECT 1").fetchone()[0] == 1
            if os.getenv("O3_DEPLOY_FULL_DB_CHECK", "").lower() in {"1", "true", "yes"}:
                database_ok = connection.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        finally:
            connection.close()
        if not database_ok:
            raise RuntimeError("SQLite availability/integrity check failed")
        backup_path = latest_verified_backup("o3-*.sqlite3.gz")
        if backup_path is None:
            raise RuntimeError(f"no integrity-checked database backup exists in {BACKUP_DIR}")
        backup_age_seconds = max(0, int(time.time() - backup_path.stat().st_mtime))
        if backup_age_seconds > BACKUP_MAX_AGE_SECONDS:
            raise RuntimeError(
                f"latest database backup is {backup_age_seconds}s old; "
                f"maximum is {BACKUP_MAX_AGE_SECONDS}s"
            )
        backup = str(backup_path)
    run("docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), "config", "--quiet",
        env=compose_env())
    run("caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile")
    current = state()
    if require_runtime:
        # Readiness can briefly dip while a bounded maintenance transaction is
        # finishing. A two-second gate quarantined otherwise healthy releases
        # permanently. Keep the check strict, but allow one worker cadence for
        # the existing leader to become ready again.
        probe(str(current["active_slot"]), attempts=5)
        worker_slot = discover_worker_active(current)
        worker_url = f"http://127.0.0.1:{WORKER_PORTS[worker_slot]}"
        try:
            worker = probe_url(f"{worker_url}/readyz", "/readyz", attempts=15)
        except RuntimeError:
            _status, worker = fetch_json_allow_error(f"{worker_url}/healthz")
            threads = list(worker.get("threads") or [])
            migration_safe = bool(
                worker.get("leader") and worker.get("http_ready") and threads
                and all(bool(item.get("alive")) for item in threads)
            )
            if not migration_safe:
                raise RuntimeError("the current worker is not safely running")
            worker["readiness_compatibility_fallback"] = True
        if not worker.get("leader"):
            raise RuntimeError("the current worker is not leader-ready")
    return {
        "database_ok": database_ok, "free_bytes": usage.free,
        "required_free_bytes": minimum_free, "active_slot": current["active_slot"],
        "source": str(SOURCE), "backup": backup,
        "backup_age_seconds": backup_age_seconds,
    }


def smoke_test(slot: str, build_id: str) -> dict[str, object]:
    ready = probe(slot)
    if ready.get("build_id") != build_id:
        raise RuntimeError("candidate reports the wrong build id")
    live = probe(slot, "/livez", attempts=3)
    # The account root may return the login page, but it must return promptly.
    with urllib.request.urlopen(f"http://127.0.0.1:{PORTS[slot]}/", timeout=5) as response:
        if response.status != 200 or not response.read(512):
            raise RuntimeError("candidate static application smoke test failed")
    return {"ready": ready, "live": live}


def wait_for_worker_migration_safety(url: str, build_id: str, *,
                                     attempts: int = 60,
                                     delay_seconds: float = 0.5) -> dict:
    """Wait until a new leader has started every required worker thread.

    Leadership is acquired before the worker loops finish registering. A
    single immediate health sample can therefore reject a healthy contender
    during normal startup. Keep the gate strict, but make it a bounded
    convergence check instead of a race-prone snapshot.
    """
    last: dict = {}
    for attempt in range(max(1, attempts)):
        _, value = fetch_json_allow_error(url)
        last = value if isinstance(value, dict) else {}
        threads = last.get("threads") or []
        if (last.get("build_id") == build_id and last.get("leader")
                and last.get("http_ready") and threads
                and all(bool(item.get("alive")) for item in threads)):
            return last
        if attempt + 1 < attempts:
            time.sleep(max(0, delay_seconds))
    raise RuntimeError(
        "worker leader did not become migration-safe before timeout: "
        f"build={last.get('build_id')!r}, leader={last.get('leader')!r}, "
        f"http_ready={last.get('http_ready')!r}, "
        f"threads={len(last.get('threads') or [])}"
    )


def promote_worker(build_id: str, *, current: dict[str, object] | None = None) -> dict:
    """Warm a contender, drain the leader, then restore same-version standby."""
    current = current or state()
    active = discover_worker_active(current)
    candidate = "green" if active in {"legacy", "blue"} else "blue"
    candidate_service = f"o3-worker-{candidate}"
    compose(candidate_service, "up", "-d", "--no-deps", build_id=build_id)
    contender = probe_url(
        f"http://127.0.0.1:{WORKER_PORTS[candidate]}/livez", "/livez", attempts=30,
    )
    if contender.get("build_id") != build_id:
        raise RuntimeError("worker contender reports the wrong build id")
    if contender.get("leader") and active != "legacy":
        raise RuntimeError("worker contender acquired leadership before incumbent drain")
    # A healthy incumbent keeps flock while the candidate warms. If it died
    # between preflight and here, accepting an already-promoted contender is
    # safer than trying to steal or demote the lock.
    if active == "legacy":
        compose("o3-worker", "stop", build_id=build_id)
        standby = "blue"
    else:
        compose(f"o3-worker-{active}", "stop", build_id=build_id)
        standby = active
    # Historical worker-health rows intentionally survive process restarts and
    # may keep /readyz degraded because of an unrelated offline agent or stale
    # inventory. Promotion safety depends on the contender owning leadership,
    # reaching PostgreSQL, serving HTTP, and running every worker thread—not on
    # old operational warnings becoming green during the deployment window.
    probe_url(
        f"http://127.0.0.1:{WORKER_PORTS[candidate]}/leaderz",
        "/leaderz", attempts=90,
    )
    value = wait_for_worker_migration_safety(
        f"http://127.0.0.1:{WORKER_PORTS[candidate]}/healthz", build_id,
    )
    if not value.get("ready"):
        value["readiness_degraded_by_historical_worker_state"] = True
    compose(f"o3-worker-{standby}", "up", "-d", "--no-deps", build_id=build_id)
    standby_health = probe_url(
        f"http://127.0.0.1:{WORKER_PORTS[standby]}/livez",
        "/livez", attempts=30,
    )
    if standby_health.get("build_id") != build_id:
        raise RuntimeError("worker standby reports the wrong build id")
    if standby_health.get("leader"):
        raise RuntimeError("both worker replicas report leadership")
    return {
        "active_slot": candidate, "standby_slot": standby,
        "leader": value, "standby": standby_health,
    }


def synchronize_replica(slot: str, build_id: str, *, first_rollout: bool = False) -> dict:
    drain_report = drain(slot, enabled=True, required=not first_rollout)
    compose(f"o3-web-{slot}", "up", "-d", "--no-deps", build_id=build_id)
    health = smoke_test(slot, build_id)
    return {"status": "ready", "drain": drain_report, "health": health["ready"]}


def deploy(build_id: str, *, no_build: bool = False, dry_run: bool = False) -> dict[str, object]:
    check = preflight()
    current = state()
    active = str(current["active_slot"])
    candidate = "green" if active == "blue" else "blue"
    plan = {
        "active_slot": active, "candidate_slot": candidate,
        "current_build_id": current.get("build_id"), "build_id": build_id,
        "preflight": check, "dry_run": dry_run,
    }
    if dry_run:
        print(json.dumps(plan))
        return plan
    if not no_build:
        compose(f"o3-web-{candidate}", "build", build_id=build_id)
    compose(f"o3-web-{candidate}", "up", "-d", "--no-deps", build_id=build_id)
    try:
        smoke_test(candidate, build_id)
    except Exception:
        # A broken inactive candidate must not keep consuming resources or
        # repeatedly serving failing health checks after a rejected release.
        compose(f"o3-web-{candidate}", "stop", build_id=build_id)
        raise
    switched = False
    try:
        switch(candidate, active)
        switched = True
        worker = promote_worker(build_id, current=current)
    except Exception:
        if switched:
            switch(active, candidate)
            old_build = str(current.get("build_id") or "")
            if old_build and old_build != "unknown":
                with contextlib.suppress(Exception):
                    promote_worker(old_build, current={
                        **current, "worker_active_slot": worker.get("active_slot")
                        if "worker" in locals() else current.get("worker_active_slot"),
                    })
        raise
    replica = {"status": "unknown"}
    try:
        replica = synchronize_replica(
            active, build_id,
            first_rollout=not bool(current.get("replicas_synchronized")),
        )
    except Exception as exc:
        # The promoted primary remains healthy and Caddy excludes a failed
        # standby. Surface degraded redundancy without rolling back service.
        replica = {"status": "degraded", "error": str(exc)}
    value = {
        "active_slot": candidate, "previous_slot": active,
        "build_id": build_id, "previous_build_id": current.get("build_id", "unknown"),
        "deployed_at": int(time.time()), "source": str(SOURCE),
        "replicas_synchronized": replica.get("status") == "ready",
        "replica": replica,
        "worker_active_slot": worker["active_slot"],
        "worker_standby_slot": worker["standby_slot"],
        "workers_synchronized": True,
        "image": os.getenv("O3_IMAGE", f"o3-controller:{build_id}"),
        "image_digest": os.getenv("O3_IMAGE_DIGEST") or None,
    }
    atomic_write(STATE, json.dumps(value, separators=(",", ":")) + "\n")
    print(json.dumps(value))
    return value


def rollback(*, dry_run: bool = False) -> dict[str, object]:
    preflight()
    current = state()
    active = str(current["active_slot"])
    target = str(current.get("previous_slot") or ("green" if active == "blue" else "blue"))
    target_build = str(current.get("previous_build_id") or "unknown")
    if target_build == "unknown":
        raise RuntimeError("no rollback image is recorded")
    value = {
        "active_slot": target, "previous_slot": active,
        "build_id": target_build, "previous_build_id": current.get("build_id", "unknown"),
        "deployed_at": int(time.time()), "rollback": True,
    }
    if dry_run:
        value["dry_run"] = True
        print(json.dumps(value))
        return value
    compose(f"o3-web-{target}", "up", "-d", "--no-deps", build_id=target_build)
    smoke_test(target, target_build)
    switch(target, active)
    try:
        worker = promote_worker(target_build, current=current)
    except Exception:
        switch(active, target)
        raise
    replica = {"status": "unknown"}
    try:
        replica = synchronize_replica(active, target_build)
    except Exception as exc:
        replica = {"status": "degraded", "error": str(exc)}
    value["replicas_synchronized"] = replica.get("status") == "ready"
    value["replica"] = replica
    value["worker_active_slot"] = worker["active_slot"]
    value["worker_standby_slot"] = worker["standby_slot"]
    value["workers_synchronized"] = True
    atomic_write(STATE, json.dumps(value, separators=(",", ":")) + "\n")
    print(json.dumps(value))
    return value


def status() -> dict[str, object]:
    value = state()
    value["source"] = str(SOURCE)
    value["health"] = {}
    for slot in PORTS:
        try:
            value["health"][slot] = probe(slot, attempts=1)
        except Exception as exc:
            value["health"][slot] = {"ready": False, "error": str(exc)}
    value["workers"] = {}
    for worker_slot, port in (("blue", 30003), ("green", 30004)):
        try:
            value["workers"][worker_slot] = probe_url(
                f"http://127.0.0.1:{port}/livez", "/livez", attempts=1
            )
        except Exception as exc:
            value["workers"][worker_slot] = {"ready": False, "error": str(exc)}
    return value


def record_drill(value: dict[str, object]) -> None:
    DRILL_HISTORY.parent.mkdir(parents=True, exist_ok=True)
    with DRILL_HISTORY.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(value, separators=(",", ":")) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    if DRILL_HISTORY.stat().st_size > 2 * 1024 * 1024:
        lines = DRILL_HISTORY.read_text(encoding="utf-8").splitlines()[-1000:]
        atomic_write(DRILL_HISTORY, "\n".join(lines) + "\n")


def failure_drill() -> dict[str, object]:
    """Exercise API failover and standby recovery without changing a release."""
    check = preflight()
    current = state()
    active = str(current["active_slot"])
    standby = "green" if active == "blue" else "blue"
    build_id = str(current.get("build_id") or "unknown")
    started = int(time.time())
    result: dict[str, object] = {
        "status": "running", "started_at": started, "build_id": build_id,
        "active_slot": active, "standby_slot": standby, "preflight": check,
    }
    try:
        smoke_test(active, build_id)
        smoke_test(standby, build_id)
        drain(active, enabled=True)
        try:
            public_url = public_health_url()
            failover = probe_url(public_url, "/readyz", attempts=20)
            if failover.get("build_id") != build_id:
                raise RuntimeError("Caddy failover served an unexpected build")
            result["api_failover"] = {"status": "passed", "served": failover}
        finally:
            drain(active, enabled=False)
            smoke_test(active, build_id)

        worker_active = discover_worker_active(current)
        worker_standby = "green" if worker_active == "blue" else "blue"
        compose(f"o3-worker-{worker_standby}", "stop", build_id=build_id)
        try:
            leader = probe_url(
                f"http://127.0.0.1:{WORKER_PORTS[worker_active]}/leaderz",
                "/leaderz", attempts=10,
            )
            if not leader.get("leader"):
                raise RuntimeError("worker leader was lost while standby was stopped")
        finally:
            compose(f"o3-worker-{worker_standby}", "up", "-d", "--no-deps",
                    build_id=build_id)
        recovered = probe_url(
            f"http://127.0.0.1:{WORKER_PORTS[worker_standby]}/livez",
            "/livez", attempts=30,
        )
        if recovered.get("leader"):
            raise RuntimeError("recovered worker standby unexpectedly owns leadership")
        result["worker_standby_recovery"] = {
            "status": "passed", "active": worker_active,
            "standby": worker_standby,
        }
        result["status"] = "passed"
    except Exception as exc:
        result["status"] = "failed"
        result["error"] = str(exc)
        raise
    finally:
        result["finished_at"] = int(time.time())
        result["duration_seconds"] = int(result["finished_at"]) - started
        record_drill(result)
    print(json.dumps(result))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy O3 without restarting Caddy")
    sub = parser.add_subparsers(dest="command", required=True)
    deploy_parser = sub.add_parser("deploy")
    deploy_parser.add_argument("--build-id", required=True)
    deploy_parser.add_argument("--no-build", action="store_true")
    deploy_parser.add_argument("--dry-run", action="store_true")
    rollback_parser = sub.add_parser("rollback")
    rollback_parser.add_argument("--dry-run", action="store_true")
    sub.add_parser("preflight")
    sub.add_parser("status")
    sub.add_parser("drill")
    args = parser.parse_args()
    if args.command == "status":
        print(json.dumps(status()))
        return
    with deployment_lock():
        if args.command == "deploy":
            deploy(args.build_id, no_build=args.no_build, dry_run=args.dry_run)
        elif args.command == "rollback":
            rollback(dry_run=args.dry_run)
        elif args.command == "drill":
            failure_drill()
        else:
            print(json.dumps(preflight()))


if __name__ == "__main__":
    main()
