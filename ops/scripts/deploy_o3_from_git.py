#!/usr/bin/env python3
"""Fetch and deploy one immutable O3 Git revision on the production host."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Iterator


DEPLOY_HOME = Path(os.getenv("O3_GIT_DEPLOY_HOME", "/opt/o3-deploy"))
REPOSITORY = DEPLOY_HOME / "repository"
RELEASES = DEPLOY_HOME / "releases"
CURRENT = DEPLOY_HOME / "current"
STATE = DEPLOY_HOME / "state.json"
HISTORY = DEPLOY_HOME / "deployment-history.jsonl"
LOCK = DEPLOY_HOME / "deploy.lock"
RUNTIME = Path(os.getenv("O3_DEPLOY_ROOT", "/opt/o3-controller"))
REMOTE = os.getenv("O3_GIT_REMOTE", "git@github.com:mehrnet/control-api.git")
BRANCH = os.getenv("O3_GIT_BRANCH", "production")
SSH_KEY = os.getenv("O3_GIT_SSH_KEY", "/root/.ssh/o3-controller-deploy")
KEEP_RELEASES = max(2, int(os.getenv("O3_KEEP_RELEASES", "3")))
OCI_IMAGE = os.getenv("O3_OCI_IMAGE", "").strip().rstrip(":")
REQUIRE_DIGEST = os.getenv("O3_DEPLOY_REQUIRE_DIGEST", "").lower() in {
    "1", "true", "yes", "on",
}
AGENT_BUILDS = DEPLOY_HOME / "agent-builds"
PROBE_BUILDS = DEPLOY_HOME / "probe-builds"
SYSTEMD_DIR = Path(os.getenv("O3_SYSTEMD_DIR", "/etc/systemd/system"))
HANDOFF_ENV = "O3_GIT_DEPLOY_HANDOFF"
SHA = re.compile(r"^[0-9a-f]{40}$")
RUNNER_PATHS = (
    Path("ops/scripts/deploy_o3_from_git.py"),
    Path("scripts/deploy_o3_from_git.py"),
)
# The cellular probe belongs to an independent Iranian vantage and is
# intentionally excluded. Controller deployments must never enable a second
# reporter that impersonates that vantage or depend on its local Go binary.
MANAGED_UNITS = (
    "host-storage-cleanup.service",
    "host-storage-cleanup.timer",
    "o3-controller-backup.service",
    "o3-controller-backup.timer",
    "o3-database-recovery-drill.service",
    "o3-database-recovery-drill.timer",
    "o3-git-deploy.service",
    "o3-git-deploy.timer",
    "o3-failure-drill.service",
    "o3-failure-drill.timer",
    "o3-storage-maintenance.service",
    "o3-storage-maintenance.timer",
)
MANAGED_TIMERS = tuple(name for name in MANAGED_UNITS if name.endswith(".timer"))

# Deployment builds add release-specific binaries beside their source so the
# running controller image can serve them without a host-side build.  A failed
# promotion may retry the same immutable worktree, therefore these exact
# generated directories are intentionally not treated as operator edits.
GENERATED_RELEASE_DIRECTORIES = (
    "legacy/o3-agent/dist/",
    "ops/tools/xray-probe-go/dist/",
)


def append_history(value: dict) -> None:
    HISTORY.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n"
    with HISTORY.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())
    # Keep host reporting bounded and independent from controller maintenance.
    if HISTORY.stat().st_size > 4 * 1024 * 1024:
        lines = HISTORY.read_text(encoding="utf-8").splitlines()[-2000:]
        temporary = HISTORY.with_suffix(".new")
        temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(temporary, HISTORY)


def _json_request(url: str, payload: dict, headers: dict[str, str],
                  timeout: float = 10) -> dict:
    request = urllib.request.Request(
        url, data=json.dumps(payload, separators=(",", ":")).encode(),
        method="POST", headers={"Content-Type": "application/json", **headers},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def report_deployment(value: dict, *, telegram: bool = False) -> None:
    """Best-effort external status. Reporting can never change promotion state."""
    try:
        append_history(value)
    except OSError:
        pass
    token = os.getenv("O3_GITHUB_STATUS_TOKEN", "").strip()
    repository = os.getenv("O3_GITHUB_REPOSITORY", "mehrnet/control-api").strip()
    revision = str(value.get("revision") or value.get("deployed_revision")
                   or value.get("failed_revision") or "")
    status = str(value.get("status") or "")
    github_state = {"validating": "pending", "deployed": "success",
                    "failed": "failure", "degraded": "error"}.get(status)
    if token and SHA.fullmatch(revision) and github_state:
        description = str(value.get("error") or value.get("gate") or status)[:140]
        try:
            _json_request(
                f"https://api.github.com/repos/{repository}/statuses/{revision}",
                {"state": github_state, "context": "o3/production-host",
                 "description": description,
                 "target_url": os.getenv(
                     "O3_PUBLIC_URL", "https://control-api.mehrnet.com"
                 )},
                {"Authorization": f"Bearer {token}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"},
            )
        except Exception as exc:
            with contextlib.suppress(OSError):
                append_history({"status": "report-failed", "provider": "github",
                                "revision": revision, "error": str(exc),
                                "at": int(time.time())})
    bot_token = os.getenv("O3_DEPLOY_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("O3_DEPLOY_TELEGRAM_CHAT_ID", "").strip()
    if telegram and bot_token and chat_id:
        icon = "✅" if status == "deployed" else "❌"
        active = str(value.get("deployed_revision") or value.get("active_revision") or "")
        lines = [f"{icon} O³ production deployment {status}",
                 f"Revision: {revision[:12] or 'unknown'}",
                 f"Active: {active[:12] or 'unknown'}"]
        if value.get("gate"):
            lines.append(f"Gate: {value['gate']}")
        if value.get("error"):
            lines.append(f"Error: {str(value['error'])[:500]}")
        try:
            _json_request(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                {
                    "chat_id": chat_id,
                    "text": "\n".join(lines),
                    "disable_notification": status == "deployed",
                }, {},
            )
        except Exception as exc:
            with contextlib.suppress(OSError):
                append_history({"status": "report-failed", "provider": "telegram",
                                "revision": revision, "error": str(exc),
                                "at": int(time.time())})


def git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    # The local receive-only inbox is intentionally owned by the unprivileged
    # git-shell account while this deployer runs as root. Trust that exact path
    # without weakening safe.directory checks for any other repository.
    if Path(REMOTE).is_absolute():
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "safe.directory"
        env["GIT_CONFIG_VALUE_0"] = str(Path(REMOTE).resolve())
    env["GIT_SSH_COMMAND"] = (
        f"ssh -i {SSH_KEY} -o IdentitiesOnly=yes "
        "-o BatchMode=yes -o StrictHostKeyChecking=yes"
    )
    return env


def run(*args: str, cwd: Path | None = None, capture: bool = False,
        check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=cwd, env=env, check=check, text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(value, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def release_worktree_unexpected_changes(status: str) -> list[str]:
    """Return mutations that are not deployment-generated release artifacts."""
    unexpected: list[str] = []
    for line in status.splitlines():
        # Porcelain entries reserve the first three characters for state; the
        # remainder is the worktree-relative path. Renames are never emitted
        # by our build steps, so keeping them unexpected is deliberate.
        path = line[3:] if len(line) > 3 else line
        if any(path == directory.rstrip("/") or path.startswith(directory)
               for directory in GENERATED_RELEASE_DIRECTORIES):
            continue
        unexpected.append(line)
    return unexpected


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


@contextlib.contextmanager
def deploy_lock() -> Iterator[None]:
    DEPLOY_HOME.mkdir(parents=True, exist_ok=True)
    handle = LOCK.open("a+")
    try:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("the Git deployment runner is already active") from exc
        yield
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def ensure_repository() -> None:
    if Path(REMOTE).is_absolute():
        trusted = run(
            "git", "config", "--global", "--get-all", "safe.directory",
            capture=True, check=False,
        ).stdout.splitlines()
        exact = str(Path(REMOTE).resolve())
        if exact not in trusted:
            # Git's local transport starts git-upload-pack as a child process;
            # command-scoped -c/env settings are not inherited by that child.
            # Persist only this exact inbox path for the root deployment user.
            run("git", "config", "--global", "--add", "safe.directory", exact)
    if (REPOSITORY / ".git").is_dir():
        configured = run("git", "remote", "get-url", "origin", cwd=REPOSITORY,
                         capture=True).stdout.strip()
        if configured != REMOTE:
            raise RuntimeError(f"origin mismatch: expected {REMOTE!r}, found {configured!r}")
        return
    if REPOSITORY.exists() and any(REPOSITORY.iterdir()):
        raise RuntimeError(f"{REPOSITORY} exists but is not a Git checkout")
    REPOSITORY.parent.mkdir(parents=True, exist_ok=True)
    run("git", "clone", "--no-checkout", "--filter=blob:none", REMOTE, str(REPOSITORY),
        env=git_env())


def fetch_revision() -> str:
    ensure_repository()
    run("git", "fetch", "--prune", "--no-tags", "origin",
        f"+refs/heads/{BRANCH}:refs/remotes/origin/{BRANCH}",
        cwd=REPOSITORY, env=git_env())
    revision = run("git", "rev-parse", f"origin/{BRANCH}", cwd=REPOSITORY,
                   capture=True).stdout.strip()
    if not SHA.fullmatch(revision):
        raise RuntimeError("Git returned an invalid deployment revision")
    return revision


def checkout_release(revision: str) -> Path:
    release = RELEASES / revision
    if release.exists():
        actual = run("git", "rev-parse", "HEAD", cwd=release, capture=True).stdout.strip()
        if actual != revision:
            raise RuntimeError(f"release path {release} has unexpected revision {actual}")
        dirty = run("git", "status", "--porcelain", cwd=release, capture=True).stdout
        unexpected = release_worktree_unexpected_changes(dirty)
        if unexpected:
            raise RuntimeError(f"release worktree is dirty: {unexpected[0]}")
        return release
    RELEASES.mkdir(parents=True, exist_ok=True)
    # A partial clone may lazily fetch missing blobs while materializing the
    # worktree. Pass the deployment key here as well as during the explicit
    # fetch, otherwise a private GitHub remote falls back to root's default
    # SSH identity midway through checkout.
    run(
        "git", "worktree", "add", "--detach", str(release), revision,
        cwd=REPOSITORY, env=git_env(),
    )
    return release


def agent_source_release(revision: str) -> str:
    repository = REPOSITORY if (REPOSITORY / ".git").exists() else Path.cwd()
    listing = run(
        "git", "ls-tree", "-r", "--full-tree", revision, "legacy/o3-agent",
        cwd=repository, capture=True,
    ).stdout.splitlines()
    relevant = [line for line in listing if "\tlegacy/o3-agent/dist/" not in line]
    if not relevant:
        raise RuntimeError("the release has no O3 agent sources")
    return hashlib.sha256("\n".join(relevant).encode()).hexdigest()


def prepare_agent_release(release: Path, revision: str) -> dict:
    """Build each architecture once per distinct agent source tree.

    The cache key excludes committed dist artifacts, so controller-only pushes
    reuse the exact previous binaries. A push containing any number of agent
    commits still creates one final pair of binaries.
    """
    release_id = agent_source_release(revision)
    cache = AGENT_BUILDS / release_id
    names = ("o3-agent-linux-amd64", "o3-agent-linux-arm64", "release.json")
    destination = release / "legacy/o3-agent/dist"
    destination.mkdir(parents=True, exist_ok=True)
    cached = all((cache / name).is_file() for name in names)
    if cached:
        try:
            cached_manifest = json.loads((cache / "release.json").read_text())
            cached = cached_manifest.get("release") == release_id and all(
                sha256_file(cache / f"o3-agent-linux-{arch}")
                == str((cached_manifest.get("binaries") or {}).get(arch) or "")
                for arch in ("amd64", "arm64")
            )
        except (OSError, ValueError):
            cached = False
    if not cached:
        if cache.exists():
            shutil.rmtree(cache)
        run(
            "docker", "run", "--rm",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "GOCACHE=/tmp/go-build", "-e", "GOMODCACHE=/tmp/go-mod",
            "-v", f"{release / 'legacy/o3-agent'}:/src", "-w", "/src",
            "golang:1.24", "make", "build-all", f"VERSION={release_id}",
        )
        binaries = {
            architecture: hashlib.sha256(
                (destination / f"o3-agent-linux-{architecture}").read_bytes()
            ).hexdigest()
            for architecture in ("amd64", "arm64")
        }
        manifest = {
            "schema": 1, "release": release_id, "git_revision": revision,
            "binaries": binaries,
            "upgrade_sha256": hashlib.sha256(
                (release / "legacy/o3-agent/install/upgrade.sh").read_bytes()
            ).hexdigest(),
            "assets": {
                name: sha256_file(release / "legacy/o3-agent/install" / name)
                for name in (
                    "upgrade.sh", "o3-agent.service", "o3-zram",
                    "o3-zram.service", "docker-o3.conf", "99-o3-network.conf",
                )
            },
        }
        atomic_json(destination / "release.json", manifest)
        cache.mkdir(parents=True, exist_ok=True)
        for name in names:
            shutil.copy2(destination / name, cache / name)
    else:
        for name in names:
            shutil.copy2(cache / name, destination / name)
    return json.loads((destination / "release.json").read_text())


def prepare_probe_release(release: Path, revision: str) -> dict:
    source = release / "ops/tools/xray-probe-go"
    if not (source / "go.mod").is_file():
        return {"schema": 1, "release": "unavailable", "binaries": {}}
    release_id = hashlib.sha256(
        "\n".join(
            f"{path.relative_to(source)}:{sha256_file(path)}"
            for path in sorted(source.rglob("*"))
            if path.is_file() and "dist" not in path.parts
        ).encode()
    ).hexdigest()
    cache = PROBE_BUILDS / release_id
    destination = source / "dist"
    destination.mkdir(parents=True, exist_ok=True)
    names = ("o3-cellular-probe-linux-armv7", "release.json")
    if not all((cache / name).is_file() for name in names):
        if cache.exists():
            shutil.rmtree(cache)
        run(
            "docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "CGO_ENABLED=0", "-e", "GOOS=linux", "-e", "GOARCH=arm",
            "-e", "GOARM=7", "-e", "GOCACHE=/tmp/go-build",
            "-e", "GOMODCACHE=/tmp/go-mod", "-v", f"{source}:/src", "-w", "/src",
            "golang:1.26", "go", "build", "-trimpath",
            "-ldflags", f"-s -w -X main.probeVersion={release_id}",
            "-o", "/src/dist/o3-cellular-probe-linux-armv7", ".",
        )
        manifest = {
            "schema": 1, "release": release_id, "git_revision": revision,
            "binaries": {"armv7": sha256_file(destination / names[0])},
        }
        atomic_json(destination / "release.json", manifest)
        cache.mkdir(parents=True, exist_ok=True)
        for name in names:
            shutil.copy2(destination / name, cache / name)
    else:
        for name in names:
            shutil.copy2(cache / name, destination / name)
    return json.loads((destination / "release.json").read_text())


def release_runner(release: Path) -> Path | None:
    """Return the deployer supplied by either repository layout.

    The legacy path remains discoverable so a newly activated deployer can
    hand control back to a pre-restructure release during rollback.
    """
    for relative in RUNNER_PATHS:
        candidate = release / relative
        if candidate.is_file():
            return candidate
    return None


def runner_changed(release: Path) -> bool:
    candidate = release_runner(release)
    current = Path(__file__).resolve()
    if candidate is None:
        return False
    return candidate.resolve() != current and sha256_file(candidate) != sha256_file(current)


def handoff_to_release(release: Path, revision: str, *, retry_failed: bool,
                       dry_run: bool, skip_tests: bool) -> dict:
    """Let a newly checked-out deployer drive its own first release.

    The parent keeps the host lock. The authenticated child receives the exact
    fetched SHA and skips only the second lock acquisition, not validation.
    """
    candidate = release_runner(release)
    if candidate is None:
        expected = ", ".join(str(path) for path in RUNNER_PATHS)
        raise RuntimeError(f"candidate release has no deployment runner ({expected})")
    command = ["python3", str(candidate), "sync", "--revision", revision,
               "--handoff"]
    if retry_failed:
        command.append("--retry-failed")
    if dry_run:
        command.append("--dry-run")
    if skip_tests:
        command.append("--skip-tests")
    env = os.environ.copy()
    env[HANDOFF_ENV] = f"{os.getpid()}:{revision}"
    completed = run(*command, cwd=release, capture=True, env=env)
    try:
        return json.loads(completed.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError) as exc:
        raise RuntimeError("new deployment runner returned invalid status") from exc


def validate_systemd_units(release: Path) -> None:
    units = [release / "ops/deploy" / name for name in MANAGED_UNITS]
    missing = [str(path) for path in units if not path.is_file()]
    if missing:
        raise RuntimeError("deployment units are missing: " + ", ".join(missing))
    if shutil.which("systemd-analyze"):
        run("systemd-analyze", "verify", *(str(path) for path in units))


def reconcile_systemd_units(release: Path) -> dict[str, bytes | None]:
    """Atomically install changed Git-owned units and return rollback bytes."""
    validate_systemd_units(release)
    SYSTEMD_DIR.mkdir(parents=True, exist_ok=True)
    previous: dict[str, bytes | None] = {}
    changed = False
    try:
        for name in MANAGED_UNITS:
            source = release / "ops/deploy" / name
            target = SYSTEMD_DIR / name
            old = target.read_bytes() if target.exists() else None
            previous[name] = old
            data = source.read_bytes()
            if old == data:
                continue
            temporary = target.with_name(f".{name}.{os.getpid()}")
            temporary.write_bytes(data)
            os.chmod(temporary, 0o644)
            os.replace(temporary, target)
            changed = True
        if changed and SYSTEMD_DIR == Path("/etc/systemd/system"):
            run("systemctl", "daemon-reload")
            run("systemctl", "enable", "--now", *MANAGED_TIMERS)
    except Exception:
        restore_systemd_units(previous)
        raise
    return previous


def restore_systemd_units(previous: dict[str, bytes | None]) -> None:
    for name, data in previous.items():
        target = SYSTEMD_DIR / name
        if data is None:
            with contextlib.suppress(FileNotFoundError):
                target.unlink()
            continue
        temporary = target.with_name(f".{name}.rollback.{os.getpid()}")
        temporary.write_bytes(data)
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    if SYSTEMD_DIR == Path("/etc/systemd/system"):
        run("systemctl", "daemon-reload", check=False)


def validate_release(release: Path, revision: str) -> None:
    required = (
        "Dockerfile.o3", "docker-compose.o3.yml", "pyproject.toml",
        "legacy/o3_controller/app.py", "ops/scripts/deploy_o3_blue_green.py",
        "ops/scripts/deploy_o3_from_git.py", "ops/deploy/o3-git-deploy.service",
        "ops/deploy/o3-git-deploy.timer",
    )
    missing = [item for item in required if not (release / item).is_file()]
    if missing:
        raise RuntimeError("release is incomplete: " + ", ".join(missing))
    if REQUIRE_DIGEST and not OCI_IMAGE:
        raise RuntimeError(
            "O3_DEPLOY_REQUIRE_DIGEST requires O3_OCI_IMAGE"
        )
    artifact_delivery = bool(os.getenv("O3_GITHUB_STATUS_TOKEN", "").strip())
    if not OCI_IMAGE and not artifact_delivery:
        # Compatibility fallback for installations which have not enrolled in
        # immutable CI artifacts yet. New production deployments pull the
        # exact image already tested by GitHub Actions.
        run(
            "docker", "build", "-f", "Dockerfile.o3", "--target", "test",
            "--label", f"o3.git.revision={revision}",
            "-t", f"o3-controller-test:{revision[:12]}", ".", cwd=release,
        )


def prepare_controller_image(revision: str, release: Path | None = None) -> str | None:
    local = f"o3-controller:{revision}"
    remote = f"{OCI_IMAGE}:{revision}" if OCI_IMAGE else ""
    pulled = False
    if remote:
        pulled = run("docker", "pull", remote, check=False).returncode == 0
    if pulled:
        digest_output = run(
            "docker", "image", "inspect", "--format", "{{json .RepoDigests}}",
            remote, capture=True,
        ).stdout.strip()
        try:
            repo_digests = json.loads(digest_output)
        except json.JSONDecodeError as exc:
            raise RuntimeError("registry image did not expose a content digest") from exc
        prefix = OCI_IMAGE + "@sha256:"
        canonical = next(
            (value for value in repo_digests if str(value).startswith(prefix)), None
        )
        if not canonical:
            raise RuntimeError("registry image digest does not match O3_OCI_IMAGE")
        # Pull and tag by immutable content identity. The mutable revision tag
        # is used only to discover the digest and can no longer change the
        # candidate after this point.
        run("docker", "pull", canonical)
        run("docker", "tag", canonical, local)
    else:
        if REQUIRE_DIGEST:
            raise RuntimeError(
                f"immutable registry image is unavailable for revision {revision}"
            )
        try:
            download_controller_artifact(revision)
        except Exception:
            if release is None:
                raise
            # Artifact storage is a delivery optimization, not a production
            # availability dependency. Build the exact CI-tested Git revision
            # on the host when GitHub temporarily refuses or cannot serve the
            # immutable tarball (for example while quota is being recalculated).
            run(
                "docker", "build", "-f", "Dockerfile.o3", "--target", "runtime",
                "--build-arg", f"O3_GIT_REVISION={revision}",
                "--label", f"org.opencontainers.image.revision={revision}",
                "-t", local, ".", cwd=release,
            )
    observed = run(
        "docker", "image", "inspect", "--format",
        '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
        local, capture=True,
    ).stdout.strip()
    if observed != revision:
        raise RuntimeError(
            f"OCI image revision mismatch: expected {revision}, found {observed or 'missing'}"
        )
    return local


def download_controller_artifact(revision: str) -> None:
    token = os.getenv("O3_GITHUB_STATUS_TOKEN", "").strip()
    repository = os.getenv("O3_GITHUB_REPOSITORY", "mehrnet/control-api").strip()
    if not token:
        raise RuntimeError("O3_GITHUB_STATUS_TOKEN is required for CI artifact delivery")
    name = f"o3-controller-{revision}"
    request = urllib.request.Request(
        "https://api.github.com/repos/" + repository + "/actions/artifacts?" +
        urllib.parse.urlencode({"name": name, "per_page": 10}),
        headers={"Authorization": f"Bearer {token}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.load(response)
    artifacts = [item for item in payload.get("artifacts") or []
                 if item.get("name") == name and not item.get("expired")]
    if not artifacts:
        raise RuntimeError(f"CI image artifact {name} is unavailable")
    artifact = max(artifacts, key=lambda item: int(item.get("id") or 0))
    archive_request = urllib.request.Request(
        str(artifact["archive_download_url"]),
        headers={"Authorization": f"Bearer {token}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"},
    )
    class PrivateArtifactRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, message, headers, new_url):
            redirected = super().redirect_request(
                request, fp, code, message, headers, new_url
            )
            if (redirected is not None
                    and urllib.parse.urlsplit(request.full_url).netloc
                    != urllib.parse.urlsplit(new_url).netloc):
                # GitHub returns a short-lived signed Azure Blob URL. Forwarding
                # GitHub's OAuth bearer header makes Azure reject the otherwise
                # valid signature with HTTP 401.
                redirected.remove_header("Authorization")
            return redirected

    opener = urllib.request.build_opener(PrivateArtifactRedirect())
    with tempfile.TemporaryDirectory(prefix="o3-image-") as temporary:
        archive = Path(temporary) / "artifact.zip"
        with opener.open(archive_request, timeout=120) as response, archive.open("wb") as output:
            shutil.copyfileobj(response, output, length=1024 * 1024)
        with zipfile.ZipFile(archive) as bundle:
            members = [item for item in bundle.infolist()
                       if not item.is_dir() and Path(item.filename).name == "o3-controller.tar"]
            if len(members) != 1:
                raise RuntimeError("CI image artifact does not contain exactly one image tar")
            image = Path(temporary) / "o3-controller.tar"
            with bundle.open(members[0]) as source, image.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
        run("docker", "load", "--input", str(image))


def controller_image_digest(image: str) -> str:
    """Return the immutable registry digest, or the local content image ID."""
    raw = run(
        "docker", "image", "inspect", "--format",
        "{{json .RepoDigests}}|{{.Id}}", image, capture=True,
    ).stdout.strip()
    repo_raw, _, image_id = raw.partition("|")
    try:
        values = json.loads(repo_raw or "[]")
    except json.JSONDecodeError:
        values = []
    digest = next(
        (str(value).rsplit("@", 1)[1] for value in values if "@sha256:" in str(value)),
        "",
    )
    return digest or image_id


def deploy_release(release: Path, revision: str, *, dry_run: bool) -> None:
    image = prepare_controller_image(revision, release) if not dry_run else None
    command = [
        "python3", str(release / "ops/scripts/deploy_o3_blue_green.py"),
        "deploy", "--build-id", revision,
    ]
    if image:
        command.append("--no-build")
    if dry_run:
        command.append("--dry-run")
    env = os.environ.copy()
    env.update({"O3_SOURCE_ROOT": str(release), "O3_DEPLOY_ROOT": str(RUNTIME)})
    if image:
        env["O3_IMAGE"] = image
        env["O3_IMAGE_DIGEST"] = controller_image_digest(image)
    completed = run(
        *command, cwd=release, env=env, capture=True, check=False,
    )
    if completed.returncode:
        details = (completed.stderr or completed.stdout or "no command output").strip()
        # Keep the persisted deployment failure useful without allowing an
        # unbounded child log to inflate state.json and operator messages.
        raise RuntimeError(f"blue/green promotion failed: {details[-4000:]}")


def point_current(release: Path) -> None:
    temporary = CURRENT.with_name(f".{CURRENT.name}.{os.getpid()}")
    with contextlib.suppress(FileNotFoundError):
        temporary.unlink()
    temporary.symlink_to(release)
    os.replace(temporary, CURRENT)


def prune_releases(protected: set[str]) -> None:
    if not RELEASES.exists():
        return
    releases = sorted(
        (item for item in RELEASES.iterdir() if item.is_dir()),
        key=lambda item: item.stat().st_mtime, reverse=True,
    )
    retained = 0
    for release in releases:
        if release.name in protected or retained < KEEP_RELEASES:
            retained += 1
            continue
        run("git", "worktree", "remove", "--force", str(release), cwd=REPOSITORY,
            check=False)
    run("git", "worktree", "prune", cwd=REPOSITORY, check=False)


def sync(*, revision: str | None = None, retry_failed: bool = False,
         dry_run: bool = False, skip_tests: bool = False,
         allow_handoff: bool = True) -> dict:
    started = int(time.time())
    previous = load_state()
    target = revision or fetch_revision()
    if not SHA.fullmatch(target):
        raise RuntimeError("deployment revision must be a full 40-character SHA")
    if target == previous.get("deployed_revision"):
        return {"status": "unchanged", "revision": target}
    if target == previous.get("failed_revision") and not retry_failed:
        return {"status": "known-failed", "revision": target}
    release = checkout_release(target)
    if allow_handoff and not os.getenv(HANDOFF_ENV) and runner_changed(release):
        return handoff_to_release(
            release, target, retry_failed=retry_failed,
            dry_run=dry_run, skip_tests=skip_tests,
        )
    pending = {
        **previous, "status": "validating", "pending_revision": target,
        "revision": target, "started_at": started, "branch": BRANCH,
        "gate": "checkout",
    }
    atomic_json(STATE, pending)
    report_deployment(pending)
    unit_backup: dict[str, bytes | None] | None = None
    old_current = CURRENT.resolve() if CURRENT.exists() else None
    gate = "host-tests"
    try:
        if not skip_tests:
            validate_release(release, target)
        gate = "agent-artifacts"
        agent_release = prepare_agent_release(release, target)
        gate = "probe-artifacts"
        probe_release = prepare_probe_release(release, target)
        gate = "blue-green-promotion"
        deploy_release(release, target, dry_run=dry_run)
        if dry_run:
            result = {**pending, "status": "dry-run", "finished_at": int(time.time())}
        else:
            gate = "runner-activation"
            point_current(release)
            unit_backup = reconcile_systemd_units(release)
            result = {
                "status": "deployed", "deployed_revision": target,
                "revision": target, "gate": "complete",
                "previous_revision": previous.get("deployed_revision"),
                "branch": BRANCH, "started_at": started,
                "finished_at": int(time.time()), "release": str(release),
                "agent_release": agent_release["release"],
                "probe_release": probe_release["release"],
            }
        atomic_json(STATE, result)
        report_deployment(result, telegram=not dry_run)
        prune_releases({target, str(result.get("previous_revision") or "")})
        return result
    except Exception as exc:
        if unit_backup is not None:
            restore_systemd_units(unit_backup)
        if old_current is not None and CURRENT.exists() and CURRENT.resolve() != old_current:
            point_current(old_current)
        failure = {
            **previous, "status": "failed", "failed_revision": target,
            "revision": target, "active_revision": previous.get("deployed_revision"),
            "failed_at": int(time.time()), "error": str(exc), "branch": BRANCH,
            "gate": gate,
        }
        atomic_json(STATE, failure)
        report_deployment(failure, telegram=True)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Pull and safely deploy O3 from Git")
    sub = parser.add_subparsers(dest="command", required=True)
    sync_parser = sub.add_parser("sync")
    sync_parser.add_argument("--revision")
    sync_parser.add_argument("--retry-failed", action="store_true")
    sync_parser.add_argument("--dry-run", action="store_true")
    sync_parser.add_argument("--skip-tests", action="store_true")
    sync_parser.add_argument("--handoff", action="store_true",
                             help=argparse.SUPPRESS)
    sub.add_parser("status")
    args = parser.parse_args()
    if args.command == "status":
        print(json.dumps(load_state()))
        return
    handoff = bool(getattr(args, "handoff", False))
    expected_handoff = f"{os.getppid()}:{args.revision}" if handoff else ""
    if handoff and os.getenv(HANDOFF_ENV) != expected_handoff:
        raise SystemExit("invalid deployment handoff")
    lock_context = contextlib.nullcontext() if handoff else deploy_lock()
    with lock_context:
        result = sync(
            revision=args.revision, retry_failed=args.retry_failed,
            dry_run=args.dry_run, skip_tests=args.skip_tests,
            allow_handoff=not handoff,
        )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
