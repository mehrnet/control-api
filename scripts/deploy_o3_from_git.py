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
from pathlib import Path
from typing import Iterator


DEPLOY_HOME = Path(os.getenv("O3_GIT_DEPLOY_HOME", "/opt/o3-deploy"))
REPOSITORY = DEPLOY_HOME / "repository"
RELEASES = DEPLOY_HOME / "releases"
CURRENT = DEPLOY_HOME / "current"
STATE = DEPLOY_HOME / "state.json"
LOCK = DEPLOY_HOME / "deploy.lock"
RUNTIME = Path(os.getenv("O3_DEPLOY_ROOT", "/opt/o3-controller"))
REMOTE = os.getenv("O3_GIT_REMOTE", "git@github.com:mehrnet/o3-controller.git")
BRANCH = os.getenv("O3_GIT_BRANCH", "production")
SSH_KEY = os.getenv("O3_GIT_SSH_KEY", "/root/.ssh/o3-controller-deploy")
KEEP_RELEASES = max(2, int(os.getenv("O3_KEEP_RELEASES", "3")))
AGENT_BUILDS = DEPLOY_HOME / "agent-builds"
SHA = re.compile(r"^[0-9a-f]{40}$")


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
    listing = run(
        "git", "ls-tree", "-r", "--full-tree", revision, "o3-agent",
        cwd=REPOSITORY, capture=True,
    ).stdout.splitlines()
    relevant = [line for line in listing if "\to3-agent/dist/" not in line]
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
    destination = release / "o3-agent/dist"
    destination.mkdir(parents=True, exist_ok=True)
    if not all((cache / name).is_file() for name in names):
        run(
            "docker", "run", "--rm",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "GOCACHE=/tmp/go-build", "-e", "GOMODCACHE=/tmp/go-mod",
            "-v", f"{release / 'o3-agent'}:/src", "-w", "/src",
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
                (release / "o3-agent/install/upgrade.sh").read_bytes()
            ).hexdigest(),
        }
        atomic_json(destination / "release.json", manifest)
        cache.mkdir(parents=True, exist_ok=True)
        for name in names:
            shutil.copy2(destination / name, cache / name)
    else:
        for name in names:
            shutil.copy2(cache / name, destination / name)
    return json.loads((destination / "release.json").read_text())


def validate_release(release: Path, revision: str) -> None:
    required = (
        "Dockerfile.o3", "docker-compose.o3.yml", "pyproject.toml",
        "o3_controller/app.py", "scripts/deploy_o3_blue_green.py",
    )
    missing = [item for item in required if not (release / item).is_file()]
    if missing:
        raise RuntimeError("release is incomplete: " + ", ".join(missing))
    # The test stage runs the committed suite in the same Python environment
    # used to construct production. A failure never touches either live slot.
    run(
        "docker", "build", "-f", "Dockerfile.o3", "--target", "test",
        "--label", f"o3.git.revision={revision}",
        "-t", f"o3-controller-test:{revision[:12]}", ".", cwd=release,
    )


def deploy_release(release: Path, revision: str, *, dry_run: bool) -> None:
    command = [
        "python3", str(release / "scripts/deploy_o3_blue_green.py"),
        "deploy", "--build-id", revision,
    ]
    if dry_run:
        command.append("--dry-run")
    env = os.environ.copy()
    env.update({"O3_SOURCE_ROOT": str(release), "O3_DEPLOY_ROOT": str(RUNTIME)})
    run(*command, cwd=release, env=env)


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
         dry_run: bool = False, skip_tests: bool = False) -> dict:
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
    pending = {
        **previous, "status": "validating", "pending_revision": target,
        "started_at": started, "branch": BRANCH,
    }
    atomic_json(STATE, pending)
    try:
        if not skip_tests:
            validate_release(release, target)
        agent_release = prepare_agent_release(release, target)
        deploy_release(release, target, dry_run=dry_run)
        if dry_run:
            result = {**pending, "status": "dry-run", "finished_at": int(time.time())}
        else:
            point_current(release)
            result = {
                "status": "deployed", "deployed_revision": target,
                "previous_revision": previous.get("deployed_revision"),
                "branch": BRANCH, "started_at": started,
                "finished_at": int(time.time()), "release": str(release),
                "agent_release": agent_release["release"],
            }
        atomic_json(STATE, result)
        prune_releases({target, str(result.get("previous_revision") or "")})
        return result
    except Exception as exc:
        failure = {
            **previous, "status": "failed", "failed_revision": target,
            "failed_at": int(time.time()), "error": str(exc), "branch": BRANCH,
        }
        atomic_json(STATE, failure)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Pull and safely deploy O3 from Git")
    sub = parser.add_subparsers(dest="command", required=True)
    sync_parser = sub.add_parser("sync")
    sync_parser.add_argument("--revision")
    sync_parser.add_argument("--retry-failed", action="store_true")
    sync_parser.add_argument("--dry-run", action="store_true")
    sync_parser.add_argument("--skip-tests", action="store_true")
    sub.add_parser("status")
    args = parser.parse_args()
    if args.command == "status":
        print(json.dumps(load_state()))
        return
    with deploy_lock():
        result = sync(
            revision=args.revision, retry_failed=args.retry_failed,
            dry_run=args.dry_run, skip_tests=args.skip_tests,
        )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
