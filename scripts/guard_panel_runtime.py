#!/usr/bin/env python3
"""Keep one expected panel container authoritative on a shared panel host."""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def required(name: str) -> str:
    value = str(os.getenv(name) or "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, check=check, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=60,
    )


def inspect_container(reference: str) -> dict[str, Any] | None:
    result = run("docker", "inspect", reference, check=False)
    if result.returncode:
        return None
    try:
        values = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    return values[0] if isinstance(values, list) and values else None


def endpoint_healthy(url: str) -> bool:
    request = urllib.request.Request(url, method="GET")
    context = ssl._create_unverified_context() if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(request, timeout=5, context=context) as response:
            return int(response.status) in {200, 401, 403}
    except urllib.error.HTTPError as exc:
        return int(exc.code) in {200, 401, 403}
    except (OSError, urllib.error.URLError):
        return False


def matches_panel_data(container: dict[str, Any], data_path: str) -> bool:
    wanted = str(Path(data_path).resolve())
    return any(
        str(Path(str(mount.get("Source") or "/")).resolve()) == wanted
        for mount in container.get("Mounts") or []
        if mount.get("Source")
    )


def main() -> int:
    container_name = required("O3_PANEL_GUARD_CONTAINER")
    expected_image = required("O3_PANEL_GUARD_IMAGE")
    data_path = required("O3_PANEL_GUARD_DATA_PATH")
    workdir = Path(required("O3_PANEL_GUARD_WORKDIR"))
    health_url = required("O3_PANEL_GUARD_HEALTH_URL")
    compose_service = str(os.getenv("O3_PANEL_GUARD_SERVICE") or "").strip()
    if not workdir.is_dir():
        raise RuntimeError(f"panel work directory does not exist: {workdir}")

    expected = inspect_container(container_name)
    expected_running = bool(expected and (expected.get("State") or {}).get("Running"))
    expected_matches = bool(
        expected and str((expected.get("Config") or {}).get("Image") or "") == expected_image
    )
    if expected_running and expected_matches and endpoint_healthy(health_url):
        print(json.dumps({"status": "healthy", "container": container_name}))
        return 0

    expected_id = str(expected.get("Id") or "") if expected else ""
    removed: list[str] = []
    listed = run("docker", "ps", "-aq", check=False)
    for candidate_id in listed.stdout.split():
        candidate = inspect_container(candidate_id)
        if candidate is None or str(candidate.get("Id") or "") == expected_id:
            continue
        image = str((candidate.get("Config") or {}).get("Image") or "")
        if not matches_panel_data(candidate, data_path):
            continue
        if not (
            image.startswith("pasarguard/panel:")
            or image.startswith("o3/pasarguard-inventory:")
        ):
            continue
        name = str(candidate.get("Name") or candidate_id).lstrip("/")
        run("docker", "rm", "-f", candidate_id)
        removed.append(name)

    compose = [
        "docker-compose", "-f", str(workdir / "docker-compose.yml"),
    ]
    override = workdir / "docker-compose.override.yml"
    if override.exists():
        compose.extend(("-f", str(override)))
    compose.extend(("up", "-d", "--remove-orphans"))
    if compose_service:
        compose.append(compose_service)
    run(*compose)

    for _ in range(10):
        refreshed = inspect_container(container_name)
        if (
            refreshed
            and (refreshed.get("State") or {}).get("Running")
            and str((refreshed.get("Config") or {}).get("Image") or "") == expected_image
            and endpoint_healthy(health_url)
        ):
            print(json.dumps({
                "status": "recovered", "container": container_name,
                "removed_conflicts": removed,
            }))
            return 0
        time.sleep(2)
    raise RuntimeError(
        f"{container_name} did not become healthy after runtime reconciliation"
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        raise SystemExit(1)
