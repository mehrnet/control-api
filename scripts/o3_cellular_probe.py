#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = "https://o3.w4r.app/466f203e-97b0-4452-bf3e-8bfeeb8d24c7"
IRAN_CONNECTIVITY_CANARIES = ("khamenei.ir", "217.218.127.127", "2.189.44.44")


def tcp(host: str, port: int, timeout: float = 4.0) -> tuple[bool, float | None, str | None]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout):
            return True, round((time.monotonic() - started) * 1000, 2), None
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def icmp(host: str) -> tuple[bool | None, float | None, float | None, str | None]:
    """Return ICMP reachability, loss percentage and average RTT.

    None means the local ping tool itself was unavailable/inconclusive. A
    remote 100% loss is False and is only made authoritative by the controller
    when peers in the same batch responded.
    """
    try:
        result = subprocess.run(
            ["ping", "-n", "-c", "3", "-W", "2", host],
            capture_output=True, text=True, timeout=9,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, None, None, f"ICMP probe failed: {type(exc).__name__}"
    output = result.stdout + "\n" + result.stderr
    loss_match = re.search(r"([0-9]+(?:\.[0-9]+)?)%\s+packet loss", output)
    if not loss_match:
        return None, None, None, "ICMP output could not be parsed"
    loss = float(loss_match.group(1))
    rtt_match = re.search(
        r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = "
        r"[0-9.]+/([0-9.]+)/[0-9.]+/[0-9.]+",
        output,
    )
    average = float(rtt_match.group(1)) if rtt_match else None
    return loss < 100.0, loss, average, None if loss < 100.0 else "100% ICMP packet loss"


def run() -> None:
    # Fleet peers cannot be the only connectivity proof: aggressive filtering
    # can block every O3 ingress at once while the Iranian vantage remains
    # online. Independent domestic ICMP canaries make that state observable.
    with ThreadPoolExecutor(max_workers=len(IRAN_CONNECTIVITY_CANARIES)) as pool:
        canary_values = list(pool.map(icmp, IRAN_CONNECTIVITY_CANARIES))
    canary_results = [
        {
            "target": target, "ok": value[0], "packet_loss_pct": value[1],
            "latency_ms": value[2], "error": value[3],
        }
        for target, value in zip(IRAN_CONNECTIVITY_CANARIES, canary_values)
    ]
    canary_ok = any(row["ok"] is True for row in canary_results)
    controller_host = urllib.parse.urlsplit(ROOT).hostname or "o3.w4r.app"
    controller_ok, _, _ = tcp(controller_host, 443, 5.0)
    if not controller_ok:
        return

    with urllib.request.urlopen(ROOT + "/api/v1/zones", timeout=15) as response:
        zones = json.load(response).get("zones") or []

    def probe(zone: dict) -> dict:
        endpoint = urllib.parse.urlsplit(str(zone.get("api_url") or ""))
        host = endpoint.hostname
        host = host or str(zone.get("observed_ipv4") or zone.get("address") or "")
        started = time.monotonic()
        try:
            result = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                 "-o", "ConnectionAttempts=1", "-o", "ProxyCommand=none",
                 "-o", "ProxyJump=none", "-o", "ControlMaster=no",
                 "-o", "ControlPath=none", "-o", "StrictHostKeyChecking=accept-new",
                 "root@" + host, "true"],
                capture_output=True, text=True, timeout=10,
            )
            ssh_ok = result.returncode == 0
            latency = round((time.monotonic() - started) * 1000, 2) if ssh_ok else None
            error = None if ssh_ok else (result.stderr.strip()[-250:] or "SSH command failed")
        except (OSError, subprocess.TimeoutExpired) as exc:
            ssh_ok, latency, error = False, None, f"SSH session failed: {type(exc).__name__}"
        # The stored endpoint is authoritative during the rolling 30000 →
        # 63003 migration, so old and upgraded agents can coexist safely.
        agent_ok, _, agent_error = tcp(host, endpoint.port or 30000)
        icmp_ok, packet_loss, icmp_latency, icmp_error = icmp(host)
        return {
            "zone_id": zone["zone_id"], "ssh_ok": ssh_ok, "agent_ok": agent_ok,
            "latency_ms": latency, "error": error or agent_error or icmp_error,
            "icmp_ok": icmp_ok, "packet_loss_pct": packet_loss,
            "icmp_latency_ms": icmp_latency,
        }

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(zones)))) as pool:
        results = list(pool.map(probe, zones))
    body = json.dumps({
        "vantage_id": "cellular-primary",
        "checked_at_ms": int(time.time() * 1000),
        "vantage_canary_ok": canary_ok,
        "vantage_canaries": canary_results,
        "results": results,
    }).encode()
    request = urllib.request.Request(
        ROOT + "/api/v1/reachability/report", data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        response.read()


if __name__ == "__main__":
    run()
