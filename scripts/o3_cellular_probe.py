#!/usr/bin/env python3
from __future__ import annotations

import json
import hashlib
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from o3_xray_probe import (
    DEFAULT_AVAILABILITY_TARGETS,
    DEFAULT_LATENCY_TARGET,
    decode_subscription,
    parse_share_link,
    probe_configs,
)


ROOT = os.getenv(
    "O3_PROBE_URL",
    "https://o3.w4r.app/466f203e-97b0-4452-bf3e-8bfeeb8d24c7",
).rstrip("/")
VANTAGE_ID = os.getenv("O3_VANTAGE_ID", "cellular-primary").strip()
XRAY_BIN = os.getenv("O3_XRAY_BIN", "/var/lib/o3/bin/xray-26.3.27")
XRAY_WORKERS = max(1, min(32, int(os.getenv("O3_XRAY_PROBE_WORKERS", "12"))))
CACHE_PATH = Path(os.getenv("O3_PROBE_CONFIG_CACHE", "/tmp/o3-vantage-config.json"))
XRAY_STATE_PATH = Path(os.getenv("O3_XRAY_PROBE_STATE", "/tmp/o3-xray-probe-state.json"))
IRAN_CONNECTIVITY_CANARIES = ("khamenei.ir", "217.218.127.127", "2.189.44.44")
DNS_CONTROLS = (
    ("Shecan 1", "178.22.122.100", "iran"),
    ("Shecan 2", "185.51.200.2", "iran"),
    ("AsiaTech", "194.225.152.10", "iran"),
    ("Shatel", "85.15.1.14", "iran"),
    ("Cloudflare", "1.1.1.1", "global"),
    ("Google", "8.8.8.8", "global"),
)
IRAN_WEBSITES = (
    "https://mci.ir/", "https://milli.gold/",
    "https://app.snapp.taxi/", "https://torob.com/",
)
DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
CONTROL_OPENER = urllib.request.build_opener()


_SYSTEM_GETADDRINFO = socket.getaddrinfo


def _ipv4_getaddrinfo(host: str | bytes | None, port: str | int | None,
                      family: int = 0, type: int = 0, proto: int = 0,
                      flags: int = 0) -> list[tuple[Any, ...]]:
    """Keep the legacy reporter strictly on the Iranian IPv4 data plane."""
    requested_family = socket.AF_INET if family in {0, socket.AF_UNSPEC} else family
    rows = _SYSTEM_GETADDRINFO(host, port, requested_family, type, proto, flags)
    return [row for row in rows if row[0] == socket.AF_INET]


socket.getaddrinfo = _ipv4_getaddrinfo


def tcp(host: str, port: int, timeout: float = 4.0) -> tuple[bool, float | None, str | None]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout):
            return True, round((time.monotonic() - started) * 1000, 2), None
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def icmp(host: str) -> tuple[bool | None, float | None, float | None, str | None]:
    try:
        result = subprocess.run(
            ["ping", "-4", "-n", "-c", "3", "-W", "2", host],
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
        r"[0-9.]+/([0-9.]+)/[0-9.]+/[0-9.]+", output,
    )
    average = float(rtt_match.group(1)) if rtt_match else None
    return loss < 100.0, loss, average, None if loss < 100.0 else "100% ICMP packet loss"


def dns_probe(name: str, address: str, scope: str) -> dict[str, Any]:
    request_id = random.randint(0, 65535)
    labels = b"".join(bytes([len(part)]) + part.encode() for part in "mci.ir".split(".")) + b"\0"
    packet = struct.pack("!HHHHHH", request_id, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    started = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(packet, (address, 53))
            response, _ = sock.recvfrom(2048)
        ok = len(response) >= 12 and struct.unpack("!H", response[:2])[0] == request_id
        return {
            "name": name, "address": address, "scope": scope, "ok": ok,
            "latency_ms": round((time.monotonic() - started) * 1000, 2),
            "error": None if ok else "invalid DNS response",
        }
    except OSError as exc:
        return {
            "name": name, "address": address, "scope": scope, "ok": False,
            "latency_ms": None, "error": f"{type(exc).__name__}: {str(exc)[:160]}",
        }


def direct_web_probe(url: str, *, scope: str = "iran", timeout: float = 6.0) -> dict[str, Any]:
    started = time.monotonic()
    request = urllib.request.Request(
        url, headers={"User-Agent": "O3-Probe/1", "Range": "bytes=0-0"},
    )
    try:
        with DIRECT_OPENER.open(request, timeout=timeout) as response:
            response.read(1)
            status = int(response.status)
        return {
            "url": url, "scope": scope, "ok": True, "status": status,
            "latency_ms": round((time.monotonic() - started) * 1000, 2), "error": None,
        }
    except urllib.error.HTTPError as exc:
        return {
            "url": url, "scope": scope, "ok": True, "status": int(exc.code),
            "latency_ms": round((time.monotonic() - started) * 1000, 2), "error": None,
        }
    except (OSError, TimeoutError, ssl.SSLError, urllib.error.URLError) as exc:
        return {
            "url": url, "scope": scope, "ok": False, "status": None,
            "latency_ms": None, "error": f"{type(exc).__name__}: {str(exc)[:160]}",
        }


def fetch_json(url: str, *, direct: bool, timeout: float = 15.0) -> tuple[dict[str, Any], float]:
    started = time.monotonic()
    opener = DIRECT_OPENER if direct else CONTROL_OPENER
    with opener.open(url, timeout=timeout) as response:
        payload = json.load(response)
    return payload, round((time.monotonic() - started) * 1000, 2)


def load_config() -> tuple[dict[str, Any], dict[str, Any]]:
    url = ROOT + "/api/v1/probe/config"
    try:
        config, latency = fetch_json(url, direct=True)
        controller = {"ok": True, "latency_ms": latency, "error": None}
    except Exception as exc:
        controller = {
            "ok": False, "latency_ms": None,
            "error": f"{type(exc).__name__}: {str(exc)[:200]}",
        }
        try:
            config, _ = fetch_json(url, direct=False)
        except Exception:
            if not CACHE_PATH.exists():
                raise
            config = json.loads(CACHE_PATH.read_text())
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=CACHE_PATH.parent, delete=False,
        ) as handle:
            json.dump(config, handle, separators=(",", ":"))
            temporary = handle.name
        os.replace(temporary, CACHE_PATH)
    except OSError:
        pass
    return config, controller


def network_controls(controller: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=12) as pool:
        dns_futures = [pool.submit(dns_probe, *row) for row in DNS_CONTROLS]
        web_futures = [pool.submit(direct_web_probe, url) for url in IRAN_WEBSITES]
        canary_futures = [pool.submit(icmp, target) for target in IRAN_CONNECTIVITY_CANARIES]
        dns = [future.result() for future in dns_futures]
        websites = [future.result() for future in web_futures]
        canary_values = [future.result() for future in canary_futures]
    canaries = [{
        "target": target, "ok": value[0], "packet_loss_pct": value[1],
        "latency_ms": value[2], "error": value[3],
    } for target, value in zip(IRAN_CONNECTIVITY_CANARIES, canary_values)]
    return {
        "controller": controller, "dns": dns, "websites": websites,
        "canaries": canaries,
        "duration_ms": round((time.monotonic() - started) * 1000, 2),
    }


def ssh_probe(host: str) -> tuple[bool, float | None, str | None]:
    started = time.monotonic()
    try:
        result = subprocess.run(
            ["ssh", "-4", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
             "-o", "ConnectionAttempts=1", "-o", "ProxyCommand=none",
             "-o", "ProxyJump=none", "-o", "ControlMaster=no",
             "-o", "ControlPath=none", "-o", "StrictHostKeyChecking=accept-new",
             "root@" + host, "true"],
            capture_output=True, text=True, timeout=8,
        )
        ok = result.returncode == 0
        return (
            ok, round((time.monotonic() - started) * 1000, 2) if ok else None,
            None if ok else (result.stderr.strip()[-250:] or "SSH command failed"),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, None, f"SSH session failed: {type(exc).__name__}"


def data_plane_probe(targets: list[dict[str, Any]]) -> tuple[bool | None, list[dict[str, Any]]]:
    if not targets:
        return None, []
    with ThreadPoolExecutor(max_workers=min(3, len(targets))) as pool:
        futures = [pool.submit(tcp, str(row["host"]), int(row["port"]), 5.0) for row in targets]
        results = []
        for target, future in zip(targets, futures):
            ok, latency, error = future.result()
            results.append({
                "host": target["host"], "port": int(target["port"]),
                "panel_id": target.get("panel_id"), "host_id": target.get("host_id"),
                "target_role": target.get("target_role", "active-ingress"),
                "ok": ok, "latency_ms": latency, "error": error,
            })
    return any(row["ok"] for row in results), results


def probe_zone(zone: dict[str, Any], zone_targets: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    endpoint = urllib.parse.urlsplit(str(zone.get("api_url") or ""))
    host = endpoint.hostname or str(zone.get("observed_ipv4") or zone.get("address") or "")
    with ThreadPoolExecutor(max_workers=4) as pool:
        ssh_future = pool.submit(ssh_probe, host)
        agent_future = pool.submit(tcp, host, endpoint.port or 63003, 5.0)
        icmp_future = pool.submit(icmp, host)
        path_future = pool.submit(data_plane_probe, zone_targets.get(str(zone["zone_id"])) or [])
        ssh_ok, latency, ssh_error = ssh_future.result()
        agent_ok, _, agent_error = agent_future.result()
        icmp_ok, packet_loss, icmp_latency, icmp_error = icmp_future.result()
        data_plane_ok, data_plane_targets = path_future.result()
    return {
        "zone_id": zone["zone_id"], "ssh_ok": ssh_ok, "agent_ok": agent_ok,
        "latency_ms": latency, "error": ssh_error or agent_error or icmp_error,
        "icmp_ok": icmp_ok, "packet_loss_pct": packet_loss,
        "icmp_latency_ms": icmp_latency, "data_plane_ok": data_plane_ok,
        "data_plane_targets": data_plane_targets,
    }


def xray_due(interval_seconds: int) -> bool:
    try:
        state = json.loads(XRAY_STATE_PATH.read_text())
        return time.time() - float(state.get("completed_at") or 0) >= interval_seconds
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return True


def mark_xray_complete() -> None:
    try:
        XRAY_STATE_PATH.write_text(json.dumps({"completed_at": time.time()}))
    except OSError:
        pass


def subscription_configs(config: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    panels = config.get("panels") or []
    parsed_configs: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    def fetch(panel: dict[str, Any]) -> tuple[dict[str, Any], bytes | Exception]:
        try:
            request = urllib.request.Request(
                str(panel["subscription_url"]), headers={"User-Agent": "O3-Probe/1"},
            )
            with DIRECT_OPENER.open(request, timeout=15) as response:
                return panel, response.read(8 * 1024 * 1024)
        except Exception as exc:
            return panel, exc

    with ThreadPoolExecutor(max_workers=min(8, max(1, len(panels)))) as pool:
        futures = [pool.submit(fetch, panel) for panel in panels]
        for future in as_completed(futures):
            panel, payload = future.result()
            panel_id = str(panel.get("panel_id") or "")
            if isinstance(payload, Exception):
                failures.append({
                    "panel_id": panel_id, "config_id": "subscription-fetch",
                    "remark": "Subscription endpoint", "protocol": "subscription",
                    "endpoint_host": urllib.parse.urlsplit(str(panel.get("subscription_url") or "")).hostname,
                    "endpoint_port": 443, "status": "failed",
                    "error": f"{type(payload).__name__}: {str(payload)[:300]}",
                })
                continue
            # Emit an explicit fetch result even for an empty or malformed
            # subscription. This lets the controller distinguish a reachable
            # monitor source with no usable configs from a paused, deleted, or
            # otherwise unreachable subscription endpoint.
            failures.append({
                "panel_id": panel_id, "config_id": "subscription-fetch",
                "remark": "Subscription endpoint", "protocol": "subscription",
                "endpoint_host": urllib.parse.urlsplit(
                    str(panel.get("subscription_url") or "")
                ).hostname,
                "endpoint_port": 443, "status": "ok",
            })
            for subscription_index, uri in enumerate(decode_subscription(payload)):
                parsed = parse_share_link(uri, include_ignored=True)
                if parsed:
                    parsed["panel_id"] = panel_id
                    parsed["subscription_index"] = subscription_index
                    parsed["config_id"] = hashlib.sha256(
                        f"{panel_id}\0{subscription_index}\0{uri}".encode()
                    ).hexdigest()[:20]
                    if parsed.get("display_state") == "ignored":
                        failures.append(parsed)
                    else:
                        parsed_configs.append(parsed)
    # Preserve every delivered display row. probe_configs() deduplicates the
    # expensive execution by connection_id and fans the outcome back out.
    return parsed_configs, failures


def post_report(body: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(
        ROOT + "/api/v1/reachability/report",
        data=json.dumps(body, separators=(",", ":")).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "O3-Probe/1"},
    )
    with CONTROL_OPENER.open(request, timeout=30) as response:
        return json.load(response)


def run() -> None:
    cycle_started = time.monotonic()
    config, controller = load_config()
    network = network_controls(controller)
    zones = config.get("zones")
    if not isinstance(zones, list):
        zone_payload, _ = fetch_json(ROOT + "/api/v1/zones", direct=False)
        zones = zone_payload.get("zones") or []
    zone_targets = config.get("zone_targets") or {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(zones)))) as pool:
        results = list(pool.map(lambda zone: probe_zone(zone, zone_targets), zones))

    xray_results = []
    if xray_due(int(config.get("xray_interval_seconds") or 120)):
        configs, fetch_failures = subscription_configs(config)
        try:
            protocol_results = probe_configs(
                configs,
                config.get("xray_targets") or [
                    DEFAULT_LATENCY_TARGET, *DEFAULT_AVAILABILITY_TARGETS,
                ],
                XRAY_BIN, workers=XRAY_WORKERS,
            )
        except Exception as exc:
            # Administrative/probe-runtime faults must remain visible, but
            # they must never prevent the network controls and path evidence
            # from reaching the controller.
            protocol_results = [{
                **{key: row[key] for key in (
                    "panel_id", "config_id", "connection_id", "remark", "protocol",
                    "transport", "security",
                    "endpoint_host", "endpoint_port", "subscription_index",
                ) if key in row},
                "status": "unavailable",
                "error": f"probe runtime failed: {type(exc).__name__}: {str(exc)[:240]}",
            } for row in configs]
        xray_results = fetch_failures + protocol_results
        mark_xray_complete()
    checked_at_ms = int(time.time() * 1000)
    canary_ok = any(row.get("ok") is True for row in network["canaries"])
    body = {
        "vantage_id": VANTAGE_ID, "checked_at_ms": checked_at_ms,
        "address_family": "ipv4",
        "duration_ms": round((time.monotonic() - cycle_started) * 1000, 2),
        "xray_probe_workers": XRAY_WORKERS,
        "vantage_canary_ok": canary_ok,
        "vantage_canaries": network["canaries"], "network": network,
        "results": results, "xray_results": xray_results,
    }
    response = post_report(body)
    print(json.dumps({
        "checked_at_ms": checked_at_ms, "zones": len(results),
        "xray_results": len(xray_results), **response,
    }, separators=(",", ":")))


if __name__ == "__main__":
    run()
