#!/usr/bin/env python3
"""Run current and embedded-Go Xray probes without posting to O3.

The temporary comparison input contains proxy credentials and is removed as
soon as the Go process exits. Persisted reports contain only display metadata,
endpoint addresses, statuses, and latency measurements.
"""
from __future__ import annotations

import argparse
import copy
import http.client
import ipaddress
import json
import os
import resource
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import o3_cellular_probe as cellular  # noqa: E402
from o3_xray_probe import (  # noqa: E402
    DEFAULT_AVAILABILITY_TARGETS,
    DEFAULT_LATENCY_TARGET,
    _reserve_ports,
    _socks_connect,
    build_probe_runtime,
)


REDACTED_KEYS = {
    "outbound", "id", "password", "publicKey", "shortId", "privateKey",
}


def default_xray_binary() -> str:
    candidates = (
        Path(os.getenv("O3_XRAY_BIN", cellular.XRAY_BIN)),
        Path.home() / ".local/lib/o3/xray-26.3.27",
        Path.home() / ".local/share/v2rayN/bin/xray/xray",
    )
    return str(next((path for path in candidates if path.is_file()), candidates[0]))


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=cellular.ROOT)
    parser.add_argument("--xray-bin", default=default_xray_binary())
    parser.add_argument(
        "--go-bin", default="ops/tools/xray-probe-go/o3-xray-probe-go",
    )
    parser.add_argument("--workers", type=int, default=5)
    parser.add_argument("--cooldown-seconds", type=float, default=15.0)
    parser.add_argument(
        "--order", choices=("python-first", "go-first"), default="python-first",
        help="runner order, useful for separating implementation effects from network drift",
    )
    parser.add_argument("--max-configs", type=int, default=500)
    parser.add_argument("--panel", action="append", default=[])
    parser.add_argument("--output-dir", default=".probe-comparisons")
    return parser.parse_args()


def clean(row: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in row.items() if key not in REDACTED_KEYS}


def summarize(rows: list[dict[str, Any]], elapsed: float) -> dict[str, Any]:
    successful = [row for row in rows if row.get("status") == "ok"]
    latencies = [float(row["warm_ttfb_ms"]) for row in successful if row.get("warm_ttfb_ms")]
    by_panel: dict[str, dict[str, Any]] = {}
    for panel_id in sorted({str(row.get("panel_id") or "") for row in rows}):
        selected = [row for row in rows if str(row.get("panel_id") or "") == panel_id]
        ok = [row for row in selected if row.get("status") == "ok"]
        panel_latency = [float(row["warm_ttfb_ms"]) for row in ok if row.get("warm_ttfb_ms")]
        by_panel[panel_id] = {
            "total": len(selected), "ok": len(ok), "failed": len(selected) - len(ok),
            "median_ms": round(statistics.median(panel_latency), 2) if panel_latency else None,
            "p95_ms": percentile(panel_latency, .95),
        }
    return {
        "total": len(rows), "ok": len(successful), "failed": len(rows) - len(successful),
        "success_pct": round(len(successful) * 100 / len(rows), 2) if rows else 0,
        "median_ms": round(statistics.median(latencies), 2) if latencies else None,
        "p95_ms": percentile(latencies, .95), "elapsed_seconds": round(elapsed, 2),
        "panels": by_panel,
    }


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * fraction))))
    return round(ordered[index], 2)


def process_tree_rss_bytes(root_pid: int) -> int:
    pending = [root_pid]
    visited: set[int] = set()
    total = 0
    while pending:
        pid = pending.pop()
        if pid in visited:
            continue
        visited.add(pid)
        try:
            status = Path(f"/proc/{pid}/status").read_text()
            for line in status.splitlines():
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1]) * 1024
                    break
            children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            pending.extend(int(value) for value in children)
        except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError):
            continue
    return total


def measured_run(callback: Any) -> tuple[list[dict[str, Any]], float, dict[str, Any]]:
    stop = threading.Event()
    peak_rss = process_tree_rss_bytes(os.getpid())

    def sample() -> None:
        nonlocal peak_rss
        while not stop.wait(.02):
            peak_rss = max(peak_rss, process_tree_rss_bytes(os.getpid()))

    sampler = threading.Thread(target=sample, name="probe-resource-sampler", daemon=True)
    sampler.start()
    self_before = resource.getrusage(resource.RUSAGE_SELF)
    child_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    try:
        rows = callback()
    finally:
        elapsed = time.monotonic() - started
        stop.set()
        sampler.join(timeout=1)
        peak_rss = max(peak_rss, process_tree_rss_bytes(os.getpid()))
    self_after = resource.getrusage(resource.RUSAGE_SELF)
    child_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    user_seconds = (
        self_after.ru_utime - self_before.ru_utime
        + child_after.ru_utime - child_before.ru_utime
    )
    system_seconds = (
        self_after.ru_stime - self_before.ru_stime
        + child_after.ru_stime - child_before.ru_stime
    )
    cpu_seconds = max(0.0, user_seconds + system_seconds)
    return rows, elapsed, {
        "peak_process_tree_rss_mib": round(peak_rss / 1024 / 1024, 2),
        "cpu_user_seconds": round(max(0.0, user_seconds), 3),
        "cpu_system_seconds": round(max(0.0, system_seconds), 3),
        "cpu_total_seconds": round(cpu_seconds, 3),
        "average_cpu_pct_one_core": round(cpu_seconds * 100 / elapsed, 2) if elapsed else 0,
    }


def resolve_host(host: str) -> dict[str, Any]:
    """Resolve a hostname once with dig, retaining a socket fallback."""
    started = time.monotonic()
    addresses: list[str] = []
    errors: list[str] = []
    for record_type in ("A", "AAAA"):
        try:
            completed = subprocess.run(
                ["dig", "+time=3", "+tries=1", "+short", record_type, host],
                check=False, capture_output=True, text=True, timeout=5,
            )
            if completed.returncode != 0:
                errors.append(completed.stderr.strip() or f"dig {record_type} failed")
                continue
            for line in completed.stdout.splitlines():
                value = line.strip().rstrip(".")
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    continue
                if value not in addresses:
                    addresses.append(value)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
    if not addresses:
        try:
            for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                value = str(item[4][0])
                if value not in addresses:
                    addresses.append(value)
        except OSError as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
    ipv4 = [value for value in addresses if ipaddress.ip_address(value).version == 4]
    return {
        "host": host, "addresses": addresses,
        "selected": (ipv4 or addresses or [None])[0],
        "duration_ms": round((time.monotonic() - started) * 1000, 2),
        "error": "; ".join(value for value in errors if value) or None,
    }


def dns_snapshot(configs: list[dict[str, Any]], targets: list[str]) -> dict[str, dict[str, Any]]:
    hosts = {str(row.get("endpoint_host") or "") for row in configs}
    hosts.update(urllib.parse.urlsplit(target).hostname or "" for target in targets)
    hosts.discard("")
    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(12, max(1, len(hosts)))) as pool:
        futures = {pool.submit(resolve_host, host): host for host in sorted(hosts)}
        for future in as_completed(futures):
            results[futures[future]] = future.result()
    return results


def pin_config_endpoints(
    configs: list[dict[str, Any]], resolutions: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pinned: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for source in configs:
        row = copy.deepcopy(source)
        host = str(row.get("endpoint_host") or "")
        selected = (resolutions.get(host) or {}).get("selected")
        if not selected:
            failures.append({
                **clean(row), "status": "dns_failed",
                "error": f"no address resolved for {host}",
            })
            continue
        settings = row["outbound"].get("settings") or {}
        endpoints = settings.get("vnext") or settings.get("servers") or []
        if not endpoints:
            failures.append({
                **clean(row), "status": "dns_failed",
                "error": "outbound endpoint structure is unsupported",
            })
            continue
        endpoints[0]["address"] = selected
        row["dial_ip"] = selected
        pinned.append(row)
    return pinned, failures


def canonical_configs(configs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []
    for row in sorted(configs, key=lambda value: (
        str(value.get("panel_id") or ""),
        int(value.get("subscription_index") or 0),
        str(value.get("config_id") or ""),
    )):
        key = (
            str(row.get("panel_id") or ""),
            str(row.get("connection_id") or row.get("config_id") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        rows.append(row)
    return rows


def https_samples(
    proxy_port: int, target: str, dial_ip: str, timeout: float = 12.0,
) -> tuple[float, list[float]]:
    parsed = urllib.parse.urlsplit(target)
    host = parsed.hostname or ""
    port = parsed.port or 443
    if parsed.scheme.lower() != "https" or not host:
        raise OSError("benchmark target must be HTTPS")
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    connection = http.client.HTTPSConnection(host, port, timeout=timeout)
    started = time.monotonic()
    raw = _socks_connect(proxy_port, dial_ip, port, timeout)
    connection.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)

    def request_once() -> float:
        request_started = time.monotonic()
        connection.request("GET", path, headers={
            "Host": host, "User-Agent": "O3-Probe-Benchmark/1", "Accept": "*/*",
        })
        response = connection.getresponse()
        elapsed = round((time.monotonic() - request_started) * 1000, 3)
        response.read()
        if not 200 <= response.status < 400:
            raise OSError(f"target returned HTTP {response.status}")
        if response.will_close or connection.sock is None:
            raise OSError("target did not keep the benchmark connection reusable")
        return elapsed

    try:
        request_once()
        cold = round((time.monotonic() - started) * 1000, 3)
        time.sleep(.1)
        samples = []
        for index in range(3):
            samples.append(request_once())
            if index < 2:
                time.sleep(.075)
        return cold, samples
    finally:
        connection.close()


def run_external_xray(
    configs: list[dict[str, Any]], targets: list[str], target_dials: dict[str, str],
    xray_bin: str, workers: int,
) -> list[dict[str, Any]]:
    ports = _reserve_ports(len(configs))
    runtime = build_probe_runtime(configs, ports)
    with tempfile.TemporaryDirectory(prefix="o3-xray-benchmark-") as directory:
        config_path = Path(directory) / "config.json"
        config_path.write_text(json.dumps(runtime, separators=(",", ":")))
        process = subprocess.Popen(
            [xray_bin, "run", "-c", str(config_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("external Xray exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", ports[0]), .2):
                        break
                except OSError:
                    time.sleep(.1)

            def probe(index: int) -> dict[str, Any]:
                row = configs[index]
                result = clean(row)
                attempts = []
                for target in targets:
                    host = urllib.parse.urlsplit(target).hostname or ""
                    try:
                        cold, samples = https_samples(ports[index], target, target_dials[host])
                        result.update({
                            "status": "ok", "target_url": target,
                            "cold_ttfb_ms": cold, "warm_samples_ms": samples,
                            "warm_ttfb_ms": round(statistics.median(samples), 3),
                            "reused_samples": 3,
                            "latency_semantics": "external_xray_warmup_then_median_of_three",
                        })
                        return result
                    except (OSError, ssl.SSLError, TimeoutError) as exc:
                        attempts.append({"target_url": target, "error": f"{type(exc).__name__}: {exc}"})
                result.update({
                    "status": "failed", "error": attempts[-1]["error"],
                    "target_attempts": attempts,
                })
                return result

            with ThreadPoolExecutor(max_workers=min(workers, len(configs))) as pool:
                futures = [pool.submit(probe, index) for index in range(len(configs))]
                rows = [future.result() for future in as_completed(futures)]
            return sorted(rows, key=lambda row: (
                str(row.get("panel_id") or ""), int(row.get("subscription_index") or 0),
            ))
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()


def main() -> None:
    args = arguments()
    cellular.ROOT = args.root.rstrip("/")
    config, controller = cellular.load_config()
    configs, display_rows = cellular.subscription_configs(config)
    if args.panel:
        wanted = set(args.panel)
        configs = [row for row in configs if row.get("panel_id") in wanted]
        display_rows = [row for row in display_rows if row.get("panel_id") in wanted]
    configs = canonical_configs(configs[:max(0, args.max_configs)])
    targets = config.get("xray_targets") or [
        DEFAULT_LATENCY_TARGET, *DEFAULT_AVAILABILITY_TARGETS,
    ]
    if not configs:
        raise SystemExit("No executable monitored subscription configs were found")

    resolutions = dns_snapshot(configs, targets)
    configs, dns_failures = pin_config_endpoints(configs, resolutions)
    target_dials = {
        host: str(row["selected"])
        for host, row in resolutions.items()
        if row.get("selected") and any(
            (urllib.parse.urlsplit(target).hostname or "") == host for target in targets
        )
    }
    targets = [
        target for target in targets
        if (urllib.parse.urlsplit(target).hostname or "") in target_dials
    ]
    if not configs or not targets:
        raise SystemExit("DNS snapshot did not produce executable configs and targets")

    private_input = {
        "configs": configs, "targets": targets, "target_dials": target_dials,
    }
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", prefix="o3-probe-private-", suffix=".json",
        delete=False,
    ) as handle:
        os.chmod(handle.name, 0o600)
        json.dump(private_input, handle, separators=(",", ":"))
        private_path = handle.name

    def run_python() -> tuple[list[dict[str, Any]], float, dict[str, Any]]:
        return measured_run(
            lambda: run_external_xray(
                configs, targets, target_dials, args.xray_bin, args.workers,
            )
        )

    def run_go() -> tuple[list[dict[str, Any]], float, dict[str, Any]]:
        def execute() -> list[dict[str, Any]]:
            completed = subprocess.run(
                [args.go_bin, "--input", private_path, "--workers", str(args.workers)],
                check=True, capture_output=True, text=True,
            )
            marker = "O3_RESULT_JSON="
            if marker not in completed.stdout:
                raise RuntimeError(
                    "embedded probe returned no framed result: "
                    + (completed.stdout + completed.stderr)[-1000:]
                )
            payload = completed.stdout.rsplit(marker, 1)[1].strip()
            return json.loads(payload)

        return measured_run(execute)

    cooldown_actual = 0.0
    try:
        if args.order == "go-first":
            go_rows, go_elapsed, go_resources = run_go()
            quiet_started = time.monotonic()
            time.sleep(max(0, args.cooldown_seconds))
            cooldown_actual = time.monotonic() - quiet_started
            python_rows, python_elapsed, python_resources = run_python()
        else:
            python_rows, python_elapsed, python_resources = run_python()
            quiet_started = time.monotonic()
            time.sleep(max(0, args.cooldown_seconds))
            cooldown_actual = time.monotonic() - quiet_started
            go_rows, go_elapsed, go_resources = run_go()
    finally:
        try:
            os.unlink(private_path)
        except FileNotFoundError:
            pass

    report = {
        "generated_at_ms": int(time.time() * 1000),
        "local_only": True, "posted_to_o3": False,
        "runner_order": args.order,
        "benchmark_contract": {
            "workers": args.workers, "warmup_requests": 1,
            "measured_requests": 3, "aggregation": "median",
            "timeout_seconds": 12, "dns_snapshot": True,
            "cooldown_requested_seconds": args.cooldown_seconds,
            "cooldown_actual_seconds": round(cooldown_actual, 3),
        },
        "controller_config_fetch": controller,
        "dns": {host: row for host, row in sorted(resolutions.items())},
        "dns_failures": dns_failures,
        "targets": targets,
        "display_only_rows": [clean(row) for row in display_rows],
        "python": {
            "implementation": "current_external_xray",
            "workers": args.workers,
            "resources": python_resources,
            "summary": summarize(python_rows, python_elapsed),
            "results": [clean(row) for row in python_rows],
        },
        "go": {
            "implementation": "embedded_xray",
            "workers": args.workers,
            "resources": go_resources,
            "summary": summarize(go_rows, go_elapsed),
            "results": [clean(row) for row in go_rows],
        },
    }
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"xray-probe-comparison-{report['generated_at_ms']}.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    latest = output_dir / "latest.json"
    temporary = output_dir / ".latest.json.tmp"
    temporary.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    os.replace(temporary, latest)
    print(json.dumps({
        "report": str(path), "python": report["python"]["summary"],
        "python_resources": python_resources,
        "go": report["go"]["summary"], "go_resources": go_resources,
        "posted_to_o3": False,
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
