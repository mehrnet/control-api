from __future__ import annotations

import copy
import json
import random
import threading
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable

from .store import Store


RANGES = {
    "1h": (60 * 60, 30),
    "6h": (6 * 60 * 60, 120),
    "24h": (24 * 60 * 60, 300),
    "7d": (7 * 24 * 60 * 60, 1800),
}

PRIVATE_ZONE_FIELDS = frozenset({"api_token", "bedrock_secret"})


def _public_zone(zone: dict[str, Any]) -> dict[str, Any]:
    result = {key: value for key, value in zone.items() if key not in PRIVATE_ZONE_FIELDS}
    # Controller storage still calls these routing zones.  This projection is
    # intentionally additive: agent headers and retained plans can continue
    # using their node/zone identifiers, while UI/API consumers receive the
    # canonical name for the actual O³ machine.
    result.setdefault("server_id", result.get("zone_id") or result.get("id"))
    result.setdefault("server_alias", result.get("node_alias"))
    if not result.get("server_fqdn") and result.get("node_fqdn"):
        result["server_fqdn"] = result["node_fqdn"]
    return result


def _timestamp_ms(value: Any) -> int | None:
    if not value:
        return None
    try:
        return int(datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def _normalize_observability(observability: dict[str, Any]) -> dict[str, Any]:
    if "summary" not in observability and "counts" in observability:
        counts = observability["counts"]
        observability["summary"] = {
            **counts,
            "desired": counts.get("desired_containers", 0),
            "running": counts.get("running_containers", 0),
            "healthy": counts.get("healthy_containers", 0),
            "unhealthy": counts.get("unhealthy_containers", 0),
            "missing": counts.get("missing_containers", 0),
        }
    for container in observability.get("containers") or []:
        container.setdefault("state", container.get("docker_state"))
        container.setdefault("status", container.get("docker_status"))
        container.setdefault("memory_usage", container.get("memory_usage_bytes"))
        container.setdefault("memory_limit", container.get("memory_limit_bytes"))
    for route in observability.get("routes") or []:
        route.setdefault("container_name", route.get("destination_container"))
    _host_health(observability.get("host") or {})
    return observability


def _number(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _sum_present(mapping: dict[str, Any], keys: tuple[str, ...]) -> float | None:
    values = [mapping.get(key) for key in keys]
    if all(value is None for value in values):
        return None
    return sum(_number(value) for value in values)


def _host_health(host: dict[str, Any]) -> dict[str, Any]:
    """Attach stable, operator-oriented warnings to a raw Linux host snapshot."""
    warnings: list[dict[str, Any]] = []

    def add(code: str, label: str, value: float, warning: float, critical: float,
            unit: str = "") -> None:
        if value < warning:
            return
        severity = "critical" if value >= critical else "warning"
        warnings.append({
            "code": code, "label": label, "value": value, "unit": unit,
            "severity": severity, "score": 2 if severity == "critical" else 1,
        })

    pressure = (host.get("pressure") or {}).get("cpu") or {}
    load = host.get("load") or {}
    tcp = host.get("tcp") or {}
    network = host.get("network") or {}
    softnet = host.get("softnet") or {}
    conntrack = host.get("conntrack") or {}
    add("cpu_pressure", "CPU pressure", _number(
        pressure.get("some_avg10", (pressure.get("some") or {}).get("avg10"))
    ), 20, 50, "%")
    add("load_per_cpu", "Run queue / CPU", _number(load.get("one_per_cpu")), 1.25, 2)
    add("tcp_retransmits", "TCP retransmits", _number(tcp.get("retransmits_per_second")), 5, 50, "/s")
    add("tcp_input_errors", "TCP input errors", _number(tcp.get("in_errors_per_second")), 1, 20, "/s")
    nic_drops = _sum_present(network, (
        "rx_dropped_per_second", "tx_dropped_per_second",
        "rx_errors_per_second", "tx_errors_per_second",
    ))
    add("network_drops", "NIC drops / errors", nic_drops or 0, 0.01, 50, "/s")
    add("softnet_drops", "Kernel packet drops", _number(softnet.get("dropped_per_second")), .01, 20, "/s")
    add("softnet_squeeze", "Softnet time squeeze", _number(softnet.get("time_squeezed_per_second")), 10, 100, "/s")
    listen_drops = _sum_present(tcp, (
        "listen_drops_per_second", "listen_overflows_per_second", "backlog_drops_per_second",
    ))
    add("listen_drops", "Listen / backlog drops", listen_drops or 0, .01, 20, "/s")
    add("conntrack", "Conntrack utilization", _number(conntrack.get("percent")), 70, 90, "%")
    warnings.sort(key=lambda item: (-item["score"], -item["value"], item["code"]))
    score = max((item["score"] for item in warnings), default=0)
    health = {"level": ("critical" if score == 2 else "warning" if score == 1 else "healthy"),
              "score": score, "warnings": warnings}
    host["health"] = health
    return health


def _attach_access_log_health(host: dict[str, Any], access: dict[str, Any]) -> None:
    """Merge durable spool pressure into the existing operator warning rail."""
    if not isinstance(access, dict) or not access.get("enabled"):
        return
    health = host.get("health") or _host_health(host)
    warnings = list(health.get("warnings") or [])
    usage = _number(access.get("spool_usage_percent"))
    if usage >= 50:
        if usage >= 90:
            severity, score = "critical", 2
        elif usage >= 75:
            severity, score = "warning", 1
        else:
            severity, score = "notice", 1
        warnings.append({
            "code": "access_spool_pressure", "label": "Access spool pressure",
            "value": round(usage, 1), "unit": "%", "severity": severity,
            "score": score,
        })
    queued = int(_number(access.get("spool_batches")))
    oldest = int(_number(access.get("oldest_batch_age_seconds")))
    # Queue age is authoritative. A node that was idle for days must not look
    # stalled the instant its first new batch is created.
    stalled = oldest
    if queued and stalled >= 180:
        severity = "critical" if stalled >= 900 else "warning"
        warnings.append({
            "code": "access_upload_stalled", "label": "Access upload stalled",
            "value": stalled, "unit": "s", "severity": severity,
            "score": 2 if severity == "critical" else 1,
        })
    corrupt = int(_number(access.get("corrupt_batches")))
    if corrupt:
        warnings.append({
            "code": "access_spool_corrupt", "label": "Quarantined access batches",
            "value": corrupt, "unit": "", "severity": "critical", "score": 2,
        })
    dropped = int(_number(access.get("dropped_events")))
    dropped_at = _timestamp_ms(access.get("last_drop_at"))
    if dropped and dropped_at and int(time.time() * 1000) - dropped_at <= 86_400_000:
        warnings.append({
            "code": "access_events_dropped", "label": "Access events dropped (24h)",
            "value": dropped, "unit": "", "severity": "critical", "score": 2,
        })
    warnings.sort(key=lambda item: (-item["score"], -item["value"], item["code"]))
    score = max((item["score"] for item in warnings), default=0)
    health.update({
        "level": "critical" if score == 2 else "warning" if score else "healthy",
        "score": score, "warnings": warnings,
    })


class TelemetryCollector:
    """Single-process collector. Run the controller with one Uvicorn worker."""

    def __init__(self, store: Store, interval_seconds: int = 30, retention_days: int = 7,
                 probe: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
                 inventory_detailed_hours: int = 72,
                 inventory_archive_days: int = 30,
                 read_only: bool = False):
        self.store = store
        self.interval_seconds = max(1, int(interval_seconds))
        self.retention_days = max(1, int(retention_days))
        self.inventory_detailed_hours = max(24, int(inventory_detailed_hours))
        self.inventory_archive_days = max(1, int(inventory_archive_days))
        self.read_only = bool(read_only)
        self._probe = probe or self.probe_zone
        self._cache: list[dict[str, Any]] = []
        self._cache_lock = threading.Lock()
        self._detail_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._detail_lock = threading.Lock()
        self._collect_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # Startup is the worst possible time for retention: recovery, agent
        # heartbeats and the first telemetry write all converge. Defer the
        # first bounded prune until one full hour of stable operation.
        self._last_prune_ms = int(time.time() * 1000)
        self._probe_failures: dict[str, int] = {}
        self._probe_after: dict[str, float] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="o3-telemetry", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 20) -> None:
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout)

    def _run(self) -> None:
        while not self._stop.is_set():
            started = time.monotonic()
            if self.store is not None:
                self.store.record_worker_health(
                    "telemetry", started_at=datetime.now().astimezone().isoformat()
                )
            try:
                self.collect_once()
                if self.store is not None:
                    self.store.record_worker_health(
                        "telemetry", success=True,
                        duration_ms=round((time.monotonic() - started) * 1000),
                    )
            except Exception as exc:
                # Reconciliation and inventory scans can briefly hold the
                # SQLite writer lock. Telemetry is best-effort and must keep
                # polling after a missed sample instead of silently losing its
                # only collector thread for the lifetime of the controller.
                if self.store is not None:
                    self.store.record_worker_health(
                        "telemetry", success=False,
                        duration_ms=round((time.monotonic() - started) * 1000),
                        error=str(exc),
                    )
            jitter = random.uniform(0.9, 1.1)
            remaining = max(0, self.interval_seconds * jitter - (time.monotonic() - started))
            if self._stop.wait(remaining):
                break

    def latest_zones(self) -> list[dict[str, Any]]:
        # Web replicas receive agent pushes independently behind Caddy. Their
        # process-local caches therefore cannot be authoritative: always read
        # the shared snapshot so either replica presents the same live state.
        if self.read_only:
            zones = self.store.current_zones()
        else:
            with self._cache_lock:
                zones = copy.deepcopy(self._cache) if self._cache else self.store.current_zones()
        registry = {
            str(zone["zone_id"]): zone for zone in self.store.zones()
        }
        current = {
            str(zone.get("zone_id") or zone.get("id")): zone for zone in zones
        }
        lifecycle_fields = (
            "enabled", "lifecycle_state", "lifecycle_detail", "drain_started_at",
            "drained_at", "retire_started_at", "retired_at",
            "active_boot_id", "active_instance_id", "active_kernel_boot_id",
            "lease_generation", "lease_acquired_at_ms", "lease_last_seen_at_ms",
            "lease_expires_at_ms", "incarnation_state", "incarnation_detail",
        )
        for zone_id, record in registry.items():
            if zone_id not in current:
                state = str(record.get("lifecycle_state") or "active")
                current[zone_id] = {
                    **_public_zone(record),
                    "status": "retired" if state == "retired" else "pending",
                }
            else:
                for field in lifecycle_fields:
                    current[zone_id][field] = record.get(field)
                if str(record.get("lifecycle_state") or "active") == "retired":
                    current[zone_id]["status"] = "retired"
        zones = [current[key] for key in sorted(current)]
        reachability = self.store.reachability()
        now_ms = int(time.time() * 1000)
        stale_after_ms = max(90_000, self.interval_seconds * 3_000)
        for zone in zones:
            sampled_ms = _timestamp_ms(
                ((zone.get("observability") or {}).get("host") or {}).get("sampled_at")
            ) or int(zone.get("_observability_sampled_at_ms") or 0)
            age_ms = max(0, now_ms - sampled_ms) if sampled_ms else None
            if zone.get("status") in {"offline", "pending"}:
                telemetry_state = "unavailable" if zone.get("status") == "offline" else "missing"
            elif age_ms is None:
                telemetry_state = "missing"
            elif age_ms > stale_after_ms:
                telemetry_state = "stale"
            elif zone.get("status") == "stale" or zone.get("probe_backoff"):
                telemetry_state = "delayed"
            else:
                telemetry_state = "fresh"
            zone["telemetry_state"] = telemetry_state
            # Whole-second precision is sufficient for a 30s collector and
            # keeps repeated API reads stable instead of changing JSON/ETags
            # on every millisecond between actual telemetry observations.
            zone["telemetry_age_ms"] = (age_ms // 1000) * 1000 if age_ms is not None else None
            zone["telemetry_stale_after_ms"] = stale_after_ms
            report = reachability.get(str(zone.get("zone_id")))
            zone["reachability"] = report
            if not report:
                zone["ingress_status"] = "unknown"
                continue
            age_ms = now_ms - int(report.get("checked_at_ms") or 0)
            if age_ms > 90_000:
                zone["ingress_status"] = "stale"
            elif (
                report.get("path_authoritative")
                and report.get("path_ok") is not None
                and not report.get("path_ok")
                and int(report.get("path_consecutive_failures") or 0) >= 3
            ):
                zone["ingress_status"] = "blocked"
                zone["ingress_block_reason"] = "customer_data_plane_failed"
            elif report.get("path_authoritative") and report.get("path_ok"):
                zone["ingress_status"] = "active"
            else:
                zone["ingress_status"] = "inconclusive"
        return zones

    def accept_pushed(self, zone: dict[str, Any]) -> None:
        """Publish an already-persisted push without waiting for a pull cycle."""
        zone_id = str(zone.get("zone_id") or zone.get("id") or "")
        if not zone_id:
            return
        with self._cache_lock:
            current = {
                str(item.get("zone_id") or item.get("id") or ""): item
                for item in self._cache
            }
            current[zone_id] = copy.deepcopy(zone)
            self._cache = [current[key] for key in sorted(current)]

    def public_zones(self, detail: bool = False) -> list[dict[str, Any]]:
        """Return a UI-safe projection of managed servers.

        ``zone_id`` remains a retained storage and agent-wire compatibility
        field.  ``server_id`` is the canonical product-facing identity so it
        cannot be confused with a VPN panel's own nodes.
        """
        if detail:
            return self.detailed_zones()
        zones = self.latest_zones()
        from .relay_dependencies import dependencies
        relay_backends = dependencies(self.store)
        for zone in zones:
            if zone.get('role') == 'relay':
                host = (zone.get('observability') or {}).get('host') or {}
                network = host.get('network') or {}
                zone.update({key: network.get(key) for key in
                             ('rx_bytes_per_second','tx_bytes_per_second','rx_bytes_total','tx_bytes_total')})
                zone['traffic_scope'] = 'relay_interface_not_billable'
                zone['managed_backend_ids'] = relay_backends.get(str(zone.get('zone_id') or zone.get('id')), [])
            zone["server_id"] = str(zone.get("zone_id") or zone.get("id") or "")
            for field in PRIVATE_ZONE_FIELDS:
                zone.pop(field, None)
            zone.pop("metering", None)
            observability = zone.get("observability")
            if isinstance(observability, dict):
                observability.pop("containers", None)
                observability.pop("routes", None)
        return zones

    def detailed_zones(self) -> list[dict[str, Any]]:
        """Hydrate topology only when an operator opens Infrastructure.

        Routine collection deliberately retains compact snapshots. Detailed
        route/container arrays are fetched concurrently and cached briefly so
        multiple browser requests do not multiply Docker observations.
        """
        zones = self.latest_zones()
        connections = {str(row["zone_id"]): row for row in self.store.zone_connections()}
        now = time.monotonic()

        def detail(zone: dict[str, Any]) -> tuple[str, dict[str, Any] | None, str | None]:
            zone_id = str(zone.get("zone_id") or zone.get("id") or "")
            with self._detail_lock:
                cached = self._detail_cache.get(zone_id)
            if cached and now - cached[0] < 25:
                return zone_id, copy.deepcopy(cached[1]), None
            connection = connections.get(zone_id)
            if not connection or zone.get("status") != "connected":
                return zone_id, copy.deepcopy(cached[1]) if cached else None, None
            try:
                value = _normalize_observability(
                    self._request_json(connection, "/v1/observability", 16)
                )
                with self._detail_lock:
                    self._detail_cache[zone_id] = (time.monotonic(), copy.deepcopy(value))
                return zone_id, value, None
            except Exception as exc:
                return zone_id, copy.deepcopy(cached[1]) if cached else None, str(exc)

        results: dict[str, tuple[dict[str, Any] | None, str | None]] = {}
        if zones:
            with ThreadPoolExecutor(max_workers=min(10, len(zones))) as executor:
                for zone_id, value, error in executor.map(detail, zones):
                    results[zone_id] = (value, error)
        for zone in zones:
            zone["server_id"] = str(zone.get("zone_id") or zone.get("id") or "")
            for field in PRIVATE_ZONE_FIELDS:
                zone.pop(field, None)
            zone.pop("metering", None)
            zone_id = str(zone.get("zone_id") or zone.get("id") or "")
            value, error = results.get(zone_id, (None, None))
            if value is not None:
                zone["observability"] = value
            if error:
                zone["observability_detail_error"] = error
        return zones

    def collect_once(self, now_ms: int | None = None) -> list[dict[str, Any]]:
        if not self._collect_lock.acquire(blocking=False):
            return self.latest_zones()
        try:
            collected_at_ms = int(now_ms if now_ms is not None else time.time() * 1000)
            connections = self.store.zone_connections()
            if connections:
                now = time.monotonic()
                pushed = self.store.fresh_agent_telemetry_zones(
                    collected_at_ms - max(90_000, self.interval_seconds * 3_000)
                )
                due = [row for row in connections
                       if (str(row.get("zone_id") or row.get("id") or "") not in pushed
                           and now >= self._probe_after.get(str(row.get("zone_id")), 0))]

                def probe(connection: dict[str, Any]) -> dict[str, Any]:
                    zone_id = str(connection.get("zone_id") or connection.get("id") or "")
                    try:
                        result = self._probe(connection)
                    except Exception as exc:
                        result = {
                            **_public_zone(connection),
                            "status": "offline", "last_error": str(exc),
                        }
                    if result.get("status") == "connected":
                        self._probe_failures.pop(zone_id, None)
                        self._probe_after.pop(zone_id, None)
                    else:
                        failures = self._probe_failures.get(zone_id, 0) + 1
                        self._probe_failures[zone_id] = failures
                        delay = min(300, self.interval_seconds * (2 ** min(4, failures - 1)))
                        self._probe_after[zone_id] = time.monotonic() + delay
                    return result

                with ThreadPoolExecutor(max_workers=min(16, len(due) or 1)) as executor:
                    zones = list(executor.map(probe, due))
                current = {str(row.get("zone_id") or row.get("id")): row for row in zones}
                # Push-fed zones deliberately skip a redundant pull. Preserve
                # their freshly accepted state as-is. Only probes skipped by
                # failure backoff are stale; treating every omitted probe as a
                # failure made live cards alternate between current and stale.
                # Pushed telemetry may have been accepted by either web
                # replica. Read it from shared storage rather than relying on
                # this worker's process-local cache.
                persisted = {
                    str(row.get("zone_id") or row.get("id") or ""): row
                    for row in self.store.current_zones()
                }
                prior_zones = {
                    str(row.get("zone_id") or row.get("id") or ""): row
                    for row in self.latest_zones()
                }
                for zone_id in set(persisted) | set(prior_zones):
                    prior = (
                        persisted.get(zone_id) or prior_zones.get(zone_id)
                        if zone_id in pushed else prior_zones.get(zone_id)
                    )
                    if prior is None:
                        continue
                    if zone_id not in current and any(
                        str(row.get("zone_id") or row.get("id") or "") == zone_id
                        for row in connections
                    ):
                        if zone_id in pushed:
                            current[zone_id] = {
                                **prior, "status": "connected", "probe_backoff": False,
                            }
                        else:
                            current[zone_id] = {
                                **prior, "status": "stale", "probe_backoff": True,
                            }
                zones = list(current.values())
            else:
                zones = []
            samples = [self._sample(zone, collected_at_ms) for zone in zones]
            self.store.save_zone_telemetry(samples)
            metering = [
                (str(zone.get("zone_id") or zone.get("id") or ""), zone["metering"])
                for zone in zones if isinstance(zone.get("metering"), dict)
            ]
            if getattr(self, "control_only", False):
                ingest = {"failures": []}
            else:
                ingest = self.store.ingest_traffic_batch(metering, collected_at_ms)
            for failure in ingest["failures"]:
                for zone in zones:
                    if str(zone.get("zone_id") or zone.get("id")) == failure["zone_id"]:
                        zone["metering_error"] = failure["error"]
            self.store.save_current_zones(zones, collected_at_ms, skip_zone_ids=pushed)
            with self._cache_lock:
                self._cache = copy.deepcopy(zones)
            if collected_at_ms - self._last_prune_ms >= 60 * 60 * 1000:
                cutoff = collected_at_ms - self.retention_days * 24 * 60 * 60 * 1000
                telemetry_removed = self.store.prune_zone_telemetry(cutoff)
                if getattr(self, "control_only", False):
                    raw_removed, rollup_removed = 0, 0
                else:
                    raw_removed, rollup_removed = self.store.prune_traffic(
                        collected_at_ms - 24 * 60 * 60 * 1000,
                        collected_at_ms - 30 * 24 * 60 * 60 * 1000,
                    )
                if getattr(self, "control_only", False):
                    inventory_removed = {"scans": 0, "inventory_rows": 0}
                else:
                    inventory_removed = self.store.prune_inventory(
                        detailed_hours=self.inventory_detailed_hours,
                        archive_days=self.inventory_archive_days,
                        batch_size=20,
                    )
                self.store.record_storage_retention({
                    "main.zone_telemetry_samples": telemetry_removed,
                    "main.traffic_meter_raw": raw_removed,
                    "main.traffic_meter_5m": rollup_removed,
                    "main.scans": inventory_removed["scans"],
                    "main.inventory_resources": inventory_removed["inventory_rows"],
                })
                self._last_prune_ms = collected_at_ms
            # Return the same enriched representation exposed by the API so a
            # caller never observes a different shape from latest_zones().
            return self.latest_zones()
        finally:
            self._collect_lock.release()

    @staticmethod
    def _sample(zone: dict[str, Any], collected_at_ms: int) -> dict[str, Any]:
        host = (zone.get("observability") or {}).get("host") or {}
        network = host.get("network") or {}
        load = host.get("load") or {}
        pressure = (host.get("pressure") or {}).get("cpu") or {}
        tcp = host.get("tcp") or {}
        softnet = host.get("softnet") or {}
        conntrack = host.get("conntrack") or {}
        health = host.get("health") or _host_health(host)
        return {
            "zone_id": str(zone.get("zone_id") or zone.get("id") or ""),
            "collected_at_ms": collected_at_ms,
            "sampled_at_ms": _timestamp_ms(host.get("sampled_at")),
            "online": int(zone.get("status") == "connected" and bool(host)),
            "cpu_percent": host.get("cpu_percent"),
            "memory_used_bytes": host.get("memory_used_bytes"),
            "memory_total_bytes": host.get("memory_total_bytes"),
            "uptime_seconds": host.get("uptime_seconds"),
            "rx_bytes_total": network.get("rx_bytes_total"),
            "tx_bytes_total": network.get("tx_bytes_total"),
            "rx_bytes_per_second": network.get("rx_bytes_per_second"),
            "tx_bytes_per_second": network.get("tx_bytes_per_second"),
            "interface": network.get("interface"),
            "cpu_pressure_avg10": pressure.get(
                "some_avg10", (pressure.get("some") or {}).get("avg10")
            ),
            "load_per_cpu": load.get("one_per_cpu"),
            "retransmits_per_second": tcp.get("retransmits_per_second"),
            "network_drops_per_second": _sum_present(network, (
                "rx_dropped_per_second", "tx_dropped_per_second",
                "rx_errors_per_second", "tx_errors_per_second",
            )),
            "softnet_drops_per_second": softnet.get("dropped_per_second"),
            "softnet_squeezed_per_second": softnet.get("time_squeezed_per_second"),
            "listen_drops_per_second": _sum_present(tcp, (
                "listen_drops_per_second", "listen_overflows_per_second",
                "backlog_drops_per_second",
            )),
            "conntrack_percent": conntrack.get("percent"),
            "warning_score": health.get("score", 0),
        }

    @staticmethod
    def _request_json(zone: dict[str, Any], path: str, timeout: float) -> dict[str, Any]:
        request = urllib.request.Request(
            zone["api_url"].rstrip("/") + path,
            headers={"Authorization": "Bearer " + zone["api_token"]},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)

    def _hydrate_compact_metering(self, zone_id: str, zone: dict[str, Any],
                                  payload: dict[str, Any]) -> dict[str, Any] | None:
        if payload.get("error"):
            return None
        policy_hash = str(payload.get("policy_hash") or "")
        tuples = payload.get("counters") or []
        if not policy_hash:
            return None
        catalog = self.store.traffic_meter_catalog(zone_id, policy_hash)
        wanted = {str(item[0]) for item in tuples if isinstance(item, list) and len(item) == 5}
        if wanted and not wanted.issubset(catalog):
            metadata = self._request_json(zone, "/v1/metering/metadata", 8)
            if str(metadata.get("policy_hash") or "") != policy_hash:
                raise ValueError("meter metadata policy changed during snapshot collection")
            self.store.replace_traffic_meter_catalog(
                zone_id, policy_hash, list(metadata.get("meters") or []),
            )
            catalog = self.store.traffic_meter_catalog(zone_id, policy_hash)
        counters = []
        for item in tuples:
            if not isinstance(item, list) or len(item) != 5:
                continue
            meter_id = str(item[0])
            static = catalog.get(meter_id)
            if static is None:
                raise ValueError(f"meter metadata missing for {meter_id}")
            counters.append({
                **static,
                "client_to_backend_bytes": item[1],
                "backend_to_client_bytes": item[2],
                "client_to_backend_packets": item[3],
                "backend_to_client_packets": item[4],
            })
        return {**payload, "counters": counters}

    def probe_zone(self, zone: dict[str, Any]) -> dict[str, Any]:
        public = _public_zone(zone)
        public["status"] = "offline"
        try:
            snapshot = self._request_json(zone, "/v1/snapshot", 18)
            if snapshot.get("schema") != "compact-snapshot-v1":
                raise ValueError("unsupported compact snapshot schema")
            control = snapshot.get("control") or {}
            public.update({
                "status": "connected", "generation": control.get("generation"),
                "plan_id": control.get("plan_id"),
                "containers": (snapshot.get("observability") or {}).get("counts", {}).get("desired_containers"),
                "routes": (snapshot.get("observability") or {}).get("counts", {}).get("routes"),
                "last_error": control.get("last_error"),
                "configuration_match": control.get("configuration_match"),
                "service_health": control.get("service_health"),
                "routing_map_health": control.get("routing_map_health"),
                "data_plane_health": control.get("data_plane_health"),
                "data_plane_checked": control.get("data_plane_checked"),
                "data_plane_failures": control.get("data_plane_failures") or [],
                "data_plane_failed_panels": control.get("data_plane_failed_panels") or [],
                "data_plane_repair_events": control.get("data_plane_repair_events") or [],
                "observability": _normalize_observability(snapshot.get("observability") or {}),
                "observation_age_ms": snapshot.get("observation_age_ms"),
                "access_logs": control.get("access_logs") or {},
            })
            host = (public.get("observability") or {}).get("host") or {}
            _attach_access_log_health(host, public["access_logs"])
            try:
                public["metering"] = self._hydrate_compact_metering(
                    str(zone.get("zone_id") or zone.get("id") or ""), zone,
                    snapshot.get("metering") or {},
                )
            except Exception as exc:
                public["metering"] = None
                public["metering_error"] = str(exc)
            return public
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                public["last_error"] = str(exc)
                return public
        except Exception as exc:
            public["last_error"] = str(exc)
            return public

        # Legacy agents remain supported throughout a rolling upgrade.
        try:
            status = self._request_json(zone, "/v1/status", 3)
            public.update({
                "status": "connected", "generation": status.get("generation"),
                "containers": status.get("containers"), "routes": status.get("routes"),
                "last_error": status.get("last_error"),
                "access_logs": status.get("access_logs") or {},
            })
        except Exception as exc:
            public["last_error"] = str(exc)
            return public
        try:
            public["observability"] = _normalize_observability(
                self._request_json(zone, "/v1/observability", 16)
            )
            _attach_access_log_health(
                (public.get("observability") or {}).get("host") or {},
                public.get("access_logs") or {},
            )
        except Exception as exc:
            public["observability"] = None
            public["observability_error"] = str(exc)
        try:
            public["metering"] = self._request_json(zone, "/v1/metering", 8)
        except Exception as exc:
            public["metering"] = None
            public["metering_error"] = str(exc)
        return public

    def history(self, range_name: str, now_ms: int | None = None) -> dict[str, Any]:
        if range_name not in RANGES:
            raise ValueError("range must be one of: 1h, 6h, 24h, 7d")
        duration, bucket_seconds = RANGES[range_name]
        end_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        start_ms = end_ms - duration * 1000
        rows = self.store.zone_telemetry(start_ms, bucket_seconds)
        zone_meta = {str(z["zone_id"]): z for z in self.store.zones()}
        series: dict[str, dict[str, Any]] = {}
        for row in rows:
            zone_id = str(row["zone_id"])
            metadata = zone_meta.get(zone_id, {})
            item = series.setdefault(zone_id, {
                "zone_id": zone_id,
                "name": metadata.get("name", zone_id),
                "alias": metadata.get("node_alias") or zone_id,
                "address": metadata.get("observed_ipv4") or metadata.get("address"),
                "label": metadata.get("name"),
                "role": metadata.get("role"),
                "points": [],
            })
            item["points"].append({key: row[key] for key in row.keys() if key != "zone_id"})
        def summarize(items: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
            summaries = []
            for item in items.values():
                points = item["points"]
                def values(key: str) -> list[float]:
                    return [float(p[key]) for p in points if p.get(key) is not None]
                cpu, memory = values("cpu_percent"), values("memory_percent")
                rx, tx = values("rx_bytes_per_second"), values("tx_bytes_per_second")
                pressure = values("cpu_pressure_avg10")
                retransmits = values("retransmits_per_second")
                network_drops = values("network_drops_per_second")
                softnet_drops = values("softnet_drops_per_second")
                softnet_squeezed = values("softnet_squeezed_per_second")
                listen_drops = values("listen_drops_per_second")
                conntrack = values("conntrack_percent")
                warning_scores = values("warning_score")
                summaries.append({
                    "zone_id": item["zone_id"], "name": item["name"], "role": item["role"],
                    "cpu_average": sum(cpu) / len(cpu) if cpu else None,
                    "cpu_peak": max(values("cpu_max"), default=None),
                    "cpu_sustained_samples": sum(value >= 85 for value in cpu),
                    "memory_peak": max(values("memory_max"), default=None),
                    "rx_average": sum(rx) / len(rx) if rx else None,
                    "rx_peak": max(values("rx_max"), default=None),
                    "tx_average": sum(tx) / len(tx) if tx else None,
                    "tx_peak": max(values("tx_max"), default=None),
                    "online_samples": sum(int(p["online_count"]) for p in points),
                    "sample_count": sum(int(p["sample_count"]) for p in points),
                    "cpu_pressure_average": sum(pressure) / len(pressure) if pressure else None,
                    "cpu_pressure_peak": max(values("cpu_pressure_max"), default=None),
                    "retransmits_average": sum(retransmits) / len(retransmits) if retransmits else None,
                    "retransmits_peak": max(values("retransmits_max"), default=None),
                    "network_drops_peak": max(values("network_drops_max"), default=None),
                    "softnet_drops_peak": max(values("softnet_drops_max"), default=None),
                    "softnet_squeezed_peak": max(values("softnet_squeezed_max"), default=None),
                    "listen_drops_peak": max(values("listen_drops_max"), default=None),
                    "conntrack_peak": max(values("conntrack_max_percent"), default=None),
                    "warning_samples": sum(value > 0 for value in warning_scores),
                    "critical_samples": sum(value >= 2 for value in warning_scores),
                    "warning_peak": max(values("warning_max"), default=None),
                })
            return sorted(summaries, key=lambda x: x["zone_id"])

        summaries = summarize(series)
        if range_name == "1h":
            last_hour_summaries = summaries
        else:
            last_hour: dict[str, dict[str, Any]] = {}
            for row in self.store.zone_telemetry(end_ms - 60 * 60 * 1000, 30):
                zone_id = str(row["zone_id"])
                item = last_hour.setdefault(zone_id, {
                    "zone_id": zone_id,
                    "name": zone_meta.get(zone_id, {}).get("name", zone_id),
                    "alias": zone_meta.get(zone_id, {}).get("node_alias") or zone_id,
                    "address": (zone_meta.get(zone_id, {}).get("observed_ipv4")
                                or zone_meta.get(zone_id, {}).get("address")),
                    "label": zone_meta.get(zone_id, {}).get("name"),
                    "role": zone_meta.get(zone_id, {}).get("role"),
                    "points": [],
                })
                item["points"].append({key: row[key] for key in row.keys() if key != "zone_id"})
            last_hour_summaries = summarize(last_hour)
        bounds = self.store.zone_telemetry_bounds()
        return {
            "range": range_name, "start_ms": start_ms, "end_ms": end_ms,
            "bucket_seconds": bucket_seconds, "retention_days": self.retention_days,
            "telemetry_interval_ms": self.interval_seconds * 1000,
            "stale_after_ms": max(90_000, self.interval_seconds * 3_000),
            "coverage": self.store.telemetry_coverage(
                end_ms, max(90_000, self.interval_seconds * 3_000)
            ),
            "oldest_sample_ms": bounds["oldest"], "newest_sample_ms": bounds["newest"],
            "series": sorted(series.values(), key=lambda x: x["zone_id"]),
            "summaries": summaries,
            "last_hour_summaries": last_hour_summaries,
        }
