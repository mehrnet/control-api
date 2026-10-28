from __future__ import annotations

import ipaddress
import hashlib
import json
import math
import re
import socket
import urllib.parse
import urllib.request
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from .store import Store
from .ports import AGENT_API_PORT
from .topology import customer_port
from .edge_lifecycle import EdgeLifecycleService
from .zone_policy import edge_eligible


# Agent heartbeats are frequent. Keeping a generous three-minute window avoids
# routing churn during a short controller/network hiccup while ensuring a
# genuinely unreachable server is not selected by the next plan.
ZONE_HEARTBEAT_MAX_AGE_SECONDS = 180
ROUTE_MOVEMENT_COOLDOWN_SECONDS = 15 * 60
ROUTE_MOVEMENT_BUDGET_RATIO = 0.10
# Native 3x-ui workers use these ports for their own web/subscription plane.
# Inbounds on them remain routed to the retained external master until worker
# control ports are moved and the listener can be cloned safely.
XUI_WORKER_RESERVED_PORTS = frozenset({2053, 2096})


def _zone_is_routable(zone: dict[str, Any], now: datetime | None = None) -> bool:
    """Reject only zones with a known, stale agent heartbeat.

    Legacy/unseen zones without a heartbeat remain eligible. Once a zone has
    reported, a stale heartbeat is strong evidence that assigning new customer
    traffic to it is unsafe.
    """
    if not edge_eligible(zone):
        return False
    raw = zone.get("last_heartbeat_at")
    if not raw:
        return True
    try:
        observed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return False
    current = now or datetime.now(timezone.utc)
    return (current - observed.astimezone(timezone.utc)).total_seconds() <= ZONE_HEARTBEAT_MAX_AGE_SECONDS


def _relay_is_reachable(zone: dict[str, Any], report: dict[str, Any] | None) -> bool:
    # A confirmed ingress failure remains excluded until a successful probe.
    # Expiring negative evidence silently re-admitted blocked relays after 90s.
    # Missing data remains unknown for legacy nodes; it is not recovery evidence.
    if not report:
        return True
    # Customer-facing path probes are the routing authority. SSH remains an
    # administrative diagnostic and may be filtered or degraded independently
    # of the actual Xray data plane.
    if "path_authoritative" in report:
        if report.get("path_authoritative") and (
            report.get("path_ok") is not None
            and not report.get("path_ok")
            and int(report.get("path_consecutive_failures") or 0) >= 3
        ):
            return False
        return True
    # Agent reachability plus authoritative ICMP success proves that the path
    # is live even when SSH authentication or host-key validation fails.  SSH
    # is an administrative signal, not a customer data-plane protocol.
    path_proven = bool(report.get("agent_ok")) and (
        not report.get("icmp_authoritative") or report.get("icmp_ok") is not False
    )
    if (not path_proven and not report.get("ssh_ok")
            and int(report.get("consecutive_failures") or 0) >= 3):
        return False
    if (
        report.get("icmp_authoritative")
        and report.get("icmp_ok") is not None
        and not report.get("icmp_ok")
        and int(report.get("icmp_consecutive_failures") or 0) >= 3
    ):
        return False
    age_ms = int(time.time() * 1000) - int(report.get("checked_at_ms") or 0)
    if age_ms > 90_000:
        return True
    return (path_proven or bool(report.get("ssh_ok"))
            or int(report.get("consecutive_failures") or 0) < 3)


def _route_host(zone_id: str) -> str | None:
    match = re.fullmatch(r"relay(\d+)", zone_id)
    return f"route{int(match.group(1))}.o3.w4r.app" if match else None


def _node_host(zone: dict[str, Any], legacy_route: int | None = None) -> str | None:
    alias = str(zone.get("node_alias") or "").strip().lower()
    if len(alias) == 4 and alias.isalnum():
        return f"n-{alias}.o3.w4r.app"
    if legacy_route is not None:
        return f"route{legacy_route}.o3.w4r.app"
    return _route_host(str(zone.get("zone_id") or ""))


def _target_endpoint(zone: dict[str, Any]) -> tuple[str, int]:
    parsed = urllib.parse.urlsplit(zone["api_url"])
    for host in (parsed.hostname, zone.get("observed_ipv4"), zone.get("address")):
        if not host:
            continue
        try:
            address = ipaddress.ip_address(str(host))
        except ValueError:
            try:
                address = ipaddress.ip_address(socket.gethostbyname(str(host)))
            except (OSError, ValueError):
                continue
        if address.version == 4:
            return str(address), parsed.port or AGENT_API_PORT
    raise ValueError(f"zone {zone.get('zone_id')} has no usable IPv4 endpoint")


def _coalesced_group_keys(identity_sets: list[set[str]]) -> list[str]:
    """Return one stable group key for items connected by any DNS identity."""
    parent = list(range(len(identity_sets)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left, right = find(left), find(right)
        if left != right:
            parent[right] = left

    owners: dict[str, int] = {}
    for index, identities in enumerate(identity_sets):
        for identity in identities:
            if identity in owners:
                union(index, owners[identity])
            else:
                owners[identity] = index
    component_keys: dict[int, set[str]] = defaultdict(set)
    for index, identities in enumerate(identity_sets):
        component_keys[find(index)].update(identities)
    return [min(component_keys[find(index)]) for index in range(len(identity_sets))]


def _min_cost_physical_assignment(items: list[dict[str, Any]], physical_ids: list[str],
                                  host_limit: int, pair_limits: dict[str, int],
                                  cost) -> dict[int, str]:
    """Solve the capacitated host→(relay,physical)→physical assignment exactly."""
    source = 0
    host_offset = 1
    pair_keys = sorted({(item["relay_zone"], physical) for item in items for physical in physical_ids})
    pair_offset = host_offset + len(items)
    physical_offset = pair_offset + len(pair_keys)
    sink = physical_offset + len(physical_ids)
    graph: list[list[list[Any]]] = [[] for _ in range(sink + 1)]

    def edge(left: int, right: int, capacity: int, weight: int, marker=None) -> None:
        forward = [right, len(graph[right]), capacity, weight, marker]
        backward = [left, len(graph[left]), 0, -weight, None]
        graph[left].append(forward)
        graph[right].append(backward)

    pair_nodes = {key: pair_offset + index for index, key in enumerate(pair_keys)}
    physical_nodes = {physical: physical_offset + index for index, physical in enumerate(physical_ids)}
    for index, item in enumerate(items):
        host_node = host_offset + index
        edge(source, host_node, 1, 0)
        for physical in physical_ids:
            weight = cost(index, item["relay_zone"], physical)
            if weight is not None:
                edge(host_node, pair_nodes[(item["relay_zone"], physical)], 1,
                     int(round(weight * 100)), (index, physical))
    for (relay, physical), node in pair_nodes.items():
        # Parallel unit slots make concentration progressively more expensive
        # while preserving a strict relay→physical ceiling.
        for slot in range(pair_limits[relay]):
            edge(node, physical_nodes[physical], 1, slot * 400)
    for physical, node in physical_nodes.items():
        for slot in range(host_limit):
            edge(node, sink, 1, slot * 600)

    flow = 0
    while flow < len(items):
        distance = [10**30] * len(graph)
        previous: list[tuple[int, int] | None] = [None] * len(graph)
        distance[source] = 0
        # Bellman-Ford is intentionally used here: reverse residual edges have
        # negative cost, and this graph is tiny (at most a few hundred nodes).
        for _ in range(len(graph) - 1):
            changed = False
            for left, edges in enumerate(graph):
                if distance[left] == 10**30:
                    continue
                for edge_index, current in enumerate(edges):
                    right, _, capacity, weight, _ = current
                    if capacity and distance[left] + weight < distance[right]:
                        distance[right] = distance[left] + weight
                        previous[right] = (left, edge_index)
                        changed = True
            if not changed:
                break
        if previous[sink] is None:
            raise ValueError("balanced routing constraints are infeasible")
        node = sink
        while node != source:
            left, edge_index = previous[node]
            current = graph[left][edge_index]
            current[2] -= 1
            graph[node][current[1]][2] += 1
            node = left
        flow += 1

    selected: dict[int, str] = {}
    for index in range(len(items)):
        for current in graph[host_offset + index]:
            marker = current[4]
            if marker and current[2] == 0:
                selected[index] = marker[1]
                break
    if len(selected) != len(items):
        raise ValueError("routing solver produced an incomplete assignment")
    return selected


class RoutingOrchestrator:
    def __init__(self, store: Store, *, edge_promotion_enforced: bool = False):
        self.store = store
        self.edge_promotion_enforced = bool(edge_promotion_enforced)

    def _zone_is_eligible(self, zone: dict[str, Any]) -> bool:
        return (
            _zone_is_routable(zone)
            and EdgeLifecycleService.eligible(
                zone, enforced=self.edge_promotion_enforced,
            )
        )

    def build_replacement_plan(
        self, replacements: dict[str, str], *, source_plan_id: int | None = None,
    ) -> dict[str, Any]:
        """Clone a plan while strictly substituting named infrastructure zones.

        This is deliberately separate from the balancing planner. It is used
        for a like-for-like edge replacement where every customer hostname
        and leased port must remain untouched. Unrelated assignments retain
        their exact backend topology.
        """
        normalized = {
            str(source).strip(): str(target).strip()
            for source, target in replacements.items()
            if str(source).strip() and str(target).strip()
        }
        if not normalized:
            raise ValueError("strict replacement requires at least one zone mapping")
        if any(source == target for source, target in normalized.items()):
            raise ValueError("replacement source and target zones must differ")

        zones = {
            str(zone["zone_id"]): zone
            for zone in self.store.routable_zone_connections()
        }
        reachability = self.store.reachability()
        for source, target in normalized.items():
            target_zone = zones.get(target)
            if target_zone is None or not self._zone_is_eligible(target_zone):
                raise ValueError(f"replacement target {target} is not active and routable")
            source_zone = self.store.zone_record(source)
            if source_zone is None:
                raise ValueError(f"replacement source {source} does not exist")
            if str(source_zone.get("role")) != str(target_zone.get("role")):
                raise ValueError(
                    f"replacement {source}->{target} changes role "
                    f"{source_zone.get('role')}->{target_zone.get('role')}"
                )
            if not _relay_is_reachable(target_zone, reachability.get(target)):
                raise ValueError(f"replacement target {target} has no healthy customer path")
            if not _node_host(target_zone):
                raise ValueError(f"replacement target {target} has no managed DNS alias")

        source = self.store.routing_overview(source_plan_id)
        active = self.store.routing_overview()
        if not source.get("plan"):
            raise ValueError("replacement source plan does not exist")
        if not active.get("plan"):
            raise ValueError("there is no active route plan")
        active_rows = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in active.get("assignments") or []
        }

        def substitute(row: dict[str, Any]) -> dict[str, Any]:
            result = dict(row)
            edge = str(result.get("relay_zone") or "")
            backend = str(result.get("physical_zone") or "")
            if edge in normalized:
                target = normalized[edge]
                result["relay_zone"] = target
                result["route_host"] = _node_host(zones[target])
                # A direct physical edge owns its local backend. Peer and
                # external backends are independent and stay untouched.
                if backend == edge:
                    result["physical_zone"] = target
                result["latency_ms"] = 0.0
                result["loss_pct"] = 0.0
                result["score"] = 0.0
            elif backend in normalized:
                result["physical_zone"] = normalized[backend]
                result["latency_ms"] = 0.0
                result["loss_pct"] = 0.0
                result["score"] = 0.0
            return result

        assignments: list[dict[str, Any]] = []
        replaced = Counter()
        for historical in source.get("assignments") or []:
            key = (str(historical["panel_id"]), str(historical["host_id"]))
            current = active_rows.pop(key, None)
            if current is None:
                continue
            candidate = substitute({
                **historical,
                # Endpoint leases are immutable customer contracts even when
                # an older retained topology is the replacement baseline.
                "addresses": current.get("addresses") or historical.get("addresses") or [],
                "public_port": int(current["public_port"]),
            })
            before = (historical.get("relay_zone"), historical.get("physical_zone"))
            after = (candidate.get("relay_zone"), candidate.get("physical_zone"))
            if before != after:
                replaced[f"{before[0]}->{after[0]}"] += 1
            assignments.append(candidate)
        # Endpoints created after the retained baseline remain present, but
        # must also leave a source zone selected for replacement.
        for current in active_rows.values():
            candidate = substitute(current)
            before = (current.get("relay_zone"), current.get("physical_zone"))
            after = (candidate.get("relay_zone"), candidate.get("physical_zone"))
            if before != after:
                replaced[f"{before[0]}->{after[0]}"] += 1
            assignments.append(candidate)

        if not replaced:
            raise ValueError("selected source zones have no assignments in the source plan")

        source_plan = source["plan"]
        panel_distribution = {
            panel: dict(sorted(Counter(
                str(item["route_host"])
                for item in assignments if str(item["panel_id"]) == panel
            ).items()))
            for panel in sorted({str(item["panel_id"]) for item in assignments})
        }
        physical_load = Counter(
            str(item["physical_zone"]) for item in assignments
            if str(item.get("destination_type") or "physical") == "physical"
        )
        edge_load = Counter(str(item["relay_zone"]) for item in assignments)
        summary = {
            "kind": "strict-zone-replacement",
            "source_plan_id": int(source_plan["id"]),
            "replacements": normalized,
            "replacement_counts": dict(sorted(replaced.items())),
            "preserved_endpoint_leases": True,
            "subscription_endpoint_changes": 0,
            "managed_hosts": len(assignments),
            "dns_names": len({name for item in assignments for name in item["addresses"]}),
            "managed_moves": sum(replaced.values()),
            "relay_distribution": dict(sorted(edge_load.items())),
            "panel_relay_distribution": panel_distribution,
            "panel_route_distribution": panel_distribution,
            "physical_distribution": dict(sorted(physical_load.items())),
            "direct_distribution": dict(sorted(Counter(
                str(item["relay_zone"]) for item in assignments
                if str(item.get("path_mode") or "relay") == "direct"
            ).items())),
            "external_hosts": sum(
                str(item.get("destination_type") or "physical") == "external"
                for item in assignments
            ),
        }
        plan_id = self.store.save_route_plan(
            int(source_plan["probe_run_id"]), int(source_plan["scan_id"]),
            assignments, summary,
        )
        return self.store.routing_overview(plan_id)

    def _apply_movement_policy(
        self, assignments: list[dict[str, Any]], previous_by_host: dict[tuple[str, str], dict[str, Any]],
        relay_zones: dict[str, dict[str, Any]], physical_zones: dict[str, dict[str, Any]],
    ) -> dict[str, int]:
        """Bound non-emergency route churn while always evacuating dead paths."""
        now_ms = int(time.time() * 1000)
        cooldown_ms = ROUTE_MOVEMENT_COOLDOWN_SECONDS * 1000
        raw = self.store.controller_setting("route_movement_timestamps", {})
        moved_at = raw if isinstance(raw, dict) else {}
        candidates: list[tuple[dict[str, Any], dict[str, Any], str]] = []
        emergency = 0
        fields = (
            "relay_zone", "route_host", "physical_zone", "public_port", "path_mode",
            "latency_ms", "loss_pct", "score",
        )
        for current in assignments:
            key = (str(current["panel_id"]), str(current["host_id"]))
            old = previous_by_host.get(key)
            if not old or all(old.get(field) == current.get(field) for field in fields[:5]):
                continue
            compatible = (
                str(old.get("destination_type") or "physical")
                == str(current.get("destination_type") or "physical")
                and old.get("destination_address") == current.get("destination_address")
                and old.get("destination_port") == current.get("destination_port")
            )
            old_relay = str(old.get("relay_zone") or "")
            old_physical = str(old.get("physical_zone") or "")
            old_path = str(old.get("path_mode") or "relay")
            new_path = str(current.get("path_mode") or "relay")
            ingress_healthy = (
                old_relay in physical_zones if old_path == "direct"
                else old_relay in relay_zones
            )
            backend_healthy = (
                old_physical.startswith("external:") or old_physical in physical_zones
            )
            # Restoring the relay fabric after direct fallback is an outage
            # recovery, not routine balancing.  Throttling this transition
            # leaves the fleet split across plan generations and makes panel
            # nodes appear connected while their route maps are stale.
            emergency_path_recovery = old_path == "direct" and new_path == "relay"
            if (not compatible or not ingress_healthy or not backend_healthy
                    or emergency_path_recovery):
                emergency += 1
                continue
            candidates.append((current, old, f"{key[0]}|{key[1]}"))

        budget = max(1, math.ceil(len(assignments) * ROUTE_MOVEMENT_BUDGET_RATIO))
        allowed = suppressed = 0
        for current, old, key in sorted(
            candidates, key=lambda item: (float(item[0].get("score") or 0), item[2])
        ):
            recent = now_ms - int(moved_at.get(key) or 0) < cooldown_ms
            if recent or allowed >= budget:
                for field in fields:
                    if field in old:
                        current[field] = old[field]
                suppressed += 1
                continue
            moved_at[key] = now_ms
            allowed += 1
        active = {f"{row['panel_id']}|{row['host_id']}" for row in assignments}
        self.store.save_controller_setting(
            "route_movement_timestamps",
            {key: value for key, value in moved_at.items() if key in active},
        )
        return {
            "movement_budget": budget, "moves_allowed": allowed,
            "moves_suppressed": suppressed, "emergency_moves": emergency,
            "movement_cooldown_seconds": ROUTE_MOVEMENT_COOLDOWN_SECONDS,
        }

    def run_probes(self, samples: int = 7, timeout_ms: int = 1500) -> dict[str, Any]:
        if not 3 <= samples <= 20:
            raise ValueError("samples must be between 3 and 20")
        if not 100 <= timeout_ms <= 5000:
            raise ValueError("timeout_ms must be between 100 and 5000")
        zones = [
            zone for zone in self.store.routable_zone_connections()
            if self._zone_is_eligible(zone)
        ]
        reachability = self.store.reachability()
        relays = [zone for zone in zones if zone["role"] == "relay" and _node_host(zone)
                  and _relay_is_reachable(zone, reachability.get(str(zone["zone_id"])))]
        physical = [zone for zone in zones if zone["role"] == "physical" and zone["node_number"] is not None]
        inventory = self.store.routing_inventory()
        external = []
        seen_external = set()
        for inbound in inventory["inbounds"]:
            if (inbound.get("panel_type") != "xui"
                    or (
                        inbound.get("xui_node_mode", "external") == "native"
                        and int(inbound.get("port") or 0) not in XUI_WORKER_RESERVED_PORTS
                    )
                    or not inbound.get("external_target")):
                continue
            target_id = f"external:{inbound['panel_id']}:{int(inbound['inbound_number']):02d}"
            if target_id in seen_external:
                continue
            seen_external.add(target_id)
            try:
                address = str(ipaddress.ip_address(inbound["external_target"]))
            except ValueError:
                address = socket.gethostbyname(inbound["external_target"])
            external.append({"id": target_id, "address": address, "port": int(inbound["port"])})
        if not relays or not (physical or external):
            raise ValueError("at least one relay and one physical or external destination are required")
        run_id = self.store.begin_probe_run(samples, timeout_ms)
        targets = []
        for zone in physical:
            address, port = _target_endpoint(zone)
            targets.append({"id": zone["zone_id"], "address": address, "port": port})
        targets.extend(external)
        if len(targets) > 64:
            raise ValueError("probe target limit exceeded; split external inventory into fewer than 64 destinations")

        def execute(source: dict[str, Any]) -> tuple[str, list[dict[str, Any]], str | None]:
            parsed_source = urllib.parse.urlsplit(source["api_url"])
            try:
                with socket.create_connection(
                    (parsed_source.hostname or source["address"], parsed_source.port or AGENT_API_PORT), 2
                ):
                    pass
            except OSError as exc:
                return source["zone_id"], [], str(exc)
            body = json.dumps({
                "job_id": f"probe-{run_id}-{source['zone_id']}",
                "samples": samples,
                "timeout_ms": timeout_ms,
                "parallelism": min(16, len(targets)),
                "targets": targets,
            }).encode()
            request = urllib.request.Request(
                source["api_url"].rstrip("/") + "/v1/probes", data=body, method="POST",
                headers={"Authorization": "Bearer " + source["api_token"],
                         "Content-Type": "application/json"},
            )
            try:
                total_timeout = min(30, math.ceil(samples * timeout_ms / 1000) + 5)
                with urllib.request.urlopen(request, timeout=total_timeout) as response:
                    value = json.load(response)
                return source["zone_id"], value.get("results") or [], None
            except Exception as exc:
                return source["zone_id"], [], str(exc)

        failures = []
        with ThreadPoolExecutor(max_workers=min(16, len(relays))) as executor:
            futures = [executor.submit(execute, relay) for relay in relays]
            for future in as_completed(futures):
                source_id, results, error = future.result()
                by_target = {result["id"]: result for result in results}
                if error:
                    failures.append(f"{source_id}: {error}")
                for target in targets:
                    result = by_target.get(target["id"], {
                        "sent": samples, "received": 0, "loss_pct": 100,
                        "error": error or "target result missing",
                    })
                    self.store.save_probe_result(run_id, source_id, target["id"], result)
        status = "degraded" if failures else "ok"
        self.store.finish_probe_run(run_id, status, "\n".join(failures) or None)
        return {"run_id": run_id, "status": status, "failures": failures,
                "results": self.store.probe_results(run_id)}

    def build_plan(self, probe_run_id: int | None = None, *,
                   rebalance: bool = False) -> dict[str, Any]:
        run = self.store.latest_probe_run() if probe_run_id is None else {"id": probe_run_id}
        if not run:
            raise ValueError("no usable probe run; run probes first")
        probe_run_id = int(run["id"])
        probes = self.store.probe_results(probe_run_id)
        matrix = {
            (row["source_zone"], row["target_zone"]): row
            for row in probes if row["received"] > 0 and row["median_ms"] is not None
        }
        zones = [
            zone for zone in self.store.routable_zone_connections()
            if self._zone_is_eligible(zone)
        ]
        zones_by_id = {str(zone["zone_id"]): zone for zone in zones}
        route_bindings = self.store.route_bindings()
        reachability = self.store.reachability()
        direct_bindings = [
            binding for binding in route_bindings
            if binding.get("role") == "physical"
            and str(binding.get("target_zone")) in zones_by_id
            and _relay_is_reachable(
                zones_by_id[str(binding.get("target_zone"))],
                reachability.get(str(binding.get("target_zone"))),
            )
        ]
        bound_physical_ids = {
            str(binding["target_zone"]) for binding in direct_bindings
        }
        relay_zones = {
            zone["zone_id"]: zone for zone in zones
            if zone["role"] == "relay" and _node_host(zone)
            and _relay_is_reachable(zone, reachability.get(str(zone["zone_id"])))
            and any(key[0] == zone["zone_id"] for key in matrix)
        }
        physical_zones = {
            zone["zone_id"]: zone for zone in zones
            if zone["role"] == "physical" and zone["node_number"] is not None
            and (
                zone["zone_id"] in bound_physical_ids
                or any(key[1] == zone["zone_id"] for key in matrix)
            )
        }
        direct_routes = {
            str(binding["target_zone"]): int(binding["route_number"])
            for binding in route_bindings
            if binding.get("role") == "physical"
        }
        # Once at least one explicitly selected ingress relay exists, managed
        # traffic must use the relay fabric. Legacy route bindings remain as
        # compatibility DNS, but must not silently bypass the active relay set.
        if relay_zones:
            direct_routes = {}
        inventory = self.store.routing_inventory()
        native_xui_registered = self.store.native_xui_registered_zones()
        inbound_by_tag = {
            (row["panel_id"], row["tag"]): row for row in inventory["inbounds"]
        }
        desired_managed_hosts = self.store.desired_managed_host_keys()
        managed = []
        excluded = Counter()
        for host in inventory["hosts"]:
            payload = json.loads(host["payload"])
            host_key = (str(host["panel_id"]), str(host["host_id"]))
            if payload.get("is_disabled") and host_key not in desired_managed_hosts:
                excluded["disabled"] += 1
                continue
            inbound = inbound_by_tag.get((host["panel_id"], host["inbound_tag"]))
            if not inbound:
                excluded["missing_inbound"] += 1
                continue
            addresses = sorted({part.strip() for part in (host["address"] or "").split(",") if part.strip()})
            if not addresses:
                excluded["missing_address"] += 1
                continue
            routable = True
            for address in addresses:
                try:
                    ipaddress.ip_address(address)
                    # Literal addresses cannot participate in the Cloudflare
                    # CNAME layer, even when globally routable.
                    routable = False
                except ValueError:
                    pass
            if not routable:
                excluded["non_dns_address"] += 1
                continue
            managed.append({
                "panel_id": host["panel_id"], "host_id": host["host_id"],
                "remark": host["remark"], "addresses": addresses,
                "address_key": "|".join(addresses), "inbound_tag": host["inbound_tag"],
                "core_id": inbound["core_id"], "inbound_number": int(inbound["inbound_number"]),
                "panel_number": int(inbound["panel_number"]),
                "o3_slot": int(inbound["o3_slot"]),
                "o3_cell_id": str(inbound["o3_cell_id"]),
                "o3_cluster_id": str(inbound["o3_cluster_id"]),
                "destination_type": (
                    "external" if inbound.get("panel_type") == "xui"
                    and (
                        inbound.get("xui_node_mode", "external") != "native"
                        or int(inbound.get("port") or 0) in XUI_WORKER_RESERVED_PORTS
                    )
                    else "physical"
                ),
                "destination_address": inbound.get("external_target"),
                "destination_port": int(inbound["port"]),
                "destination_slot": inbound.get("external_slot"),
                "allowed_physical_zones": (
                    sorted(
                        set(str(value) for value in json.loads(
                            inbound.get("xui_node_zone_ids") or "[]"
                        ))
                        & native_xui_registered.get(str(inbound["panel_id"]), set())
                    ) or ["__no_registered_native_worker__"]
                    if inbound.get("panel_type") == "xui"
                    and inbound.get("xui_node_mode", "external") == "native"
                    and int(inbound.get("port") or 0) not in XUI_WORKER_RESERVED_PORTS
                    else []
                ),
            })
        if not managed:
            summary = {
                "managed_hosts": 0, "dns_names": 0, "excluded": dict(excluded),
                "relay_limit": 0, "physical_limit": 0, "pair_limits": {},
                "relay_distribution": {}, "relay_dns_distribution": {},
                "panel_relay_distribution": {}, "managed_moves": 0,
                "physical_distribution": {}, "external_hosts": 0,
                "direct_distribution": {}, "pair_distribution": {},
            }
            plan_id = self.store.save_route_plan(
                probe_run_id, inventory["scan_id"], [], summary
            )
            return self.store.routing_overview(plan_id)
        if not relay_zones and not direct_bindings:
            raise ValueError("no healthy relay paths or direct route bindings")

        previous = self.store.routing_overview().get("assignments") or []
        previous_by_host = {(row["panel_id"], row["host_id"]): row for row in previous}
        managed_by_host = {
            (row["panel_id"], str(row["host_id"])): row
            for row in self.store.managed_hosts()
        }
        lease_reader = getattr(self.store, "endpoint_leases", lambda: [])
        leases_by_host = {
            (row["panel_id"], str(row["host_id"])): row
            for row in lease_reader()
        }

        def stable_public_port(item: dict[str, Any], fallback: int) -> int:
            """Keep every customer's public endpoint stable across role changes."""
            lease = leases_by_host.get((item["panel_id"], str(item["host_id"])))
            try:
                leased_port = int((lease or {})["public_port"])
            except (KeyError, TypeError, ValueError):
                leased_port = 0
            if 10000 <= leased_port <= 59999:
                return leased_port
            current = managed_by_host.get((item["panel_id"], str(item["host_id"])))
            try:
                port = int((current or {})["managed_payload"]["port"])
            except (KeyError, TypeError, ValueError):
                previous = previous_by_host.get(
                    (item["panel_id"], str(item["host_id"])),
                )
                try:
                    port = int((previous or {})["public_port"])
                except (KeyError, TypeError, ValueError):
                    return fallback
            return port if 10000 <= port <= 59999 else fallback
        def dns_identities(item: dict[str, Any]) -> set[str]:
            # Every host/inbound gets an additive O3 alias. Existing public
            # names are only used to select the Cloudflare zone and are never
            # the routing failure domain.
            return {f"host:{item['panel_id']}:{item['host_id']}"}

        group_keys = _coalesced_group_keys([dns_identities(item) for item in managed])
        for item, group_key in zip(managed, group_keys):
            item["address_key"] = group_key
        group_members = {
            group: [item for item in managed if item["address_key"] == group]
            for group in {item["address_key"] for item in managed}
        }
        groups = sorted(
            group_members,
            key=lambda group: (
                0 if any(
                    (item["panel_id"], str(item["host_id"])) in managed_by_host
                    for item in group_members[group]
                ) else 1,
                -len(group_members[group]), group,
            ),
        )

        # Direct routes are independent ingress failure domains. Select the
        # route first, per panel, then use the server currently bound to that
        # route as the backend. This guarantees that a panel consumes every
        # available route before any route is reused. The old implementation
        # selected a backend globally and only derived a route afterwards,
        # which could place nearly every host in one panel behind one route.
        if direct_bindings and not relay_zones:
            ordered_bindings = []
            duplicate_bindings = []
            seen_targets: set[str] = set()
            for binding in sorted(direct_bindings, key=lambda row: int(row["route_number"])):
                target = str(binding["target_zone"])
                if target in seen_targets:
                    duplicate_bindings.append(binding)
                else:
                    ordered_bindings.append(binding)
                    seen_targets.add(target)
            ordered_bindings.extend(duplicate_bindings)

            route_load: Counter[int] = Counter()
            target_load: Counter[str] = Counter()
            panel_route_load: Counter[tuple[str, int]] = Counter()
            panel_target_load: Counter[tuple[str, str]] = Counter()
            assignments: list[dict[str, Any]] = []
            healthy_target_by_host = {
                _node_host(
                    physical_zones[str(binding["target_zone"])],
                    int(binding["route_number"]),
                ): str(binding["target_zone"])
                for binding in ordered_bindings
            }

            def current_direct_ingress(item: dict[str, Any]) -> str:
                current = managed_by_host.get((item["panel_id"], str(item["host_id"])))
                if current:
                    desired = next(
                        (snapshot.get("desired_target") for snapshot in current["dns_snapshots"]
                         if snapshot.get("desired_target")),
                        None,
                    )
                    if desired in healthy_target_by_host:
                        return healthy_target_by_host[desired]
                previous = previous_by_host.get(
                    (item["panel_id"], str(item["host_id"])),
                    {},
                )
                previous_zone = str(previous.get("relay_zone") or "")
                return previous_zone if previous_zone in physical_zones else ""

            for group in groups:
                members = sorted(
                    group_members[group],
                    key=lambda row: (
                        str(row["panel_id"]), int(row["inbound_number"]), str(row["host_id"])
                    ),
                )
                member_panels = sorted({str(item["panel_id"]) for item in members})
                constrained = [
                    set(item.get("allowed_physical_zones") or [])
                    for item in members if item["destination_type"] == "physical"
                    and item.get("allowed_physical_zones")
                ]
                allowed_targets = set.intersection(*constrained) if constrained else set()
                member_bindings = [
                    binding for binding in ordered_bindings
                    if not allowed_targets or str(binding["target_zone"]) in allowed_targets
                ]
                if not member_bindings:
                    raise ValueError(
                        f"no direct route targets a selected native worker for {group}"
                    )
                # Keep an existing healthy direct ingress pinned. During an
                # outage only groups owned by the failed server should move;
                # globally reshuffling every healthy hostname creates needless
                # DNS churn and connection loss during incident recovery.
                previous_ingress = {
                    current_direct_ingress(item)
                    for item in members
                }
                previous_ingress.discard("")
                preserved_binding = None
                if len(previous_ingress) == 1 and not rebalance:
                    previous_zone = next(iter(previous_ingress))
                    preserved_binding = next(
                        (binding for binding in member_bindings
                         if str(binding["target_zone"]) == previous_zone),
                        None,
                    )
                route_floor = min(
                    sum(panel_route_load[(panel, int(binding["route_number"]))]
                        for panel in member_panels)
                    for binding in member_bindings
                )
                candidates = [
                    binding for binding in member_bindings
                    if sum(panel_route_load[(panel, int(binding["route_number"]))]
                           for panel in member_panels) == route_floor
                ]
                seed = int.from_bytes(
                    hashlib.sha256("|".join(member_panels).encode()).digest()[:4], "big"
                )
                rank = {
                    int(binding["route_number"]): (index - seed) % len(member_bindings)
                    for index, binding in enumerate(member_bindings)
                }
                selected_binding = preserved_binding or min(
                    candidates,
                    key=lambda binding: (
                        sum(panel_target_load[(panel, str(binding["target_zone"]))]
                            for panel in member_panels),
                        route_load[int(binding["route_number"])],
                        target_load[str(binding["target_zone"])],
                        rank[int(binding["route_number"])],
                    ),
                )
                route_number = int(selected_binding["route_number"])
                ingress_zone = str(selected_binding["target_zone"])
                ingress = physical_zones.get(ingress_zone)
                if ingress is None:
                    raise ValueError(f"route{route_number} targets unavailable server {ingress_zone}")
                route_host = _node_host(ingress, route_number)
                route_load[route_number] += 1
                target_load[ingress_zone] += len(members)
                for panel in member_panels:
                    panel_route_load[(panel, route_number)] += 1
                    panel_target_load[(panel, ingress_zone)] += 1

                for item in members:
                    if item["destination_type"] == "external":
                        slot = item.get("destination_slot")
                        if slot is None or not 0 <= int(slot) <= 9:
                            raise ValueError(
                                f"external panel {item['panel_id']} has no valid destination slot"
                            )
                        computed_port = customer_port(
                            item["o3_cluster_id"], int(slot), item["o3_slot"],
                            item["inbound_number"],
                        )
                        public_port = stable_public_port(item, computed_port)
                        physical_zone = f"external:{item['panel_id']}"
                    else:
                        digit = int(ingress["node_number"])
                        computed_port = customer_port(
                            item["o3_cluster_id"], digit, item["o3_slot"],
                            item["inbound_number"],
                        )
                        public_port = stable_public_port(item, computed_port)
                        physical_zone = ingress_zone
                    assignment = {
                        key: value for key, value in item.items()
                        if key not in {"address_key", "panel_number", "o3_slot", "relay_zone"}
                    }
                    assignment.update({
                        # For a direct path this field identifies the ingress
                        # server bound to routeN; no relay participates.
                        "relay_zone": ingress_zone,
                        "route_host": route_host,
                        "physical_zone": physical_zone,
                        "public_port": public_port,
                        "path_mode": "direct",
                        "latency_ms": 0.0,
                        "loss_pct": 0.0,
                        "score": 0.0,
                    })
                    assignments.append(assignment)

            movement = self._apply_movement_policy(
                assignments, previous_by_host, relay_zones, physical_zones
            )
            managed_moves = sum(
                bool(current := managed_by_host.get((item["panel_id"], str(item["host_id"]))))
                and next((snapshot.get("desired_target") for snapshot in current["dns_snapshots"]
                          if snapshot.get("desired_target")), None) != item["route_host"]
                for item in assignments
            )
            panel_route_distribution = {
                panel: dict(sorted(Counter(
                    item["route_host"] for item in assignments if item["panel_id"] == panel
                ).items()))
                for panel in sorted({item["panel_id"] for item in assignments})
            }
            physical_load = Counter(
                item["physical_zone"] for item in assignments
                if item["destination_type"] == "physical"
            )
            summary = {
                "managed_hosts": len(assignments), "dns_names": len(groups),
                "excluded": dict(excluded), "relay_limit": 0,
                "physical_limit": max(physical_load.values(), default=0), "pair_limits": {},
                "relay_distribution": {
                    f"direct:{target}": count for target, count in sorted(target_load.items())
                },
                "relay_dns_distribution": {
                    f"route{number}": count for number, count in sorted(route_load.items())
                },
                "panel_relay_distribution": panel_route_distribution,
                "panel_route_distribution": panel_route_distribution,
                "managed_moves": managed_moves,
                "physical_distribution": dict(sorted(physical_load.items())),
                "external_hosts": sum(
                    item["destination_type"] == "external" for item in assignments
                ),
                "direct_distribution": dict(sorted(target_load.items())),
                "pair_distribution": {},
                "rebalance_requested": bool(rebalance),
                **movement,
            }
            plan_id = self.store.save_route_plan(
                probe_run_id, inventory["scan_id"], assignments, summary
            )
            return self.store.routing_overview(plan_id)

        relay_ids = sorted(relay_zones)
        physical_ids = sorted(physical_zones, key=lambda zid: int(physical_zones[zid]["node_number"]))
        relay_limit = math.ceil(len(groups) / len(relay_ids))
        relay_load: Counter[str] = Counter()
        relay_host_load: Counter[str] = Counter()
        panel_relay_load: Counter[tuple[str, str]] = Counter()
        group_relay: dict[str, str] = {}

        def managed_relay(item: dict[str, Any]) -> str | None:
            current = managed_by_host.get((item["panel_id"], str(item["host_id"])))
            if not current:
                return None
            target = next(
                (snapshot.get("desired_target") for snapshot in current["dns_snapshots"]
                 if snapshot.get("desired_target")),
                None,
            )
            return next(
                (relay for relay in relay_ids if _node_host(relay_zones[relay]) == target),
                None,
            )

        def managed_physical(item: dict[str, Any]) -> str | None:
            if item["destination_type"] != "physical":
                return None
            # Public ports are permanent customer-facing leases. Their legacy
            # routing digit must never pin an assignment to a physical server:
            # the agent's peer map is allowed to move the backend underneath
            # the unchanged hostname and port. Keep the previous healthy
            # backend sticky, but release that pin as soon as the backend is
            # draining or otherwise absent from the eligible physical pool.
            previous = previous_by_host.get(
                (item["panel_id"], str(item["host_id"])), {}
            ).get("physical_zone")
            allowed = set(item.get("allowed_physical_zones") or [])
            return str(previous) if previous in physical_zones and (
                not allowed or previous in allowed
            ) else None

        def path_cost(relay_id: str, physical_id: str) -> float:
            row = matrix.get((relay_id, physical_id))
            if not row:
                return 1_000_000
            return float(row["median_ms"]) + float(row["loss_pct"]) * 5 + float(row.get("p95_ms") or row["median_ms"]) * 0.05

        def item_target(item: dict[str, Any], physical_id: str | None = None) -> str:
            if item["destination_type"] == "external":
                return f"external:{item['panel_id']}:{item['inbound_number']:02d}"
            if physical_id is None:
                raise ValueError("physical destination requires a zone")
            return physical_id

        def relay_item_cost(relay_id: str, item: dict[str, Any]) -> float:
            if item["destination_type"] == "external":
                return path_cost(relay_id, item_target(item))
            allowed = set(item.get("allowed_physical_zones") or [])
            reachable = [
                path_cost(relay_id, physical) for physical in physical_ids
                if not allowed or physical in allowed
            ]
            return sum(reachable) / len(reachable) if reachable else 1_000_000

        # Existing healthy ingress placement is sticky. Capacity balancing is
        # used for new/orphaned groups only; removing a panel or completing a
        # DNS reconcile must never reshuffle unrelated live customer routes.
        # An unavailable relay naturally fails this lookup and is replanned.
        pending_groups = []
        for group in groups:
            members = group_members[group]
            member_panels = sorted({str(item["panel_id"]) for item in members})
            old_relays = Counter(
                managed_relay(item)
                or previous_by_host.get((item["panel_id"], item["host_id"]), {}).get("relay_zone")
                for item in members
            )
            old_relays.pop(None, None)
            valid_old_relays = {
                relay: count for relay, count in old_relays.items()
                if relay in relay_zones
            }
            if valid_old_relays:
                selected = min(
                    valid_old_relays,
                    key=lambda relay: (-valid_old_relays[relay], relay),
                )
                group_relay[group] = selected
                relay_load[selected] += 1
                relay_host_load[selected] += len(members)
                for panel in member_panels:
                    panel_relay_load[(panel, selected)] += 1
            else:
                pending_groups.append(group)

        for group in pending_groups:
            members = group_members[group]
            member_panels = sorted({str(item["panel_id"]) for item in members})
            # Per-panel diversity is the primary availability constraint. A
            # panel must use every healthy relay before reusing one, even when
            # that temporarily exceeds the ideal global bucket by one.
            panel_floor = min(
                sum(panel_relay_load[(panel, relay)] for panel in member_panels)
                for relay in relay_ids
            )
            diverse = [
                relay for relay in relay_ids
                if sum(panel_relay_load[(panel, relay)] for panel in member_panels) == panel_floor
            ]
            candidates = [relay for relay in diverse if relay_load[relay] < relay_limit] or diverse
            scored = []
            for relay in candidates:
                reachable = [relay_item_cost(relay, item) for item in members]
                if not reachable or all(value >= 1_000_000 for value in reachable):
                    continue
                projected = relay_host_load[relay] + len(members)
                target = math.ceil(len(managed) / len(relay_ids))
                score = sum(reachable) / len(reachable) + projected * 10
                score += max(0, projected - target) * 100
                # A panel should consume every healthy relay once before any
                # relay receives a second distinct DNS failure domain from it.
                # This dominates small latency differences while global load
                # and path health still break ties safely.
                score += sum(panel_relay_load[(panel, relay)] for panel in member_panels) * 10_000
                scored.append((score, relay))
            if not scored:
                raise ValueError(f"no healthy relay path for DNS group {group}")
            _, selected = min(scored)
            group_relay[group] = selected
            relay_load[selected] += 1
            relay_host_load[selected] += len(members)
            for panel in member_panels:
                panel_relay_load[(panel, selected)] += 1

        physical_items = [item for item in managed if item["destination_type"] == "physical"]
        if physical_items and not physical_ids:
            raise ValueError("probe run has no healthy relay-to-physical paths")
        pinned_physical_load = Counter(
            physical for item in physical_items if (physical := managed_physical(item))
        )
        host_limit = max(
            math.ceil(len(physical_items) / len(physical_ids)) if physical_ids else 0,
            max(pinned_physical_load.values(), default=0),
            max((
                sum(
                    set(item.get("allowed_physical_zones") or []) == {physical}
                    for item in physical_items
                )
                for physical in physical_ids
            ), default=0),
        )
        # A migration can constrain a new workload to a subset of workers
        # which already carry sticky assignments. Reserve capacity for both
        # the pinned occupants and the unpinned constrained workload. Without
        # this Hall-style subset bound, an otherwise valid native-node cutover
        # is rejected merely because the fleet-wide average is lower.
        constrained_sets = {
            frozenset(str(value) for value in item.get("allowed_physical_zones") or [])
            for item in physical_items if item.get("allowed_physical_zones")
        }
        for allowed in constrained_sets:
            eligible = allowed.intersection(physical_ids)
            if not eligible:
                continue
            occupied = sum(pinned_physical_load[physical] for physical in eligible)
            waiting = sum(
                managed_physical(item) is None
                and bool(item.get("allowed_physical_zones"))
                and set(item.get("allowed_physical_zones") or []).issubset(eligible)
                for item in physical_items
            )
            host_limit = max(host_limit, math.ceil((occupied + waiting) / len(eligible)))
        pinned_pair_load = Counter(
            (group_relay[item["address_key"]], physical)
            for item in physical_items if (physical := managed_physical(item))
        )
        pair_limits = {
            relay: max(
                math.ceil(sum(1 for item in physical_items if group_relay[item["address_key"]] == relay) / len(physical_ids)) + 1,
                max((count for (pair_relay, _), count in pinned_pair_load.items()
                     if pair_relay == relay), default=0),
            )
            for relay in relay_ids
        } if physical_ids else {}
        for relay in relay_ids:
            for allowed in constrained_sets:
                eligible = allowed.intersection(physical_ids)
                if not eligible:
                    continue
                occupied = sum(
                    pinned_pair_load[(relay, physical)] for physical in eligible
                )
                waiting = sum(
                    group_relay[item["address_key"]] == relay
                    and managed_physical(item) is None
                    and bool(item.get("allowed_physical_zones"))
                    and set(item.get("allowed_physical_zones") or []).issubset(eligible)
                    for item in physical_items
                )
                pair_limits[relay] = max(
                    pair_limits[relay],
                    math.ceil((occupied + waiting) / len(eligible)),
                )
        ordered = sorted(physical_items, key=lambda row: (row["address_key"], row["panel_id"], int(row["host_id"]) if row["host_id"].isdigit() else 10**9, row["host_id"]))
        solver_items = [{**item, "relay_zone": group_relay[item["address_key"]]} for item in ordered]

        def solver_cost(index: int, relay: str, physical: str) -> float | None:
            allowed = set(solver_items[index].get("allowed_physical_zones") or [])
            if allowed and physical not in allowed:
                return None
            value = path_cost(relay, physical)
            if value >= 1_000_000:
                return None
            pinned = managed_physical(solver_items[index])
            if pinned and physical != pinned:
                return None
            old = previous_by_host.get((solver_items[index]["panel_id"], solver_items[index]["host_id"]), {})
            return value - (2 if old.get("physical_zone") == physical else 0)

        selected = _min_cost_physical_assignment(
            solver_items, physical_ids, host_limit, pair_limits, solver_cost
        ) if solver_items else {}
        physical_load: Counter[str] = Counter()
        pair_load: Counter[tuple[str, str]] = Counter()
        assignments = []
        for index, item in enumerate(solver_items):
            relay = item["relay_zone"]
            physical = selected[index]
            score = solver_cost(index, relay, physical) or 0
            probe = matrix[(relay, physical)]
            digit = int(physical_zones[physical]["node_number"])
            computed_port = customer_port(
                item["o3_cluster_id"], digit, item["o3_slot"], item["inbound_number"],
            )
            public_port = stable_public_port(item, computed_port)
            direct_route = direct_routes.get(physical)
            assignment = {key: value for key, value in item.items() if key not in {"address_key", "panel_number", "o3_slot", "relay_zone"}}
            assignment.update({
                "relay_zone": relay,
                "route_host": _node_host(
                    physical_zones[physical], direct_route
                ) if direct_route is not None else _node_host(relay_zones[relay]),
                "physical_zone": physical, "public_port": public_port,
                "path_mode": "direct" if direct_route is not None else "relay",
                "latency_ms": 0.0 if direct_route is not None else float(probe["median_ms"]),
                "loss_pct": 0.0 if direct_route is not None else float(probe["loss_pct"]),
                "score": 0.0 if direct_route is not None else round(score, 3),
            })
            assignments.append(assignment)
            physical_load[physical] += 1
            if direct_route is None:
                pair_load[(relay, physical)] += 1

        for item in managed:
            if item["destination_type"] != "external":
                continue
            relay = group_relay[item["address_key"]]
            target = item_target(item)
            probe = matrix.get((relay, target))
            if not probe:
                raise ValueError(f"no healthy relay path for {target}")
            slot = item.get("destination_slot")
            if slot is None or not 0 <= int(slot) <= 9:
                raise ValueError(f"external panel {item['panel_id']} has no valid destination slot")
            computed_port = customer_port(
                item["o3_cluster_id"], int(slot), item["o3_slot"], item["inbound_number"],
            )
            public_port = stable_public_port(item, computed_port)
            assignment = {
                key: value for key, value in item.items()
                if key not in {"address_key", "panel_number", "o3_slot", "relay_zone"}
            }
            score = path_cost(relay, target)
            assignment.update({
                "relay_zone": relay, "route_host": _node_host(relay_zones[relay]),
                "physical_zone": f"external:{item['panel_id']}",
                "public_port": public_port,
                "latency_ms": float(probe["median_ms"]), "loss_pct": float(probe["loss_pct"]),
                "score": round(score, 3),
            })
            assignments.append(assignment)

        movement = self._apply_movement_policy(
            assignments, previous_by_host, relay_zones, physical_zones
        )
        managed_moves = sum(
            bool(current := managed_by_host.get((item["panel_id"], str(item["host_id"]))))
            and next((snapshot.get("desired_target") for snapshot in current["dns_snapshots"]
                      if snapshot.get("desired_target")), None) != item["route_host"]
            for item in assignments
        )
        panel_relay_distribution = {
            panel: dict(sorted(Counter(
                f"direct:{item['physical_zone']}"
                if item.get("path_mode") == "direct" else item["relay_zone"]
                for item in assignments if item["panel_id"] == panel
            ).items()))
            for panel in sorted({item["panel_id"] for item in assignments})
        }
        summary = {
            "managed_hosts": len(assignments), "dns_names": len(groups),
            "excluded": dict(excluded), "relay_limit": relay_limit,
            "physical_limit": host_limit, "pair_limits": pair_limits,
            "relay_distribution": dict(sorted(Counter(
                f"direct:{item['physical_zone']}"
                if item.get("path_mode") == "direct" else item["relay_zone"]
                for item in assignments
            ).items())),
            "relay_dns_distribution": dict(sorted(relay_load.items())),
            "panel_relay_distribution": panel_relay_distribution,
            "managed_moves": managed_moves,
            "physical_distribution": dict(sorted(physical_load.items())),
            "external_hosts": sum(item["destination_type"] == "external" for item in assignments),
            "direct_distribution": dict(sorted(Counter(
                item["physical_zone"] for item in assignments
                if item.get("path_mode") == "direct"
            ).items())),
            "pair_distribution": {f"{relay}->{physical}": count for (relay, physical), count in sorted(pair_load.items())},
            **movement,
        }
        plan_id = self.store.save_route_plan(
            probe_run_id, inventory["scan_id"], assignments, summary
        )
        return self.store.routing_overview(plan_id)

    def refresh(self, samples: int = 7, timeout_ms: int = 1500) -> dict[str, Any]:
        probe = self.run_probes(samples, timeout_ms)
        plan = self.build_plan(probe["run_id"])
        return {"probe": probe, **plan}
