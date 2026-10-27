from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class RadarImportServices:
    store: Any
    setting_key: str
    load_setting: Callable[[], dict[str, Any]]
    client_factory: Callable[[str, str], Any]
    current_config_probes: Callable[..., dict[str, str]]
    config_metadata: Callable[[dict[str, Any]], dict[str, Any]]
    resolve_endpoint: Callable[..., tuple[dict[str, Any], str, list[dict[str, Any]]]]


class RadarMonitoringImporter:
    """Materialize remote Radar checks without owning Radar history."""

    cursor_key = "radar.monitoring.import.cursor.v1"

    def __init__(self, services: RadarImportServices) -> None:
        self.services = services

    def run(self) -> dict[str, Any]:
        service = self.services
        store = service.store
        value = service.load_setting()
        if not value.get("enabled"):
            return {"enabled": False, "imported": 0}
        token = str(value.get("api_token") or "").strip()
        if not token:
            return {"enabled": True, "imported": 0, "reason": "token_missing"}

        client = service.client_factory(str(value["api_url"]), token)
        remote_probes = {
            str(item.get("id") or ""): item for item in client.probes()
        }
        subscriptions: dict[str, tuple[str, str]] = {}
        group_sources: dict[str, list[tuple[str, str]]] = {}
        for scope in value.get("scopes") or []:
            for panel_id, entry in dict(scope.get("subscriptions") or {}).items():
                if not isinstance(entry, dict):
                    continue
                group_id = str(entry.get("radar_group_id") or "")
                source_id = str(entry.get("probe_id") or "")
                if group_id and source_id:
                    subscriptions[source_id] = (str(panel_id), group_id)
                    group_sources.setdefault(group_id, []).append(
                        (source_id, str(panel_id))
                    )
        if not subscriptions:
            return {
                "enabled": True, "imported": 0,
                "reason": "no_subscription_registry",
            }
        config_to_panel = service.current_config_probes(
            list(remote_probes.values()), subscriptions, group_sources,
        )
        if not config_to_panel:
            return {
                "enabled": True, "imported": 0,
                "reason": "no_materialized_configs",
            }

        cursor = store.controller_setting(self.cursor_key, {})
        since_ms = int((cursor or {}).get("received_at_ms") or 0)
        if since_ms <= 0:
            since_ms = int(time.time() * 1000) - 15 * 60_000
        checks = client.checks(
            list(config_to_panel), since_ms=max(0, since_ms - 1_000),
        )
        node_names = {
            str(node.get("id") or ""): str(node.get("name") or "Radar node")
            for node in client.nodes()
        }
        endpoint_map: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
        for endpoint in store.vantage_probe_config().get("endpoints") or []:
            key = (
                str(endpoint.get("panel_id") or ""),
                str(endpoint.get("host") or "").lower(),
                int(endpoint.get("port") or 0),
            )
            endpoint_map.setdefault(key, []).append(endpoint)
        configured = {
            str(row.get("vantage_id") or ""): row
            for row in store.probe_vantages()
        }
        operators = dict(value.get("radar_operator_vantages") or {})
        batches: dict[tuple[str, int], list[dict[str, Any]]] = {}
        newest = since_ms
        for check in checks:
            probe_id = str(check.get("probe_id") or "")
            panel_id = config_to_panel.get(probe_id)
            node_id = str(check.get("node_id") or "")
            received_at = int(check.get("received_at") or 0)
            if not panel_id or not node_id or received_at <= 0:
                continue
            newest = max(newest, received_at)
            vantage_id = str(operators.get(node_id) or "")
            if not vantage_id:
                vantage_id = (
                    "radar-" + hashlib.sha256(node_id.encode()).hexdigest()[:16]
                )
                operators[node_id] = vantage_id
            if vantage_id not in configured:
                name = node_names.get(node_id, "Radar node")
                lower_name = name.lower()
                color = (
                    "blue" if "mci" in lower_name else
                    "yellow" if "mtn" in lower_name or "irancell" in lower_name
                    else "teal"
                )
                store.create_probe_vantage(
                    name=name, vantage_id=vantage_id, color=color,
                )
                configured[vantage_id] = {"vantage_id": vantage_id}
            metadata = service.config_metadata(remote_probes.get(probe_id) or {})
            candidates = endpoint_map.get((
                panel_id,
                str(metadata.get("endpoint_host") or "").lower(),
                int(metadata.get("endpoint_port") or 0),
            )) or []
            route, attribution_state, route_candidates = (
                service.resolve_endpoint(candidates)
            )
            metadata.update({
                "backend_alias": route.get("backend_alias"),
                "relay_zone": route.get("relay_zone"),
                "physical_zone": route.get("physical_zone"),
                "path_mode": route.get("path_mode"),
                "attribution_state": attribution_state,
                "route_candidates": [
                    {
                        key: candidate.get(key) for key in (
                            "backend_alias", "relay_zone", "physical_zone",
                            "path_mode",
                        )
                    }
                    for candidate in route_candidates
                ][:10] if attribution_state == "ambiguous" else [],
            })
            latency = check.get("latency_ms")
            batches.setdefault((vantage_id, received_at), []).append({
                "panel_id": panel_id, **metadata,
                "status": "ok" if check.get("ok") is True else "failed",
                "warm_ttfb_ms": (
                    float(latency) if isinstance(latency, (int, float)) else None
                ),
                "cold_ttfb_ms": None,
                "error": str(check.get("error") or "") or None,
                "target_url": str(check.get("target") or "") or None,
                "radar": {
                    "check_id": str(check.get("id") or ""),
                    "node_id": node_id,
                    "probe_id": probe_id,
                    "source_probe_id": metadata.get("radar_source_probe_id"),
                    "content_hash": metadata.get("content_hash"),
                },
            })

        imported = 0
        for (vantage_id, checked_at_ms), rows in batches.items():
            collapsed: dict[str, dict[str, Any]] = {}
            for row in rows:
                key = str(row.get("config_id") or "")
                previous = collapsed.get(key)
                if previous is None:
                    collapsed[key] = row
                    continue
                row_ok = row.get("status") == "ok"
                previous_ok = previous.get("status") == "ok"
                if row_ok and not previous_ok:
                    collapsed[key] = row
                elif row_ok and previous_ok:
                    latency = row.get("warm_ttfb_ms")
                    previous_latency = previous.get("warm_ttfb_ms")
                    if isinstance(latency, (int, float)) and (
                        not isinstance(previous_latency, (int, float))
                        or latency < previous_latency
                    ):
                        collapsed[key] = row
            rows = list(collapsed.values())
            store.save_probe_vantage_report(
                vantage_id=vantage_id, checked_at_ms=checked_at_ms,
                state="healthy", authoritative=True, suppressed_reason=None,
                duration_ms=None, controller_latency_ms=None,
                payload={"source": "radar", "xray_results": rows, "results": []},
                replace_snapshot=False,
            )
            imported += len(rows)
        if checks:
            value["radar_operator_vantages"] = operators
            store.save_controller_setting(service.setting_key, value)
            store.save_controller_setting(
                self.cursor_key, {"received_at_ms": newest},
            )
        return {
            "enabled": True, "imported": imported,
            "checks": len(checks), "through_ms": newest,
        }


__all__ = ["RadarImportServices", "RadarMonitoringImporter"]
