from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class RadarFlowServices:
    load_setting: Callable[[], dict[str, Any]]
    client_factory: Callable[[str, str], Any]
    current_config_probes: Callable[..., dict[str, str]]


def register_radar_operations(
    registry: OperationRegistry,
    *,
    services: RadarFlowServices,
) -> None:
    """Bind account-visible Radar reads without retaining Radar history."""

    def panel_id(context: OperationContext) -> str:
        connection_id = str(context.connection_id or "")
        if not connection_id.startswith("radar:"):
            raise ValueError("Radar flow operation requires a Radar connection")
        selected = connection_id.split(":", 1)[1].strip()
        if not selected:
            raise ValueError("Radar connection has no panel id")
        return selected

    def client_and_probes(
        context: OperationContext,
    ) -> tuple[Any, str, dict[str, dict[str, Any]], list[str], str]:
        selected = panel_id(context)
        setting = services.load_setting()
        if not setting.get("enabled"):
            raise RuntimeError("Radar monitoring integration is disabled")
        token = str(setting.get("api_token") or "").strip()
        if not token:
            raise RuntimeError("Radar API token is not configured")
        source_id = ""
        group_id = ""
        for scope in setting.get("scopes") or []:
            entry = dict((scope.get("subscriptions") or {}).get(selected) or {})
            if entry.get("probe_id"):
                source_id = str(entry["probe_id"])
                group_id = str(entry.get("radar_group_id") or "")
                break
        if not source_id:
            raise RuntimeError(
                f"panel {selected} has no synchronized Radar subscription"
            )
        client = services.client_factory(str(setting["api_url"]), token)
        probes = {
            str(item.get("id") or ""): item
            for item in client.probes()
            if isinstance(item, dict) and item.get("id")
        }
        selected_probes = services.current_config_probes(
            list(probes.values()),
            {source_id: (selected, group_id)},
            {group_id: [(source_id, selected)]} if group_id else {},
        )
        probe_ids = sorted(
            probe_id for probe_id, owner in selected_probes.items()
            if owner == selected
        )
        return client, selected, probes, probe_ids, source_id

    @staticmethod
    def safe_check(check: dict[str, Any]) -> dict[str, Any]:
        latency = check.get("latency_ms")
        return {
            "id": str(check.get("id") or ""),
            "probe_id": str(check.get("probe_id") or ""),
            "node_id": str(check.get("node_id") or ""),
            "received_at_ms": int(check.get("received_at") or 0),
            "ok": check.get("ok") is True,
            "latency_ms": (
                float(latency) if isinstance(latency, (int, float)) else None
            ),
            "error": str(check.get("error") or "") or None,
        }

    def checks_latest(
        context: OperationContext, config: dict[str, Any],
    ) -> dict[str, Any]:
        client, selected, _probes, probe_ids, _source_id = client_and_probes(
            context
        )
        samples = max(1, min(20, int(config.get("samples") or 3)))
        lookback_seconds = max(
            300, min(7 * 86_400, int(config.get("lookback_seconds") or 86_400)),
        )
        checks = client.checks(
            probe_ids,
            since_ms=int(time.time() * 1000) - lookback_seconds * 1000,
        )
        grouped: dict[str, list[dict[str, Any]]] = {
            probe_id: [] for probe_id in probe_ids
        }
        for check in sorted(
            (row for row in checks if isinstance(row, dict)),
            key=lambda row: int(row.get("received_at") or 0), reverse=True,
        ):
            probe_id = str(check.get("probe_id") or "")
            if probe_id in grouped and len(grouped[probe_id]) < samples:
                grouped[probe_id].append(safe_check(check))
        return {
            "panel_id": selected,
            "samples_per_probe": samples,
            "probes": [{"probe_id": key, "checks": value}
                       for key, value in grouped.items()],
        }

    def checks_window(
        context: OperationContext, config: dict[str, Any],
    ) -> dict[str, Any]:
        client, selected, _probes, probe_ids, _source_id = client_and_probes(
            context
        )
        range_seconds = max(
            60, min(7 * 86_400, int(config.get("range_seconds") or 3_600)),
        )
        since_ms = int(time.time() * 1000) - range_seconds * 1000
        allowed_probe_ids = set(probe_ids)
        checks = [
            safe_check(row) for row in client.checks(probe_ids, since_ms=since_ms)
            if isinstance(row, dict)
            and str(row.get("probe_id") or "") in allowed_probe_ids
        ]
        checks.sort(key=lambda row: row["received_at_ms"])
        return {
            "panel_id": selected,
            "range_seconds": range_seconds,
            "since_ms": since_ms,
            "checks": checks[:10_000],
            "truncated": len(checks) > 10_000,
        }

    def probe_status(
        context: OperationContext, config: dict[str, Any],
    ) -> dict[str, Any]:
        _client, selected, probes, probe_ids, source_id = client_and_probes(
            context
        )

        def status(probe_id: str, *, source: bool = False) -> dict[str, Any]:
            probe = probes.get(probe_id) or {}
            return {
                "probe_id": probe_id,
                "name": str(probe.get("name") or ""),
                "status": str(probe.get("status") or "missing"),
                "group_id": str(probe.get("group_id") or ""),
                "source": source,
                "subscription_order": probe.get("subscription_order"),
                "content_hash": str(probe.get("content_hash") or "") or None,
            }

        return {
            "panel_id": selected,
            "source": status(source_id, source=True),
            "configurations": [status(probe_id) for probe_id in probe_ids],
        }

    registry.register("radar", "checks.latest", checks_latest)
    registry.register("radar", "checks.window", checks_window)
    registry.register("radar", "probe.status", probe_status)


__all__ = ["RadarFlowServices", "register_radar_operations"]
