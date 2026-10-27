from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class DNSFlowServices:
    store: Any
    zone_dns: Any


def register_dns_operations(
    registry: OperationRegistry,
    *,
    services: DNSFlowServices,
) -> None:
    """Register retained DNS-intent application jobs."""

    def apply_provider_batch(context: OperationContext,
                             payload: dict[str, Any]) -> dict[str, Any]:
        zone_ids = {
            str(value) for value in payload.get("zone_ids") or [] if str(value)
        }
        route_numbers = {
            int(value) for value in payload.get("route_numbers") or []
        }
        zones = [
            zone for zone in services.store.zone_connections()
            if str(zone["zone_id"]) in zone_ids
        ]
        context.mark("dns-batch", {
            "zone_ids": sorted(zone_ids),
            "route_numbers": sorted(route_numbers),
        })
        result = services.zone_dns.sync_many(
            zones,
            sorted(route_numbers),
            workers=4,
        )
        if result.get("failures"):
            raise RuntimeError("; ".join(
                f"{row.get('scope')}: {row.get('error')}"
                for row in result["failures"]
            ))
        return {
            "provider": "o3",
            "zone_ids": sorted(zone_ids),
            "route_numbers": sorted(route_numbers),
            "records": result.get("records") or [],
        }

    def apply_zone(context: OperationContext,
                   payload: dict[str, Any]) -> dict[str, Any]:
        zone_id = str(payload["zone_id"])
        zone = services.store.zone_connection(zone_id)
        if zone is None:
            raise RuntimeError(f"zone {zone_id} no longer exists")
        return {
            "zone_id": zone_id,
            "records": services.zone_dns.sync(zone),
        }

    def apply_route(context: OperationContext,
                    payload: dict[str, Any]) -> dict[str, Any]:
        route_number = int(payload["route_number"])
        return {
            "route_number": route_number,
            "records": services.zone_dns.sync_route(route_number),
        }

    registry.register("domains", "provider.apply", apply_provider_batch)
    registry.register("domains", "zone.apply", apply_zone)
    registry.register("domains", "route.apply", apply_route)
    registry.bind_job_kind("provider.dns", "domains", "provider.apply")
    registry.bind_job_kind("zone.dns", "domains", "zone.apply")
    registry.bind_job_kind("route.dns", "domains", "route.apply")


__all__ = ["DNSFlowServices", "register_dns_operations"]
