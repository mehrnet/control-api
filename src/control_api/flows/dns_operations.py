from __future__ import annotations

from dataclasses import dataclass
import secrets
from typing import Any

from .executor import AwaitChild, OperationContext, OperationRegistry


@dataclass(frozen=True)
class DNSFlowServices:
    store: Any
    zone_dns: Any
    providers: Any


DOMAIN_PROVIDER_JOB_SPECS: dict[str, dict[str, Any]] = {
    "discover": {
        "kind": "domain-provider.discover", "lane": "maintenance",
        "priority": 35, "max_attempts": 5,
    },
    "record-create": {
        "kind": "domain-provider.record-create", "lane": "edge",
        "priority": 120, "max_attempts": 1,
    },
    "record-update": {
        "kind": "domain-provider.record-update", "lane": "edge",
        "priority": 120, "max_attempts": 1,
    },
    "record-delete": {
        "kind": "domain-provider.record-delete", "lane": "edge",
        "priority": 120, "max_attempts": 1,
    },
}


class DomainProviderResourceNotFound(LookupError):
    """Raised when retained provider inventory cannot authorize a request."""


def _require_domain_provider(providers: Any, provider_id: str) -> None:
    if not any(
        str(item.get("id") or "") == provider_id
        for item in providers.list()
    ):
        raise DomainProviderResourceNotFound("Provider not found")


def _require_provider_zone(providers: Any, provider_id: str, zone_id: str) -> None:
    _require_domain_provider(providers, provider_id)
    if not any(
        str(item.get("zone_id") or "") == zone_id
        and bool(item.get("present", True))
        for item in providers.domains(provider_id)
    ):
        raise DomainProviderResourceNotFound(
            "Domain not found in this provider inventory; sync first"
        )


def enqueue_domain_provider_operation(
    store: Any,
    operation: str,
    provider_id: str,
    *,
    payload: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    spec = DOMAIN_PROVIDER_JOB_SPECS.get(str(operation))
    if spec is None:
        raise ValueError(f"unsupported domain-provider operation: {operation}")
    provider = str(provider_id or "").strip()
    if not provider:
        raise ValueError("domain provider id is required")
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError("domain-provider idempotency key must contain 1 to 200 characters")
    work_key = (
        f"domain-provider:discover:{provider}"
        if operation == "discover"
        else f"domain-provider:{operation}:{provider}:{request_key}"
    )
    return store.enqueue_reconciliation(
        work_key,
        str(spec["kind"]),
        scope_type="domain_provider", scope_id=provider,
        trigger=f"operator.domain-provider-{operation}",
        payload={
            **dict(payload or {}),
            "provider_id": provider,
            "idempotency_key": request_key,
        },
        reason=f"operator requested domain-provider {operation}",
        priority=int(spec["priority"]),
        max_attempts=int(spec["max_attempts"]),
        lane=str(spec["lane"]),
        exclusion_key=f"domain-provider:{provider}",
    )


def enqueue_domain_provider_discovery(
    store: Any,
    providers: Any,
    provider_id: str,
    *,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    provider = str(provider_id or "").strip()
    _require_domain_provider(providers, provider)
    return enqueue_domain_provider_operation(
        store, "discover", provider, idempotency_key=idempotency_key,
    )


def accept_domain_record_operation(
    store: Any,
    providers: Any,
    provider_id: str,
    zone_id: str,
    mutation: str,
    *,
    principal: dict[str, Any],
    data: dict[str, Any] | None = None,
    record_id: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Validate, journal and queue a record mutation without provider I/O."""

    provider = str(provider_id or "").strip()
    zone = str(zone_id or "").strip()
    selected_mutation = str(mutation or "").strip()
    if selected_mutation not in {"create", "update", "delete"}:
        raise ValueError("unsupported DNS record mutation")
    _require_provider_zone(providers, provider, zone)
    reason = str((data or {}).get("reason") or "").strip() or None
    normalized: dict[str, Any] | None = None
    if selected_mutation in {"create", "update"}:
        normalized = providers.validate_record(
            data or {}, partial=selected_mutation == "update",
        )
    selected_record_id = str(record_id or "").strip()
    if selected_mutation != "create" and not selected_record_id:
        raise ValueError("DNS record ID is required")
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError(
            "domain-provider idempotency key must contain 1 to 200 characters"
        )
    correlation_id = (
        f"domain-provider:{selected_mutation}:{provider}:{zone}:{request_key}"
    )
    existing = store.operation_by_correlation(correlation_id)
    if existing is not None:
        return {
            "status": "accepted", "duplicate": True,
            "operation_id": existing["id"],
            "work_key": (
                f"domain-provider:record-{selected_mutation}:"
                f"{provider}:{request_key}"
            ),
        }
    operation_id = store.start_operation(
        f"domain-provider.record-{selected_mutation}", trigger="api",
        resource_id=f"domain-provider:{provider}:{zone}",
        correlation_id=correlation_id,
        actor_id=str(principal.get("account_id") or "account"),
        actor_role=str(principal.get("role") or "user"), reason=reason,
    )
    try:
        job = enqueue_domain_provider_operation(
            store, f"record-{selected_mutation}", provider,
            idempotency_key=request_key,
            payload={
                "zone_id": zone, "record_id": selected_record_id or None,
                "mutation": selected_mutation, "data": normalized,
                "accepted_operation_id": operation_id,
            },
        )
    except Exception as exc:
        store.finish_operation(operation_id, "failed", error=str(exc))
        raise
    store.record_operation_event(
        operation_id, "dns-record-request",
        f"Queued DNS record {selected_mutation}",
        details={
            "provider_id": provider, "zone_id": zone,
            "record_id": selected_record_id or None,
            "work_key": job["work_key"],
        },
    )
    return {
        "status": "accepted", "operation_id": operation_id, "job": job,
    }


def register_dns_operations(
    registry: OperationRegistry,
    *,
    services: DNSFlowServices,
) -> None:
    """Register retained DNS-intent application jobs."""

    def connection_provider(context: OperationContext) -> str:
        connection_id = str(context.connection_id or "")
        if not connection_id.startswith("domain:"):
            raise ValueError("DNS flow operation requires a domain connection")
        provider_id = connection_id.split(":", 1)[1].strip()
        if not provider_id:
            raise ValueError("domain connection has no provider id")
        _require_domain_provider(services.providers, provider_id)
        return provider_id

    def list_records(context: OperationContext,
                     config: dict[str, Any]) -> dict[str, Any]:
        provider_id = connection_provider(context)
        zone_id = str(config.get("zone_id") or "").strip()
        if not zone_id:
            raise ValueError("DNS record listing requires a zone_id")
        _require_provider_zone(services.providers, provider_id, zone_id)
        records = services.providers.records(provider_id, zone_id)
        return {
            "provider_id": provider_id,
            "zone_id": zone_id,
            "records": records,
            "read_only": True,
        }

    def accept_record_mutation(
        context: OperationContext, config: dict[str, Any], mutation: str,
    ) -> AwaitChild:
        provider_id = connection_provider(context)
        zone_id = str(config.get("zone_id") or "").strip()
        if not zone_id:
            raise ValueError("DNS record mutation requires a zone_id")
        record_id = str(config.get("record_id") or "").strip() or None
        data = config.get("record", config.get("data"))
        selected = mutation
        if mutation == "upsert":
            selected = "update" if record_id else "create"
            if not isinstance(data, dict):
                raise ValueError("DNS record mutation requires a record object")
        accepted = accept_domain_record_operation(
            services.store, services.providers, provider_id, zone_id, selected,
            principal=context.principal,
            data=dict(data) if isinstance(data, dict) else None,
            record_id=record_id,
            idempotency_key=context.idempotency_key,
        )
        job = accepted.get("job") or services.store.reconciliation_job(
            str(accepted.get("work_key") or "")
        )
        work_key = str((job or {}).get("work_key") or accepted.get("work_key") or "")
        if not work_key:
            raise RuntimeError("DNS mutation was accepted without durable work")
        return AwaitChild(work_key=work_key, accepted=accepted)

    def upsert_record(context: OperationContext, config: dict[str, Any]) -> AwaitChild:
        return accept_record_mutation(context, config, "upsert")

    def delete_record(context: OperationContext, config: dict[str, Any]) -> AwaitChild:
        return accept_record_mutation(context, config, "delete")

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

    def discover_provider(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        provider_id = str(payload.get("provider_id") or "").strip()
        if not provider_id:
            raise ValueError("domain-provider discovery has no provider id")
        context.mark("provider-discovery", {"provider_id": provider_id})
        domains = services.providers.discover(provider_id)
        context.mark("provider-discovered", {
            "provider_id": provider_id, "domain_count": len(domains),
        })
        return {"provider_id": provider_id, "domains": domains}

    def mutate_record(context: OperationContext,
                      payload: dict[str, Any]) -> dict[str, Any]:
        provider_id = str(payload.get("provider_id") or "").strip()
        zone_id = str(payload.get("zone_id") or "").strip()
        mutation = str(payload.get("mutation") or "").strip()
        record_id = str(payload.get("record_id") or "").strip()
        data = payload.get("data")
        if not provider_id or not zone_id or mutation not in {
            "create", "update", "delete",
        }:
            raise ValueError("domain-provider record mutation is incomplete")
        context.mark("dns-record-mutation", {
            "provider_id": provider_id, "zone_id": zone_id,
            "mutation": mutation, "record_id": record_id or None,
        })
        if mutation == "create":
            if not isinstance(data, dict):
                raise ValueError("DNS record data is required")
            record = services.providers.create_record(provider_id, zone_id, data)
            return {"status": "created", "record": record}
        if not record_id:
            raise ValueError("DNS record ID is required")
        if mutation == "update":
            if not isinstance(data, dict):
                raise ValueError("DNS record data is required")
            record = services.providers.update_record(
                provider_id, zone_id, record_id, data,
            )
            return {"status": "updated", "record": record}
        services.providers.delete_record(provider_id, zone_id, record_id)
        return {"status": "deleted", "deleted": True, "record_id": record_id}

    registry.register("domains", "records.list", list_records)
    registry.register("domains", "records.upsert", upsert_record)
    registry.register("domains", "records.delete", delete_record)
    registry.register("domains", "provider.apply", apply_provider_batch)
    registry.register("domains", "zone.apply", apply_zone)
    registry.register("domains", "route.apply", apply_route)
    registry.register("domains", "provider.discover", discover_provider)
    registry.register("domains", "record.mutate", mutate_record)
    registry.bind_job_kind("provider.dns", "domains", "provider.apply")
    registry.bind_job_kind("zone.dns", "domains", "zone.apply")
    registry.bind_job_kind("route.dns", "domains", "route.apply")
    registry.bind_job_kind(
        "domain-provider.discover", "domains", "provider.discover",
    )
    for job_kind in (
        "domain-provider.record-create",
        "domain-provider.record-update",
        "domain-provider.record-delete",
    ):
        registry.bind_job_kind(job_kind, "domains", "record.mutate")


__all__ = [
    "DNSFlowServices", "DomainProviderResourceNotFound",
    "accept_domain_record_operation", "enqueue_domain_provider_discovery",
    "enqueue_domain_provider_operation",
    "register_dns_operations",
]
