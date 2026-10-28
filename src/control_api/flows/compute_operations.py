from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from .executor import AwaitChild, OperationContext, OperationRegistry


COMPUTE_JOB_SPECS: dict[str, dict[str, Any]] = {
    "sync": {
        "kind": "compute.provider-sync",
        "lane": "maintenance",
        "priority": 35,
        "max_attempts": 5,
    },
    "action": {
        "kind": "compute.provider-action",
        "lane": "recovery",
        "priority": 115,
        "max_attempts": 3,
    },
    "floating-ip": {
        "kind": "compute.floating-ip-recovery",
        "lane": "recovery",
        "priority": 125,
        # This is a compensated multi-step mutation, not yet a resumable
        # provider transaction. Never repeat it implicitly after ambiguity.
        "max_attempts": 1,
    },
    "native-ip": {
        "kind": "compute.native-ip-recovery",
        "lane": "recovery",
        "priority": 125,
        # Native rotation powers a machine down and replaces an address. A
        # failed run must be inspected/retried explicitly from its timeline.
        "max_attempts": 1,
    },
}


def enqueue_compute_operation(
    store: Any,
    operation: str,
    provider_id: str,
    *,
    payload: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Queue one provider operation behind the provider's mutation lease.

    Provider APIs are an external failure domain.  A stable provider-level
    exclusion key prevents inventory refreshes and mutations from observing or
    publishing half-applied provider state.
    """

    spec = COMPUTE_JOB_SPECS.get(str(operation))
    if spec is None:
        raise ValueError(f"unsupported compute operation: {operation}")
    provider = str(provider_id or "").strip()
    if not provider:
        raise ValueError("compute provider id is required")
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError("compute idempotency key must contain 1 to 200 characters")
    work_key = f"compute:{operation}:{provider}:{request_key}"
    return store.enqueue_reconciliation(
        work_key,
        str(spec["kind"]),
        scope_type="compute_provider",
        scope_id=provider,
        trigger=f"operator.compute-{operation}",
        payload={
            **dict(payload or {}),
            "provider_id": provider,
            "idempotency_key": request_key,
        },
        reason=f"operator requested compute provider {operation}",
        priority=int(spec["priority"]),
        max_attempts=int(spec["max_attempts"]),
        lane=str(spec["lane"]),
        exclusion_key=f"compute-provider:{provider}",
    )


@dataclass(frozen=True)
class ComputeFlowServices:
    store: Any
    server_providers: Any
    execute_agent_command: Any


def register_compute_operations(
    registry: OperationRegistry,
    *,
    services: ComputeFlowServices,
) -> None:
    """Bind provider I/O to the generic leased Flow executor."""

    def connection_provider(context: OperationContext) -> str:
        connection_id = str(context.connection_id or "")
        if not connection_id.startswith("compute:"):
            raise ValueError("compute flow operation requires a compute connection")
        provider_id = connection_id.split(":", 1)[1].strip()
        if not provider_id:
            raise ValueError("compute connection has no provider id")
        if not any(
            str(item.get("id") or "") == provider_id
            for item in services.server_providers.list()
        ):
            raise ValueError("compute provider no longer exists")
        return provider_id

    def list_instances(
        context: OperationContext, config: dict[str, Any],
    ) -> dict[str, Any]:
        provider_id = connection_provider(context)
        result = services.server_providers.resources(provider_id, "servers")
        return {
            "provider_id": provider_id,
            **dict(result),
            "instances": list(result.get("resources") or []),
        }

    def await_job(job: dict[str, Any]) -> AwaitChild:
        work_key = str(job.get("work_key") or "")
        if not work_key:
            raise RuntimeError("compute queue did not retain a work key")
        return AwaitChild(
            work_key=work_key, poll_after_ms=1_000,
            accepted={
                "status": "accepted", "work_key": work_key,
                "generation": job.get("generation"),
            },
        )

    def change_power(
        context: OperationContext, config: dict[str, Any],
    ) -> AwaitChild:
        provider_id = connection_provider(context)
        action = str(config.get("action") or "").strip()
        if action not in {
            "server.poweron", "server.poweroff", "server.start",
            "server.stop", "server.reboot",
        }:
            raise ValueError("unsupported compute power action")
        data = {
            key: value for key, value in config.items()
            if key not in {"action"}
        }
        job = enqueue_compute_operation(
            services.store, "action", provider_id,
            idempotency_key=context.idempotency_key,
            payload={"action": action, "data": data},
        )
        return await_job(job)

    def rotate_ipv4(
        context: OperationContext, config: dict[str, Any],
    ) -> AwaitChild:
        provider_id = connection_provider(context)
        job = enqueue_compute_operation(
            services.store, "native-ip", provider_id,
            idempotency_key=context.idempotency_key,
            payload={"data": dict(config)},
        )
        return await_job(job)

    def allocate_floating_ip(
        context: OperationContext, config: dict[str, Any],
    ) -> AwaitChild:
        provider_id = connection_provider(context)
        job = enqueue_compute_operation(
            services.store, "floating-ip", provider_id,
            idempotency_key=context.idempotency_key,
            payload={"data": dict(config)},
        )
        return await_job(job)

    def sync_provider(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        provider_id = str(payload.get("provider_id") or "").strip()
        if not provider_id:
            raise ValueError("compute provider sync has no provider id")
        context.mark("provider-sync", {"provider_id": provider_id})
        provider = services.server_providers.sync(provider_id)
        context.mark("provider-synced", {
            "provider_id": provider_id,
            "last_synced_at": provider.get("last_synced_at"),
        })
        return {"status": "synchronized", "provider": provider}

    def execute_action(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        provider_id = str(payload.get("provider_id") or "").strip()
        action = str(payload.get("action") or "").strip()
        data = payload.get("data")
        if not provider_id or not action or not isinstance(data, dict):
            raise ValueError("compute provider action payload is incomplete")
        context.mark("provider-mutation", {
            "provider_id": provider_id,
            "action": action,
            "resource_id": data.get("resource_id") or data.get("server_id"),
        })
        result = services.server_providers.action(
            provider_id,
            action,
            dict(data),
            idempotency_key=str(payload.get("idempotency_key") or "") or None,
        )
        context.mark("provider-mutated", {
            "provider_id": provider_id,
            "action": action,
            "status": result.get("status"),
        })
        return result

    def recover_floating_ip(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        provider_id = str(payload.get("provider_id") or "").strip()
        data = payload.get("data")
        if not provider_id or not isinstance(data, dict):
            raise ValueError("floating IP recovery payload is incomplete")
        context.mark("floating-ip-selection", {
            "provider_id": provider_id,
            "server_id": data.get("server_id") or data.get("resource_id"),
            "strategy": data.get("strategy") or "preferred_location_then_allocate",
        })
        # Flow-created payloads always include both safeguards. Preserve the
        # established internal recovery-job contract when neither key exists.
        if data.get("dry_run") is True or (
            "confirm" in data and not bool(data.get("confirm"))
        ):
            return {
                "status": "dry-run",
                "provider_id": provider_id,
                "server_id": data.get("server_id") or data.get("resource_id"),
                "preferred_locations": list(data.get("preferred_locations") or []),
                "home_location": data.get("home_location"),
                "assign": bool(data.get("assign", True)),
                "apply_netplan": bool(data.get("apply_netplan")),
                "would_execute": True,
            }
        result: dict[str, Any] = {}
        try:
            result = services.server_providers.find_and_assign_floating_ip(
                provider_id, dict(data),
            )
            result["dry_run"] = not bool(data.get("apply_netplan"))
            context.mark("floating-ip-assigned", {
                "provider_id": provider_id,
                "address": result.get("address"),
                "created": bool(result.get("created")),
            })
            if bool(data.get("apply_netplan")):
                zone_id = str(data.get("zone_id") or "").strip()
                existing_addresses = data.get("netplan_addresses")
                if not zone_id:
                    raise ValueError("zone_id is required when apply_netplan is enabled")
                if not isinstance(existing_addresses, list) or not existing_addresses:
                    raise ValueError(
                        "netplan_addresses must include the existing persistent addresses "
                        "when apply_netplan is enabled"
                    )
                netplan_addresses = [
                    str(value).strip() for value in existing_addresses
                    if str(value).strip()
                ]
                if result.get("address") not in netplan_addresses:
                    netplan_addresses.append(str(result["address"]))
                result["netplan"] = services.server_providers.netplan_instruction(
                    netplan_addresses,
                    interface=str(data.get("interface") or "eth0"),
                )
                zone = services.store.zone_connection(zone_id)
                if not zone:
                    raise ValueError("The requested edge server was not found")
                context.mark("floating-ip-netplan", {
                    "server_id": zone_id,
                    "address": result.get("address"),
                })
                applied = services.execute_agent_command(zone, {
                    "argv": ["/bin/sh", "-c", result["netplan"]["command"]],
                    "cwd": "/", "timeout_seconds": 45,
                })
                if applied.get("status") != "completed" or int(
                    applied.get("exit_code") or 0
                ) != 0:
                    raise RuntimeError(
                        "Netplan apply failed; the newly assigned floating IP was rolled back"
                    )
                result["netplan_apply"] = applied
            return result
        except Exception:
            if result.get("floating_ip_id") and result.get("status") == "assigned":
                rollback_data = {
                    "server_id": data.get("server_id") or data.get("resource_id"),
                    "floating_ip_id": result["floating_ip_id"],
                }
                try:
                    services.server_providers.action(
                        provider_id, "floating_ip.unassign", rollback_data,
                    )
                    if result.get("created"):
                        services.server_providers.action(
                            provider_id, "floating_ip.delete", rollback_data,
                        )
                    context.mark("floating-ip-rollback", {
                        "provider_id": provider_id,
                        "address": result.get("address"),
                    })
                except Exception as rollback_error:
                    context.mark("floating-ip-rollback-failed", {
                        "provider_id": provider_id,
                        "error": str(rollback_error)[:500],
                    })
            raise

    def recover_native_ip(
        context: OperationContext, payload: dict[str, Any],
    ) -> dict[str, Any]:
        provider_id = str(payload.get("provider_id") or "").strip()
        data = payload.get("data")
        if not provider_id or not isinstance(data, dict):
            raise ValueError("native IP recovery payload is incomplete")
        context.mark("native-ip-plan", {
            "provider_id": provider_id,
            "server_id": data.get("server_id") or data.get("resource_id"),
            "dry_run": bool(data.get("dry_run", True)),
            "confirmed": bool(data.get("confirm")),
        })
        result = services.server_providers.rotate_native_ip(
            provider_id, dict(data), operation_id=context.operation_id,
        )
        for event in result.get("execution_log") or []:
            if isinstance(event, dict):
                context.mark(
                    str(event.get("step") or "native-ip-change"), dict(event),
                )
        return result

    registry.register("compute", "instances.list", list_instances)
    registry.register("compute", "instances.power", change_power)
    registry.register("compute", "ipv4.rotate", rotate_ipv4)
    registry.register("compute", "floating-ip.allocate", allocate_floating_ip)
    registry.register("compute", "provider.sync", sync_provider)
    registry.register("compute", "provider.action", execute_action)
    registry.register("compute", "floating-ip.recover", recover_floating_ip)
    registry.register("compute", "native-ip.recover", recover_native_ip)
    registry.bind_job_kind(
        "compute.provider-sync", "compute", "provider.sync",
    )
    registry.bind_job_kind(
        "compute.provider-action", "compute", "provider.action",
    )
    registry.bind_job_kind(
        "compute.floating-ip-recovery", "compute", "floating-ip.recover",
    )
    registry.bind_job_kind(
        "compute.native-ip-recovery", "compute", "native-ip.recover",
    )


__all__ = [
    "COMPUTE_JOB_SPECS",
    "ComputeFlowServices",
    "enqueue_compute_operation",
    "register_compute_operations",
]
