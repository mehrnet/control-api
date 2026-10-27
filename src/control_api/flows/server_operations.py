from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class ServerFlowServices:
    store: Any
    default_management_port: int
    apply_reported_endpoint: Callable[..., Any]
    classify_auto_server: Callable[[str], dict[str, Any]]
    dispatch_agent_update: Callable[[str, str], dict[str, Any]]


def register_server_operations(
    registry: OperationRegistry,
    *,
    services: ServerFlowServices,
) -> None:
    """Register agent-driven managed-server operations."""

    def apply_endpoint(context: OperationContext,
                       payload: dict[str, Any]) -> dict[str, Any]:
        server_id = str(payload["zone_id"])
        identity = {
            key: str(payload.get(key) or "")
            for key in ("machine_id_hash", "instance_id", "boot_id")
        }
        context.mark("server-apply", {"server_id": server_id})
        management_port = int(
            payload.get("management_port") or services.default_management_port
        )
        services.apply_reported_endpoint(
            server_id,
            str(payload["address"]),
            management_port,
            identity,
        )
        return {
            "server_id": server_id,
            # Preserve the legacy response key while server terminology is
            # migrated across API consumers.
            "zone_id": server_id,
            "address": payload["address"],
            "management_port": management_port,
        }

    def classify_server(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        server_id = str(payload.get("zone_id") or job.get("scope_id") or "")
        if not server_id:
            raise ValueError("auto classification job has no server id")
        context.mark("agent-readiness", {"server_id": server_id})
        result = services.classify_auto_server(server_id)
        context.mark("classification-complete", {
            "server_id": server_id,
            "status": result.get("status"),
        })
        return result

    def release_agent(context: OperationContext,
                      payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        server_id = str(payload.get("zone_id") or job.get("scope_id") or "")
        release = str(payload.get("release") or "")
        if not server_id or not release:
            raise ValueError("agent release job is incomplete")
        context.mark("agent-webhook", {
            "server_id": server_id,
            "release": release,
        })
        try:
            result = services.dispatch_agent_update(server_id, release)
            result_state = str(result.get("status") or "accepted")
            if result_state == "current":
                services.store.set_agent_rollout(
                    release,
                    server_id,
                    "confirmed",
                    transport=str(result.get("transport") or "agent-webhook"),
                    observed_version=release,
                )
            elif result_state == "superseded":
                services.store.set_agent_rollout(
                    release, server_id, "superseded",
                )
            else:
                services.store.set_agent_rollout(
                    release,
                    server_id,
                    "accepted",
                    transport=str(result.get("transport") or "agent-webhook"),
                )
            return result
        except Exception as exc:
            services.store.set_agent_rollout(
                release, server_id, "failed", error=str(exc),
            )
            raise

    registry.register("servers", "endpoint.apply", apply_endpoint)
    registry.register("servers", "classify", classify_server)
    registry.register("servers", "agent.release", release_agent)
    registry.bind_job_kind("zone.ip-change", "servers", "endpoint.apply")
    registry.bind_job_kind("zone.classify", "servers", "classify")
    registry.bind_job_kind("agent.release", "servers", "agent.release")


__all__ = ["ServerFlowServices", "register_server_operations"]
