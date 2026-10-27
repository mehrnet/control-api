from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import secrets
import re
from typing import Any, Callable
import urllib.error

from .executor import AwaitChild, OperationContext, OperationRegistry


def enqueue_server_delete(store: Any, server_id: str) -> dict[str, Any]:
    """Queue final server deletion behind its lifecycle mutation lease."""

    selected = str(server_id or "").strip()
    if not selected:
        raise ValueError("server id is required")
    return store.enqueue_reconciliation(
        f"zone-delete:{selected}", "zone.delete",
        scope_type="zone", scope_id=selected,
        trigger="operator.zone.delete", priority=125,
        payload={"zone_id": selected},
        reason=f"delete retired server {selected} and its managed DNS records",
        max_attempts=3, lane="node", exclusion_key=f"server:{selected}",
    )


def enqueue_server_command(
    store: Any,
    server_id: str,
    command: dict[str, Any],
    *,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Queue an operator command without ever implicitly replaying it."""

    selected = str(server_id or "").strip()
    if not selected or store.zone_connection(selected) is None:
        raise KeyError(selected)
    if not isinstance(command, dict):
        raise ValueError("command must be an object")
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError(
            "command idempotency key must contain 1 to 200 characters"
        )
    return store.enqueue_reconciliation(
        f"server-command:{selected}:{request_key}", "server.command",
        scope_type="zone", scope_id=selected,
        trigger="operator.server-command", priority=110,
        payload={
            "zone_id": selected, "command": dict(command),
            "idempotency_key": request_key,
        },
        reason=f"execute an explicit operator command on server {selected}",
        # A transport timeout cannot prove whether an arbitrary command ran.
        max_attempts=1, lane="node", exclusion_key=f"server:{selected}",
    )


def enqueue_server_file_write(
    store: Any,
    blob_spool: Any,
    server_id: str,
    *,
    path: str,
    mode: str,
    body: bytes,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Stage a binary upload and queue only its verified reference."""

    selected = str(server_id or "").strip()
    if not selected or store.zone_connection(selected) is None:
        raise KeyError(selected)
    destination = str(path or "").strip()
    selected_mode = str(mode or "0600").strip()
    if not destination.startswith("/"):
        raise ValueError("file path must be absolute")
    if re.fullmatch(r"0?[0-7]{3}", selected_mode) is None:
        raise ValueError("file mode must be a three or four digit octal value")
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError(
            "file-write idempotency key must contain 1 to 200 characters"
        )
    work_key = f"server-file-write:{selected}:{request_key}"
    existing = store.reconciliation_job(work_key)
    if existing is not None:
        payload = existing.get("payload") or {}
        if (
            str(payload.get("path") or "") != destination
            or str(payload.get("mode") or "") != selected_mode
            or str(payload.get("sha256") or "")
            != hashlib.sha256(body).hexdigest()
        ):
            raise ValueError("idempotency key is already used for another file payload")
        return existing
    staged = blob_spool.stage(body)
    try:
        job = store.enqueue_reconciliation(
            work_key, "server.file-write",
            scope_type="zone", scope_id=selected,
            trigger="operator.server-file-write", priority=110,
            payload={
                "zone_id": selected, "path": destination, "mode": selected_mode,
                **staged, "idempotency_key": request_key,
            },
            reason=f"write a staged operator file on server {selected}",
            max_attempts=3, lane="node", exclusion_key=f"server:{selected}",
        )
    except Exception:
        blob_spool.delete(staged["blob_id"])
        raise
    retained = job.get("payload") or {}
    if retained and retained.get("blob_id") != staged["blob_id"]:
        blob_spool.delete(staged["blob_id"])
    return job


@dataclass(frozen=True)
class ServerFlowServices:
    store: Any
    default_management_port: int
    apply_reported_endpoint: Callable[..., Any]
    classify_auto_server: Callable[[str], dict[str, Any]]
    dispatch_agent_update: Callable[[str, str], dict[str, Any]]
    settings: Any
    ensure_fleet_manifest_current: Callable[..., Any]
    verify_server_current: Callable[..., dict[str, Any] | None]
    reconcile_server: Callable[..., dict[str, Any]]
    zone_dns: Any
    routing_digit: Callable[[dict[str, Any], str, Any], int | None]
    routing_lock: Any
    routing: Any
    job_context: Any
    host_management_lock: Any
    managed_hosts: Any
    suspend_server_runtime: Callable[..., dict[str, Any]]
    retire_node_registrations: Callable[..., dict[str, Any]]
    cleanup_orphan_panel_nodes: Callable[..., dict[str, Any]]
    execute_agent_command: Callable[..., dict[str, Any]]
    read_agent_status: Callable[[dict[str, Any]], dict[str, Any]]
    write_agent_file: Callable[..., dict[str, Any]]
    blob_spool: Any


def register_server_operations(
    registry: OperationRegistry,
    *,
    services: ServerFlowServices,
) -> None:
    """Register agent-driven managed-server operations."""

    def connection_server(context: OperationContext) -> tuple[str, dict[str, Any]]:
        connection_id = str(context.connection_id or "")
        if not connection_id.startswith("server:"):
            raise ValueError("server flow operation requires a server connection")
        server_id = connection_id.split(":", 1)[1].strip()
        if not server_id:
            raise ValueError("server connection has no server id")
        server = services.store.zone_connection(server_id)
        if server is None:
            raise ValueError("managed server no longer exists")
        return server_id, server

    def read_server_status(context: OperationContext,
                           config: dict[str, Any]) -> dict[str, Any]:
        server_id, server = connection_server(context)
        return {
            "server_id": server_id,
            "status": services.read_agent_status(server),
        }

    def request_reconciliation(
        context: OperationContext, config: dict[str, Any],
    ) -> AwaitChild:
        server_id, _server = connection_server(context)
        job = services.store.enqueue_reconciliation(
            f"zone:{server_id}", "zone.reconcile",
            scope_type="zone", scope_id=server_id,
            trigger="flow.server-reconcile", priority=105, max_attempts=5,
            lane="node", exclusion_key=f"server:{server_id}",
            payload={
                "zone_id": server_id,
                "force_node_refresh": bool(config.get("force_node_refresh")),
                "idempotency_key": context.idempotency_key,
            },
            reason=f"Flow requested reconciliation for server {server_id}",
        )
        return AwaitChild(
            work_key=str(job["work_key"]),
            accepted={
                "server_id": server_id,
                "generation": job.get("generation"),
            },
        )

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

    def reconcile_server(context: OperationContext,
                         payload: dict[str, Any]) -> dict[str, Any]:
        server_id = str(payload["zone_id"])
        server = services.store.zone_connection(server_id)
        if server is None:
            raise RuntimeError(f"server {server_id} no longer exists")
        if server.get("role") == "physical":
            services.ensure_fleet_manifest_current(
                services.settings, services.store,
            )
        return services.reconcile_server(
            services.settings,
            services.store,
            server_id,
            force_node_refresh=bool(payload.get("force_node_refresh")),
            operation_id=context.operation_id,
        )

    def audit_server(context: OperationContext,
                     payload: dict[str, Any]) -> dict[str, Any]:
        """Verify one server and queue convergence only for confirmed drift."""
        job = context.job or {}
        server_id = str(payload.get("zone_id") or job.get("scope_id") or "")
        if not server_id:
            raise ValueError("server audit job has no server id")
        server = services.store.zone_connection(server_id)
        if server is None:
            return {"server_id": server_id, "status": "missing"}

        reachability = services.store.reachability().get(server_id) or {}
        checked_at = int(reachability.get("checked_at_ms") or 0)
        recent_failure = (
            int(reachability.get("consecutive_failures") or 0) >= 3
            and checked_at > 0
            and int(datetime.now().timestamp() * 1000) - checked_at <= 15 * 60 * 1000
        )
        heartbeat_after_failure = False
        heartbeat = str(server.get("last_heartbeat_at") or "")
        if heartbeat and recent_failure:
            try:
                heartbeat_after_failure = int(datetime.fromisoformat(
                    heartbeat.replace("Z", "+00:00")
                ).timestamp() * 1000) > checked_at
            except ValueError:
                heartbeat_after_failure = False
        if recent_failure and not heartbeat_after_failure:
            context.mark("server-backoff", {
                "server_id": server_id,
                "consecutive_failures": int(
                    reachability.get("consecutive_failures") or 0
                ),
            })
            return {
                "server_id": server_id,
                "status": "unreachable",
                "agent_action": "backoff",
                "registration_action": "skipped",
                "error": (
                    "agent probe suppressed after repeated reachability failures"
                ),
            }

        context.mark("server-verify", {"server_id": server_id})
        verified = services.verify_server_current(services.store, server)
        if verified is not None:
            return verified

        queued = services.store.enqueue_reconciliation(
            f"zone-reconcile:{server_id}", "zone.reconcile",
            scope_type="zone", scope_id=server_id,
            trigger="server.audit", priority=45,
            payload={"zone_id": server_id},
            reason="server audit confirmed local agent drift",
        )
        context.mark("server-reconcile-queued", {
            "server_id": server_id,
            "work_key": queued["work_key"],
        })
        return {
            "server_id": server_id,
            "status": "drift-confirmed",
            "reconciliation": "queued",
            "work_key": queued["work_key"],
        }

    def transition_role(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        server_id = str(payload["zone_id"])
        role = str(payload["role"])
        old = services.store.zone_connection(server_id)
        if old is None:
            raise RuntimeError(f"server {server_id} no longer exists")
        if role == "relay" and not any(
            server["role"] == "physical" and server["zone_id"] != server_id
            for server in services.store.zone_connections()
        ):
            raise RuntimeError("at least one physical backend must remain")
        number = services.routing_digit(
            payload, role, old.get("node_number"),
        )
        context.mark("role-registry", {
            "server_id": server_id,
            "role": role,
        })
        try:
            updated = services.store.upsert_zone({
                **old,
                **payload,
                "id": server_id,
                "role": role,
                "node_number": number,
                "api_token": old["api_token"],
                "api_url": payload.get("api_url") or old["api_url"],
            }, server_id)
            services.zone_dns.sync(updated)
            runtime = services.reconcile_server(
                services.settings,
                services.store,
                server_id,
                force_node_refresh=role == "physical",
                operation_id=context.operation_id,
            )
            route_job = services.store.enqueue_reconciliation(
                "routing:plan",
                "routing.plan",
                scope_type="routing",
                scope_id="global",
                trigger="zone.role-transition",
                priority=100,
                payload={"zone_ids": [server_id]},
                reason=f"server {server_id} changed role to {role}",
                depends_on=[str(job["work_key"])],
                lane="edge",
                exclusion_key="routing:global",
            )
            return {
                "status": "staged",
                "zone": updated,
                "runtime": runtime,
                "routing_work_key": route_job["work_key"],
            }
        except Exception:
            services.store.upsert_zone({**old, "id": server_id}, server_id)
            try:
                services.zone_dns.sync(old)
            except Exception:
                pass
            raise

    def drain_server(context: OperationContext,
                     payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        server_id = str(payload.get("zone_id") or job.get("scope_id") or "")
        server = services.store.zone_record(server_id)
        if server is None:
            raise RuntimeError(f"server {server_id} no longer exists")
        try:
            services.store.set_zone_lifecycle(
                server_id, "draining", "Moving active routes to healthy servers",
            )
            candidates = [
                item for item in services.store.routable_zone_connections()
                if str(item["zone_id"]) != server_id
                and item["role"] == server["role"]
            ]
            reachability = services.store.reachability()
            candidates = [
                item for item in candidates
                if int((reachability.get(str(item["zone_id"])) or {}).get(
                    "consecutive_failures",
                ) or 0) < 3
            ]
            bindings = services.store.routes_targeting_zone(server_id)
            if bindings and not candidates:
                raise RuntimeError(
                    f"no healthy {server['role']} server can receive route bindings"
                )
            load = {str(item["zone_id"]): 0 for item in candidates}
            for binding in services.store.route_bindings():
                target = str(binding.get("target_zone") or "")
                if target in load:
                    load[target] += 1
            moved_routes: list[dict[str, Any]] = list(
                (job.get("checkpoint") or {}).get("moved_routes") or []
            )
            for binding in bindings:
                replacement = min(
                    candidates,
                    key=lambda item: (
                        load[str(item["zone_id"])],
                        item.get("node_number") is None,
                        int(item.get("node_number") or 99),
                        str(item["zone_id"]),
                    ),
                )
                target = str(replacement["zone_id"])
                moved_routes.append(services.store.set_route_binding(
                    int(binding["route_number"]), target,
                ))
                load[target] += 1
            context.mark("route-plan", {
                "server_id": server_id,
                "moved_routes": moved_routes,
            })
            with services.routing_lock:
                plan = services.routing.build_plan()
            services.job_context.work_key = str(job["work_key"])
            try:
                with services.host_management_lock:
                    hosts = services.managed_hosts.reconcile_diversity(
                        plan_id=int((plan.get("plan") or {})["id"]),
                    )
            finally:
                services.job_context.work_key = None
                services.job_context.phase = None
            route_numbers = [
                int(row["route_number"]) for row in moved_routes
            ]
            if route_numbers:
                replacement_ids = sorted({
                    str(row["target_zone"]) for row in moved_routes
                })
                replacement_servers = [
                    item for item in services.store.zone_connections()
                    if str(item["zone_id"]) in replacement_ids
                ]
                dns = services.zone_dns.sync_many(
                    replacement_servers, route_numbers, workers=4,
                )
                if dns.get("failures"):
                    raise RuntimeError(f"route DNS update failed: {dns['failures']}")
            dependencies = services.store.active_zone_dependencies(server_id)
            if dependencies["assignments"] or dependencies["route_bindings"]:
                raise RuntimeError(
                    "server still has active route dependencies after drain"
                )
            drained = services.store.set_zone_lifecycle(
                server_id, "drained", "No active customer routes remain",
            )
            return {
                "zone": drained,
                "plan_id": (plan.get("plan") or {}).get("id"),
                "moved_routes": moved_routes,
                "hosts": hosts,
                "dependencies": dependencies,
            }
        except Exception as exc:
            services.store.set_zone_lifecycle(
                server_id, "draining", str(exc),
            )
            raise

    def retire_server(context: OperationContext,
                      payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        server_id = str(payload.get("zone_id") or job.get("scope_id") or "")
        server = services.store.zone_record(server_id)
        if server is None:
            raise RuntimeError(f"server {server_id} no longer exists")
        state = str(server.get("lifecycle_state") or "active")
        try:
            dependencies = services.store.active_zone_dependencies(server_id)
            if dependencies["assignments"] or dependencies["route_bindings"]:
                raise RuntimeError("server must be fully drained before retirement")
            runtime = None
            if state != "retiring":
                if state != "drained":
                    raise RuntimeError("only a drained server can be retired")
                try:
                    runtime = services.suspend_server_runtime(
                        services.settings, services.store, server_id,
                    )
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    runtime = {
                        "server_id": server_id,
                        "zone_id": server_id,
                        "status": "unreachable",
                        "skipped": True,
                        "detail": str(exc)[:500],
                    }
                services.store.set_zone_lifecycle(
                    server_id,
                    "retiring",
                    "Removing managed panel registrations",
                )
            panel_ids = {
                str(row["panel_id"]) for row in dependencies["registrations"]
            }
            registration_cleanup = services.retire_node_registrations(
                services.settings, services.store, server_id,
            )
            cleanup = services.cleanup_orphan_panel_nodes(
                services.store, panel_ids,
            )
            remaining = services.store.active_zone_dependencies(server_id)
            if cleanup.get("failures") or remaining["registrations"]:
                raise RuntimeError(
                    "panel-node cleanup incomplete; retry retirement after "
                    "panel access recovers"
                )
            retired = services.store.set_zone_lifecycle(
                server_id,
                "retired",
                "Runtime stopped and panel registrations removed",
            )
            return {
                "zone": retired,
                "runtime": runtime,
                "registration_cleanup": registration_cleanup,
                "cleanup": cleanup,
                "dependencies": remaining,
            }
        except Exception as exc:
            current = services.store.zone_record(server_id)
            failure_state = (
                "retiring"
                if str((current or {}).get("lifecycle_state") or "") == "retiring"
                else "drained"
            )
            services.store.set_zone_lifecycle(
                server_id, failure_state, str(exc),
            )
            raise

    def delete_server(context: OperationContext,
                      payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        server_id = str(payload.get("zone_id") or job.get("scope_id") or "")
        if not server_id:
            raise ValueError("server deletion job has no server id")
        server = services.store.zone_record(server_id)
        if server is None:
            return {
                "deleted": True, "server_id": server_id,
                "status": "already-absent", "dns_records_deleted": 0,
                "historical_plans_preserved": True,
                "remote_state_preserved": True,
            }
        state = str(server.get("lifecycle_state") or "active")
        if state != "retired":
            raise RuntimeError(
                f"server is {state}; drain and retire it before deletion"
            )
        dependencies = services.store.active_zone_dependencies(server_id)
        if not dependencies["safe_to_delete"]:
            raise RuntimeError(
                "server still has active assignments, route bindings, "
                "or panel registrations"
            )
        context.mark("dns-cleanup", {"server_id": server_id})
        deleted_records = services.zone_dns.delete(server_id)
        context.mark("registry-cleanup", {
            "server_id": server_id,
            "dns_records_deleted": deleted_records,
        })
        services.store.delete_zone_operational_state(server_id)
        return {
            "deleted": True, "server_id": server_id,
            "dns_records_deleted": deleted_records,
            "historical_plans_preserved": True,
            "remote_state_preserved": True,
        }

    def execute_server_command(context: OperationContext,
                               payload: dict[str, Any]) -> dict[str, Any]:
        server_id = str(payload.get("zone_id") or "").strip()
        command = payload.get("command")
        if not server_id or not isinstance(command, dict):
            raise ValueError("server command job is incomplete")
        server = services.store.zone_connection(server_id)
        if server is None:
            raise RuntimeError(f"server {server_id} no longer exists")
        context.mark("agent-command", {
            "server_id": server_id,
            "argv": list(command.get("argv") or [])[:20],
        })
        try:
            result = services.execute_agent_command(server, dict(command))
            services.store.save_bedrock_probe(server_id, ok=True)
            return result
        except Exception as exc:
            services.store.save_bedrock_probe(
                server_id, ok=False, error=str(exc),
            )
            raise

    def write_server_file(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        server_id = str(payload.get("zone_id") or "").strip()
        blob_id = str(payload.get("blob_id") or "")
        destination = str(payload.get("path") or "")
        digest = str(payload.get("sha256") or "")
        size = int(payload.get("size") or 0)
        mode = str(payload.get("mode") or "0600")
        if not server_id or not blob_id or not destination or not digest:
            raise ValueError("server file-write job is incomplete")
        server = services.store.zone_connection(server_id)
        if server is None:
            raise RuntimeError(f"server {server_id} no longer exists")
        context.mark("blob-verify", {
            "server_id": server_id, "blob_id": blob_id,
            "path": destination, "size": size,
        })
        body = services.blob_spool.read(blob_id, sha256=digest, size=size)
        result = services.write_agent_file(
            server, destination, body, sha256=digest, mode=mode,
        )
        services.blob_spool.delete(blob_id)
        context.mark("file-written", {
            "server_id": server_id, "path": destination,
            "sha256": digest, "size": size,
        })
        return result

    registry.register("servers", "status.read", read_server_status)
    registry.register("servers", "reconcile.request", request_reconciliation)
    registry.register("servers", "endpoint.apply", apply_endpoint)
    registry.register("servers", "classify", classify_server)
    registry.register("servers", "agent.release", release_agent)
    registry.register("servers", "reconcile", reconcile_server)
    registry.register("servers", "audit", audit_server)
    registry.register("servers", "role.transition", transition_role)
    registry.register("servers", "drain", drain_server)
    registry.register("servers", "retire", retire_server)
    registry.register("servers", "delete", delete_server)
    registry.register("servers", "command.execute", execute_server_command)
    registry.register("servers", "file.write", write_server_file)
    registry.bind_job_kind("zone.ip-change", "servers", "endpoint.apply")
    registry.bind_job_kind("zone.classify", "servers", "classify")
    registry.bind_job_kind("agent.release", "servers", "agent.release")
    registry.bind_job_kind("zone.reconcile", "servers", "reconcile")
    registry.bind_job_kind("zone.audit", "servers", "audit")
    registry.bind_job_kind(
        "zone.role-transition", "servers", "role.transition",
    )
    registry.bind_job_kind("zone.drain", "servers", "drain")
    registry.bind_job_kind("zone.retire", "servers", "retire")
    registry.bind_job_kind("zone.delete", "servers", "delete")
    registry.bind_job_kind("server.command", "servers", "command.execute")
    registry.bind_job_kind("server.file-write", "servers", "file.write")


__all__ = [
    "ServerFlowServices", "enqueue_server_command", "enqueue_server_delete",
    "enqueue_server_file_write", "register_server_operations",
]
