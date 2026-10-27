from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


@dataclass(frozen=True)
class PanelFlowServices:
    store: Any
    retained_inventory: Any
    enqueue_panel_scan: Callable[..., dict[str, Any]]
    scan_panel_inventory: Callable[..., int]
    panel_nonessential_deferred: Callable[[str], int]
    record_panel_budget: Callable[..., None]
    panel_client: Callable[[Any], Any]
    run_panel_node_audit: Callable[..., dict[str, Any]]
    execute_panel_action: Callable[..., dict[str, Any]]
    host_workflow: Any
    operation_event: Callable[..., Any]
    versioning: Any
    backend_versioning: Any
    settings: Any
    fleet_manifest_lock: Any
    ensure_fleet_manifest_current: Callable[..., Any]
    refresh_node_registrations: Callable[..., dict[str, Any]]
    verify_node_registrations: Callable[..., dict[str, Any]]


def register_panel_operations(
    registry: OperationRegistry,
    *,
    panels: PanelFlowServices,
) -> None:
    """Bind trusted controller services to account-visible Flow operations.

    This is the anti-corruption boundary while the legacy composition root is
    dismantled. It may call existing domain services, but orchestration and
    operation selection belong to the generic Flow executor.
    """

    def panel_id(context: OperationContext) -> str:
        connection_id = str(context.connection_id or "")
        if not connection_id.startswith("panel:"):
            raise ValueError("panel flow operation requires a panel connection")
        return connection_id.split(":", 1)[1]

    def panel_inventory(context: OperationContext,
                        config: dict[str, Any]) -> dict[str, Any]:
        selected = panel_id(context)
        rows = [
            row for row in panels.store.panel_inventory_freshness()
            if str(row.get("panel_id") or "") == selected
        ]
        return {"panel_id": selected, "inventory": rows[0] if rows else None}

    def panel_resource(context: OperationContext,
                       config: dict[str, Any]) -> dict[str, Any]:
        selected = panel_id(context)
        resource = str(config.get("resource") or "")
        query = config.get("query") or {}
        if not isinstance(query, dict):
            raise ValueError("panel resource query must be an object")
        return panels.retained_inventory.list_resource(selected, resource, query)

    def panel_scan(context: OperationContext,
                   config: dict[str, Any]) -> dict[str, Any]:
        selected = panel_id(context)
        job = panels.enqueue_panel_scan(
            selected, trigger="flow.run",
            reason=f"flow {context.run_id} requested a panel inventory scan",
            priority=int(config.get("priority") or 60),
        )
        return {
            "panel_id": selected, "status": "queued",
            "work_key": job["work_key"], "generation": job["generation"],
        }

    def published_inventory(context: OperationContext,
                            payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        if not selected:
            raise ValueError("panel inventory job has no panel id")
        route_job = panels.store.enqueue_reconciliation(
            "routing:plan", "routing.plan", scope_type="routing",
            scope_id="global", trigger="panel.inventory", priority=85,
            payload={
                "panel_ids": [selected],
                "scan_ids": ([int(payload["scan_id"])]
                             if payload.get("scan_id") is not None else []),
            },
            reason=f"published inventory changed for {selected}",
            lane="edge", exclusion_key="routing:global",
        )
        return {
            "panel_id": selected, "status": "published",
            "routing_work_key": route_job["work_key"],
            "routing_generation": route_job["generation"],
        }

    def execute_panel_scan(context: OperationContext,
                           payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        if not selected:
            raise ValueError("panel scan job has no panel id")
        nonessential = str(job.get("trigger") or "") in {
            "scheduled.deep-audit", "panel.freshness.due",
        }
        cooldown_ms = (
            panels.panel_nonessential_deferred(selected) if nonessential else 0
        )
        if cooldown_ms:
            panels.record_panel_budget(
                selected, "scan", 0, success=True, deferred=True,
            )
            return {
                "panel_id": selected, "status": "deferred",
                "reason": "panel-api-cooldown", "retry_after_ms": cooldown_ms,
            }
        context.mark("inventory-read", {"panel_id": selected})
        scan_id = panels.scan_panel_inventory(
            wait_seconds=120, panel_id=selected,
            operation_id=context.operation_id,
        )
        context.mark(
            "inventory-complete", {"panel_id": selected, "scan_id": scan_id},
        )
        return {"panel_id": selected, "scan_id": scan_id}

    def evaluate_panel_fingerprint(context: OperationContext,
                                   payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        panel = panels.store.panel_config(selected)
        if panel is None:
            raise RuntimeError(f"panel {selected} no longer exists")
        cooldown_ms = panels.panel_nonessential_deferred(selected)
        if cooldown_ms:
            panels.record_panel_budget(
                selected, "fingerprint", 0, success=True, deferred=True,
            )
            return {
                "panel_id": selected, "changed": False, "status": "deferred",
                "reason": "panel-api-cooldown", "retry_after_ms": cooldown_ms,
            }
        context.mark("fingerprint-read", {"panel_id": selected})
        started = time.monotonic()
        try:
            fingerprint = panels.panel_client(panel).fingerprint()
        except Exception:
            panels.record_panel_budget(
                selected, "fingerprint",
                round((time.monotonic() - started) * 1000), success=False,
            )
            raise
        panels.record_panel_budget(
            selected, "fingerprint",
            round((time.monotonic() - started) * 1000), success=True,
        )
        setting_key = f"panel_fingerprint:{selected}"
        previous = str(panels.store.controller_setting(setting_key, "") or "")
        panels.store.save_controller_setting(setting_key, fingerprint)
        changed = not previous or previous != fingerprint
        scan_job = None
        if changed:
            scan_job = panels.enqueue_panel_scan(
                selected, trigger="panel.fingerprint.changed",
                reason=("initial external-change baseline" if not previous
                        else "external panel inventory changed"),
                priority=55,
            )
        return {
            "panel_id": selected, "changed": changed,
            "scan_job": scan_job["work_key"] if scan_job else None,
        }

    def audit_panel_nodes(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        if not selected:
            raise ValueError("panel node audit job has no panel id")
        return panels.run_panel_node_audit(
            selected, operation_id=context.operation_id,
        )

    def audit_xui_clients(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        panel = panels.store.panel_config(selected)
        if panel is None:
            raise RuntimeError(f"panel {selected} no longer exists")
        if panel.panel_type != "xui":
            return {"panel_id": selected, "status": "not-applicable"}
        context.mark("native-client-drift", {"panel_id": selected})
        result = panels.panel_client(panel).audit_native_inbound_clients()
        if result.get("errors"):
            raise RuntimeError("; ".join(map(str, result["errors"])))
        return {"panel_id": selected, **result}

    def manage_panel_hosts(context: OperationContext,
                           payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        if not selected:
            raise ValueError("host management job has no panel id")
        context.mark("host-intent", {"panel_id": selected})
        panels.operation_event(
            context.operation_id, "host.intent.apply",
            "Applying retained O3 host intent", details={"panel_id": selected},
        )
        result = panels.host_workflow.run(selected, context.operation_id)
        context.mark("host-verify", {
            "panel_id": selected,
            "hosts": len(result.get("results") or []),
        })
        return result

    def mutate_panel_resource(context: OperationContext,
                              payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        return panels.execute_panel_action(
            store=panels.store, job=job, payload=payload,
            checkpoint=context.mark,
            enqueue_panel_scan=panels.enqueue_panel_scan,
        )

    def bump_panel_version(context: OperationContext,
                           payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        panel = panels.store.panel_config(selected)
        if panel is None:
            raise RuntimeError(f"panel {selected} no longer exists")
        if not panel.version_host_id:
            raise RuntimeError("configure a subscription revision host first")
        scan_job_key = str(payload.get("scan_work_key") or "")
        scan_job = (
            panels.store.reconciliation_job(scan_job_key) if scan_job_key else None
        )
        scan_id = (scan_job or {}).get("checkpoint", {}).get("scan_id")
        if scan_id is None:
            raise RuntimeError("manual revision requires its completed inventory scan")
        scan_id = int(scan_id)
        context.mark("version-schedule", {
            "panel_id": selected, "scan_id": scan_id,
        })
        if not panels.store.schedule_version_bump(
            selected, "manual revision update after fresh inventory scan",
            scan_id=scan_id, debounce_seconds=60,
        ):
            raise RuntimeError("subscription revision is disabled")
        context.mark("version-apply", {
            "panel_id": selected, "scan_id": scan_id,
        })
        processed = panels.versioning.process_due(
            now_ms=int(time.time() * 1000) + 61_000,
            panel_id=selected, operation_id=context.operation_id,
        )
        result = next(
            (row for row in processed["results"] if row["panel_id"] == selected),
            None,
        )
        if not result:
            raise RuntimeError("manual revision claim was superseded")
        if result.get("status") in {"error", "blocked"}:
            raise RuntimeError(str(
                result.get("error") or result.get("reason")
                or "version update failed"
            ))
        return {"panel_id": selected, "scan_id": scan_id, **result}

    def process_due_versions(context: OperationContext,
                             payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("subscription-versions", {"status": "processing"})
        return panels.versioning.process_due()

    def observe_backend_versions(context: OperationContext,
                                 payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("backend-versions", {"status": "observing"})
        return panels.backend_versioning.observe_all()

    def process_backend_versions(context: OperationContext,
                                 payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("backend-versions", {"status": "processing"})
        return panels.backend_versioning.process_due()

    def repair_panel_node(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        panel_id = str(payload.get("panel_id") or "")
        zone_id = str(payload.get("zone_id") or "")
        container_name = str(payload.get("container_name") or "")
        if not panel_id or not zone_id:
            raise ValueError("targeted panel node repair is incomplete")
        deadline_at_ms = int(payload.get("deadline_at_ms") or 0)
        if deadline_at_ms and int(time.time() * 1000) > deadline_at_ms:
            raise RuntimeError(
                "targeted panel node repair deadline expired; fresh evidence required"
            )

        fresh_health = panels.store.panel_node_registration_health(panel_id).get(
            panel_id, {},
        )
        target = next((
            item for item in fresh_health.get("evidence") or []
            if str(item.get("zone_id") or "") == zone_id
            and (
                not container_name
                or str(item.get("container_name") or "") == container_name
            )
        ), {})
        if target.get("diagnosis") not in {
            "panel_registration_missing",
            "panel_node_disconnected",
            "local_data_plane_unhealthy",
        } or target.get("agent_state") != "online":
            return {
                "panel_id": panel_id,
                "zone_id": zone_id,
                "container_name": container_name,
                "status": "superseded",
                "reason": (
                    "fresh evidence no longer authorizes registration mutation"
                ),
                "evidence": target,
            }

        # Manifest rendering is local, but its retained generation can advance
        # after a panel scan. Serialize only this short refresh; remote panel
        # mutations remain independently leased by their queue exclusion key.
        with panels.fleet_manifest_lock:
            panels.ensure_fleet_manifest_current(panels.settings, panels.store)
        context.mark("targeted-registration", {
            "panel_id": panel_id,
            "zone_id": zone_id,
            "container_name": container_name,
        })
        result = panels.refresh_node_registrations(
            panels.settings,
            panels.store,
            zone_id,
            force_existing=True,
            panel_id=panel_id,
            container_name=container_name or None,
            operation_id=context.operation_id,
            defer_verification=True,
        )
        verification = result.get("verification") or {}
        verification_job = panels.store.enqueue_reconciliation(
            f"panel-node-verify:{panel_id}:{zone_id}:{container_name or 'default'}",
            "panel.node-verify",
            scope_type="panel-node-verification",
            scope_id=f"{panel_id}:{zone_id}:{container_name}",
            trigger="panel.node-repair",
            priority=70,
            max_attempts=8,
            lane="recovery",
            exclusion_key=f"panel-node-verify:{panel_id}:{zone_id}:{container_name}",
            payload={
                "panel_id": panel_id,
                "zone_id": zone_id,
                "container_name": container_name,
                "deadline_at_ms": deadline_at_ms,
                **verification,
            },
            reason=(
                "verify staged panel node registration without blocking "
                "mutation workers"
            ),
        )
        context.mark("verification-queued", {
            "panel_id": panel_id,
            "zone_id": zone_id,
            "registrations": result.get("registrations", 0),
            "verification_work_key": verification_job["work_key"],
        })
        return {
            **result,
            "status": "staged",
            "verification_work_key": verification_job["work_key"],
        }

    def verify_panel_node(context: OperationContext,
                          payload: dict[str, Any]) -> dict[str, Any]:
        panel_id = str(payload.get("panel_id") or "")
        zone_id = str(payload.get("zone_id") or "")
        deadline_at_ms = int(payload.get("deadline_at_ms") or 0)
        if not panel_id or not zone_id:
            raise ValueError("panel node verification is incomplete")
        if deadline_at_ms and int(time.time() * 1000) > deadline_at_ms:
            raise RuntimeError("panel node verification deadline expired")
        context.mark("listener-verification", {
            "panel_id": panel_id,
            "zone_id": zone_id,
            "registrations": len(payload.get("items") or []),
        })
        return panels.verify_node_registrations(
            panels.settings,
            panels.store,
            zone_id,
            expected_generation=int(payload.get("expected_generation") or 0),
            expected_plan_id=int(payload.get("expected_plan_id") or 0),
            items=list(payload.get("items") or []),
            operation_id=context.operation_id,
        )

    registry.register("panels", "inventory.read", panel_inventory)
    registry.register("panels", "resource.read", panel_resource)
    registry.register("panels", "scan.request", panel_scan)
    registry.register("panels", "inventory.published", published_inventory)
    registry.register("panels", "scan.execute", execute_panel_scan)
    registry.register("panels", "fingerprint.evaluate", evaluate_panel_fingerprint)
    registry.register("panels", "node.audit.execute", audit_panel_nodes)
    registry.register("panels", "xui-client.audit", audit_xui_clients)
    registry.register("panels", "hosts.manage", manage_panel_hosts)
    registry.register("panels", "action.execute", mutate_panel_resource)
    registry.register("panels", "version.bump", bump_panel_version)
    registry.register("panels", "versions.process-due", process_due_versions)
    registry.register("panels", "backend-versions.observe", observe_backend_versions)
    registry.register("panels", "backend-versions.process-due", process_backend_versions)
    registry.register("panels", "node.repair", repair_panel_node)
    registry.register("panels", "node.verify", verify_panel_node)
    registry.bind_job_kind("panel.inventory", "panels", "inventory.published")
    registry.bind_job_kind("panel.scan", "panels", "scan.execute")
    registry.bind_job_kind("panel.fingerprint", "panels", "fingerprint.evaluate")
    registry.bind_job_kind("panel.node-audit", "panels", "node.audit.execute")
    registry.bind_job_kind("panel.xui-client-audit", "panels", "xui-client.audit")
    registry.bind_job_kind("host.manage", "panels", "hosts.manage")
    registry.bind_job_kind("panel.action", "panels", "action.execute")
    registry.bind_job_kind("panel.version-bump", "panels", "version.bump")
    registry.bind_job_kind(
        "versions.process-due", "panels", "versions.process-due",
    )
    registry.bind_job_kind(
        "backend-versions.observe", "panels", "backend-versions.observe",
    )
    registry.bind_job_kind(
        "backend-versions.process-due", "panels", "backend-versions.process-due",
    )
    registry.bind_job_kind("panel.node-repair", "panels", "node.repair")
    registry.bind_job_kind("panel.node-verify", "panels", "node.verify")
