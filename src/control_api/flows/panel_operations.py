from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from .executor import AwaitChild, OperationContext, OperationRegistry


@dataclass(frozen=True)
class PanelFlowServices:
    store: Any
    retained_inventory: Any
    enqueue_panel_scan: Callable[..., dict[str, Any]]
    api_budget: Any
    panel_client: Callable[[Any], Any]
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
    snapshot_lock: Any
    inventory_scan_guard: Any
    reality_service: Any


def enqueue_panel_reality_operation(
    store: Any,
    panel_id: str,
    *,
    destination: str,
    server_name: str,
    tags: list[str] | None,
    dry_run: bool,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Queue one serialized Reality mutation for a panel.

    Applying Reality touches both core configuration and subscription hosts.
    It therefore gets a panel-wide mutation lease and a single attempt: an
    ambiguous external timeout must be inspected instead of replayed blindly.
    """

    selected = str(panel_id or "").strip()
    if not selected or store.panel_config(selected) is None:
        raise KeyError(selected)
    request_key = str(idempotency_key or secrets.token_hex(16)).strip()
    if not request_key or len(request_key) > 200:
        raise ValueError(
            "Reality idempotency key must contain 1 to 200 characters"
        )
    return store.enqueue_reconciliation(
        f"panel-reality:{selected}:{request_key}",
        "panel.reality",
        scope_type="panel",
        scope_id=selected,
        trigger="operator.panel-reality",
        priority=90,
        max_attempts=3 if dry_run else 1,
        lane="maintenance" if dry_run else "recovery",
        exclusion_key=f"panel-mutation:{selected}",
        payload={
            "panel_id": selected,
            "destination": destination,
            "server_name": server_name,
            "tags": tags,
            "dry_run": bool(dry_run),
            "idempotency_key": request_key,
        },
        reason=(
            "operator requested a Reality mutation preview"
            if dry_run else
            "operator requested a verified Reality and subscription-host mutation"
        ),
    )


def enqueue_panel_action_operation(
    store: Any,
    panel_id: str,
    *,
    action_id: str,
    ids: list[Any],
    params: dict[str, Any],
    idempotency_key: str,
) -> dict[str, Any]:
    selected = str(panel_id or "").strip()
    if not selected or store.panel_config(selected) is None:
        raise KeyError(selected)
    resource, separator, action = str(action_id or "").strip().partition(".")
    if not separator or not resource or not action:
        raise ValueError("panel action_id must use resource.action format")
    if not isinstance(ids, list) or not isinstance(params, dict):
        raise ValueError("panel mutation ids and params are invalid")
    request_key = str(idempotency_key or "").strip()
    if not request_key or len(request_key) > 200:
        raise ValueError("panel mutation idempotency key must contain 1 to 200 characters")
    return store.enqueue_reconciliation(
        f"panel-action:{selected}:{request_key}", "panel.action",
        scope_type="panel", scope_id=selected,
        trigger="flow.panel-resource-mutation", priority=105, max_attempts=3,
        lane="panel", exclusion_key=f"panel-mutation:{selected}",
        payload={
            "panel_id": selected, "resource": resource, "action": action,
            "ids": list(ids), "params": dict(params),
            "idempotency_key": request_key,
        },
        reason=f"Flow requested {resource}.{action}",
    )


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
        selected = connection_id.split(":", 1)[1].strip()
        if not selected or panels.store.panel_config(selected) is None:
            raise ValueError("panel connection no longer exists")
        return selected

    def accept_panel_mutation(
        context: OperationContext, config: dict[str, Any],
    ) -> AwaitChild:
        selected = panel_id(context)
        ids = config.get("ids")
        params = config.get("params") or {}
        if not isinstance(ids, list) or not ids:
            raise ValueError("panel resource mutation requires at least one id")
        job = enqueue_panel_action_operation(
            panels.store, selected,
            action_id=str(config.get("action_id") or ""),
            ids=ids, params=params,
            idempotency_key=context.idempotency_key,
        )
        return AwaitChild(
            work_key=str(job["work_key"]),
            accepted={
                "panel_id": selected, "generation": job.get("generation"),
                "requested": len(ids),
            },
        )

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

    def run_node_audit(
        context: OperationContext,
        selected: str,
        *,
        scan_id: int | None = None,
        allow_repair: bool = True,
    ) -> dict[str, Any]:
        """Correlate retained panel state with current agent evidence."""
        health = panels.store.panel_node_registration_health(selected).get(
            selected, {},
        )
        audit = panels.store.record_panel_node_health_evidence(
            selected, health, scan_id=scan_id,
        )
        queued: list[str] = []
        panel_type = str(health.get("panel_type") or "managed")
        repair_batch_id = f"{selected}:{int(time.time() * 1000)}"
        if allow_repair and health.get("authoritative"):
            for incident in audit.get("incidents") or []:
                if (
                    not incident.get("confirmed")
                    or incident.get("event_type") not in {
                        "node.health.panel_registration_missing",
                        "node.health.panel_node_disconnected",
                        "node.health.local_data_plane_unhealthy",
                    }
                ):
                    continue
                evidence = incident.get("evidence") or {}
                if evidence.get("agent_state") != "online":
                    continue
                zone_id = str(evidence.get("zone_id") or "")
                container_name = str(evidence.get("container_name") or "")
                if not zone_id:
                    continue
                job = panels.store.enqueue_reconciliation(
                    (
                        f"panel-node-repair:{selected}:{zone_id}:"
                        f"{container_name or 'default'}"
                    ),
                    "panel.node-repair",
                    scope_type="panel-node",
                    scope_id=f"{selected}:{zone_id}:{container_name}",
                    trigger="panel.node-health",
                    priority=105,
                    max_attempts=3,
                    lane="recovery",
                    exclusion_key=(
                        f"panel-repair:{selected}"
                        if panel_type == "xui"
                        else f"panel-node:{selected}:{zone_id}"
                    ),
                    payload={
                        "panel_id": selected,
                        "zone_id": zone_id,
                        "container_name": container_name,
                        "panel_type": panel_type,
                        "repair_batch_id": repair_batch_id,
                        "repair_strategy": (
                            "serialized-panel"
                            if panel_type == "xui"
                            else "parallel-independent-tuples"
                        ),
                        "incident_key": incident.get("incident_key"),
                        "deadline_at_ms": (
                            int(time.time() * 1000) + 10 * 60_000
                        ),
                    },
                    reason=(
                        "confirmed targeted registration recovery for "
                        f"{selected}/{zone_id}/{container_name or 'default'}"
                    ),
                )
                queued.append(str(job["work_key"]))
        panels.operation_event(
            context.operation_id,
            "panel.node-health",
            f"Correlated master and agent evidence for {selected}",
            level="warning" if audit.get("observed") else "info",
            details={
                "panel_id": selected,
                "scan_id": scan_id,
                "expected": health.get("expected", 0),
                "healthy": sum(
                    item.get("diagnosis") == "healthy"
                    for item in health.get("evidence", [])
                ),
                "observed_incidents": audit.get("observed", 0),
                "confirmed_incidents": audit.get("confirmed", 0),
                "queued_repairs": queued,
                "evidence": health.get("evidence", []),
            },
        )
        return {
            "panel_id": selected,
            "scan_id": scan_id,
            "health": health,
            "audit": audit,
            "queued_repairs": queued,
        }

    def publish_panel_scan(
        context: OperationContext,
        selected: str,
        *,
        wait_seconds: float,
    ) -> int:
        """Fetch and atomically publish one panel inventory generation."""
        panel = panels.store.panel_config(selected)
        if panel is None:
            raise RuntimeError(f"panel {selected} no longer exists")
        panels.store.start_panel_inventory(selected)
        started = time.monotonic()
        panels.operation_event(
            context.operation_id,
            "scan.panel",
            f"Scanning {panel.name}",
            details={"panel_id": panel.id, "phase": "fetch"},
        )
        try:
            result = panels.panel_client(panel).scan()
        except Exception as exc:
            failure_duration_ms = round((time.monotonic() - started) * 1000)
            panels.api_budget.record(
                selected, "scan", failure_duration_ms, success=False,
            )
            panels.store.fail_panel_inventory(selected, str(exc))
            panels.store.record_panel_scan_failure_evidence(
                selected, str(exc), duration_ms=failure_duration_ms,
            )
            panels.store.record_worker_health(
                f"inventory-{panel.id}",
                success=False,
                duration_ms=failure_duration_ms,
                error=str(exc),
                details={"panel_id": panel.id, "phase": "fetch"},
            )
            panels.operation_event(
                context.operation_id,
                "scan.panel.failed",
                f"Inventory failed for {panel.name}",
                level="error",
                details={
                    "panel_id": panel.id,
                    "error": str(exc),
                    "preserved_last_good": True,
                },
            )
            run_node_audit(
                context, selected, scan_id=None, allow_repair=False,
            )
            raise

        fetch_duration_ms = round((time.monotonic() - started) * 1000)
        failures = [str(value) for value in result.get("errors") or []]
        panels.api_budget.record(
            selected, "scan", fetch_duration_ms,
            success=not bool(failures),
        )

        timeout = max(0.0, float(wait_seconds))
        wait_started = time.monotonic()
        acquired = (
            panels.snapshot_lock.acquire(timeout=timeout)
            if timeout
            else panels.snapshot_lock.acquire(blocking=False)
        )
        if not acquired:
            raise RuntimeError("snapshot commit busy")
        remaining = max(0.0, timeout - (time.monotonic() - wait_started))
        distributed_acquired = False
        try:
            distributed_acquired = panels.inventory_scan_guard.acquire(
                timeout=remaining,
            )
            if not distributed_acquired:
                raise RuntimeError("snapshot commit busy")
            config = {
                "id": panel.id,
                "name": panel.name,
                "base_url": panel.base_url,
            }
            canonical = json.dumps(
                result,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )
            routing_value = {
                key: result.get(key)
                for key in (
                    "hosts",
                    "inbounds",
                    "nodes",
                    "egress_outbounds",
                    "inbound_egress_bindings",
                )
                if key in result
            }
            routing_canonical = json.dumps(
                routing_value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )
            publication = panels.store.publish_panel_inventory(
                config,
                result,
                content_hash=hashlib.sha256(canonical.encode()).hexdigest(),
                routing_hash=hashlib.sha256(
                    routing_canonical.encode(),
                ).hexdigest(),
                next_due_seconds=max(
                    60, panels.settings.scan_interval_seconds,
                ),
                duration_ms=fetch_duration_ms,
                slow_threshold_ms=panels.settings.panel_slow_threshold_ms,
            )
            scan_id = int(publication["scan_id"])
            if (
                not panels.settings.observation_only
                and not failures
                and publication["routing_changed"]
            ):
                panels.store.enqueue_reconciliation(
                    f"panel-inventory:{selected}",
                    "panel.inventory",
                    scope_type="panel",
                    scope_id=selected,
                    trigger="inventory.scan",
                    priority=70,
                    payload={"panel_id": selected, "scan_id": scan_id},
                    reason=(
                        f"forwarding inventory changed in scan {scan_id}"
                    ),
                )
            duration_ms = round((time.monotonic() - started) * 1000)
            panels.store.record_worker_health(
                f"inventory-{panel.id}",
                success=not failures,
                duration_ms=duration_ms,
                error="\n".join(failures) or None,
                details={
                    "panel_id": panel.id,
                    "scan_id": scan_id,
                    "phase": "complete",
                    "status": (
                        "held"
                        if publication.get("held")
                        else "degraded" if failures else "ok"
                    ),
                    "evidence": publication.get("evidence", {}),
                },
            )
            panels.operation_event(
                context.operation_id,
                "scan.panel.complete",
                f"Inventory received from {panel.name}",
                level=(
                    "warning"
                    if failures or publication.get("held")
                    else "info"
                ),
                details={
                    "scan_id": scan_id,
                    "panel_id": panel.id,
                    "warnings": len(failures),
                    "publication_held": bool(publication.get("held")),
                    "evidence": publication.get("evidence", {}),
                },
            )
            if not panels.settings.observation_only:
                resumable = []
                for intent in panels.store.managed_host_intents(
                    selected, actionable_only=True,
                ):
                    host = panels.store.published_panel_host(
                        selected, str(intent["host_id"]),
                    )
                    if host is None:
                        continue
                    disabled = bool(
                        host.get("is_disabled") or host.get("isDisabled")
                    )
                    if not bool(intent["desired_managed"]) or not disabled:
                        resumable.append(str(intent["host_id"]))
                if resumable:
                    panels.store.enqueue_reconciliation(
                        f"host-manage:{selected}",
                        "host.manage",
                        scope_type="panel",
                        scope_id=selected,
                        trigger="panel.inventory.published",
                        priority=80,
                        payload={"panel_id": selected},
                        reason=(
                            "published inventory made managed-host intent "
                            "actionable: " + ", ".join(resumable[:20])
                        ),
                    )
                run_node_audit(context, selected, scan_id=scan_id)
            return scan_id
        except Exception as exc:
            panels.store.fail_panel_inventory(selected, str(exc))
            raise
        finally:
            if distributed_acquired:
                panels.inventory_scan_guard.release()
            panels.snapshot_lock.release()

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
            panels.api_budget.nonessential_deferred(selected)
            if nonessential else 0
        )
        if cooldown_ms:
            panels.api_budget.record(
                selected, "scan", 0, success=True, deferred=True,
            )
            return {
                "panel_id": selected, "status": "deferred",
                "reason": "panel-api-cooldown", "retry_after_ms": cooldown_ms,
            }
        context.mark("inventory-read", {"panel_id": selected})
        scan_id = publish_panel_scan(context, selected, wait_seconds=120)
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
        cooldown_ms = panels.api_budget.nonessential_deferred(selected)
        if cooldown_ms:
            panels.api_budget.record(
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
            panels.api_budget.record(
                selected, "fingerprint",
                round((time.monotonic() - started) * 1000), success=False,
            )
            raise
        panels.api_budget.record(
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
        return run_node_audit(context, selected)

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

    def mutate_panel_reality(context: OperationContext,
                             payload: dict[str, Any]) -> dict[str, Any]:
        selected = str(payload.get("panel_id") or "").strip()
        destination = str(payload.get("destination") or "").strip()
        server_name = str(payload.get("server_name") or "").strip()
        raw_tags = payload.get("tags")
        if (
            not selected or not destination or not server_name
            or (raw_tags is not None and not isinstance(raw_tags, list))
        ):
            raise ValueError("panel Reality mutation payload is incomplete")
        dry_run = bool(payload.get("dry_run"))
        context.mark("reality-mutation", {
            "panel_id": selected,
            "destination": destination,
            "server_name": server_name,
            "dry_run": dry_run,
        })
        result = panels.reality_service.apply(
            selected,
            destination=destination,
            server_name=server_name,
            tags=set(raw_tags) if raw_tags is not None else None,
            dry_run=dry_run,
        )
        if not dry_run:
            scan = panels.enqueue_panel_scan(
                selected,
                trigger="panel.reality.changed",
                reason="Reality inbound and subscription fields changed",
                priority=75,
            )
            context.mark("inventory-refresh-queued", {
                "panel_id": selected,
                "work_key": scan["work_key"],
                "generation": scan["generation"],
            })
            result = {**result, "scan_work_key": scan["work_key"]}
        return result

    def bump_panel_version(context: OperationContext,
                           payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        selected = str(payload.get("panel_id") or job.get("scope_id") or "")
        panel = panels.store.panel_config(selected)
        if panel is None:
            raise RuntimeError(f"panel {selected} no longer exists")
        registry_panel = next((row for row in panels.store.panel_registry()
                               if row['panel_id'] == selected), {})
        if not registry_panel.get('version_host_id'):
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
    registry.register("panels", "resource.mutate", accept_panel_mutation)
    registry.register("panels", "inventory.published", published_inventory)
    registry.register("panels", "scan.execute", execute_panel_scan)
    registry.register("panels", "fingerprint.evaluate", evaluate_panel_fingerprint)
    registry.register("panels", "node.audit.execute", audit_panel_nodes)
    registry.register("panels", "xui-client.audit", audit_xui_clients)
    registry.register("panels", "hosts.manage", manage_panel_hosts)
    registry.register("panels", "action.execute", mutate_panel_resource)
    registry.register("panels", "reality.apply", mutate_panel_reality)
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
    registry.bind_job_kind("panel.reality", "panels", "reality.apply")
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
