from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .executor import OperationContext, OperationRegistry


ROUTING_JOB_SPECS: dict[str, dict[str, Any]] = {
    "probe": {
        "kind": "routing.probe", "priority": 100,
        "trigger": "operator.routing-probe",
        "reason": "operator requested route probes",
    },
    "plan": {
        "kind": "routing.plan", "priority": 100,
        "trigger": "operator.routing-plan",
        "reason": "operator requested route planning",
    },
    "refresh": {
        "kind": "routing.refresh", "priority": 105,
        "trigger": "operator.routing-refresh",
        "reason": "operator requested probe and route refresh",
    },
    "reconcile-managed": {
        "kind": "routing.reconcile-managed", "priority": 105,
        "trigger": "operator.host-reconciliation",
        "reason": "operator requested managed-host reconciliation",
    },
    "migrate-aliases": {
        "kind": "routing.migrate-aliases", "priority": 100,
        "trigger": "operator.alias-migration",
        "reason": "operator requested managed-host alias migration",
    },
    "rotate-aliases": {
        "kind": "routing.rotate-aliases", "priority": 110,
        "trigger": "operator.alias-rotation",
        "reason": "operator requested managed-host alias rotation",
    },
}


def enqueue_routing_operation(
    store: Any,
    operation: str,
    *,
    payload: dict[str, Any] | None = None,
    panel_id: str | None = None,
) -> dict[str, Any]:
    spec = ROUTING_JOB_SPECS.get(operation)
    if spec is None:
        raise ValueError(f"unsupported routing operation: {operation}")
    scope_id = panel_id or (
        "managed-hosts"
        if operation in {"reconcile-managed", "migrate-aliases"}
        else "global"
    )
    work_key = (
        f"routing:{operation}:{panel_id}"
        if panel_id else f"routing:{operation}"
    )
    return store.enqueue_reconciliation(
        work_key,
        str(spec["kind"]),
        scope_type="panel" if panel_id else "routing",
        scope_id=scope_id,
        trigger=str(spec["trigger"]),
        priority=int(spec["priority"]),
        payload=dict(payload or {}),
        reason=str(spec["reason"]),
        lane="edge",
        exclusion_key=(
            f"host-management:{panel_id or 'global'}"
            if operation in {
                "reconcile-managed", "migrate-aliases", "rotate-aliases",
            }
            else "routing:global"
        ),
    )


@dataclass(frozen=True)
class RoutingFlowServices:
    store: Any
    routing: Any
    edge_lifecycle: Any
    managed_hosts: Any
    routing_lock: Any
    host_management_lock: Any
    system_remediation_lock: Any
    job_context: Any
    operation_event: Callable[..., Any]
    publish_system_step: Callable[..., dict[str, Any]]
    publish_promotion_decision: Callable[..., dict[str, Any]]
    apply_promotion_decision: Callable[..., dict[str, Any]]


def register_routing_operations(
    registry: OperationRegistry,
    *,
    services: RoutingFlowServices,
) -> None:
    """Register routing observations and non-mutating recovery drills.

    Keeping these handlers behind the same registry as user-authored Flows
    removes scheduler-specific dispatch while preserving the leased job and
    operation timeline contracts.
    """

    def evaluate_health(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        transitions = payload.get("transitions") or []
        if not isinstance(transitions, list):
            raise ValueError("routing health transitions must be a list")
        vantage_id = str(payload.get("vantage_id") or "unknown")
        context.mark("routing-health", {
            "vantage_id": vantage_id,
            "transition_count": len(transitions),
        })
        blocked = [row for row in transitions if row.get("state") == "blocked"]
        if not services.system_remediation_lock.acquire(blocking=False):
            services.publish_system_step(
                "system.remediation.deferred", title="Route remediation queued",
                step="2/4 · planning", status="deferred",
                details=(
                    "Another remediation is already running. The periodic "
                    "reconciler will include this state."
                ), icon="🕒",
            )
            return {"status": "busy", "transitions": len(transitions)}
        try:
            before = services.store.routing_overview()
            before_rows = before.get("assignments") or []
            transitioned_zones = {
                str(row.get("zone_id")) for row in transitions
                if row.get("zone_id")
            }
            if transitioned_zones and blocked and len(blocked) == len(transitions) and not any(
                str(row.get("relay_zone")) in transitioned_zones
                or str(row.get("physical_zone")) in transitioned_zones
                for row in before_rows
            ):
                return {
                    "status": "unchanged", "zones": [], "dns": [],
                    "failures": [], "affected_panel_ids": [],
                    "reason": "transitioned zones own no active assignments",
                }
            if not services.routing_lock.acquire(blocking=False):
                services.publish_system_step(
                    "system.remediation.deferred", title="Route remediation deferred",
                    step="2/4 · planning", status="busy",
                    details=(
                        "The scheduled maintenance pass already owns the "
                        "reconciliation lock."
                    ), icon="🕒",
                )
                return {
                    "status": "busy", "zones": [], "dns": [],
                    "failures": [{
                        "scope": "routing-plan", "error": "routing job busy",
                    }],
                }
            try:
                plan = services.routing.build_plan()
            finally:
                services.routing_lock.release()

            report: dict[str, Any] = {
                "status": "ok", "zones": [], "dns": [], "failures": [],
                "plan": plan,
            }
            after_rows = plan.get("assignments") or []
            previous = assignment_state(before_rows)
            current = assignment_state(after_rows)
            changed = {
                key for key in set(previous) | set(current)
                if previous.get(key) != current.get(key)
            }
            affected_panels = {key[0] for key in changed}
            report["affected_panel_ids"] = sorted(affected_panels)
            report["changed_assignments"] = len(changed)
            if not affected_panels:
                report["status"] = "unchanged"
                return report
            report["status"] = "preview"

            allowed, disposition, override = (
                services.edge_lifecycle.automation_disposition(transitions)
            )
            decision = services.edge_lifecycle.evaluate_candidate(
                before, plan, trigger=f"reachability:{vantage_id}",
                operation_id=context.operation_id,
            )
            report["decision"] = decision
            report["operator_override"] = override
            outcome_override, outcome_changed = (
                services.edge_lifecycle.record_override_outcome(transitions)
            )
            if outcome_changed and outcome_override:
                outcome = str(
                    outcome_override.get("last_outcome") or "attention"
                )
                services.publish_system_step(
                    "system.operator-override.outcome",
                    title="Operator route override reassessed",
                    step="stateful comparison", status=outcome,
                    details=(
                        f"Override: {outcome_override['id']}\n"
                        f"Plan: #{outcome_override['plan_id']}\n"
                        f"Outcome: {outcome}\n"
                        "Automation retained the operator-owned history and "
                        "compared the new path evidence with its previous outcome."
                    ),
                    icon=(
                        "⚠️" if outcome in {"broke", "issue-persists"} else "🟢"
                    ),
                )

            mode = str(decision.get("mode") or "dry-run")
            should_apply = bool(
                allowed and mode == "guarded"
                and decision.get("status") not in {"unchanged", "blocked"}
                and int(decision.get("changed_assignments") or 0) > 0
            )
            candidate_plan_id = int(decision.get("candidate_plan_id") or 0)
            active_plan_id = int(decision.get("source_plan_id") or 0)
            if candidate_plan_id and candidate_plan_id != active_plan_id and not should_apply:
                services.store.hold_route_plan(
                    candidate_plan_id,
                    reason=services.edge_lifecycle.retention_reason(
                        mode=mode, automation_allowed=allowed,
                        disposition=disposition,
                        failed_gates=(
                            services.edge_lifecycle.failed_required_gates(decision)
                        ),
                    ),
                )
            promoted = False
            if should_apply:
                try:
                    report["hosts"] = services.apply_promotion_decision(
                        decision,
                        operator_override_id=(
                            str(override["id"]) if override else None
                        ),
                    )
                    promoted = True
                    decision = services.store.update_edge_promotion_decision(
                        str(decision["id"]), "promoted",
                        rationale=(
                            "Staging, verification, DNS write, panel verification, "
                            "and atomic promotion succeeded."
                        ),
                        operation_id=context.operation_id, completed=True,
                    )
                    if override:
                        services.store.release_operator_route_override(
                            str(override["id"]),
                            actor="automation:confirmed-protected-edge-failure",
                        )
                    report["decision"] = decision
                    report["status"] = "ok"
                except Exception as exc:
                    decision = services.store.update_edge_promotion_decision(
                        str(decision["id"]), "failed",
                        rationale=(
                            f"Guarded promotion failed: {type(exc).__name__}: "
                            f"{str(exc)[:1000]}"
                        ),
                        operation_id=context.operation_id, completed=True,
                    )
                    report["decision"] = decision
                    report["failures"].append({
                        "scope": "guarded-promotion", "error": str(exc),
                    })
                    report["status"] = "partial"
            elif not allowed and int(decision.get("changed_assignments") or 0) > 0:
                decision = services.store.update_edge_promotion_decision(
                    str(decision["id"]), "suppressed-by-override",
                    rationale=disposition, operation_id=context.operation_id,
                    completed=True,
                )
                report["decision"] = decision
                report["status"] = "suppressed"

            services.publish_promotion_decision(
                decision,
                title=(
                    "Route promotion completed" if promoted else
                    "Route promotion dry-run" if mode == "dry-run" else
                    "Route promotion decision"
                ),
                step="plan and readiness",
                status=(
                    "healthy" if promoted
                    else str(decision.get("status") or "observed")
                ),
                disposition=disposition if override else None,
                icon="✅" if promoted else "🧭",
            )
            return report
        except Exception as exc:
            services.publish_system_step(
                "system.remediation.failed", title="Route remediation failed",
                step="4/4 · reconcile", status="failed",
                details=f"{type(exc).__name__}: {str(exc)[:500]}", icon="❌",
            )
            raise
        finally:
            services.system_remediation_lock.release()

    def assignment_state(
        rows: list[dict[str, Any]],
    ) -> dict[tuple[str, str], tuple[Any, ...]]:
        return {
            (str(row.get("panel_id")), str(row.get("host_id"))): (
                row.get("route_host"), row.get("relay_zone"),
                row.get("physical_zone"), row.get("public_port"),
                row.get("path_mode"),
            )
            for row in rows
        }

    def reconcile_hosts(context: OperationContext, **kwargs: Any) -> dict[str, Any]:
        job = context.job or {}
        services.job_context.work_key = str(job.get("work_key") or "") or None
        try:
            with services.host_management_lock:
                return services.managed_hosts.reconcile_diversity(**kwargs)
        finally:
            services.job_context.work_key = None
            services.job_context.phase = None

    def build_plan(context: OperationContext,
                   payload: dict[str, Any]) -> dict[str, Any]:
        trigger_panels = sorted({
            str(value) for value in payload.get("panel_ids") or [] if str(value)
        })
        panel_id = trigger_panels[0] if trigger_panels else "inventory"
        services.operation_event(
            context.operation_id, "routing.plan", "Rebuilding the route plan",
            details={
                "panel_ids": trigger_panels,
                "scan_ids": payload.get("scan_ids") or [],
            },
        )
        active_before = services.store.routing_overview()
        before_rows = active_before.get("assignments") or []
        context.mark("route-plan", {"panel_id": panel_id})
        with services.routing_lock:
            probe_run_id = payload.get("probe_run_id")
            plan = services.routing.build_plan(
                int(probe_run_id) if probe_run_id is not None else None,
                rebalance=bool(payload.get("rebalance", False)),
            )
        after_rows = plan.get("assignments") or []

        def assignment_state(rows: list[dict[str, Any]]) -> dict[tuple[str, str], tuple[Any, ...]]:
            return {
                (str(row.get("panel_id")), str(row.get("host_id"))): (
                    row.get("route_host"), row.get("relay_zone"),
                    row.get("physical_zone"), row.get("public_port"),
                    row.get("path_mode"),
                )
                for row in rows
            }

        before = assignment_state(before_rows)
        after = assignment_state(after_rows)
        changed = {
            key for key in set(before) | set(after)
            if before.get(key) != after.get(key)
        }
        affected_panels = {key[0] for key in changed}
        affected_panels.update(trigger_panels)
        if changed:
            candidate_plan = plan.get("plan") or {}
            retained_decision = (
                services.store.edge_promotion_decision_for_candidate(
                    int(candidate_plan["id"]),
                )
                if candidate_plan.get("status") == "observed" else None
            )
            if retained_decision:
                return {
                    "plan": plan,
                    "decision": retained_decision,
                    "hosts": {
                        "status": "deferred",
                        "reason": "candidate remains retained for observation",
                    },
                    "affected_panel_ids": sorted(affected_panels),
                }
            decision = services.edge_lifecycle.evaluate_candidate(
                active_before,
                plan,
                trigger=f"panel-inventory:{panel_id}",
                operation_id=context.operation_id,
            )
            allowed, disposition, override = (
                services.edge_lifecycle.automation_disposition([])
            )
            mode = str(decision.get("mode") or "dry-run")
            failed_gates = services.edge_lifecycle.failed_required_gates(decision)
            if mode != "guarded" or not allowed or failed_gates:
                candidate_plan_id = int(decision.get("candidate_plan_id") or 0)
                active_plan_id = int(decision.get("source_plan_id") or 0)
                if candidate_plan_id and candidate_plan_id != active_plan_id:
                    services.store.hold_route_plan(
                        candidate_plan_id,
                        reason=services.edge_lifecycle.retention_reason(
                            mode=mode,
                            automation_allowed=allowed,
                            disposition=disposition,
                            failed_gates=failed_gates,
                        ),
                    )
                status = (
                    "suppressed-by-override" if not allowed else
                    "blocked" if failed_gates else str(decision.get("status"))
                )
                if status != decision.get("status"):
                    decision = services.store.update_edge_promotion_decision(
                        str(decision["id"]),
                        status,
                        rationale=(
                            disposition if not allowed else
                            f"{len(failed_gates)} readiness gate(s) failed"
                        ),
                        operation_id=context.operation_id,
                        completed=not allowed or bool(failed_gates),
                    )
                services.publish_promotion_decision(
                    decision,
                    title="Panel-driven route promotion dry-run",
                    step="inventory plan",
                    status=status,
                    disposition=disposition if override else None,
                )
                return {
                    "plan": plan,
                    "decision": decision,
                    "hosts": {"status": "deferred", "reason": status},
                    "affected_panel_ids": sorted(affected_panels),
                }
        context.mark("panel-write", {
            "panel_id": panel_id,
            "affected_panel_ids": sorted(affected_panels),
            "plan_id": (plan.get("plan") or {}).get("id"),
        })
        services.operation_event(
            context.operation_id,
            "panel.reconcile",
            "Applying changed routes to affected panels",
            details={
                "trigger_panel_id": panel_id,
                "affected_panel_ids": sorted(affected_panels),
            },
        )
        hosts = reconcile_hosts(
            context,
            panel_ids=affected_panels,
            plan_id=int((plan.get("plan") or {})["id"]),
        )
        context.mark("verification", {
            "affected_panel_ids": sorted(affected_panels),
            "plan_id": (plan.get("plan") or {}).get("id"),
        })
        return {
            "plan": plan,
            "hosts": hosts,
            "affected_panel_ids": sorted(affected_panels),
        }

    def promote(context: OperationContext,
                payload: dict[str, Any]) -> dict[str, Any]:
        job = context.job or {}
        decision_id = str(
            payload.get("decision_id") or job.get("scope_id") or ""
        )
        decision = services.store.edge_promotion_decision(decision_id)
        if decision is None:
            raise RuntimeError(
                f"promotion decision {decision_id} no longer exists"
            )
        if str(decision.get("status")) in {"promoted", "forced"}:
            return {"status": "unchanged", "decision": decision}
        skip_gates = bool(payload.get("skip_gates"))
        locked = bool(payload.get("locked"))
        reason = str(payload.get("reason") or "").strip()
        if skip_gates and not reason:
            raise ValueError(
                "a reason is required when readiness gates are skipped"
            )
        context.mark("operator-promotion", {
            "decision_id": decision_id,
            "skip_gates": skip_gates,
            "locked": locked,
        })
        active_override = services.store.active_operator_route_override()
        try:
            hosts = services.apply_promotion_decision(
                decision,
                skip_gates=skip_gates,
                operator_override_id=(
                    str(active_override["id"]) if active_override else None
                ),
            )
        except Exception as exc:
            services.store.update_edge_promotion_decision(
                decision_id,
                "failed",
                rationale=(
                    "Operator promotion failed: "
                    f"{type(exc).__name__}: {str(exc)[:1000]}"
                ),
                operation_id=context.operation_id,
                completed=True,
            )
            raise
        override = None
        status = "forced" if skip_gates else "promoted"
        if skip_gates:
            plan = decision.get("plan") or {}
            protected = sorted(set(map(str, plan.get("target_zones") or [])))
            override = services.store.create_operator_route_override(
                decision_id=decision_id,
                plan_id=int(decision["candidate_plan_id"]),
                locked=locked,
                reason=reason,
                actor="root",
                protected_zones=protected,
                baseline={
                    "decision_status": decision.get("status"),
                    "failed_gates": [
                        gate for gate in decision.get("gates") or []
                        if gate.get("status") == "failed"
                    ],
                    "created_from_plan": decision.get("source_plan_id"),
                },
            )
        decision = services.store.update_edge_promotion_decision(
            decision_id,
            status,
            rationale=(
                f"Root operator skipped readiness gates: {reason}"
                if skip_gates
                else "Root operator approved the validated candidate."
            ),
            operation_id=context.operation_id,
            override_id=str(override["id"]) if override else None,
            completed=True,
        )
        services.publish_promotion_decision(
            decision,
            title="Operator route promotion completed",
            step="human override" if skip_gates else "human approval",
            status=status,
            icon="⚡",
            disposition=(
                f"override {override['id']} · "
                f"{'locked' if override['locked'] else 'unlocked'}"
                if override else None
            ),
        )
        return {
            "status": status,
            "decision": decision,
            "override": override,
            "hosts": hosts,
        }

    def rollback(context: OperationContext,
                 payload: dict[str, Any]) -> dict[str, Any]:
        source_plan_id = int(payload.get("source_plan_id") or 0)
        if source_plan_id <= 0:
            raise ValueError("rollback job has no source plan")
        preview = services.store.rollback_plan_preview(source_plan_id)
        if not preview["healthy"]:
            raise RuntimeError(
                f"route plan {source_plan_id} depends on unavailable zones"
            )
        context.mark("rollback-candidate", {
            "source_plan_id": source_plan_id,
            "preview": preview,
        })
        services.operation_event(
            context.operation_id,
            "routing.rollback.candidate",
            f"Cloning retained plan #{source_plan_id}",
            details=preview,
        )
        with services.routing_lock:
            candidate_id = services.store.clone_route_plan_for_rollback(
                source_plan_id,
            )
        context.mark("route-staging", {
            "source_plan_id": source_plan_id,
            "candidate_plan_id": candidate_id,
        })
        hosts = reconcile_hosts(context, plan_id=candidate_id)
        context.mark("verification", {
            "source_plan_id": source_plan_id,
            "candidate_plan_id": candidate_id,
        })
        return {
            "source_plan_id": source_plan_id,
            "candidate_plan_id": candidate_id,
            "active_plan_id": services.store.active_route_plan_id(),
            "preview": preview,
            "hosts": hosts,
        }

    def replan(context: OperationContext,
               payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("route-plan", {"reason": payload.get("reason")})
        with services.routing_lock:
            plan = services.routing.build_plan(
                rebalance=bool(payload.get("rebalance", False)),
            )
        hosts = reconcile_hosts(
            context,
            plan_id=int((plan.get("plan") or {})["id"]),
        )
        context.mark("verification", {
            "plan_id": (plan.get("plan") or {}).get("id"),
        })
        return {"plan": plan, "hosts": hosts}

    def probe_routes(context: OperationContext,
                     payload: dict[str, Any]) -> dict[str, Any]:
        samples = int(payload.get("samples", 7))
        timeout_ms = int(payload.get("timeout_ms", 1500))
        context.mark("route-probes", {
            "samples": samples, "timeout_ms": timeout_ms,
        })
        with services.routing_lock:
            return services.routing.run_probes(samples, timeout_ms)

    def refresh_routes(context: OperationContext,
                       payload: dict[str, Any]) -> dict[str, Any]:
        probe = probe_routes(context, payload)
        plan = build_plan(context, {
            **payload,
            "probe_run_id": probe.get("run_id"),
        })
        return {"probe": probe, **plan}

    def reconcile_managed_hosts(
        context: OperationContext,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        context.mark("managed-host-reconciliation", {
            "panel_ids": payload.get("panel_ids") or [],
        })
        panel_ids = {
            str(value) for value in payload.get("panel_ids") or []
            if str(value)
        }
        return reconcile_hosts(
            context,
            **({"panel_ids": panel_ids} if panel_ids else {}),
        )

    def migrate_aliases(context: OperationContext,
                        payload: dict[str, Any]) -> dict[str, Any]:
        context.mark("managed-host-aliases", {"mode": "legacy-migration"})
        with services.host_management_lock:
            return services.managed_hosts.migrate_legacy_aliases()

    def rotate_aliases(context: OperationContext,
                       payload: dict[str, Any]) -> dict[str, Any]:
        panel_id = str(payload.get("panel_id") or "")
        host_ids = {
            str(value).strip() for value in payload.get("host_ids") or []
            if str(value).strip()
        }
        mode = str(payload.get("mode") or "retain")
        if not panel_id or not host_ids:
            raise ValueError("managed alias rotation requires panel and hosts")
        if mode not in {"retain", "replace"}:
            raise ValueError("managed alias rotation mode is invalid")
        context.mark("managed-host-aliases", {
            "panel_id": panel_id,
            "host_ids": sorted(host_ids),
            "mode": mode,
        })
        with services.host_management_lock:
            result = services.managed_hosts.rotate_additive_aliases(
                panel_id,
                host_ids=host_ids,
                retain_previous=mode == "retain",
            )
        try:
            services.store.record_audit_event(
                actor_id=str(payload.get("actor_id") or "account"),
                actor_role=str(payload.get("actor_role") or "user"),
                action="host.management.rotate_aliases",
                resource_type="panel",
                resource_id=panel_id,
                details={
                    "host_ids": sorted(host_ids),
                    "mode": mode,
                    "rotated_hosts": result.get("rotated_hosts"),
                    "new_aliases": result.get("new_aliases"),
                },
            )
        except Exception:
            pass
        return result

    def replace(context: OperationContext,
                payload: dict[str, Any]) -> dict[str, Any]:
        replacements = payload.get("replacements") or {}
        if not isinstance(replacements, dict):
            raise ValueError("strict routing replacements must be an object")
        source_plan_id = payload.get("source_plan_id")
        context.mark("replacement-plan", {
            "replacements": replacements,
            "source_plan_id": source_plan_id,
        })
        services.operation_event(
            context.operation_id,
            "routing.replace.plan",
            "Building strict edge replacement plan",
            details={
                "replacements": replacements,
                "source_plan_id": source_plan_id,
            },
        )
        with services.routing_lock:
            plan = services.routing.build_replacement_plan(
                replacements,
                source_plan_id=(
                    int(source_plan_id) if source_plan_id else None
                ),
            )
        hosts = reconcile_hosts(
            context,
            plan_id=int((plan.get("plan") or {})["id"]),
        )
        context.mark("verification", {
            "plan_id": (plan.get("plan") or {}).get("id"),
            "replacements": replacements,
        })
        return {
            "plan": plan,
            "hosts": hosts,
            "replacements": replacements,
        }

    def drill_rollback(context: OperationContext,
                       payload: dict[str, Any]) -> dict[str, Any]:
        source_plan_id = int(payload.get("source_plan_id") or 0)
        if source_plan_id <= 0:
            raise ValueError("rollback drill has no retained source plan")
        preview = services.store.rollback_plan_preview(source_plan_id)
        if preview.get("active_plan_id") == source_plan_id:
            raise ValueError("rollback drill requires a non-active retained plan")
        context.mark("rollback-drill-archive", {
            "source_plan_id": source_plan_id,
            "preview": preview,
        })
        archive = services.store.route_plan_archive(source_plan_id)
        active = services.store.routing_overview()
        # A drill reads a retained plan directly. It deliberately does not
        # clone or stage a plan that an operator could mistake for a pending
        # production mutation.
        candidate = services.store.routing_overview(source_plan_id)
        decision = services.edge_lifecycle.evaluate_candidate(
            active,
            candidate,
            trigger="scheduled.rollback-drill",
            operation_id=context.operation_id,
        )
        context.mark("rollback-drill-gates", {
            "source_plan_id": source_plan_id,
            "decision_id": decision.get("id"),
            "healthy_source": bool(archive.get("healthy")),
        })
        ready = bool(preview.get("healthy")) and not any(
            gate.get("required") and gate.get("status") == "failed"
            for gate in decision.get("gates") or []
        )
        services.operation_event(
            context.operation_id,
            "routing.rollback.drill",
            "Retained route rollback drill completed",
            level="info" if ready else "warning",
            details={
                "source_plan_id": source_plan_id,
                "ready": ready,
                "decision_id": decision.get("id"),
                "preview": preview,
            },
        )
        return {
            "status": "ready" if ready else "attention",
            "dry_run": True,
            "source_plan_id": source_plan_id,
            "preview": preview,
            "decision": decision,
            "snapshot_sha256": archive.get("snapshot_sha256"),
            "would_mutate": [],
        }

    registry.register("routing", "health.evaluate", evaluate_health)
    registry.register("routing", "plan.build", build_plan)
    registry.register("routing", "promotion.apply", promote)
    registry.register("routing", "rollback.apply", rollback)
    registry.register("routing", "replan.apply", replan)
    registry.register("routing", "probe.execute", probe_routes)
    registry.register("routing", "refresh.execute", refresh_routes)
    registry.register(
        "routing", "managed-hosts.reconcile", reconcile_managed_hosts,
    )
    registry.register("routing", "aliases.migrate", migrate_aliases)
    registry.register("routing", "aliases.rotate", rotate_aliases)
    registry.register("routing", "replacement.apply", replace)
    registry.register("routing", "rollback.drill", drill_rollback)
    registry.bind_job_kind("routing.health", "routing", "health.evaluate")
    registry.bind_job_kind("routing.plan", "routing", "plan.build")
    registry.bind_job_kind("routing.promote", "routing", "promotion.apply")
    registry.bind_job_kind("routing.rollback", "routing", "rollback.apply")
    registry.bind_job_kind("routing.replan", "routing", "replan.apply")
    registry.bind_job_kind("routing.probe", "routing", "probe.execute")
    registry.bind_job_kind("routing.refresh", "routing", "refresh.execute")
    registry.bind_job_kind(
        "routing.reconcile-managed", "routing", "managed-hosts.reconcile",
    )
    registry.bind_job_kind(
        "routing.migrate-aliases", "routing", "aliases.migrate",
    )
    registry.bind_job_kind(
        "routing.rotate-aliases", "routing", "aliases.rotate",
    )
    registry.bind_job_kind("routing.replace", "routing", "replacement.apply")
    registry.bind_job_kind(
        "routing.rollback-drill", "routing", "rollback.drill",
    )


__all__ = [
    "RoutingFlowServices", "enqueue_routing_operation",
    "register_routing_operations",
]
