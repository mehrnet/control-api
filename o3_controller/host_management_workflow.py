from __future__ import annotations

from typing import Any, Callable

from .management import HostManagementError, ManagedHostService
from .store import Store


class HostManagementWorkflow:
    """Converge durable managed-host intent to panel, DNS, and route state."""

    def __init__(
        self, store: Store, service: ManagedHostService, *,
        authorized: Callable[[str], tuple[bool, str | None]],
        enqueue_scan: Callable[..., dict[str, Any]],
    ):
        self.store = store
        self.service = service
        self.authorized = authorized
        self.enqueue_scan = enqueue_scan

    def run(self, panel_id: str, operation_id: str | None = None) -> dict[str, Any]:
        allowed, reason = self.authorized(panel_id)
        intents = self.store.managed_host_intents(panel_id, actionable_only=True)
        if not allowed:
            for intent in intents:
                self.store.transition_managed_host_intent(
                    panel_id, intent["host_id"], intent["generation"], "failed",
                    error=reason or "host management authority was revoked",
                    operation_id=operation_id,
                )
            raise PermissionError(reason or "host management authority was revoked")

        results: list[dict[str, Any]] = []
        failures: list[dict[str, Any]] = []
        changed = False
        needs_plan = False
        for intent in intents:
            host_id = str(intent["host_id"])
            generation = int(intent["generation"])
            desired = bool(intent["desired_managed"])
            host = self.store.published_panel_host(panel_id, host_id)
            if host is None:
                error = "host is absent from the last published panel inventory"
                self.store.transition_managed_host_intent(
                    panel_id, host_id, generation, "suspended", error=error,
                    operation_id=operation_id,
                )
                results.append({"host_id": host_id, "state": "suspended", "reason": error})
                continue
            disabled = bool(host.get("is_disabled") or host.get("isDisabled"))
            if desired and disabled:
                error = "upstream host is disabled; managed intent is retained"
                self.store.transition_managed_host_intent(
                    panel_id, host_id, generation, "suspended", error=error,
                    operation_id=operation_id,
                )
                results.append({"host_id": host_id, "state": "suspended", "reason": error})
                continue
            if desired and self.store.route_assignment(panel_id, host_id) is None:
                error = "host is awaiting a routing assignment"
                self.store.transition_managed_host_intent(
                    panel_id, host_id, generation, "suspended", error=error,
                    operation_id=operation_id,
                )
                results.append({"host_id": host_id, "state": "suspended", "reason": error})
                needs_plan = True
                continue

            applying_state = "applying" if desired else "retiring"
            if not self.store.transition_managed_host_intent(
                panel_id, host_id, generation, applying_state,
                operation_id=operation_id,
            ):
                continue
            try:
                outcome = self.service.set_managed(panel_id, host_id, desired)
                # save/delete managed host updates the applied snapshot. This
                # CAS publishes success only if no newer operator intent won.
                if self.store.transition_managed_host_intent(
                    panel_id, host_id, generation, "applied",
                    operation_id=operation_id,
                ):
                    changed = True
                    results.append({
                        "host_id": host_id, "state": "applied",
                        "desired_managed": desired, "result": outcome,
                    })
            except Exception as exc:
                error = str(exc)[:2000]
                self.store.transition_managed_host_intent(
                    panel_id, host_id, generation, "failed", error=error,
                    operation_id=operation_id,
                )
                failures.append({"host_id": host_id, "error": error})

        if changed:
            self.enqueue_scan(
                panel_id, trigger="host.management.applied",
                reason="managed host intent converged", priority=70,
            )
        if needs_plan:
            self.store.enqueue_reconciliation(
                f"panel-inventory:{panel_id}", "panel.inventory",
                scope_type="panel", scope_id=panel_id,
                trigger="host.management.awaiting-route", priority=75,
                payload={"panel_id": panel_id},
                reason="managed host is awaiting a route assignment",
            )
        if failures:
            raise HostManagementError("; ".join(
                f"{row['host_id']}: {row['error']}" for row in failures
            ))
        return {
            "panel_id": panel_id,
            "status": "partial" if any(row["state"] == "suspended" for row in results) else "applied",
            "results": results,
        }
