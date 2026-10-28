from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .store import Store


TRANSITIONS: dict[str, frozenset[str]] = {
    "discovered": frozenset({"staging", "quarantined", "retired"}),
    "staging": frozenset({"staged", "failed", "quarantined"}),
    "staged": frozenset({"verifying", "failed", "quarantined"}),
    "verifying": frozenset({"soaking", "failed", "quarantined"}),
    "soaking": frozenset({"promoted", "failed", "quarantined"}),
    "promoted": frozenset({"degraded", "draining"}),
    "degraded": frozenset({"promoted", "withdrawing"}),
    "withdrawing": frozenset({"quarantined", "rolled_back"}),
    "failed": frozenset({"staging", "retired"}),
    "quarantined": frozenset({"staging", "retired"}),
    "rolled_back": frozenset({"staging", "promoted", "retired"}),
    "draining": frozenset({"retired", "promoted"}),
    "retired": frozenset(),
}

PROMOTION_MODES = frozenset({"dry-run", "guarded", "approval-required"})


@dataclass(frozen=True)
class PromotionPolicy:
    required_vantages: int = 2
    required_rounds: int = 3
    soak_seconds: int = 300
    evidence_ttl_seconds: int = 600


class EdgeLifecycleService:
    """Persist edge eligibility independently from infrastructure health.

    The service starts in observation mode. Existing active assignments are
    adopted as promoted by Store.bootstrap_edge_promotions(); enforcement in
    the routing planner can then be enabled separately after evidence has been
    collected for new and rotated edges.
    """

    def __init__(self, store: Store, policy: PromotionPolicy | None = None, *,
                 default_mode: str = "dry-run"):
        self.store = store
        self.policy = policy or PromotionPolicy()
        self.default_mode = self.normalize_mode(default_mode)

    @staticmethod
    def normalize_mode(value: str) -> str:
        mode = str(value or "dry-run").strip().lower().replace("_", "-")
        aliases = {
            "observe": "dry-run", "observation": "dry-run",
            "manual": "approval-required", "approval": "approval-required",
            "enforced": "guarded", "automatic": "guarded",
        }
        mode = aliases.get(mode, mode)
        if mode not in PROMOTION_MODES:
            raise ValueError(
                "promotion mode must be dry-run, guarded, or approval-required"
            )
        return mode

    def mode(self) -> str:
        configured = self.store.controller_setting("edge_promotion_mode", None)
        return self.normalize_mode(configured or self.default_mode)

    def set_mode(self, mode: str) -> str:
        selected = self.normalize_mode(mode)
        self.store.save_controller_setting("edge_promotion_mode", selected)
        return selected

    @staticmethod
    def failed_required_gates(decision: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            gate for gate in decision.get("gates") or []
            if gate.get("required") and gate.get("status") == "failed"
        ]

    @staticmethod
    def retention_reason(*, mode: str, automation_allowed: bool,
                         disposition: str, failed_gates: list[dict[str, Any]]) -> str:
        """Return the canonical reason a candidate was retained, not promoted."""
        if mode == "dry-run":
            return "dry-run observation"
        if mode == "approval-required":
            return "operator approval required"
        if not automation_allowed:
            return disposition
        if failed_gates:
            return "readiness gates blocked promotion"
        return "promotion policy retained candidate"

    def bootstrap(self) -> list[dict[str, Any]]:
        return self.store.bootstrap_edge_promotions()

    def begin_candidate(self, zone_id: str, address: str, *,
                        operation_id: str | None = None,
                        operator_override: bool = False) -> dict[str, Any]:
        return self.store.begin_edge_promotion_candidate(
            zone_id, address, operation_id=operation_id,
            operator_override=operator_override,
        )

    def transition(self, zone_id: str, state: str, *,
                   operation_id: str | None = None,
                   values: dict[str, Any] | None = None) -> dict[str, Any]:
        current = self.store.edge_promotion(zone_id)
        if current is None:
            self.bootstrap()
            current = self.store.edge_promotion(zone_id)
        if current is None:
            raise KeyError(zone_id)
        source = str(current["state"])
        if state not in TRANSITIONS.get(source, frozenset()):
            raise ValueError(f"invalid edge promotion transition: {source} -> {state}")
        updates = dict(values or {})
        if operation_id:
            updates["operation_id"] = operation_id
        now_ms = int(time.time() * 1000)
        if state == "soaking":
            updates.update({
                "soak_started_at_ms": now_ms,
                "soak_until_ms": now_ms + self.policy.soak_seconds * 1000,
                "evidence_expires_at_ms": (
                    now_ms + self.policy.evidence_ttl_seconds * 1000
                ),
            })
        return self.store.transition_edge_promotion(
            zone_id, expected_generation=int(current["generation"]),
            from_states={source}, state=state, values=updates,
        )

    def observe_gate(self, zone_id: str, gate_name: str, passed: bool, *,
                     vantage_id: str | None = None,
                     probe_round: int | None = None,
                     latency_ms: float | None = None,
                     details: dict[str, Any] | None = None) -> int:
        current = self.store.edge_promotion(zone_id)
        if current is None:
            self.bootstrap()
            current = self.store.edge_promotion(zone_id)
        if current is None:
            raise KeyError(zone_id)
        now_ms = int(time.time() * 1000)
        return self.store.record_edge_promotion_evidence(
            zone_id, int(current["generation"]), gate_name,
            "passed" if passed else "failed", vantage_id=vantage_id,
            probe_round=probe_round, latency_ms=latency_ms, details=details,
            expires_at_ms=now_ms + self.policy.evidence_ttl_seconds * 1000,
        )

    @staticmethod
    def _assignment_shape(row: dict[str, Any] | None) -> tuple[Any, ...] | None:
        if row is None:
            return None
        return (
            row.get("route_host"), row.get("relay_zone"), row.get("physical_zone"),
            row.get("public_port"), row.get("path_mode"),
            row.get("destination_type"), row.get("destination_address"),
            row.get("destination_port"), row.get("destination_slot"),
        )

    def evaluate_candidate(
        self, active: dict[str, Any], candidate: dict[str, Any], *, trigger: str,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a durable, human-readable decision without mutating routes.

        This method is intentionally side-effect free apart from retaining the
        decision. In particular it performs no live probes, agent staging, DNS
        writes, panel writes, or plan promotion.
        """
        active_rows = {
            (str(row.get("panel_id")), str(row.get("host_id"))): row
            for row in active.get("assignments") or []
        }
        candidate_rows = {
            (str(row.get("panel_id")), str(row.get("host_id"))): row
            for row in candidate.get("assignments") or []
        }
        changed_keys = sorted(
            key for key in set(active_rows) | set(candidate_rows)
            if self._assignment_shape(active_rows.get(key))
            != self._assignment_shape(candidate_rows.get(key))
        )
        affected_panels = sorted({key[0] for key in changed_keys})
        target_zones = sorted({
            str(value)
            for key in changed_keys
            for value in (
                (candidate_rows.get(key) or {}).get("relay_zone"),
                (candidate_rows.get(key) or {}).get("physical_zone"),
            )
            if value
        })
        source_zones = sorted({
            str(value)
            for key in changed_keys
            for value in (
                (active_rows.get(key) or {}).get("relay_zone"),
                (active_rows.get(key) or {}).get("physical_zone"),
            )
            if value
        })
        candidate_plan = candidate.get("plan") or {}
        candidate_plan_id = int(candidate_plan.get("id") or 0) or None
        readiness = self.store.edge_candidate_readiness(
            target_zones, plan_id=candidate_plan_id,
        )
        gates: list[dict[str, Any]] = []

        def gate(zone_id: str, name: str, status: str, detail: str,
                 *, required: bool = True) -> None:
            gates.append({
                "zone_id": zone_id, "gate": name, "status": status,
                "required": required, "detail": detail,
            })

        for zone_id in target_zones:
            row = readiness.get(zone_id) or {}
            gate(
                zone_id, "agent-heartbeat",
                "passed" if row.get("agent_online") else "failed",
                ("agent and telemetry are fresh" if row.get("agent_online") else
                 "agent heartbeat or telemetry is stale"),
            )
            runtime_values = [
                row.get("configuration_match"), row.get("routing_map_health"),
                row.get("data_plane_health"),
            ]
            runtime_status = (
                "failed" if False in runtime_values else
                "passed" if all(value is True for value in runtime_values) else "pending"
            )
            gate(
                zone_id, "local-runtime", runtime_status,
                "configuration, routing map, containers, and data plane must be healthy",
            )
            path_passes = int(row.get("authoritative_path_passes") or 0)
            path_failures = int(row.get("authoritative_path_failures") or 0)
            path_status = (
                "passed" if path_passes >= self.policy.required_vantages else
                "failed" if path_failures >= self.policy.required_vantages else "pending"
            )
            gate(
                zone_id, "customer-path", path_status,
                f"{path_passes}/{self.policy.required_vantages} independent authoritative "
                f"vantages passed; {path_failures} failed",
            )
            if str(row.get("role")) == "physical":
                registrations = int(row.get("panel_registrations") or 0)
                gate(
                    zone_id, "panel-registration",
                    "passed" if registrations > 0 else "pending",
                    f"{registrations} managed panel registration(s) observed",
                )
            # This gate is expected to be pending in dry-run because staging is
            # deliberately forbidden. Guarded execution rechecks it after the
            # normal reconcile path has staged and verified the candidate.
            gate(
                zone_id, "candidate-plan-ack",
                "passed" if row.get("candidate_plan_acknowledged") else "pending",
                (f"candidate plan #{candidate_plan_id} acknowledged" if
                 row.get("candidate_plan_acknowledged") else
                 f"candidate plan #{candidate_plan_id} has not been staged"),
            )

        failures = [item for item in gates if item["required"] and item["status"] == "failed"]
        pending = [item for item in gates if item["required"] and item["status"] == "pending"]
        mode = self.mode()
        if not changed_keys:
            status = "unchanged"
            rationale = "The candidate is identical to the active routing plan."
        elif mode == "dry-run":
            status = "observed"
            rationale = (
                "Dry-run retained the proposed plan; no routes, DNS records, panel hosts, "
                "or active plan were changed."
            )
        elif failures:
            status = "blocked"
            rationale = f"{len(failures)} required readiness gate(s) failed."
        elif mode == "approval-required":
            status = "awaiting-approval"
            rationale = "Readiness is recorded; a human must approve promotion."
        elif pending:
            status = "staging-required"
            rationale = (
                f"{len(pending)} gate(s) require staged verification before guarded promotion."
            )
        else:
            status = "ready"
            rationale = "All currently observable readiness gates passed."
        plan_summary = {
            "source_plan_id": (active.get("plan") or {}).get("id"),
            "candidate_plan_id": candidate_plan_id,
            "changed_assignments": len(changed_keys),
            "affected_panels": affected_panels,
            "source_zones": source_zones,
            "target_zones": target_zones,
            "changes": [
                {
                    "panel_id": key[0], "host_id": key[1],
                    "from": dict(zip(
                        ("route_host", "edge", "backend", "port", "path_mode",
                         "destination_type", "destination_address", "destination_port",
                         "destination_slot"),
                        self._assignment_shape(active_rows.get(key)) or (None,) * 9,
                    )),
                    "to": dict(zip(
                        ("route_host", "edge", "backend", "port", "path_mode",
                         "destination_type", "destination_address", "destination_port",
                         "destination_slot"),
                        self._assignment_shape(candidate_rows.get(key)) or (None,) * 9,
                    )),
                }
                for key in changed_keys
            ],
        }
        return self.store.save_edge_promotion_decision(
            mode=mode, trigger=trigger, status=status,
            source_plan_id=(int((active.get("plan") or {}).get("id"))
                            if (active.get("plan") or {}).get("id") else None),
            candidate_plan_id=candidate_plan_id,
            changed_assignments=len(changed_keys), affected_panels=affected_panels,
            affected_zones=sorted(set(source_zones) | set(target_zones)),
            gates=gates, plan=plan_summary, rationale=rationale,
            operation_id=operation_id,
        )

    def automation_disposition(
        self, transitions: list[dict[str, Any]],
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Respect a human plan until its protected path itself is confirmed bad."""
        override = self.store.active_operator_route_override()
        if override is None:
            return True, "no active operator override", None
        blocked = {
            str(row.get("zone_id")) for row in transitions
            if row.get("state") == "blocked" and row.get("zone_id")
        }
        protected = set(map(str, override.get("protected_zones") or []))
        if override.get("locked"):
            return False, "the active operator override is locked", override
        if blocked.intersection(protected):
            return True, "a protected override edge has a confirmed failure", override
        return False, "the operator override still owns this route plan", override

    def record_override_outcome(
        self, transitions: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, bool]:
        override = self.store.active_operator_route_override()
        if override is None:
            return None, False
        protected = set(map(str, override.get("protected_zones") or []))
        blocked = sorted({
            str(row.get("zone_id")) for row in transitions
            if row.get("state") == "blocked" and str(row.get("zone_id")) in protected
        })
        recovered = sorted({
            str(row.get("zone_id")) for row in transitions
            if row.get("state") == "recovered" and str(row.get("zone_id")) in protected
        })
        readiness = self.store.edge_candidate_readiness(sorted(protected))
        retained_blocked = sorted(
            zone_id for zone_id in protected
            if int((readiness.get(zone_id) or {}).get("authoritative_path_failures") or 0)
            >= self.policy.required_vantages
        )
        retained_healthy = sorted(
            zone_id for zone_id in protected
            if int((readiness.get(zone_id) or {}).get("authoritative_path_passes") or 0)
            >= self.policy.required_vantages
        )
        blocked = sorted(set(blocked) | set(retained_blocked))
        previous = str(override.get("last_outcome") or "")
        if blocked:
            outcome = "broke" if previous in {"healthy", "fixed"} else "issue-persists"
        elif recovered or (protected and set(retained_healthy) == protected):
            outcome = "fixed"
        else:
            outcome = "monitoring"
        return self.store.update_operator_route_override_outcome(
            str(override["id"]), outcome,
            {"blocked_zones": blocked, "recovered_zones": recovered,
             "healthy_zones": retained_healthy,
             "observed_at": datetime.now(timezone.utc).isoformat()},
        )

    @staticmethod
    def eligible(zone: dict[str, Any], *, enforced: bool) -> bool:
        if not enforced:
            return True
        return str(zone.get("edge_promotion_state") or "") in {
            "promoted", "degraded",
        }
