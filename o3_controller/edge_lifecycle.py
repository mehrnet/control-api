from __future__ import annotations

import time
from dataclasses import dataclass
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


@dataclass(frozen=True)
class PromotionPolicy:
    required_vantages: int = 2
    required_rounds: int = 3
    soak_seconds: int = 300
    evidence_ttl_seconds: int = 180


class EdgeLifecycleService:
    """Persist edge eligibility independently from infrastructure health.

    The service starts in observation mode. Existing active assignments are
    adopted as promoted by Store.bootstrap_edge_promotions(); enforcement in
    the routing planner can then be enabled separately after evidence has been
    collected for new and rotated edges.
    """

    def __init__(self, store: Store, policy: PromotionPolicy | None = None):
        self.store = store
        self.policy = policy or PromotionPolicy()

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
    def eligible(zone: dict[str, Any], *, enforced: bool) -> bool:
        if not enforced:
            return True
        return str(zone.get("edge_promotion_state") or "") in {
            "promoted", "degraded",
        }
