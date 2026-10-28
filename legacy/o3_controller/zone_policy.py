from __future__ import annotations

from typing import Any, Mapping


EDGE_ROLES = frozenset({"physical", "relay"})


def edge_eligibility(zone: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Return whether a zone may receive customer-facing edge traffic.

    The planner and probe candidate feed share this admission boundary. Missing
    values retain compatibility with pre-migration records and focused test
    fixtures; persisted zones always carry the lifecycle flags.
    """
    if zone.get("enabled") in (0, False):
        return False, "disabled"
    if str(zone.get("lifecycle_state") or "active") != "active":
        return False, "lifecycle_not_active"
    if zone.get("edge_enabled") in (0, False):
        return False, "operator_excluded"
    if str(zone.get("provision_state") or "ready") != "ready":
        return False, "provisioning_incomplete"
    role = str(zone.get("role") or "")
    if role and role not in EDGE_ROLES:
        return False, "role_not_edge_capable"
    if str(zone.get("edge_promotion_state") or "") == "retired":
        return False, "promotion_retired"
    return True, None


def edge_eligible(zone: Mapping[str, Any]) -> bool:
    return edge_eligibility(zone)[0]
