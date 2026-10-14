"""Exclusive agent-incarnation policy and operator service.

This module is intentionally transport-neutral. Agent endpoints can adopt the
same parser and decision helpers incrementally while the fleet remains in the
default, non-fencing ``observe`` mode.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from .store import Store


MODES = ("observe", "require", "enforce")
DEFAULT_MODE = "observe"
LEASE_TTL_MS = 120_000
_BOOT_ID = re.compile(r"^[0-9a-z]{8,12}-[0-9a-z]{16}$")


class IncarnationError(ValueError):
    """A structured policy/CAS error suitable for an HTTP response."""

    def __init__(self, code: str, message: str, *, status_code: int = 409,
                 detail: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.status_code = int(status_code)
        self.detail = {"code": code, "message": message, **(detail or {})}


@dataclass(frozen=True)
class IncarnationIdentity:
    node_id: str
    boot_id: str
    instance_id: str = ""
    kernel_boot_id: str = ""
    machine_id_hash: str = ""
    lease_generation: int | None = None

    @property
    def capable(self) -> bool:
        return bool(self.boot_id and valid_boot_id(self.boot_id))


def valid_boot_id(value: str) -> bool:
    """Validate the random-bearing O3 incarnation ID, not Linux's boot UUID."""
    return bool(_BOOT_ID.fullmatch(str(value or "")))


def identity_from_headers(headers: Mapping[str, str], *,
                          payload: Mapping[str, Any] | None = None,
                          zone_id: str = "") -> IncarnationIdentity:
    """Parse common identity fields without making an authorization decision."""
    payload = payload or {}
    raw_generation = headers.get("x-o3-lease-generation")
    if raw_generation in (None, ""):
        raw_generation = payload.get("lease_generation")
    try:
        generation = None if raw_generation in (None, "") else int(raw_generation)
    except (TypeError, ValueError) as exc:
        raise IncarnationError(
            "invalid_lease_generation", "lease generation must be an integer",
            status_code=400,
        ) from exc
    return IncarnationIdentity(
        node_id=str(headers.get("x-o3-node-id") or payload.get("node_id") or zone_id),
        boot_id=str(headers.get("x-o3-boot-id") or payload.get("boot_id") or ""),
        instance_id=str(
            headers.get("x-o3-instance-id") or payload.get("instance_id") or ""
        ),
        kernel_boot_id=str(
            headers.get("x-o3-kernel-boot-id") or payload.get("kernel_boot_id") or ""
        ),
        machine_id_hash=str(payload.get("machine_id_hash") or ""),
        lease_generation=generation,
    )


class IncarnationService:
    def __init__(self, store: Store, *, lease_ttl_ms: int = LEASE_TTL_MS):
        self.store = store
        self.lease_ttl_ms = max(30_000, int(lease_ttl_ms))

    @property
    def mode(self) -> str:
        value = str(self.store.controller_setting(
            "agent_incarnation_mode", DEFAULT_MODE
        ) or DEFAULT_MODE).lower()
        return value if value in MODES else DEFAULT_MODE

    def settings(self) -> dict[str, Any]:
        mode = self.mode
        return {
            "mode": mode,
            "default_mode": DEFAULT_MODE,
            "lease_ttl_ms": self.lease_ttl_ms,
            "waived_spool_zones": sorted({
                str(value) for value in self.store.controller_setting(
                    "agent_incarnation_spool_waivers", []
                ) or []
            }),
            "preflight": self.preflight(mode),
        }

    def preflight(self, target_mode: str) -> dict[str, Any]:
        target_mode = str(target_mode or "").lower()
        if target_mode not in MODES:
            raise IncarnationError(
                "invalid_incarnation_mode",
                f"mode must be one of {', '.join(MODES)}", status_code=400,
            )
        rollout = self.store.incarnation_rollout_status()
        waived = {str(value) for value in self.store.controller_setting(
            "agent_incarnation_spool_waivers", []
        ) or []}
        blockers: list[dict[str, str]] = []
        for zone in rollout["zones"]:
            zone_id = str(zone["zone_id"])
            capabilities = set(zone.get("capabilities") or [])
            if target_mode in {"require", "enforce"}:
                if "incarnation-id-v1" not in capabilities:
                    blockers.append({
                        "zone_id": zone_id, "code": "incarnation_capability_missing",
                        "message": "agent has not advertised incarnation-id-v1",
                    })
                if not valid_boot_id(str(zone.get("active_boot_id") or "")):
                    blockers.append({
                        "zone_id": zone_id, "code": "active_incarnation_missing",
                        "message": "zone has no pinned valid incarnation",
                    })
            if target_mode == "enforce":
                if "exclusive-incarnation-lease-v1" not in capabilities:
                    blockers.append({
                        "zone_id": zone_id, "code": "lease_capability_missing",
                        "message": "agent has not advertised exclusive-incarnation-lease-v1",
                    })
                if int(zone.get("unresolved_conflicts") or 0):
                    blockers.append({
                        "zone_id": zone_id, "code": "unresolved_incarnation_conflict",
                        "message": "zone has unresolved candidate incarnations",
                    })
                policies = zone.get("container_restart_policies")
                needs_container_fence = str(zone.get("role") or "") != "relay"
                if needs_container_fence and (
                    not isinstance(policies, dict) or not policies or any(
                        str(value).lower() != "no" for value in policies.values()
                    )
                ):
                    blockers.append({
                        "zone_id": zone_id, "code": "restart_policy_not_fenced",
                        "message": "managed container restart policies are not all 'no'",
                    })
                if zone_id not in waived:
                    for spool_name, spool in (zone.get("spools") or {}).items():
                        if int((spool or {}).get("spool_batches") or 0) > 0:
                            blockers.append({
                                "zone_id": zone_id, "code": f"{spool_name}_spool_not_drained",
                                "message": f"{spool_name} spool is not drained",
                            })
        return {
            **rollout,
            "target_mode": target_mode,
            "ready": not blockers,
            "blockers": blockers,
            "blocker_count": len(blockers),
        }

    def set_mode(self, target_mode: str, *,
                 waived_spool_zones: list[str] | None = None) -> dict[str, Any]:
        target_mode = str(target_mode or "").lower()
        if target_mode not in MODES:
            raise IncarnationError(
                "invalid_incarnation_mode",
                f"mode must be one of {', '.join(MODES)}", status_code=400,
            )
        current = self.mode
        if waived_spool_zones is not None:
            self.store.save_controller_setting(
                "agent_incarnation_spool_waivers",
                sorted({str(value) for value in waived_spool_zones if str(value)}),
            )
        preflight = self.preflight(target_mode)
        if MODES.index(target_mode) > MODES.index(current) and not preflight["ready"]:
            raise IncarnationError(
                "incarnation_rollout_blocked",
                f"cannot advance from {current} to {target_mode}",
                detail={"current_mode": current, "target_mode": target_mode,
                        "preflight": preflight},
            )
        self.store.save_controller_setting("agent_incarnation_mode", target_mode)
        return self.settings()

    def observe(self, zone_id: str, identity: IncarnationIdentity, *,
                source_ipv4: str = "", endpoint: str = "heartbeat",
                now_ms: int | None = None) -> dict[str, Any]:
        mode = self.mode
        if identity.node_id and identity.node_id != zone_id:
            raise IncarnationError(
                "incarnation_node_mismatch", "node identity does not match endpoint",
                detail={"zone_id": zone_id, "node_id": identity.node_id},
            )
        if not identity.boot_id:
            if mode == "observe":
                return {"accepted": True, "code": "legacy", "mode": mode,
                        "zone_id": zone_id, "lease_generation": None}
            raise IncarnationError(
                "incarnation_required", "agent incarnation identity is required",
                detail={"zone_id": zone_id, "operator_action_required": True},
            )
        if not valid_boot_id(identity.boot_id):
            if mode == "observe":
                return {"accepted": True, "code": "legacy_invalid", "mode": mode,
                        "zone_id": zone_id, "lease_generation": None}
            raise IncarnationError(
                "invalid_boot_id", "agent boot ID is not a valid O3 incarnation ID",
                status_code=400, detail={"zone_id": zone_id},
            )
        decision = self.store.observe_incarnation(
            zone_id, boot_id=identity.boot_id, instance_id=identity.instance_id,
            machine_id_hash=identity.machine_id_hash,
            kernel_boot_id=identity.kernel_boot_id, source_ipv4=source_ipv4,
            endpoint=endpoint, mode=mode, lease_ttl_ms=self.lease_ttl_ms,
            now_ms=now_ms,
        )
        decision["mode"] = mode
        if not decision["accepted"]:
            raise IncarnationError(
                str(decision["code"]), "active incarnation slot is occupied",
                detail=decision,
            )
        return decision

    def validate(self, zone_id: str, identity: IncarnationIdentity, *,
                 now_ms: int | None = None) -> dict[str, Any]:
        mode = self.mode
        if not identity.boot_id:
            if mode == "observe":
                return {"accepted": True, "code": "legacy", "mode": mode,
                        "zone_id": zone_id}
            raise IncarnationError(
                "incarnation_required", "agent incarnation identity is required",
                detail={"zone_id": zone_id, "operator_action_required": True},
            )
        if not valid_boot_id(identity.boot_id):
            if mode == "observe":
                return {"accepted": True, "code": "legacy_invalid", "mode": mode,
                        "zone_id": zone_id}
            raise IncarnationError(
                "invalid_boot_id", "agent boot ID is not a valid O3 incarnation ID",
                status_code=400, detail={"zone_id": zone_id},
            )
        decision = self.store.validate_active_incarnation(
            zone_id, boot_id=identity.boot_id,
            lease_generation=identity.lease_generation, mode=mode, now_ms=now_ms,
        )
        decision["mode"] = mode
        if not decision["accepted"]:
            raise IncarnationError(
                str(decision["code"]), "agent incarnation is not active",
                detail=decision,
            )
        return decision

    def promote(self, zone_id: str, boot_id: str, *,
                expected_active_boot_id: str | None,
                expected_generation: int) -> dict[str, Any]:
        if not valid_boot_id(boot_id):
            raise IncarnationError("invalid_boot_id", "candidate boot ID is invalid",
                                   status_code=400)
        try:
            return self.store.promote_incarnation(
                zone_id, boot_id,
                expected_active_boot_id=expected_active_boot_id,
                expected_generation=expected_generation,
                lease_ttl_ms=self.lease_ttl_ms,
            )
        except RuntimeError as exc:
            raise IncarnationError(
                "incarnation_cas_conflict", str(exc),
                detail={"zone_id": zone_id, "boot_id": boot_id},
            ) from exc

    def release(self, zone_id: str, *, expected_active_boot_id: str,
                expected_generation: int) -> dict[str, Any]:
        try:
            return self.store.release_incarnation(
                zone_id, expected_active_boot_id=expected_active_boot_id,
                expected_generation=expected_generation,
            )
        except RuntimeError as exc:
            raise IncarnationError(
                "incarnation_cas_conflict", str(exc),
                detail={"zone_id": zone_id},
            ) from exc

    def dismiss(self, zone_id: str, boot_id: str, *,
                expected_generation: int) -> dict[str, Any]:
        try:
            return self.store.dismiss_incarnation(
                zone_id, boot_id, expected_generation=expected_generation,
            )
        except RuntimeError as exc:
            raise IncarnationError(
                "incarnation_cas_conflict", str(exc),
                detail={"zone_id": zone_id, "boot_id": boot_id},
            ) from exc
