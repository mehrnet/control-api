from __future__ import annotations

import json
import hashlib
import ipaddress
import os
import subprocess
import sys
import tempfile
import time
import re
import urllib.error
import urllib.request
from contextlib import nullcontext
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import Settings
from .store import Store


_AGENT_BUSY_CODES = {"reconciliation_busy", "upgrade_in_progress"}
_AGENT_BUSY_RETRIES = 3
_AGENT_BUSY_WAIT_SECONDS = 30.0
_AGENT_BUSY_POLL_SECONDS = 1.0


class AgentRequestError(RuntimeError):
    """A classified agent HTTP failure safe to expose in controller logs."""

    def __init__(self, *, status: int, code: str, detail: str,
                 transient: bool = False, retry_after: float | None = None):
        self.status = int(status)
        self.code = str(code or f"http_{status}")
        self.detail = str(detail or "agent request failed")
        self.transient = bool(transient)
        self.retry_after = retry_after
        super().__init__(f"agent returned HTTP {self.status} ({self.code}): {self.detail}")


def _redact_agent_detail(detail: str, zone: dict[str, Any]) -> str:
    value = str(detail or "")[:2000]
    token = str(zone.get("api_token") or "")
    if token:
        value = value.replace(token, "[REDACTED]")
    value = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;\"']+",
        r"\1[REDACTED]",
        value,
    )
    return value.strip() or "agent request failed"


def _retry_after_seconds(headers: Any) -> float | None:
    raw = headers.get("Retry-After") if headers is not None else None
    if raw is None:
        return None
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        try:
            return max(0.0, parsedate_to_datetime(str(raw)).timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return None


def _classify_agent_error(status: int, payload: Any, raw_detail: str,
                          zone: dict[str, Any], headers: Any = None) -> AgentRequestError:
    code = ""
    detail = raw_detail
    if isinstance(payload, dict):
        code = str(payload.get("code") or payload.get("error_code") or "")
        detail = str(
            payload.get("detail") or payload.get("message") or payload.get("error")
            or raw_detail
        )
    detail = _redact_agent_detail(detail, zone)
    normalized = detail.casefold()
    transient = status in {408, 429, 502, 503, 504}
    if status == 409 and (
        "reconciliation is already running" in normalized
        or "reconciliation already running" in normalized
    ):
        code, transient = "reconciliation_busy", True
    elif status == 409 and "upgrade" in normalized and "in progress" in normalized:
        code, transient = "upgrade_in_progress", True
    elif status == 409 and "generation" in normalized and "not newer" in normalized:
        code, transient = "stale_generation", False
    elif status == 409 and (
        ("node_id" in normalized and "does not match" in normalized)
        or "identity conflict" in normalized
        or "incarnation" in normalized
    ):
        code, transient = "identity_conflict", False
    elif not code:
        code = f"http_{status}"
    return AgentRequestError(
        status=status, code=code, detail=detail, transient=transient,
        retry_after=_retry_after_seconds(headers),
    )


def _run(command: list[str], timeout: int = 900) -> str:
    result = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-2000:]
        raise RuntimeError(detail or f"command failed with status {result.returncode}")
    return result.stdout.strip()


def _agent_request(zone: dict[str, Any], path: str, method: str = "GET", value=None, *,
                   timeout: float = 60):
    body = None if value is None else json.dumps(value).encode()
    headers = {"Authorization": "Bearer " + zone["api_token"], "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        zone["api_url"].rstrip("/") + path,
        data=body,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        raw = exc.read(8192).decode("utf-8", "replace")[:2000]
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            payload = None
        raise _classify_agent_error(
            exc.code, payload, raw, zone, headers=exc.headers,
        ) from exc


def desired_state_fingerprint(state: dict[str, Any]) -> str:
    """Hash controller intent independently from its acknowledgement generation."""
    normalized = json.loads(json.dumps(state))
    normalized["generation"] = 0
    normalized["containers"] = sorted(
        normalized.get("containers") or [], key=lambda row: str(row.get("name") or "")
    )
    normalized["retire_containers"] = sorted(normalized.get("retire_containers") or [])
    normalized["materials"] = sorted(
        normalized.get("materials") or [],
        key=lambda row: (str(row.get("container") or ""), str(row.get("path") or "")),
    )
    normalized["routes"] = sorted(
        normalized.get("routes") or [],
        key=lambda row: (int(row.get("public_port") or 0), str(row.get("protocol") or "")),
    )
    encoded = json.dumps(
        normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def registration_fingerprint(role: str, path: Path) -> str:
    value: dict[str, Any] = {"role": role}
    if role == "physical":
        registrations = json.loads(path.read_text())
        value["registrations"] = sorted(
            registrations, key=lambda row: (
                str(row.get("panel_id") or ""), str(row.get("container") or ""),
                str(row.get("node_name") or ""),
            ),
        )
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _node_connect_ipv4(zone: dict[str, Any]) -> str:
    """Return the authoritative literal IPv4 used by panel node sessions.

    Panel masters must never follow an O3 DNS alias. DNS is the customer edge
    lease and can lag or be deliberately moved independently. Prefer the
    address recorded by inventory/heartbeats and only accept a literal API URL
    host as a compatibility fallback; never resolve a hostname here.
    """
    # advertised_ipv4 is the customer-facing edge address and may be a
    # floating backup that is intentionally absent from the host interface.
    # Panel nodes must connect to the machine's primary/control address.
    candidates = (
        zone.get("observed_ipv4"),
        urlsplit(str(zone.get("api_url") or "")).hostname,
        zone.get("address"), zone.get("advertised_ipv4"),
    )
    address = None
    for candidate in candidates:
        try:
            parsed = ipaddress.ip_address(str(candidate or "").strip())
        except ValueError:
            continue
        if parsed.version == 4 and not (
            parsed.is_unspecified or parsed.is_loopback or parsed.is_multicast
        ):
            address = parsed
            break
    if address is None:
        raise RuntimeError(
            "panel node connections require an authoritative literal IPv4 address; "
            "DNS names are not accepted"
        )
    if address.version != 4:
        raise RuntimeError("panel node connections require a direct IPv4 address")
    return str(address)


def _physical_build_command(settings: Settings, store: Store, zone: dict[str, Any],
                            state_dir: Path) -> list[str]:
    if zone["node_number"] is None:
        raise RuntimeError("server zone has no routing digit")
    tools = Path(os.getenv("O3_AGENT_TOOLS", "/app/agent_tools"))
    zone_id = str(zone["zone_id"])
    # Panel-side names are an operator contract: the logical alias and current
    # direct address remain visible even when a server is promoted/demoted.
    # Keep this shell/URL safe because downstream panel APIs treat it as an
    # opaque display name and some panels use it as an update identity.
    alias = re.sub(r"[^a-z0-9_.-]+", "-", zone_id.lower()).strip("-_") or "node"
    address = _node_connect_ipv4(zone)
    node_name = f"o3-{alias}-{address}"
    command = [
        sys.executable, str(tools / "build_physical_state.py"),
        "--db", str(settings.database_path), "--output", str(state_dir),
        "--node-id", zone_id, "--node-name", node_name,
        "--node-domain", str(zone["address"]),
        "--node-address", address,
        "--node-digit", str(zone["node_number"]),
    ]
    manifest = settings.database_path.parent / "desired" / "fleet-manifest.json"
    if manifest.is_file():
        command.extend(["--fleet-manifest", str(manifest)])
    return command


def refresh_fleet_manifest(settings: Settings) -> dict[str, Any]:
    """Fetch shared panel material once before a physical reconciliation wave."""
    tools = Path(os.getenv("O3_AGENT_TOOLS", "/app/agent_tools"))
    output = settings.database_path.parent / "desired" / "fleet-manifest.json"
    result = _run([
        sys.executable, str(tools / "build_fleet_manifest.py"),
        "--db", str(settings.database_path), "--output", str(output),
    ])
    return json.loads(result)


def ensure_fleet_manifest_current(settings: Settings, store: Store) -> dict[str, Any] | None:
    """Refresh shared panel material only when inventory advanced.

    Targeted event-driven reconciliations must not depend on a prior full-fleet
    maintenance pass. This cheap local check keeps the healthy path free of
    panel API calls while guaranteeing a physical build sees current material.
    """
    path = settings.database_path.parent / "desired" / "fleet-manifest.json"
    scan_id = store.latest_inventory_scan_id()
    try:
        current = json.loads(path.read_text())
    except (OSError, TypeError, ValueError):
        current = {}
    if scan_id is not None and int(current.get("scan_id") or 0) == int(scan_id):
        return None
    return refresh_fleet_manifest(settings)


def verify_zone_current(store: Store, zone: dict[str, Any]) -> dict[str, Any] | None:
    """Return a clean-zone report, or None when a full reconcile is required."""
    zone_id = str(zone["zone_id"])
    plan_id = store.latest_route_plan_id()
    inputs_current = bool(
        plan_id is not None and store.zone_reconcile_inputs_current(zone_id, plan_id)
    )
    persisted = store.zone_reconciliation_state(zone_id) or {}
    try:
        status = _agent_request(zone, "/v1/status?verify_runtime=1", timeout=8)
    except Exception as exc:
        return {
            "zone_id": zone_id,
            "role": "server" if zone["role"] == "physical" else "relay",
            "status": "unreachable",
            "agent_action": "skipped",
            "registration_action": "skipped",
            "error": str(exc),
        }
    if not inputs_current:
        return None
    clean = bool(
        persisted.get("desired_hash")
        and persisted.get("agent_hash")
        and int(persisted.get("generation") or 0) > 0
        and "runtime-aware-noop-v1" in {str(value) for value in status.get("capabilities") or []}
        and str(status.get("node_id") or "") == zone_id
        and bool(status.get("apply_enabled"))
        and not status.get("reconciling")
        and not status.get("last_error")
        and not status.get("meter_error")
        and bool(status.get("runtime_verified"))
        and bool(status.get("runtime_healthy"))
        and (
            "route-plan-revision-v1" not in {
                str(value) for value in status.get("capabilities") or []
            }
            or int(status.get("plan_id") or 0) == int(plan_id)
        )
        and int(status.get("generation") or 0) == int(persisted.get("generation") or 0)
        and str(status.get("state_hash") or "") == str(persisted.get("agent_hash") or "")
    )
    if not clean:
        return None
    scan_id = store.latest_inventory_scan_id()
    store.mark_zone_plan_current(
        zone_id, plan_id, int(status.get("generation") or 0),
        desired_hash=str(persisted.get("desired_hash") or "") or None,
        agent_hash=str(persisted.get("agent_hash") or "") or None,
        registration_hash=str(persisted.get("registration_hash") or "") or None,
        source_scan_id=scan_id, verified=True,
    )
    return {
        "zone_id": zone_id,
        "role": "server" if zone["role"] == "physical" else "relay",
        "generation": int(status.get("generation") or 0),
        "routes": int(status.get("routes") or 0),
        "containers": int(status.get("containers") or 0),
        "status": "verified-clean",
        "agent_action": "verified",
        "registration_action": "skipped",
    }


def _commit_registration_gate(
    store: Store, zone_id: str, registrations_path: Path,
    results: list[dict[str, Any]], *, operation_id: str | None = None,
) -> None:
    """Commit registrations only after panel and agent stability both passed."""
    if not store._has_table("o3_panel_node_registrations"):
        return
    desired = json.loads(registrations_path.read_text())
    by_key = {
        (str(item["panel_id"]), str(item["container"])): item for item in desired
    }
    now = datetime.now(timezone.utc).isoformat()
    transitions: list[tuple[dict[str, Any], dict[str, Any]]] = []
    with store.connect() as db:
        for result in results:
            mutation = result.get("mutation") or {}
            registration = by_key.get((
                str(result.get("panel_id") or ""), str(result.get("container") or ""),
            ))
            if not registration or not result.get("panel_stable"):
                continue
            body = registration["body"]
            db.execute(
                """INSERT OR REPLACE INTO o3_panel_node_registrations
                   (zone_id,panel_id,container_name,remote_node_id,remote_name,
                    management_port,updated_at) VALUES (?,?,?,?,?,?,?)""",
                (zone_id, result["panel_id"], result["container"],
                 str(result["node_id"]), str(body["name"]), int(body["port"]), now),
            )
            for mapping in registration.get("management_ports") or []:
                db.execute(
                    """UPDATE o3_management_port_allocations SET
                       migration_state=CASE WHEN migration_state='dual'
                         THEN 'panel_updated' ELSE migration_state END,
                       switched_at=coalesce(switched_at,?),verified_at=?,updated_at=?
                       WHERE zone_id=? AND panel_id=? AND container_name=?
                         AND channel=? AND port=?""",
                    (now, now, now, zone_id, result["panel_id"], result["container"],
                     mapping["channel"], int(mapping["port"])),
                )
            if mutation and not mutation.get("replayed"):
                transitions.append((mutation, result))
    for mutation, result in transitions:
        verification = {"panel_samples": 2, "agent_samples": 2,
                        "customer_listeners": "healthy"}
        committed = store.transition_panel_node_mutation(
            mutation["mutation_key"], mutation.get("claim_token") or "",
            int(mutation.get("lease_epoch") or 0), "recovered", status="committed",
            remote_node_id=str(result["node_id"]),
            acknowledged_generation=int(mutation["generation"]),
            acknowledged_hash=str(mutation["desired_hash"]),
            verification=verification, release=True,
        )
        if not committed:
            committed = store.finalize_panel_node_mutation(
                mutation["mutation_key"], int(mutation["generation"]),
                str(mutation["desired_hash"]), remote_node_id=str(result["node_id"]),
                verification=verification,
            )
        if not committed:
            raise RuntimeError("registration mutation lease was lost before commit")
        if operation_id:
            store.record_operation_event(
                operation_id, "recovered",
                "Registration committed after stable customer-listener verification",
                details={"panel_id": result["panel_id"], "zone_id": zone_id,
                         "container": result["container"],
                         "generation": mutation.get("generation")},
            )


def _fail_registration_gate(
    store: Store, results: list[dict[str, Any]], error: Exception, *,
    operation_id: str | None = None,
) -> None:
    for result in results:
        mutation = result.get("mutation") or {}
        if not mutation or mutation.get("replayed"):
            continue
        store.transition_panel_node_mutation(
            mutation["mutation_key"], mutation["claim_token"],
            int(mutation["lease_epoch"]), "failed", status="failed",
            remote_node_id=str(result.get("node_id") or "") or None,
            acknowledged_generation=int(mutation["generation"]),
            acknowledged_hash=str(mutation["desired_hash"]),
            verification={"panel_stable": bool(result.get("panel_stable")),
                          "customer_listeners": "failed"},
            error=str(error), release=True,
        )
        if operation_id:
            store.record_operation_event(
                operation_id, "failed", "Registration stability gate failed",
                level="error", details={"panel_id": result.get("panel_id"),
                                        "container": result.get("container"),
                                        "error": str(error)},
            )


def refresh_node_registrations(settings: Settings, store: Store, zone_id: str, *,
                               force_existing: bool = False,
                               panel_id: str | None = None,
                               container_name: str | None = None,
                               operation_id: str | None = None,
                               defer_verification: bool = False) -> dict[str, Any]:
    """Refresh panel node endpoints without touching containers or data-plane routes."""
    zone = store.zone_connection(zone_id)
    if zone is None:
        raise KeyError("zone not found")
    if zone["role"] != "physical":
        return {"zone_id": zone_id, "registrations": 0}
    tools = Path(os.getenv("O3_AGENT_TOOLS", "/app/agent_tools"))
    # Registration credentials are runtime material.  In particular,
    # PasarGuard pins the worker's self-signed certificate and API key in its
    # node record.  Rendering a throw-away state directory here would mint a
    # different pair, update the panel with it, and leave the already-running
    # worker presenting its durable pair.  Always render this narrow refresh
    # through the canonical desired-state directory, which owns the durable
    # credential material delivered to the agent.
    state_dir = settings.database_path.parent / "desired" / zone_id
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with nullcontext():
        _run(_physical_build_command(settings, store, zone, state_dir))
        status = _agent_request(zone, "/v1/status?verify_runtime=1")
        command = [
            sys.executable, str(tools / "register_nodes.py"),
            "--db", str(settings.database_path),
            "--registrations", str(state_dir / "registrations.json"),
            "--zone-id", zone_id,
            "--update-existing-by-name",
            "--generation", str(int(status.get("generation") or 0)),
            "--defer-commit",
        ]
        if defer_verification:
            command.append("--defer-listener-verification")
        if operation_id:
            command.extend(["--operation-id", operation_id])
        if panel_id:
            command.extend(["--only-panel-id", str(panel_id)])
        if container_name:
            command.extend(["--only-container", str(container_name)])
        if force_existing:
            command.append("--force-update-existing")
        from .registration_batch import run_registration
        output = run_registration(command, _run, store, zone_id, operation_id)
        registrations = json.loads(output)
        registration_file = state_dir / "registrations.json"
        failed = [row for row in registrations if str(row.get("status")) == "error"]
        if failed:
            raise RuntimeError(
                "panel node registration refresh failed: " + "; ".join(
                    f"{row.get('panel_id')}/{row.get('container')}: {row.get('detail')}"
                    for row in failed[:8]
                )
            )
        if not defer_verification:
            try:
                _wait_for_agent_convergence(
                    zone, int(status.get("generation") or 0), int(status.get("plan_id") or 0),
                )
            except Exception as exc:
                _fail_registration_gate(store, registrations, exc, operation_id=operation_id)
                raise
            _commit_registration_gate(
                store, zone_id, registration_file, registrations,
                operation_id=operation_id,
            )
        desired = json.loads(registration_file.read_text())
        desired_by_key = {
            (str(item.get("panel_id") or ""), str(item.get("container") or "")): item
            for item in desired
        }
        verification_items = []
        for result in registrations:
            item = desired_by_key.get((
                str(result.get("panel_id") or ""), str(result.get("container") or ""),
            ))
            if item is None:
                continue
            verification_items.append({
                "panel_id": result.get("panel_id"),
                "container": result.get("container"),
                "status": result.get("status"),
                "node_id": result.get("node_id"),
                "panel_stable": bool(result.get("panel_stable")),
                "mutation": result.get("mutation") or {},
                "body": {
                    "name": (item.get("body") or {}).get("name"),
                    "port": (item.get("body") or {}).get("port"),
                },
                "management_ports": item.get("management_ports") or [],
            })
    return {
        "zone_id": zone_id,
        "panel_id": panel_id,
        "container_name": container_name,
        "address": _node_connect_ipv4(zone),
        "registrations": len(registrations),
        "results": registrations,
        "verification": {
            "expected_generation": int(status.get("generation") or 0),
            "expected_plan_id": int(status.get("plan_id") or 0),
            "items": verification_items,
        } if defer_verification else None,
    }


def verify_node_registrations(settings: Settings, store: Store, zone_id: str, *,
                              expected_generation: int, expected_plan_id: int,
                              items: list[dict[str, Any]],
                              operation_id: str | None = None) -> dict[str, Any]:
    """Verify a staged mutation briefly; retries provide the longer stability window."""
    zone = store.zone_connection(zone_id)
    if zone is None:
        raise KeyError("zone not found")
    # This call returns after two healthy samples but fails immediately after
    # an unhealthy sample. Durable retry/backoff must not occupy a worker.
    try:
        _wait_for_agent_convergence(
            zone, int(expected_generation), int(expected_plan_id),
            timeout=5,
        )
    except Exception as exc:
        # A deferred verifier owns the terminal stability gate. Leaving its
        # mutation lease in ``running`` after a negative listener sample makes
        # the next targeted repair wait for the full lease timeout even though
        # no worker is still mutating the panel. Release the exact fenced
        # generation so a fresh, evidence-backed repair can proceed.
        for item in items:
            mutation = item.get("mutation") or {}
            if not mutation or mutation.get("replayed"):
                continue
            store.transition_panel_node_mutation(
                str(mutation.get("mutation_key") or ""),
                str(mutation.get("claim_token") or ""),
                int(mutation.get("lease_epoch") or 0),
                "failed", status="failed", error=str(exc), release=True,
            )
        raise
    repair_root = settings.database_path.parent / "desired-repairs"
    repair_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    desired = [{
        "panel_id": item["panel_id"], "container": item["container"],
        "body": item["body"], "management_ports": item.get("management_ports") or [],
    } for item in items]
    results = [{
        "panel_id": item["panel_id"], "container": item["container"],
        "status": item.get("status"), "node_id": item.get("node_id"),
        "panel_stable": bool(item.get("panel_stable")),
        "mutation": item.get("mutation") or {},
    } for item in items]
    with tempfile.TemporaryDirectory(prefix=f"verify-{zone_id}-", dir=repair_root) as temporary:
        registration_file = Path(temporary) / "registrations.json"
        registration_file.write_text(json.dumps(desired))
        _commit_registration_gate(
            store, zone_id, registration_file, results, operation_id=operation_id,
        )
    return {"zone_id": zone_id, "registrations": len(results), "status": "verified"}


def retire_node_registrations(settings: Settings, store: Store,
                              zone_id: str) -> dict[str, Any]:
    """Retire every controller-tracked panel registration for one zone.

    This runs from the controller and therefore remains usable after the
    provider server or its agent has already disappeared.
    """
    if store.zone_record(zone_id) is None:
        raise KeyError("zone not found")
    tools = Path(os.getenv("O3_AGENT_TOOLS", "/app/agent_tools"))
    state_dir = settings.database_path.parent / "desired" / zone_id
    command = [
        sys.executable, str(tools / "register_nodes.py"),
        "--db", str(settings.database_path),
        "--registrations", str(state_dir / "registrations.json"),
        "--zone-id", zone_id, "--retire-all",
    ]
    output = _run(command)
    registrations = json.loads(output)
    failed = [row for row in registrations if str(row.get("status")) == "error"]
    if failed:
        raise RuntimeError(
            "panel node retirement failed: " + "; ".join(
                f"{row.get('panel_id')}/{row.get('container')}: {row.get('detail')}"
                for row in failed[:8]
            )
        )
    return {
        "zone_id": zone_id,
        "registrations": len(registrations),
        "results": registrations,
    }


def suspend_zone_runtime(settings: Settings, store: Store, zone_id: str) -> dict[str, Any]:
    """Atomically remove ingress routes and stop managed containers on one agent.

    Volumes, material files and credentials remain on the server so an operator
    can still recover the retired machine before hard deletion.
    """
    zone = store.zone_connection(zone_id)
    if zone is None:
        raise KeyError("zone not found or already disabled")
    state_dir = settings.database_path.parent / "desired" / zone_id
    desired_path = state_dir / "desired.json"
    previous: dict[str, Any] = {}
    if desired_path.is_file():
        store.archive_rendered_route_config(desired_path, zone_id)
        try:
            previous = json.loads(desired_path.read_text())
        except (OSError, TypeError, ValueError):
            previous = {}
    status = _agent_request(zone, "/v1/status?verify_runtime=1", timeout=10)
    plan_id = int(store.active_route_plan_id() or previous.get("plan_id") or 0)
    desired = {
        "version": 1,
        "generation": max(time.time_ns(), int(status.get("generation") or 0) + 1),
        "plan_id": plan_id,
        "node_id": zone_id,
        # A relay state with no routes removes nftables ingress. Transitioning
        # from physical to relay also asks the agent to stop every old managed
        # container while preserving its durable files and volumes.
        "role": "relay",
        "network": previous.get("network") or {},
        "containers": [],
        "retire_containers": [],
        "materials": [],
        "routes": [],
    }
    capabilities = {str(value) for value in status.get("capabilities") or []}
    if "route-plan-revision-v1" not in capabilities:
        desired.pop("plan_id", None)
    accepted = _agent_request(zone, "/v1/state", "PUT", desired)
    converged = _wait_for_agent_convergence(
        zone, int(desired["generation"]), int(desired.get("plan_id") or 0), timeout=180,
    )
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    desired_path.write_text(json.dumps(desired, ensure_ascii=False, indent=2) + "\n")
    desired_path.chmod(0o600)
    if plan_id > 0:
        store.save_route_plan_config_snapshot(plan_id, zone_id, desired)
    return {
        "zone_id": zone_id,
        "agent_status": str(accepted.get("status") or "accepted"),
        "generation": int(converged.get("generation") or desired["generation"]),
        "routes": int(converged.get("routes") or 0),
        "containers": int(converged.get("containers") or 0),
    }


def _wait_for_agent_convergence(zone: dict[str, Any], expected_generation: int,
                                expected_plan_id: int, timeout: float = 150) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    stable_samples = 0
    while time.monotonic() < deadline:
        last = _agent_request(zone, "/v1/status?verify_runtime=1", timeout=10)
        capabilities = {str(value) for value in last.get("capabilities") or []}
        complete_supported = "complete-data-plane-verification-v1" in capabilities
        plan_ok = (
            "route-plan-revision-v1" not in capabilities
            or int(last.get("plan_id") or 0) == int(expected_plan_id)
        )
        if (
            int(last.get("generation") or 0) == int(expected_generation)
            and plan_ok
            and bool(last.get("runtime_verified"))
            and last.get("data_plane_health") is True
            and (not complete_supported or (
                bool(last.get("data_plane_complete", False))
                and int(last.get("data_plane_completed") or 0)
                    == int(last.get("data_plane_expected", -1))
            ))
            and bool(last.get("service_health"))
            and bool(last.get("routing_map_health"))
            and not last.get("last_error")
        ):
            stable_samples += 1
            if stable_samples >= 2:
                return last
        else:
            stable_samples = 0
        time.sleep(2)
    failures = last.get("data_plane_failures") or []
    detail = f"; failed listeners: {', '.join(map(str, failures[:8]))}" if failures else ""
    raise RuntimeError(
        "agent did not prove route-plan and data-plane convergence before timeout" + detail
    )


def _wait_for_agent_idle(zone: dict[str, Any], *, timeout: float,
                         retry_after: float | None = None) -> dict[str, Any]:
    """Reread agent state after a busy conflict; never infer that it is idle."""
    deadline = time.monotonic() + max(0.0, timeout)
    if retry_after:
        time.sleep(min(float(retry_after), max(0.0, deadline - time.monotonic())))
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = _agent_request(zone, "/v1/status", timeout=10)
        if not bool(last.get("reconciling")):
            return last
        time.sleep(min(_AGENT_BUSY_POLL_SECONDS, max(0.0, deadline - time.monotonic())))
    raise AgentRequestError(
        status=409,
        code="reconciliation_busy",
        detail="agent remained busy beyond the bounded reconciliation wait",
        transient=True,
        retry_after=_AGENT_BUSY_POLL_SECONDS,
    )


def _apply_agent_state(zone: dict[str, Any], desired: dict[str, Any],
                       desired_path: Path) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Apply desired state, converging safely across transient agent conflicts.

    A retry is allowed only after a status read proves that the conflicting
    reconciliation ended. If that work consumed our generation, allocate a
    fresh generation before retrying. Identity and stale-generation conflicts
    remain terminal and are never retried here.
    """
    busy_retries = 0
    while True:
        try:
            return _agent_request(zone, "/v1/state", "PUT", desired), None
        except AgentRequestError as exc:
            if (
                exc.status != 409
                or exc.code not in _AGENT_BUSY_CODES
                or not exc.transient
                or busy_retries >= _AGENT_BUSY_RETRIES
            ):
                raise
            busy_retries += 1
            observed = _wait_for_agent_idle(
                zone, timeout=_AGENT_BUSY_WAIT_SECONDS, retry_after=exc.retry_after,
            )
            observed_generation = int(observed.get("generation") or 0)
            pending_generation = int(observed.get("pending_generation") or 0)
            requested_generation = int(desired.get("generation") or 0)
            if (
                observed_generation == requested_generation
                and not observed.get("last_error")
            ):
                return {"status": "applied-after-busy"}, observed
            if max(observed_generation, pending_generation) >= requested_generation:
                desired["generation"] = max(
                    time.time_ns(), observed_generation + 1, pending_generation + 1,
                )
                desired_path.write_text(
                    json.dumps(desired, ensure_ascii=False, indent=2) + "\n"
                )
                desired_path.chmod(0o600)


def reconcile_zone(settings: Settings, store: Store, zone_id: str, *,
                   force_node_refresh: bool = False,
                   register_nodes: bool = True,
                   force: bool = False, operation_id: str | None = None,
                   material_containers: tuple[str, ...] | None = None) -> dict[str, Any]:
    zone = store.zone_connection(zone_id)
    if zone is None:
        raise KeyError("zone not found")
    shared_only = False
    if zone["role"] == "physical" and zone.get("node_number") is None:
        settings_value = store.controller_setting("shared_o3_node", {})
        if not isinstance(settings_value, dict):
            raise ValueError("invalid shared O3 node settings")
        ids = settings_value.get("shared_only_node_ids", [])
        if not isinstance(ids, list) or any(not isinstance(item, str) for item in ids):
            raise ValueError("invalid shared-only O3 node list")
        shared_only = bool(settings_value.get("enabled") and zone_id in ids)
        if shared_only:
            register_nodes = False
    if material_containers is not None and (register_nodes or zone['role'] != 'physical'):
        raise ValueError('material-only updates require a physical server and no registrations')
    ensure_native_membership = getattr(
        store, "ensure_native_xui_zone_membership", lambda _zone_id: [],
    )
    native_panels_added = (
        ensure_native_membership(zone_id) if zone["role"] == "physical" and not shared_only and material_containers is None else []
    )
    tools = Path(os.getenv("O3_AGENT_TOOLS", "/app/agent_tools"))
    state_dir = settings.database_path.parent / "desired" / zone_id
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    desired_path = state_dir / "desired.json"
    previous_bytes = desired_path.read_bytes() if material_containers is not None else None
    registrations_path = state_dir / 'registrations.json'
    prior_registrations = registrations_path.read_bytes() if material_containers is not None else None

    # Preserve the exact outgoing route payload before a builder replaces it.
    # This also keeps a failed candidate build/reconcile operator-inspectable.
    if desired_path.is_file():
        store.archive_rendered_route_config(desired_path, zone_id)

    if zone["role"] == "relay":
        command = [
            sys.executable, str(tools / "build_relay_state.py"),
            "--db", str(settings.database_path), "--output", str(state_dir),
            "--node-id", zone_id,
        ]
    elif shared_only:
        command = [sys.executable, str(tools / "build_shared_only_state.py"),
                   "--db", str(settings.database_path), "--output", str(state_dir),
                   "--node-id", zone_id]
    elif zone["role"] == "physical":
        command = _physical_build_command(settings, store, zone, state_dir)
    else:
        raise RuntimeError(f"unsupported zone role {zone['role']!r}")

    try:
        _run(command)
        desired = json.loads(desired_path.read_text())
        if material_containers is not None:
            from .material_patch import restrict
            desired = restrict(json.loads(previous_bytes), desired, material_containers)
    except Exception:
        if previous_bytes is not None:
            desired_path.write_bytes(previous_bytes)
        raise
    finally:
        if prior_registrations is not None:
            registrations_path.write_bytes(prior_registrations)
    desired_hash = desired_state_fingerprint(desired)
    registration_hash = registration_fingerprint(
        str(zone["role"]), state_dir / "registrations.json"
    )
    persisted = store.zone_reconciliation_state(zone_id) or {}
    status = _agent_request(zone, "/v1/status?verify_runtime=1")
    capabilities = {str(value) for value in status.get("capabilities") or []}
    shared = desired.get("shared_node") or {}
    if shared.get("native_management_ports") and "shared-node-native-api-v1" not in capabilities:
        raise RuntimeError("agent does not support native shared-node management ports")
    if len(shared.get("native_management_ports") or []) > 4 and "shared-node-native-isolated-v1" not in capabilities:
        raise RuntimeError("agent does not support isolated native panel ports")
    # Rolling compatibility: old agents reject unknown desired-state fields.
    # They are upgraded independently, then the next heartbeat/reconcile
    # begins enforcing route-plan acknowledgement.
    if "route-plan-revision-v1" not in capabilities:
        desired.pop("plan_id", None)
        desired_hash = desired_state_fingerprint(desired)
    verified_unchanged = bool(
        not force
        and persisted.get("desired_hash") == desired_hash
        and persisted.get("agent_hash")
        and int(persisted.get("generation") or 0) > 0
        and "runtime-aware-noop-v1" in capabilities
        and str(status.get("node_id") or "") == zone_id
        and bool(status.get("apply_enabled"))
        and not status.get("reconciling")
        and not status.get("last_error")
        and not status.get("meter_error")
        and bool(status.get("runtime_verified"))
        and bool(status.get("runtime_healthy"))
        and (
            "route-plan-revision-v1" not in capabilities
            or int(status.get("plan_id") or 0) == int(desired.get("plan_id") or 0)
        )
        and int(status.get("generation") or 0) == int(persisted.get("generation") or 0)
        and str(status.get("state_hash") or "") == str(persisted.get("agent_hash") or "")
    )
    observed_generation = int(status.get("generation") or 0)
    desired["generation"] = max(
        time.time_ns(), int(persisted.get("generation") or 0) + 1,
        observed_generation + 1,
    )
    if verified_unchanged:
        desired["generation"] = observed_generation
    desired_path.write_text(json.dumps(desired, ensure_ascii=False, indent=2) + "\n")
    desired_path.chmod(0o600)

    accepted: dict[str, Any] = {"status": "verified-unchanged"}
    agent_action = "verified"
    if not verified_unchanged:
        accepted, recovered_status = _apply_agent_state(zone, desired, desired_path)
        agent_action = str(accepted.get("status") or "accepted")
        synchronous = agent_action in {"unchanged", "applied-after-busy"}
        if recovered_status is not None:
            status = recovered_status
        elif synchronous:
            status = _agent_request(zone, "/v1/status")
        else:
            deadline = time.monotonic() + 600
            while time.monotonic() < deadline:
                status = _agent_request(zone, "/v1/status")
                if not status.get("reconciling"):
                    break
                time.sleep(1)
            else:
                raise RuntimeError("agent reconciliation timed out")
        if status.get("last_error"):
            raise RuntimeError(str(status["last_error"]))
        if int(status.get("generation") or 0) != int(desired["generation"]):
            raise RuntimeError("agent did not apply the requested generation")

    registrations = None
    registration_action = "skipped"
    registration_changed = persisted.get("registration_hash") != registration_hash
    if zone["role"] == "physical" and register_nodes and (
        registration_changed or force_node_refresh
    ):
        command = [
            sys.executable, str(tools / "register_nodes.py"),
            "--db", str(settings.database_path),
            "--registrations", str(state_dir / "registrations.json"),
            "--zone-id", zone_id,
            "--update-existing-by-name",
            "--generation", str(int(desired["generation"])),
            "--defer-commit",
        ]
        if operation_id:
            command.extend(["--operation-id", operation_id])
        if force_node_refresh or registration_changed:
            command.append("--force-update-existing")
        from .registration_batch import run_registration
        output = run_registration(command, _run, store, zone_id, operation_id)
        registrations = json.loads(output)
        failed = [row for row in registrations if str(row.get("status")) == "error"]
        if failed:
            raise RuntimeError(
                "panel node registration failed: " + "; ".join(
                    f"{row.get('panel_id')}/{row.get('container')}: {row.get('detail')}"
                    for row in failed[:8]
                )
            )
        registration_action = "updated"
    if zone["role"] == "physical" and not shared_only and material_containers is None:
        store.release_container_allocations(
            zone_id, [str(name) for name in desired.get("retire_containers") or []]
        )
    elif register_nodes and registration_changed:
        # A server promoted to relay no longer owns panel node sessions. Keep
        # its stopped containers/credentials on disk, but retire registrations
        # so panels cannot reconnect to a suspended backend.
        command = [
            sys.executable, str(tools / "register_nodes.py"),
            "--db", str(settings.database_path),
            "--registrations", str(state_dir / "registrations.json"),
            "--zone-id", zone_id, "--retire-all",
        ]
        output = _run(command)
        registrations = json.loads(output)
        registration_action = "retired"

    if not verified_unchanged or registration_action != "skipped":
        try:
            status = _wait_for_agent_convergence(
                zone, int(desired["generation"]), int(desired.get("plan_id") or 0),
            )
        except Exception as exc:
            if registrations is not None and registration_action == "updated":
                _fail_registration_gate(store, registrations, exc, operation_id=operation_id)
            raise
    if registrations is not None and registration_action == "updated":
        _commit_registration_gate(
            store, zone_id, state_dir / "registrations.json", registrations,
            operation_id=operation_id,
        )

    plan_id = (desired.get('plan_id') if material_containers is not None else store.latest_route_plan_id())
    if plan_id is not None and not shared_only:
        archive_config = getattr(store, "save_route_plan_config_snapshot", None)
        if archive_config is not None:
            archive_config(plan_id, zone_id, desired)
        acknowledged_generation = int(status.get("generation") or desired["generation"])
        acknowledged_hash = str(status.get("state_hash") or persisted.get("agent_hash") or "")
        store.mark_zone_plan_current(
            zone_id, plan_id, acknowledged_generation,
            desired_hash=desired_hash, agent_hash=acknowledged_hash or None,
            registration_hash=(registration_hash if register_nodes else None),
            source_scan_id=(None if material_containers is not None else store.latest_inventory_scan_id()),
            verified=True,
        )

    if shared_only:
        # Record the no-op fingerprint without claiming that a shared-only
        # node has installed the legacy fleet route plan.
        store.mark_zone_plan_current(
            zone_id, 0, int(status.get("generation") or desired["generation"]),
            desired_hash=desired_hash,
            agent_hash=str(status.get("state_hash") or persisted.get("agent_hash") or "") or None,
            source_scan_id=store.latest_inventory_scan_id(), verified=True,
        )
    if zone['role'] == 'physical' and not shared_only and not verified_unchanged and material_containers is None:
        from .relay_dependencies import dependent_relays
        for relay_id in dependent_relays(store, [zone_id]):
            store.enqueue_reconciliation(f'zone:{relay_id}', 'zone.reconcile',
                scope_type='zone', scope_id=relay_id, trigger='backend.acknowledged',
                priority=80, payload={'zone_id': relay_id},
                reason=f'backend {zone_id} acknowledged a new desired state')

    return {
        "zone_id": zone_id,
        "role": "server" if zone["role"] == "physical" else "relay",
        "generation": int(status.get("generation") or desired["generation"]),
        "routes": len(desired.get("routes") or []),
        "containers": len(desired.get("containers") or []),
        "materials": len(desired.get("materials") or []),
        "registrations": len(registrations or []),
        "status": accepted.get("status", "applied"),
        "agent_action": agent_action,
        "registration_action": registration_action,
        "native_xui_panels_added": native_panels_added,
        "desired_hash": desired_hash[:12],
    }
