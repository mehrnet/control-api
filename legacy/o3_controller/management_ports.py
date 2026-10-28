from __future__ import annotations

import argparse
import ipaddress
import json
import socket
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .client import panel_client
from .config import Settings, load_settings
from .store import Store


POSITIVE_NODE_STATES = {"connected", "healthy", "online", "ready", "active"}
NEGATIVE_NODE_STATES = {
    "disconnected", "error", "failed", "offline", "reconnecting", "unhealthy",
}


def _timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.strip().replace(" ", "T")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _tcp_reachable(address: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def _management_address(zone: dict[str, Any]) -> str:
    """Use the same direct IPv4 that node registration generation uses."""
    # Management/service mappings belong to the primary host interface.
    # advertised_ipv4 may be a customer-facing floating edge address.
    candidates = (
        zone.get("observed_ipv4"),
        urlsplit(str(zone.get("api_url") or "")).hostname,
        zone.get("address"), zone.get("advertised_ipv4"),
    )
    for candidate in candidates:
        try:
            address = ipaddress.ip_address(str(candidate or "").strip())
        except ValueError:
            continue
        if address.version == 4 and not (
            address.is_unspecified or address.is_loopback or address.is_multicast
        ):
            return str(address)
    raise RuntimeError(
        "panel node connections require an authoritative literal IPv4 address; "
        "DNS names are not accepted"
    )


def _nodes(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        value = value.get("nodes", [])
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _node_health(node: dict[str, Any]) -> tuple[bool, str]:
    if node.get("is_connected") is False:
        return False, "disconnected"
    for key in ("status", "connection_status", "state"):
        raw = node.get(key)
        if raw is None:
            continue
        state = str(raw).strip().lower()
        if state in NEGATIVE_NODE_STATES:
            return False, state
        if state in POSITIVE_NODE_STATES:
            return True, state
    if node.get("is_connected") is True:
        return True, "connected"
    # Older Marzban-compatible APIs do not expose connection state. Endpoint
    # retention plus direct TCP probes still provide a safe, lower-confidence
    # verification signal.
    return True, "endpoint-retained"


def migration_status(settings: Settings, store: Store, zone_id: str, *,
                     minimum_age_seconds: int = 120,
                     require_legacy: bool = True) -> dict[str, Any]:
    zone = store.zone_connection(zone_id)
    if zone is None:
        raise KeyError(f"zone not found: {zone_id}")
    address = _management_address(zone)

    with store.connect() as db:
        allocations = [dict(row) for row in db.execute(
            """SELECT * FROM o3_management_port_allocations
               WHERE zone_id=? ORDER BY panel_id,container_name,channel""",
            (zone_id,),
        ).fetchall()]
        registrations = {
            (str(row["panel_id"]), str(row["container_name"])): dict(row)
            for row in db.execute(
                "SELECT * FROM o3_panel_node_registrations WHERE zone_id=?", (zone_id,)
            ).fetchall()
        }
    if not allocations:
        return {"zone_id": zone_id, "ready": False, "groups": [],
                "error": "no management-port allocations"}

    panel_nodes: dict[str, list[dict[str, Any]]] = {}
    panel_errors: dict[str, str] = {}
    for panel_id in sorted({str(row["panel_id"]) for row in allocations}):
        config = store.panel_config(panel_id)
        if config is None:
            panel_errors[panel_id] = "panel unavailable"
            continue
        try:
            client = panel_client(config)
            client.authenticate()
            panel_nodes[panel_id] = _nodes(client.get("/api/nodes"))
        except Exception as exc:
            panel_errors[panel_id] = str(exc)

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in allocations:
        grouped[(str(row["panel_id"]), str(row["container_name"]))].append(row)

    now = datetime.now(timezone.utc)
    results = []
    for (panel_id, container), rows in grouped.items():
        problems: list[str] = []
        registration = registrations.get((panel_id, container))
        node = None
        if panel_id in panel_errors:
            problems.append(panel_errors[panel_id])
        elif registration is None:
            problems.append("registration ledger missing")
        else:
            node = next(
                (item for item in panel_nodes.get(panel_id, [])
                 if str(item.get("id")) == str(registration["remote_node_id"])),
                None,
            )
            if node is None:
                problems.append("panel node missing")

        expected_service = next(
            (int(row["port"]) for row in rows if row["channel"] == "service"), None
        )
        expected_api = next(
            (int(row["port"]) for row in rows if row["channel"] == "xray-api"), None
        )
        node_state = "unknown"
        if node is not None:
            if str(node.get("address") or "").rstrip(".").lower() != address.rstrip(".").lower():
                problems.append("panel node address differs")
            if expected_service is not None and int(node.get("port") or 0) != expected_service:
                problems.append("panel service port differs")
            if expected_api is not None and int(node.get("api_port") or 0) != expected_api:
                problems.append("panel Xray API port differs")
            healthy, node_state = _node_health(node)
            if not healthy:
                problems.append(f"panel node is {node_state}")

        ages = []
        port_checks = []
        for row in rows:
            switched = _timestamp(row.get("switched_at"))
            age = int((now - switched).total_seconds()) if switched else -1
            ages.append(age)
            new_ok = _tcp_reachable(address, int(row["port"]))
            legacy_ok = _tcp_reachable(address, int(row["legacy_port"])) if require_legacy else None
            if not new_ok:
                problems.append(f"new {row['channel']} port is unreachable")
            if require_legacy and row["migration_state"] != "new_only" and not legacy_ok:
                problems.append(f"legacy {row['channel']} port is unreachable")
            if age < minimum_age_seconds:
                problems.append(f"{row['channel']} drain age is {age}s")
            port_checks.append({
                "channel": row["channel"], "port": int(row["port"]),
                "legacy_port": int(row["legacy_port"]), "new_reachable": new_ok,
                "legacy_reachable": legacy_ok, "state": row["migration_state"],
                "age_seconds": age,
            })
        results.append({
            "panel_id": panel_id, "container": container, "node_state": node_state,
            "ready": not problems, "problems": sorted(set(problems)), "ports": port_checks,
        })
    return {"zone_id": zone_id, "address": address,
            "ready": bool(results) and all(row["ready"] for row in results),
            "groups": results}


def verify_migration(settings: Settings, store: Store, zone_id: str, *,
                     minimum_age_seconds: int = 120) -> dict[str, Any]:
    report = migration_status(
        settings, store, zone_id, minimum_age_seconds=minimum_age_seconds,
        require_legacy=True,
    )
    if not report["ready"]:
        return report
    now = datetime.now(timezone.utc).isoformat()
    with store.connect() as db:
        db.execute(
            """UPDATE o3_management_port_allocations
               SET migration_state='verified',verified_at=?,updated_at=?
               WHERE zone_id=? AND migration_state='panel_updated'""",
            (now, now, zone_id),
        )
    report["status"] = "verified"
    return report


def retire_legacy_mappings(settings: Settings, store: Store, zone_id: str, *,
                           minimum_age_seconds: int = 120) -> dict[str, Any]:
    report = verify_migration(
        settings, store, zone_id, minimum_age_seconds=minimum_age_seconds,
    )
    if not report["ready"]:
        return report
    with store.connect() as db:
        states = {str(row[0]) for row in db.execute(
            "SELECT DISTINCT migration_state FROM o3_management_port_allocations WHERE zone_id=?",
            (zone_id,),
        )}
        if states - {"verified", "new_only"}:
            raise RuntimeError(f"management mappings are not verified: {sorted(states)}")
        db.execute(
            """UPDATE o3_management_port_allocations
               SET migration_state='new_only',updated_at=?
               WHERE zone_id=? AND migration_state='verified'""",
            (datetime.now(timezone.utc).isoformat(), zone_id),
        )
    from .reconcile import reconcile_zone, refresh_fleet_manifest
    try:
        # Inventory scans and route planning are independent background jobs.
        # Refresh this cheap derived artifact immediately before changing the
        # desired state so a harmless intervening scan cannot strand a port
        # migration in a stale-plan failure.
        refresh_fleet_manifest(settings)
        reconciliation = reconcile_zone(
            settings, store, zone_id, force=True, force_node_refresh=False,
        )
        final = migration_status(
            settings, store, zone_id, minimum_age_seconds=0, require_legacy=False,
        )
        if not final["ready"]:
            raise RuntimeError("new-only post-reconcile verification failed")
        final["status"] = "retired"
        final["reconciliation"] = reconciliation
        return final
    except Exception as original:
        # Restore dual forwarding before returning the error. Panel nodes keep
        # using the already-verified new endpoint throughout this rollback.
        with store.connect() as db:
            db.execute(
                """UPDATE o3_management_port_allocations
                   SET migration_state='verified',updated_at=?
                   WHERE zone_id=? AND migration_state='new_only'""",
                (datetime.now(timezone.utc).isoformat(), zone_id),
            )
        try:
            refresh_fleet_manifest(settings)
            reconcile_zone(settings, store, zone_id, force=True, force_node_refresh=False)
        except Exception as rollback:
            raise RuntimeError(
                f"legacy retirement failed: {original}; dual-route restoration also failed: {rollback}"
            ) from original
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Safely migrate O3 panel management ports")
    parser.add_argument("action", choices=("status", "verify", "retire"))
    parser.add_argument("zone_id")
    parser.add_argument("--minimum-age", type=int, default=120)
    args = parser.parse_args()
    settings = load_settings()
    store = Store(settings.database_path)
    operation = {
        "status": migration_status,
        "verify": verify_migration,
        "retire": retire_legacy_mappings,
    }[args.action]
    result = operation(
        settings, store, args.zone_id, minimum_age_seconds=max(0, args.minimum_age),
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if not result.get("ready"):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
