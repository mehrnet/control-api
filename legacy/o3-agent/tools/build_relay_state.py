#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SOURCE_ROOT = Path(__file__).resolve().parents[2]
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
from o3_controller.tool_store import open_controller_store


def ipv4_for(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
        if address.version != 4:
            raise ValueError("IPv6 targets are not supported by desired-state v1")
        return str(address)
    except ValueError:
        answers = socket.getaddrinfo(value, None, socket.AF_INET, socket.SOCK_STREAM)
        if not answers:
            raise RuntimeError(f"no IPv4 address for physical zone {value}")
        return answers[0][4][0]


def observability(zone: Any) -> dict:
    request = urllib.request.Request(
        zone["api_url"].rstrip("/") + "/v1/observability",
        headers={"Authorization": "Bearer " + zone["api_token"]},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def acknowledged_desired(db: Any, desired_root: Path,
                         zone_id: str) -> dict | None:
    """Load the exact physical generation already acknowledged by its agent.

    This keeps relay compilation local to the controller.  During a mixed
    rollout, absent or legacy acknowledgement data returns ``None`` and the
    caller safely falls back to live observability.
    """
    state = db.execute(
        "SELECT generation FROM zone_plan_state WHERE zone_id=?", (zone_id,),
    ).fetchone()
    if state is None or int(state["generation"] or 0) <= 0:
        return None
    try:
        desired = json.loads((desired_root / zone_id / "desired.json").read_text())
    except (OSError, ValueError, TypeError):
        return None
    if (
        str(desired.get("node_id") or "") != zone_id
        or str(desired.get("role") or "") != "physical"
        or int(desired.get("generation") or 0) != int(state["generation"])
        or not isinstance(desired.get("routes"), list)
    ):
        return None
    return desired


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compile relay desired state from every registered physical O3 zone"
    )
    parser.add_argument("--db", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--node-id", required=True)
    parser.add_argument(
        "--desired-root",
        help="directory containing acknowledged per-zone desired state (defaults to output parent)",
    )
    args = parser.parse_args()

    store, db = open_controller_store(args.db, initialize_schema=False)
    from o3_controller.relay_dependencies import dependencies, compile_routes
    if args.node_id in dependencies(store):
        plan = db.execute("SELECT id FROM route_plans WHERE status IN ('preview','active') ORDER BY id DESC LIMIT 1").fetchone()
        assignments = [] if not plan else [dict(row) for row in db.execute(
            "SELECT * FROM route_assignments WHERE plan_id=?", (plan['id'],))]
        def source_routes(backend_id):
            zone = store.zone_connection(backend_id)
            if zone is None:
                raise ValueError('relay backend unavailable')
            # The receiver's applied routes are authoritative. A rendered cache
            # can be newer than the generation actually serving customers.
            return observability(zone).get('routes') or []
        routes = compile_routes(store, args.node_id, assignments, source_routes)
        output = Path(args.output)
        output.mkdir(parents=True, exist_ok=True, mode=0o700)
        desired = output / 'desired.json'
        desired.write_text(json.dumps({'version': 1, 'generation': time.time_ns(),
            'plan_id': int(plan['id']) if plan else 0, 'node_id': args.node_id,
            'role': 'relay', 'network': {'name': '', 'subnet': ''}, 'routes': routes}, indent=2)+'\n')
        desired.chmod(0o600)
        summary = {'node_id': args.node_id, 'routes': len(routes),
                   'managed_backends': dependencies(store)[args.node_id]}
        (output / 'summary.json').write_text(json.dumps(summary))
        print(json.dumps(summary))
        db.close()
        return
    scan = db.execute(
        "SELECT id FROM scans WHERE status IN ('ok','degraded','partial') ORDER BY id DESC LIMIT 1"
    ).fetchone()
    enabled_routes: set[tuple[str, str]] = set()
    if scan:
        enabled_routes = {
            (str(row["panel_id"]), f"{int(row['inbound_number']):02d}")
            for row in db.execute(
                """SELECT i.panel_id,r.inbound_number
                   FROM inbounds i
                   JOIN inbound_registry r
                     ON r.panel_id=i.panel_id AND r.core_id=i.core_id AND r.tag=i.tag
                   JOIN panel_registry p ON p.panel_id=i.panel_id
                   LEFT JOIN o3_core_settings cs
                     ON cs.panel_id=i.panel_id AND cs.core_id=i.core_id
                   LEFT JOIN o3_inbound_settings ins
                     ON ins.panel_id=i.panel_id AND ins.core_id=i.core_id AND ins.tag=i.tag
                   WHERE i.scan_id=? AND p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
                     AND coalesce(cs.enabled,1)=1 AND coalesce(ins.enabled,1)=1""",
                (int(scan["id"]),),
            )
        }
    physical_zones = db.execute(
        """
        SELECT * FROM o3_zones
        WHERE enabled=1 AND role='physical'
        ORDER BY node_number
        """
    ).fetchall()
    if not physical_zones:
        raise SystemExit("no enabled physical O3 server zones")

    routes: list[dict] = []
    occupied: dict[tuple[str, int], tuple[str, int]] = {}
    sources_by_id: dict[str, dict] = {}
    zones_by_id = {str(zone["zone_id"]): zone for zone in physical_zones}
    plan = db.execute(
        """SELECT id FROM route_plans
           WHERE status IN ('preview','active') ORDER BY id DESC LIMIT 1"""
    ).fetchone()
    assignments = [] if not plan else db.execute(
        """SELECT * FROM route_assignments
           WHERE plan_id=? AND relay_zone=? AND path_mode='relay'
           ORDER BY public_port,panel_id,host_id""",
        (int(plan["id"]), args.node_id),
    ).fetchall()
    observed_by_zone: dict[str, dict] = {}
    source_mode_by_zone: dict[str, str] = {}
    desired_root = Path(args.desired_root) if args.desired_root else Path(args.output).parent

    def target_ip(zone: Any) -> str:
        try:
            return ipv4_for(zone["address"])
        except (OSError, RuntimeError, ValueError):
            api_host = urllib.parse.urlsplit(zone["api_url"]).hostname
            if not api_host:
                raise SystemExit(f"physical zone {zone['zone_id']} has no resolvable target")
            return ipv4_for(api_host)

    def reserve(protocol: str, port: int, destination_ip: str, destination_port: int) -> bool:
        protocols = ("tcp", "udp") if protocol == "both" else (protocol,)
        destination = (destination_ip, destination_port)
        duplicate = True
        for item in protocols:
            key = (item, port)
            if key in occupied and occupied[key] != destination:
                raise SystemExit(f"conflicting relay route {item}/{port}")
            if key not in occupied:
                duplicate = False
                occupied[key] = destination
        return not duplicate

    for assignment in assignments:
        public_port = int(assignment["public_port"])
        panel_id = str(assignment["panel_id"])
        inbound_id = f"{int(assignment['inbound_number']):02d}"
        if assignment["destination_type"] == "physical":
            backend_id = str(assignment["physical_zone"])
            zone = zones_by_id.get(backend_id)
            if zone is None:
                raise SystemExit(f"planned backend {backend_id} is not an active physical zone")
            if backend_id not in observed_by_zone:
                desired = acknowledged_desired(db, desired_root, backend_id)
                if desired is not None:
                    observed_by_zone[backend_id] = {"routes": desired["routes"]}
                    source_mode_by_zone[backend_id] = "acknowledged-desired"
                else:
                    observed_by_zone[backend_id] = observability(zone)
                    source_mode_by_zone[backend_id] = "live-observability"
            observed = observed_by_zone[backend_id]
            backend_route = next(
                (
                    route for route in observed.get("routes") or []
                    if int(route.get("public_port") or 0) == public_port
                    and str(route.get("panel_id") or "") == panel_id
                    and str(route.get("inbound_id") or "") == inbound_id
                ),
                None,
            )
            if backend_route is None:
                managed = db.execute(
                    """SELECT 1 FROM managed_hosts
                       WHERE panel_id=? AND host_id=? AND status='managed'""",
                    (panel_id, str(assignment["host_id"])),
                ).fetchone()
                if managed:
                    raise SystemExit(
                        f"backend {backend_id} lacks managed route "
                        f"{panel_id}/{inbound_id} on {public_port}"
                    )
                continue
            destination_ip = target_ip(zone)
            destination_port = public_port
            protocol = "both"
        else:
            backend_id = f"external:{panel_id}"
            destination_ip = ipv4_for(str(assignment["destination_address"]))
            destination_port = int(assignment["destination_port"])
            inbound = db.execute(
                """SELECT * FROM inbounds WHERE scan_id=? AND panel_id=? AND core_id=? AND tag=?""",
                (int(scan["id"]), panel_id, assignment["core_id"], assignment["inbound_tag"]),
            ).fetchone()
            if inbound is None:
                raise SystemExit(f"external inbound missing for {panel_id}/{assignment['inbound_tag']}")
            protocol = "both"

        if not reserve(protocol, public_port, destination_ip, destination_port):
            continue
        routes.append({
            "public_port": public_port, "protocol": protocol,
            "destination_ip": destination_ip, "destination_port": destination_port,
            "mode": "relay", "panel_id": panel_id, "inbound_id": inbound_id,
            "backend_id": backend_id, "core_id": str(assignment["core_id"]),
            "inbound_tag": assignment["inbound_tag"],
            "scope": "edge", "edge_accounted": True,
        })
        source = sources_by_id.setdefault(backend_id, {
            "zone_id": backend_id, "target_ip": destination_ip, "routes": 0,
            "route_source": source_mode_by_zone.get(backend_id, "external"),
        })
        source["routes"] += 1
    sources = sorted(sources_by_id.values(), key=lambda item: item["zone_id"])

    routes.sort(key=lambda route: (route["public_port"], route["protocol"]))
    state = {
        "version": 1,
        "generation": time.time_ns(),
        "plan_id": int(plan["id"]) if plan else 0,
        "node_id": args.node_id,
        "role": "relay",
        "network": {"name": "", "subnet": ""},
        "routes": routes,
    }
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o700)
    desired = output / "desired.json"
    desired.write_text(json.dumps(state, indent=2) + "\n")
    desired.chmod(0o600)
    summary = {"node_id": args.node_id, "routes": len(routes), "sources": sources}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    db.close()


if __name__ == "__main__":
    main()
