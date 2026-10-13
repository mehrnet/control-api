#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

SOURCE_ROOT = Path(__file__).resolve().parents[2]
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
from o3_controller.tool_store import open_controller_store


def slug(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-")


def write_private(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)
    path.chmod(0o600)


def customer_route_ports(
    formula_ports: set[int], assigned_ports: set[int], authoritative_ports: set[int],
) -> list[int]:
    """Return local listeners without shadowing an authoritative route plan.

    Inbound registry numbers normally derive the customer port.  A panel type
    migration may assign new registry numbers while deliberately preserving
    the already-published customer ports.  Those plan ports are authoritative:
    install them for the matching inbound and do not let another formula alias
    on this backend claim the same socket.
    """
    return sorted(
        {port for port in formula_ports if port not in authoritative_ports}
        | assigned_ports
    )


def authenticate(panel: Any) -> str:
    if panel["api_token"]:
        return panel["api_token"]
    form = urllib.parse.urlencode(
        {"username": panel["username"], "password": panel["password"]}
    ).encode()
    req = urllib.request.Request(
        panel["base_url"].rstrip("/") + "/api/admin/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=15) as response:
        return json.load(response)["access_token"]


def panel_get(panel: Any, token: str, path: str) -> dict:
    req = urllib.request.Request(
        panel["base_url"].rstrip("/") + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=15) as response:
        return json.load(response)


def ensure_pasarguard_material(directory: Path, domain: str, address: str) -> tuple[str, str]:
    cert = directory / "certs" / "ssl_cert.pem"
    key = directory / "certs" / "ssl_key.pem"
    api_key = directory / "api_key"
    cert.parent.mkdir(parents=True, exist_ok=True)
    cert_matches = False
    if cert.exists() and key.exists():
        domain_matches = subprocess.run(
            [
                "openssl", "verify", "-CAfile", str(cert),
                "-verify_hostname", domain, str(cert),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
        address_matches = subprocess.run(
            [
                "openssl", "verify", "-CAfile", str(cert),
                "-verify_ip", address, str(cert),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
        cert_matches = domain_matches and address_matches
    if not cert_matches:
        command = ["openssl", "req", "-x509", "-sha256", "-days", "3650",
                   "-subj", f"/CN={domain}",
                   "-addext", f"subjectAltName=DNS:{domain},IP:{address}"]
        if key.exists():
            command.extend(["-new", "-key", str(key), "-out", str(cert)])
        else:
            command.extend([
                "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert),
            ])
        subprocess.run(
            command,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        key.chmod(0o600)
        cert.chmod(0o644)
    valid_api_key = False
    if api_key.exists():
        try:
            uuid.UUID(api_key.read_text().strip())
            valid_api_key = True
        except (ValueError, AttributeError):
            pass
    if not valid_api_key:
        write_private(api_key, str(uuid.uuid4()))
    return cert.read_text(), api_key.read_text().strip()


def ensure_management_port_schema(db: Any) -> None:
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS o3_management_port_allocations (
          zone_id TEXT NOT NULL,
          panel_id TEXT NOT NULL,
          container_name TEXT NOT NULL,
          channel TEXT NOT NULL,
          port INTEGER NOT NULL CHECK(port BETWEEN 60000 AND 62999),
          legacy_port INTEGER NOT NULL,
          migration_state TEXT NOT NULL DEFAULT 'dual'
            CHECK(migration_state IN ('dual','panel_updated','verified','new_only')),
          switched_at TEXT,
          verified_at TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY(zone_id,panel_id,container_name,channel),
          UNIQUE(zone_id,port)
        );
        CREATE INDEX IF NOT EXISTS o3_management_ports_by_state
          ON o3_management_port_allocations(migration_state,zone_id,port);
        """
    )


def allocate_management_ports(
    db: Any, zone_id: str, panel_id: str, container_name: str,
    legacy_ports: dict[str, int],
) -> dict[str, dict[str, int | str]]:
    """Allocate stable per-server management ports without renumbering."""
    ensure_management_port_schema(db)
    allocated: dict[str, dict[str, int | str]] = {}
    for channel, legacy_port in legacy_ports.items():
        row = db.execute(
            """SELECT port,legacy_port,migration_state
               FROM o3_management_port_allocations
               WHERE zone_id=? AND panel_id=? AND container_name=? AND channel=?""",
            (zone_id, panel_id, container_name, channel),
        ).fetchone()
        if row is None:
            used = {
                int(item[0]) for item in db.execute(
                    "SELECT port FROM o3_management_port_allocations WHERE zone_id=?",
                    (zone_id,),
                )
            }
            port = next((candidate for candidate in range(60000, 63000) if candidate not in used), None)
            if port is None:
                raise SystemExit(f"management port range exhausted on {zone_id}")
            db.execute(
                """INSERT INTO o3_management_port_allocations
                   (zone_id,panel_id,container_name,channel,port,legacy_port,
                    migration_state,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,'dual',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)""",
                (zone_id, panel_id, container_name, channel, port, legacy_port),
            )
            state = "dual"
        else:
            port = int(row["port"])
            state = str(row["migration_state"])
            if int(row["legacy_port"]) != legacy_port:
                db.execute(
                    """UPDATE o3_management_port_allocations
                       SET legacy_port=?,updated_at=CURRENT_TIMESTAMP
                       WHERE zone_id=? AND panel_id=? AND container_name=? AND channel=?""",
                    (legacy_port, zone_id, panel_id, container_name, channel),
                )
        allocated[channel] = {
            "port": port, "legacy_port": legacy_port, "state": state,
        }
    return allocated


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--node-id", required=True)
    parser.add_argument(
        "--node-name",
        help="Human-readable location/name used for panel node registrations (defaults to node ID)",
    )
    parser.add_argument("--node-domain", required=True)
    parser.add_argument(
        "--node-address", required=True,
        help="Direct IPv4 used by panel masters to connect to this node",
    )
    parser.add_argument("--node-digit", type=int, required=True)
    parser.add_argument("--fleet-manifest")
    args = parser.parse_args()
    node_name = args.node_name or args.node_id
    panel_node_name = node_name if node_name.lower().startswith("o3-") else f"O3 {node_name}"

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o700)
    # Credentials are zone-local durable controller state. The rendered
    # materials directory is disposable, but PasarGuard private keys cannot be
    # reconstructed from the panel API and must survive every rebuild.
    credentials = output / "credentials"
    credentials.mkdir(exist_ok=True)
    credentials.chmod(0o700)
    materials = output / "materials"
    if materials.exists():
        shutil.rmtree(materials)
    materials.mkdir(exist_ok=True)

    store, db = open_controller_store(args.db)
    ensure_management_port_schema(db)

    # Only customer-facing assignments for this zone are traffic-accounting
    # edges. The same public mapping may also exist here as a downstream hop;
    # forwarding it must not count the panel traffic a second time.
    edge_assignments: set[tuple[str, str, int]] = set()
    latest_plan = db.execute(
        "SELECT id FROM route_plans WHERE status='active' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if latest_plan:
        edge_assignments = {
            (str(row["panel_id"]), f"{int(row['inbound_number']):02d}", int(row["public_port"]))
            for row in db.execute(
                """SELECT panel_id,inbound_number,public_port FROM route_assignments
                   WHERE plan_id=? AND relay_zone=? AND path_mode='direct'""",
                (int(latest_plan["id"]), args.node_id),
            )
        }

    # The latest desired plan can still be in preview while physical servers
    # are staged.  Preserve its published ports even when an inventory change
    # (notably Marzban -> PasarGuard) gave the same inbound a new numeric ID.
    desired_plan = db.execute(
        """SELECT id FROM route_plans
           WHERE status IN ('preview','active') ORDER BY id DESC LIMIT 1"""
    ).fetchone()
    assigned_by_inbound: dict[tuple[str, str, str], set[int]] = {}
    assigned_by_tag: dict[tuple[str, str], set[int]] = {}
    authoritative_ports: set[int] = set()
    if desired_plan:
        for row in db.execute(
            """SELECT panel_id,core_id,inbound_tag,public_port
               FROM route_assignments
               WHERE plan_id=? AND physical_zone=?
                 AND coalesce(destination_type,'physical')='physical'""",
            (int(desired_plan["id"]), args.node_id),
        ):
            port = int(row["public_port"])
            authoritative_ports.add(port)
            assigned_by_inbound.setdefault(
                (str(row["panel_id"]), str(row["core_id"]), str(row["inbound_tag"])),
                set(),
            ).add(port)
            assigned_by_tag.setdefault(
                (str(row["panel_id"]), str(row["inbound_tag"])), set(),
            ).add(port)

    def is_edge(panel_id: str, inbound_number: int, public_port: int) -> bool:
        return (panel_id, f"{inbound_number:02d}", public_port) in edge_assignments
    fleet_manifest: dict = {}
    if args.fleet_manifest:
        fleet_manifest = json.loads(Path(args.fleet_manifest).read_text())
        if int(fleet_manifest.get("version") or 0) != 1:
            raise SystemExit("unsupported fleet manifest version")
    db.execute(
        """CREATE TABLE IF NOT EXISTS container_ip_allocations (
               zone_id TEXT NOT NULL,
               container_name TEXT NOT NULL,
               ipv4 TEXT NOT NULL,
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY (zone_id,container_name),
               UNIQUE (zone_id,ipv4)
           )"""
    )

    def allocated_ip(container_name: str, preferred: str) -> str:
        row = db.execute(
            "SELECT ipv4 FROM container_ip_allocations WHERE zone_id=? AND container_name=?",
            (args.node_id, container_name),
        ).fetchone()
        if row:
            return str(row[0])
        used = {
            str(row[0]) for row in db.execute(
                "SELECT ipv4 FROM container_ip_allocations WHERE zone_id=?", (args.node_id,)
            )
        }
        selected = preferred
        if selected in used:
            selected = next(
                f"172.31.0.{host}" for host in range(200, 255)
                if f"172.31.0.{host}" not in used
            )
        db.execute(
            "INSERT INTO container_ip_allocations(zone_id,container_name,ipv4) VALUES (?,?,?)",
            (args.node_id, container_name, selected),
        )
        return selected
    scan_id = db.execute(
        "SELECT max(id) FROM scans WHERE status IN ('ok','degraded','partial')"
    ).fetchone()[0]
    if not scan_id:
        raise SystemExit("no successful inventory scan")
    if fleet_manifest and int(fleet_manifest.get("scan_id") or 0) != int(scan_id):
        raise SystemExit("fleet manifest does not match the latest inventory scan")

    zone_scope = db.execute(
        "SELECT cell_id,api_url FROM o3_zones WHERE zone_id=?", (args.node_id,)
    ).fetchone()
    if zone_scope is None:
        raise SystemExit(f"zone is not registered: {args.node_id}")
    zone_cell_id = str(zone_scope["cell_id"] or "cell-1")
    legacy_agent_port = str(zone_scope["api_url"] or "").rstrip("/").endswith(":30000")
    panels = db.execute(
        """SELECT p.*,
                  coalesce(p.o3_cluster_slot,p.o3_slot,p.panel_number) AS active_o3_slot,
                  c.port_digit AS cluster_digit
           FROM panel_registry p
           JOIN o3_clusters c ON c.cell_id=p.o3_cell_id
             AND c.cluster_id=p.o3_cluster_id AND c.enabled=1
           WHERE p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
             AND p.o3_cell_id=?
           ORDER BY active_o3_slot"""
        , (zone_cell_id,),
    ).fetchall()
    containers: list[dict] = []
    routes: list[dict] = []
    registrations: list[dict] = []
    next_ip = 10

    def target_ipv4(value: str) -> str:
        try:
            address = ipaddress.ip_address(value)
            if address.version != 4:
                raise SystemExit(f"external target has no IPv4 address: {value}")
            return str(address)
        except ValueError:
            return socket.gethostbyname(value)

    for panel in panels:
        panel_id = panel["panel_id"]
        panel_number = int(panel["active_o3_slot"])
        cluster_digit = int(panel["cluster_digit"])
        # External panels do not create containers, but a route entry point may
        # resolve directly to this physical server. Install their direct DNAT
        # mappings here as well as on relays so a CNAME cutover is lossless.
        if panel["panel_type"] == "xui":
            slot = panel["external_slot"]
            if slot is None or not 0 <= int(slot) <= 9:
                raise SystemExit(f"external panel {panel_id} has no valid destination slot")
            if not panel["external_target"]:
                raise SystemExit(f"external panel {panel_id} has no destination target")
            target_ip = target_ipv4(str(panel["external_target"]))
            inbound_rows = db.execute(
                """SELECT i.*,r.inbound_number
                   FROM inbounds i JOIN inbound_registry r
                     ON r.panel_id=i.panel_id AND r.core_id=i.core_id AND r.tag=i.tag
                   LEFT JOIN o3_core_settings cs
                     ON cs.panel_id=i.panel_id AND cs.core_id=i.core_id
                   LEFT JOIN o3_inbound_settings ins
                     ON ins.panel_id=i.panel_id AND ins.core_id=i.core_id AND ins.tag=i.tag
                   WHERE i.scan_id=? AND i.panel_id=?
                     AND coalesce(cs.enabled,1)=1 AND coalesce(ins.enabled,1)=1
                   ORDER BY r.inbound_number""",
                (scan_id, panel_id),
            ).fetchall()
            if not inbound_rows:
                continue
            for inbound in inbound_rows:
                inbound_number = int(inbound["inbound_number"])
                public_port = (
                    cluster_digit * 10000 + int(slot) * 1000
                    + int(panel_number) * 100 + inbound_number
                )
                if public_port == 30000 and legacy_agent_port:
                    raise SystemExit("port 30000 remains reserved until this agent migrates to 63003")
                # Public data-plane mappings always carry both transports.
                # The destination service decides which protocols it accepts.
                protocol = "both"
                routes.append({
                    "public_port": public_port, "protocol": protocol,
                    "destination_ip": target_ip, "destination_port": int(inbound["port"]),
                    "mode": "relay", "panel_id": panel_id,
                    "inbound_id": f"{inbound_number:02d}",
                    "backend_id": f"external:{panel_id}",
                    "core_id": str(inbound["core_id"]), "inbound_tag": inbound["tag"],
                    "scope": "edge" if is_edge(panel_id, inbound_number, public_port) else "hop",
                    "edge_accounted": is_edge(panel_id, inbound_number, public_port),
                })
            continue
        if not 0 <= panel_number <= 9:
            raise SystemExit(f"panel {panel_id} has unsupported number {panel_number}")
        node_rows = db.execute(
            "SELECT payload FROM nodes WHERE scan_id=? AND panel_id=?",
            (scan_id, panel_id),
        ).fetchall()
        node_payloads = [json.loads(row[0]) for row in node_rows]
        is_pasarguard = any("core_config_id" in node for node in node_payloads)
        inbound_rows = db.execute(
            """
            SELECT i.*, r.inbound_number
            FROM inbounds i JOIN inbound_registry r
              ON r.panel_id=i.panel_id AND r.core_id=i.core_id AND r.tag=i.tag
            LEFT JOIN o3_core_settings cs
              ON cs.panel_id=i.panel_id AND cs.core_id=i.core_id
            LEFT JOIN o3_inbound_settings ins
              ON ins.panel_id=i.panel_id AND ins.core_id=i.core_id AND ins.tag=i.tag
            WHERE i.scan_id=? AND i.panel_id=?
              AND coalesce(cs.enabled,1)=1 AND coalesce(ins.enabled,1)=1
            ORDER BY r.inbound_number
            """,
            (scan_id, panel_id),
        ).fetchall()

        if not inbound_rows:
            continue

        core_ids = sorted(
            {str(node["core_config_id"]) for node in node_payloads if node.get("core_config_id") is not None},
            key=lambda value: int(value) if value.isdigit() else value,
        ) if is_pasarguard else ["live"]
        if is_pasarguard:
            enabled_core_ids = {str(row["core_id"]) for row in inbound_rows}
            core_ids = [core_id for core_id in core_ids if core_id in enabled_core_ids]
            if not core_ids:
                continue
        client_certificate = None
        if not is_pasarguard:
            cached = (fleet_manifest.get("panels") or {}).get(panel_id) or {}
            client_certificate = cached.get("client_certificate")
            if not client_certificate:
                token = authenticate(panel)
                client_certificate = panel_get(panel, token, "/api/node/settings")["certificate"]

        if is_pasarguard:
            workloads = [
                {"id": core_id, "core_id": core_id, "name": f"core {core_id}",
                 "usage_coefficient": 1.0, "inbound_tags": [], "is_default": True}
                for core_id in core_ids
            ]
        else:
            profile_rows = db.execute(
                """SELECT * FROM panel_node_profiles
                   WHERE panel_id=? AND enabled=1
                   ORDER BY is_default DESC,profile_id""",
                (panel_id,),
            ).fetchall()
            if profile_rows:
                workloads = [
                    {
                        "id": str(row["profile_id"]), "core_id": "live", "name": row["name"],
                        "usage_coefficient": float(row["usage_coefficient"]),
                        "inbound_tags": json.loads(row["inbound_tags"]),
                        "is_default": bool(row["is_default"]),
                    }
                    for row in profile_rows
                ]
                defaults = [workload for workload in workloads if workload["is_default"]]
                if len(defaults) != 1:
                    raise SystemExit(f"panel {panel_id} must have exactly one default ratio-node profile")
            else:
                workloads = [{
                    "id": "default", "core_id": "live", "name": "default",
                    "usage_coefficient": 1.0, "inbound_tags": [], "is_default": True,
                }]

        core_targets: dict[str, tuple[str, str]] = {}
        profile_targets: dict[str, tuple[str, str]] = {}
        for workload_index, workload in enumerate(workloads):
            core_id = workload["core_id"]
            profile_id = workload["id"]
            suffix = f"-c{core_id}" if is_pasarguard else (
                "" if workload["is_default"] else f"-r{slug(profile_id)}"
            )
            cluster_name = str(panel["o3_cluster_id"] or "C").lower()
            name = (
                f"o3-p{panel_number}-{slug(panel_id)}{suffix}"
                if cluster_name == "c"
                else f"o3-{cluster_name}-p{panel_number}-{slug(panel_id)}{suffix}"
            )
            if not is_pasarguard and workload_index > 0:
                # Additional ratio nodes live in panel-scoped high slots. The
                # default profile keeps the legacy sequential address, so
                # adding a profile never renumbers any existing workload.
                preferred_ipv4 = f"172.31.0.{200 + panel_number * 5 + workload_index - 1}"
            else:
                preferred_ipv4 = f"172.31.0.{next_ip}"
                next_ip += 1
            ipv4 = allocated_ip(name, preferred_ipv4)
            directory = materials / name
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o700)

            if is_pasarguard:
                credential_dir = credentials / name
                credential_dir.mkdir(parents=True, exist_ok=True)
                credential_dir.chmod(0o700)
                server_ca, api_key = ensure_pasarguard_material(
                    credential_dir, args.node_domain, args.node_address
                )
                shutil.copytree(credential_dir, directory, dirs_exist_ok=True)
                management_slot = 80 + workload_index
                legacy_management_port = (
                    20000 + args.node_digit * 1000 + panel_number * 100 + management_slot
                )
                management = allocate_management_ports(
                    db, args.node_id, panel_id, name,
                    {"service": legacy_management_port},
                )
                management_port = int(management["service"]["port"])
                container = {
                    "name": name,
                    "panel_id": panel_id,
                    "image": "pasarguard/node:v0.5.4",
                    "ipv4": ipv4,
                    "environment": {
                        "SSL_CERT_FILE": "/var/lib/pg-node/certs/ssl_cert.pem",
                        "SSL_KEY_FILE": "/var/lib/pg-node/certs/ssl_key.pem",
                        "API_KEY": api_key,
                        "SERVICE_PROTOCOL": "grpc",
                        "SERVICE_PORT": "62050",
                        "NODE_HOST": "0.0.0.0",
                        # Material changes must alter the container spec so
                        # the agent recreates the workload and the service
                        # actually reloads its TLS certificate.
                        "O3_MATERIAL_REVISION": hashlib.sha256(
                            server_ca.encode()
                        ).hexdigest()[:16],
                    },
                    "mounts": [{"source": f"/var/lib/o3/{name}", "target": "/var/lib/pg-node"}],
                    "health_tcp_port": 62050,
                    "health_timeout_seconds": 90,
                    "pull": "if-not-present",
                    # Permit intentional image/config changes. Stable panel
                    # credentials above keep route-only builds hash-identical.
                    "recreate": True,
                }
                registrations.append({
                    "panel_id": panel_id,
                    "kind": "pasarguard",
                    "container": name,
                    "body": {
                        "name": f"{panel_node_name} · core {core_id}",
                        "address": args.node_address,
                        "port": management_port,
                        "usage_coefficient": 1,
                        "connection_type": "grpc",
                        "server_ca": server_ca,
                        "keep_alive": 60,
                        "api_key": api_key,
                        "core_config_id": int(core_id),
                        "data_limit": 0,
                        "data_limit_reset_strategy": "no_reset",
                        "reset_time": -1,
                        # Large PasarGuard cores can take tens of seconds to
                        # generate and start Xray after a fresh node cutover.
                        # Keep the control-plane timeout above that startup
                        # window so a healthy node is not stopped mid-sync.
                        "default_timeout": 60,
                        "internal_timeout": 60,
                    },
                    "management_ports": [
                        {"channel": "service", **management["service"]},
                    ],
                    "legacy_body": {
                        "name": f"{panel_node_name} · core {core_id}",
                        "address": args.node_address,
                        "port": legacy_management_port,
                        "usage_coefficient": 1,
                        "connection_type": "grpc",
                        "server_ca": server_ca,
                        "keep_alive": 60,
                        "api_key": api_key,
                        "core_config_id": int(core_id),
                        "data_limit": 0,
                        "data_limit_reset_strategy": "no_reset",
                        "reset_time": -1,
                        "default_timeout": 60,
                        "internal_timeout": 60,
                    },
                })
                management_route = {
                    "protocol": "tcp", "destination_ip": ipv4, "destination_port": 62050,
                    "mode": "local", "panel_id": panel_id, "inbound_id": f"mgmt-{core_id}",
                    "scope": "management", "edge_accounted": False,
                }
                routes.append({**management_route, "public_port": management_port})
                if management["service"]["state"] != "new_only":
                    routes.append({
                        **management_route, "public_port": legacy_management_port,
                        "inbound_id": f"mgmt-{core_id}-legacy",
                    })
            else:
                cert_path = directory / "ssl_client_cert.pem"
                write_private(cert_path, client_certificate)
                management_slot = 90 + workload_index * 2
                if management_slot > 98:
                    raise SystemExit(f"panel {panel_id} has too many ratio-node profiles")
                service_port = 20000 + args.node_digit * 1000 + panel_number * 100 + management_slot
                api_port = service_port + 1
                legacy_service_port, legacy_api_port = service_port, api_port
                management = allocate_management_ports(
                    db, args.node_id, panel_id, name,
                    {"service": legacy_service_port, "xray-api": legacy_api_port},
                )
                service_port = int(management["service"]["port"])
                api_port = int(management["xray-api"]["port"])
                container = {
                    "name": name,
                    "panel_id": panel_id,
                    "image": "gozargah/marzban-node:latest",
                    "ipv4": ipv4,
                    "environment": {
                        "SSL_CLIENT_CERT_FILE": "/var/lib/marzban-node/ssl_client_cert.pem",
                        "XRAY_EXECUTABLE_PATH": "/usr/local/bin/xray",
                        "SERVICE_PORT": "62050", "XRAY_API_PORT": "62051", "SERVICE_PROTOCOL": "rest",
                    },
                    "mounts": [
                        {"source": f"/var/lib/o3/{name}", "target": "/var/lib/marzban-node"},
                        {
                            "source": "/var/lib/o3/bin/xray-26.3.27",
                            "target": "/usr/local/bin/xray",
                            "read_only": True,
                        },
                    ],
                    "health_tcp_port": 62050,
                    "health_timeout_seconds": 90,
                    "pull": "if-not-present",
                    "recreate": True,
                }
                registrations.append({
                    "panel_id": panel_id,
                    "kind": "marzban",
                    "container": name,
                    "body": {
                        "name": panel_node_name + (
                            f" · {workload['name']}" if not workload["is_default"] else ""
                        ),
                        "address": args.node_address, "port": service_port,
                        "api_port": api_port, "add_as_new_host": False,
                        "usage_coefficient": workload["usage_coefficient"],
                    },
                    "management_ports": [
                        {"channel": channel, **management[channel]}
                        for channel in ("service", "xray-api")
                    ],
                    "legacy_body": {
                        "name": panel_node_name + (
                            f" · {workload['name']}" if not workload["is_default"] else ""
                        ),
                        "address": args.node_address,
                        "port": legacy_service_port,
                        "api_port": legacy_api_port,
                        "add_as_new_host": False,
                        "usage_coefficient": workload["usage_coefficient"],
                    },
                })
                for public_port, legacy_port, destination_port, label in (
                    (service_port, legacy_service_port, 62050, "service"),
                    (api_port, legacy_api_port, 62051, "xray-api"),
                ):
                    management_route = {
                        "public_port": public_port, "protocol": "tcp", "destination_ip": ipv4,
                        "destination_port": destination_port, "mode": "local", "panel_id": panel_id,
                        "inbound_id": "mgmt-" + label,
                        "scope": "management", "edge_accounted": False,
                    }
                    routes.append(management_route)
                    if management[label]["state"] != "new_only":
                        routes.append({
                            **management_route, "public_port": legacy_port,
                            "inbound_id": "mgmt-" + label + "-legacy",
                        })
            containers.append(container)
            if is_pasarguard:
                core_targets[core_id] = (name, ipv4)
            else:
                profile_targets[profile_id] = (name, ipv4)

        def marzban_target(tag: str) -> tuple[str, str]:
            matches = [
                workload for workload in workloads
                if tag in workload["inbound_tags"]
            ]
            if len(matches) > 1:
                raise SystemExit(f"inbound assigned to multiple profiles: {panel_id}/{tag}")
            selected = matches[0] if matches else next(
                workload for workload in workloads if workload["is_default"]
            )
            return profile_targets[selected["id"]]

        for inbound in inbound_rows:
            inbound_number = inbound["inbound_number"]
            if not 0 <= inbound_number <= 99:
                raise SystemExit(f"inbound ID outside two-digit range: {panel_id}/{inbound_number}")
            core_id = str(inbound["core_id"]) if is_pasarguard else "live"
            if is_pasarguard and core_id not in core_targets:
                raise SystemExit(f"inbound references unprovisioned core: {panel_id}/{core_id}/{inbound['tag']}")
            listen = (inbound["listen"] or "0.0.0.0").strip()
            try:
                if ipaddress.ip_address(listen).is_loopback:
                    continue
            except ValueError:
                if listen.lower() == "localhost":
                    continue
            _, ipv4 = core_targets[core_id] if is_pasarguard else marzban_target(inbound["tag"])
            protocol = "both"
            # The second digit is meaningful only to a relay. A client may
            # connect directly to any physical server with any 3Yppii port,
            # so install all ten aliases for the same local inbound. Also
            # install preserved ports from the desired plan: panel migrations
            # can change the inbound ID without changing customer endpoints.
            formula_ports = {
                (
                    cluster_digit * 10000 + route_digit * 1000
                    + panel_number * 100 + inbound_number
                )
                for route_digit in range(10)
            }
            assigned_ports = (
                assigned_by_inbound.get(
                    (str(panel_id), str(core_id), str(inbound["tag"])), set()
                ) if is_pasarguard else assigned_by_tag.get(
                    (str(panel_id), str(inbound["tag"])), set()
                )
            )
            for public_port in customer_route_ports(
                formula_ports, assigned_ports, authoritative_ports,
            ):
                if public_port == 30000 and legacy_agent_port:
                    # A stale/legacy agent still owns this local socket.
                    continue
                routes.append({
                    "public_port": public_port,
                    "protocol": protocol, "destination_ip": ipv4, "destination_port": inbound["port"],
                    "mode": "local", "panel_id": panel_id, "inbound_id": f"{inbound_number:02d}",
					"backend_id": args.node_id,
                    "core_id": core_id, "inbound_tag": inbound["tag"],
                    "scope": "edge" if is_edge(panel_id, inbound_number, public_port) else "hop",
                    "edge_accounted": is_edge(panel_id, inbound_number, public_port),
                })

    material_specs = []
    for container_dir in sorted(path for path in materials.iterdir() if path.is_dir()):
        for material in sorted(path for path in container_dir.rglob("*") if path.is_file()):
            material_specs.append({
                "container": container_dir.name,
                "path": material.relative_to(container_dir).as_posix(),
                "content_base64": base64.b64encode(material.read_bytes()).decode(),
                "mode": material.stat().st_mode & 0o777,
            })

    plan = db.execute(
        """SELECT id FROM route_plans
           WHERE status IN ('preview','active') ORDER BY id DESC LIMIT 1"""
    ).fetchone()
    state = {
        "version": 1,
        "generation": int(time.time()),
        "plan_id": int(plan["id"]) if plan else 0,
        "node_id": args.node_id,
        "role": "physical",
        "network": {"name": "o3-data", "subnet": "172.31.0.0/24", "gateway": "172.31.0.1"},
        "containers": containers,
        "retire_containers": sorted({
            str(row[0]) for row in db.execute(
                "SELECT container_name FROM container_ip_allocations WHERE zone_id=?",
                (args.node_id,),
            )
        } - {container["name"] for container in containers}),
        "materials": material_specs,
        "routes": routes,
    }
    write_private(output / "desired.json", json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    write_private(output / "registrations.json", json.dumps(registrations, ensure_ascii=False, indent=2) + "\n")
    summary = {
        "scan_id": scan_id, "containers": len(containers), "routes": len(routes),
        "client_routes": sum(
            10000 <= route["public_port"] <= 59999 and route.get("scope") != "management"
            for route in routes
        ),
        "management_routes": sum(
            60000 <= route["public_port"] <= 62999 for route in routes
        ),
        "registrations": len(registrations), "materials": len(material_specs),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    db.commit()
    db.close()
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
