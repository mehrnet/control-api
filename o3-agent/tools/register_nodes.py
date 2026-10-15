#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import ssl
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SOURCE_ROOT = Path(__file__).resolve().parents[2]
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
from o3_controller.tool_store import open_controller_store


PANEL_USER_AGENT = "O3-Controller/1.0"


def request(base: str, token: str, path: str, method: str = "GET", value=None):
    data = None if value is None else json.dumps(value).encode()
    headers = {
        "Accept": "application/json",
        "Authorization": "Bearer " + token,
        "User-Agent": PANEL_USER_AGENT,
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base.rstrip("/") + path, headers=headers, data=data, method=method)
    # PasarGuard can spend well over 30 seconds regenerating a large core when
    # a node endpoint changes. This runs outside any SQLite transaction.
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=90) as response:
        body = response.read()
        return json.loads(body) if body else {}


def authenticate(panel: Any) -> str:
    if panel["api_token"]:
        return panel["api_token"]
    data = urllib.parse.urlencode(
        {"username": panel["username"], "password": panel["password"]}
    ).encode()
    req = urllib.request.Request(
        panel["base_url"].rstrip("/") + "/api/admin/token",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": PANEL_USER_AGENT,
        },
        data=data,
    )
    with urllib.request.urlopen(req, context=ssl._create_unverified_context(), timeout=20) as response:
        return json.load(response)["access_token"]


def node_identity(node: dict) -> tuple[str, str, int]:
    return (
        str(node.get("name") or ""),
        str(node.get("address") or "").rstrip(".").lower(),
        int(node.get("port") or 0),
    )


def is_owned_node(node: dict, zone_address: str) -> bool:
    """Identify only nodes created by O3 for this physical zone.

    The address check is important: every physical zone reconciles the same
    panels, so a zone must never retire another zone's registrations.
    """
    name, address, _ = node_identity(node)
    return (name.startswith("O3 ") or name.lower().startswith("o3-")) and address == zone_address.rstrip(".").lower()


def probe_management_ports(address: str, registration: dict) -> None:
    for mapping in registration.get("management_ports") or []:
        port = int(mapping["port"])
        try:
            with socket.create_connection((address, port), timeout=5):
                pass
        except OSError as exc:
            raise RuntimeError(
                f"new {mapping['channel']} mapping {address}:{port} is unreachable"
            ) from exc


def mark_management_switched(
    db: Any, zone_id: str, registration: dict,
) -> None:
    # Keep controller timestamps as ISO text on both SQLite and PostgreSQL.
    # PostgreSQL does not allow COALESCE(text, timestamptz), which previously
    # aborted every physical-zone reconcile after the database migration.
    switched_at = datetime.now(timezone.utc).isoformat()
    for mapping in registration.get("management_ports") or []:
        db.execute(
            """UPDATE o3_management_port_allocations
               SET migration_state=CASE
                     WHEN migration_state='dual' THEN 'panel_updated'
                     ELSE migration_state END,
                   switched_at=coalesce(switched_at,?),
                   updated_at=?
               WHERE zone_id=? AND panel_id=? AND container_name=? AND channel=?
                 AND port=?""",
            (switched_at, switched_at, zone_id, registration["panel_id"], registration["container"],
             mapping["channel"], int(mapping["port"])),
        )


def endpoint_matches(node: dict, body: dict) -> bool:
    if str(node.get("address") or "").rstrip(".").lower() != str(
        body.get("address") or ""
    ).rstrip(".").lower():
        return False
    if int(node.get("port") or 0) != int(body.get("port") or 0):
        return False
    if body.get("api_port") is not None and int(node.get("api_port") or 0) != int(body["api_port"]):
        return False
    return True


def reconnect_if_needed(panel: Any, token: str, registration: dict,
                        node_id: str) -> None:
    """Make PasarGuard reload credentials and start Xray after registration.

    Updating the node object alone can leave its control connection looking
    healthy while the core process is absent. The reconnect operation is part
    of the registration transaction from O3's perspective; failure is retried
    by the durable reconciliation job.
    """
    if str(registration.get("kind") or "") != "pasarguard":
        return
    request(panel["base_url"], token, f"/api/node/{node_id}/reconnect", "POST")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--registrations", required=True)
    parser.add_argument("--zone-id", required=True)
    parser.add_argument(
        "--retire-all",
        action="store_true",
        help="Retire every tracked panel registration for this zone.",
    )
    parser.add_argument(
        "--update-existing-by-name",
        action="store_true",
        help="Update an existing node with the same name instead of creating a duplicate",
    )
    parser.add_argument(
        "--force-update-existing",
        action="store_true",
        help=("PUT an exact existing registration too. Use this after replacing or "
              "reinstalling a physical machine so panel-side node sessions reconnect."),
    )
    args = parser.parse_args()
    # Never hold SQLite's single writer lock across panel API requests. Each
    # ledger mutation is independent and safe to autocommit; the remote panel
    # remains the source of truth and the next reconcile repairs interruption.
    store, db = open_controller_store(args.db, autocommit=True)
    db.execute(
        """CREATE TABLE IF NOT EXISTS o3_panel_node_registrations (
               zone_id TEXT NOT NULL,panel_id TEXT NOT NULL,container_name TEXT NOT NULL,
               remote_node_id TEXT NOT NULL,remote_name TEXT NOT NULL,
               management_port INTEGER NOT NULL,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY(zone_id,panel_id,container_name)
           )"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS o3_management_port_allocations (
               zone_id TEXT NOT NULL,panel_id TEXT NOT NULL,container_name TEXT NOT NULL,
               channel TEXT NOT NULL,port INTEGER NOT NULL,legacy_port INTEGER NOT NULL,
               migration_state TEXT NOT NULL DEFAULT 'dual',switched_at TEXT,verified_at TEXT,
               created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
               PRIMARY KEY(zone_id,panel_id,container_name,channel),UNIQUE(zone_id,port)
           )"""
    )
    registrations = [] if args.retire_all else json.loads(Path(args.registrations).read_text())
    zone = db.execute(
        "SELECT address,role FROM o3_zones WHERE zone_id=?",
        (args.zone_id,),
    ).fetchone()
    if zone is None or not str(zone["address"] or "").strip() or (
        not args.retire_all and zone["role"] != "physical"
    ):
        raise SystemExit(f"physical zone unavailable: {args.zone_id}")
    zone_address = str(zone["address"])
    results = []
    panel_sessions: dict[str, dict[str, Any]] = {}
    pending_verifications: list[dict[str, Any]] = []

    def panel_session(panel_id: str) -> dict[str, Any]:
        """Authenticate and fetch nodes once for every panel in this pass."""
        key = str(panel_id)
        if key in panel_sessions:
            return panel_sessions[key]
        panel = db.execute(
            "SELECT * FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
            (panel_id,),
        ).fetchone()
        if panel is None:
            raise RuntimeError(f"panel unavailable: {panel_id}")
        token = authenticate(panel)
        listed = request(panel["base_url"], token, "/api/nodes")
        nodes = listed.get("nodes", []) if isinstance(listed, dict) else listed
        session = {"panel": panel, "token": token, "nodes": list(nodes or [])}
        panel_sessions[key] = session
        return session

    for registration in registrations:
        try:
            session = panel_session(str(registration["panel_id"]))
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc
        panel = session["panel"]
        token = session["token"]
        nodes = session["nodes"]
        body = registration["body"]
        try:
            probe_management_ports(str(body["address"]), registration)
        except RuntimeError as exc:
            results.append({
                "panel_id": panel["panel_id"], "container": registration["container"],
                "status": "error", "detail": str(exc),
            })
            continue
        existing = next(
            (
                node for node in nodes
                if node.get("name") == body["name"]
                and node.get("address") == body["address"]
                and int(node.get("port", 0)) == int(body["port"])
            ),
            None,
        )
        same_name = next((node for node in nodes if node.get("name") == body["name"]), None)
        same_endpoint = next(
            (
                node for node in nodes
                if node.get("address") == body["address"]
                and int(node.get("port", 0)) == int(body["port"])
            ),
            None,
        )
        update_target = same_name or same_endpoint
        if args.update_existing_by_name and update_target and (
            not existing or args.force_update_existing
        ):
            try:
                updated = request(
                    panel["base_url"], token, f"/api/node/{update_target['id']}", "PUT", body
                )
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
                detail = (exc.read().decode("utf-8", "replace")[:1000]
                          if isinstance(exc, urllib.error.HTTPError) else str(exc))
                results.append({"panel_id": panel["panel_id"], "container": registration["container"],
                                "status": "error", "http_status": getattr(exc, "code", None),
                                "detail": detail})
                continue
            results.append({"panel_id": panel["panel_id"], "container": registration["container"],
                            "status": "updated", "node_id": updated.get("id", update_target.get("id"))})
            node_id = str(updated.get("id", update_target.get("id")))
            session["nodes"] = [
                ({**node, **body, **updated} if str(node.get("id")) == node_id else node)
                for node in nodes
            ]
            pending_verifications.append({
                "panel_id": str(panel["panel_id"]), "node_id": node_id,
                "body": body, "legacy_body": registration.get("legacy_body"),
                "result_index": len(results) - 1, "registration": registration,
            })
            continue
        if existing:
            results.append({"panel_id": panel["panel_id"], "container": registration["container"],
                            "status": "existing", "node_id": existing.get("id")})
            db.execute(
                """INSERT OR REPLACE INTO o3_panel_node_registrations
                   (zone_id,panel_id,container_name,remote_node_id,remote_name,management_port,updated_at)
                   VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                (args.zone_id, panel["panel_id"], registration["container"],
                 str(existing.get("id")), body["name"], int(body["port"])),
            )
            mark_management_switched(db, args.zone_id, registration)
            continue
        try:
            created = request(panel["base_url"], token, "/api/node", "POST", body)
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
            detail = (exc.read().decode("utf-8", "replace")[:1000]
                      if isinstance(exc, urllib.error.HTTPError) else str(exc))
            results.append({"panel_id": panel["panel_id"], "container": registration["container"],
                            "status": "error", "http_status": getattr(exc, "code", None),
                            "detail": detail})
            continue
        results.append({"panel_id": panel["panel_id"], "container": registration["container"],
                        "status": "created", "node_id": created.get("id")})
        session["nodes"].append({**body, **created})
        pending_verifications.append({
            "panel_id": str(panel["panel_id"]), "node_id": str(created.get("id")),
            "body": body, "legacy_body": None,
            "result_index": len(results) - 1, "registration": registration,
        })
    # Verify all changed nodes with one fresh inventory read per panel. This
    # replaces the previous one-full-list-read-per-container pattern.
    changed_panels = {item["panel_id"] for item in pending_verifications}
    for panel_id in changed_panels:
        session = panel_sessions[panel_id]
        reconnect_ids: list[str] = []
        try:
            confirmed = request(session["panel"]["base_url"], session["token"], "/api/nodes")
            confirmed_nodes = confirmed.get("nodes", []) if isinstance(confirmed, dict) else confirmed
            session["nodes"] = list(confirmed_nodes or [])
        except Exception as exc:
            for pending in pending_verifications:
                if pending["panel_id"] == panel_id:
                    results[pending["result_index"]] = {
                        "panel_id": panel_id,
                        "container": pending["registration"]["container"],
                        "status": "error", "node_id": pending["node_id"],
                        "detail": f"panel node batch verification failed: {exc}",
                    }
            continue
        for pending in pending_verifications:
            if pending["panel_id"] != panel_id:
                continue
            live = next(
                (node for node in session["nodes"]
                 if str(node.get("id")) == pending["node_id"]),
                None,
            )
            if live is not None and endpoint_matches(live, pending["body"]):
                db.execute(
                    """INSERT OR REPLACE INTO o3_panel_node_registrations
                       (zone_id,panel_id,container_name,remote_node_id,remote_name,management_port,updated_at)
                       VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                    (args.zone_id, panel_id, pending["registration"]["container"],
                     pending["node_id"], pending["body"]["name"],
                     int(pending["body"]["port"])),
                )
                if str(pending["registration"].get("kind") or "") == "pasarguard":
                    reconnect_ids.append(pending["node_id"])
                mark_management_switched(db, args.zone_id, pending["registration"])
                continue
            legacy_body = pending.get("legacy_body")
            if legacy_body:
                try:
                    request(
                        session["panel"]["base_url"], session["token"],
                        f"/api/node/{pending['node_id']}", "PUT", legacy_body,
                    )
                except Exception:
                    pass
            results[pending["result_index"]] = {
                "panel_id": panel_id,
                "container": pending["registration"]["container"],
                "status": "error", "node_id": pending["node_id"],
                "detail": "new endpoint verification failed; legacy endpoint restored",
            }
        if reconnect_ids:
            try:
                if all(node_id.isdigit() for node_id in reconnect_ids):
                    request(
                        session["panel"]["base_url"], session["token"],
                        "/api/nodes/bulk/reconnect", "POST",
                        {"ids": [int(node_id) for node_id in reconnect_ids]},
                    )
                else:
                    for node_id in reconnect_ids:
                        request(
                            session["panel"]["base_url"], session["token"],
                            f"/api/node/{node_id}/reconnect", "POST",
                        )
            except Exception as exc:
                for pending in pending_verifications:
                    if pending["panel_id"] == panel_id and pending["node_id"] in reconnect_ids:
                        results[pending["result_index"]]["reconnect_warning"] = str(exc)

    desired_keys = {(str(item["panel_id"]), str(item["container"])) for item in registrations}
    stale = db.execute(
        "SELECT * FROM o3_panel_node_registrations WHERE zone_id=?",
        (args.zone_id,),
    ).fetchall()
    for tracked in stale:
        key = (str(tracked["panel_id"]), str(tracked["container_name"]))
        if key in desired_keys:
            continue
        try:
            session = panel_session(str(tracked["panel_id"]))
        except RuntimeError:
            results.append({"panel_id": tracked["panel_id"], "container": tracked["container_name"],
                            "status": "error", "detail": "panel unavailable for node retirement"})
            continue
        panel = session["panel"]
        try:
            request(
                panel["base_url"], session["token"],
                f"/api/node/{tracked['remote_node_id']}", "DELETE",
            )
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code == 404:
                db.execute(
                    "DELETE FROM o3_panel_node_registrations WHERE zone_id=? AND panel_id=? AND container_name=?",
                    (args.zone_id, tracked["panel_id"], tracked["container_name"]),
                )
                results.append({"panel_id": panel["panel_id"], "container": tracked["container_name"],
                                "status": "already-retired", "node_id": tracked["remote_node_id"]})
                continue
            detail = (exc.read().decode("utf-8", "replace")[:1000]
                      if isinstance(exc, urllib.error.HTTPError) else str(exc))
            results.append({"panel_id": panel["panel_id"], "container": tracked["container_name"],
                            "status": "error", "http_status": getattr(exc, "code", None),
                            "detail": detail})
            continue
        db.execute(
            "DELETE FROM o3_panel_node_registrations WHERE zone_id=? AND panel_id=? AND container_name=?",
            (args.zone_id, tracked["panel_id"], tracked["container_name"]),
        )
        session["nodes"] = [
            node for node in session["nodes"]
            if str(node.get("id")) != str(tracked["remote_node_id"])
        ]
        results.append({"panel_id": panel["panel_id"], "container": tracked["container_name"],
                        "status": "retired", "node_id": tracked["remote_node_id"]})

    # The local ledger is an optimization, not the source of truth. Reconcile
    # the panel's live node list as well so a lost ledger, interrupted upgrade,
    # or old controller cannot leave injected O3 nodes visible after their
    # panel/core/profile is disabled. O3 ownership is deliberately constrained
    # by both the name prefix and this zone's exact public address.
    desired_remote: dict[str, set[tuple[str, str, int]]] = {}
    for registration in registrations:
        desired_remote.setdefault(str(registration["panel_id"]), set()).add(
            node_identity(registration["body"])
        )
    panels = db.execute(
        """SELECT * FROM panel_registry
           WHERE enabled=1 AND deleted=0 AND panel_type='managed'
           ORDER BY panel_id"""
    ).fetchall()
    for panel in panels:
        try:
            session = panel_session(str(panel["panel_id"]))
            token = session["token"]
            nodes = session["nodes"]
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
            detail = (exc.read().decode("utf-8", "replace")[:1000]
                      if isinstance(exc, urllib.error.HTTPError) else str(exc))
            results.append({"panel_id": panel["panel_id"], "container": "",
                            "status": "error", "http_status": getattr(exc, "code", None),
                            "detail": "cannot audit panel nodes: " + detail})
            continue
        wanted = desired_remote.get(str(panel["panel_id"]), set())
        for node in nodes or []:
            if not is_owned_node(node, zone_address) or node_identity(node) in wanted:
                continue
            node_id = str(node.get("id") or "")
            if not node_id:
                results.append({"panel_id": panel["panel_id"], "container": "",
                                "status": "error", "detail": "owned node has no id"})
                continue
            try:
                request(panel["base_url"], token, f"/api/node/{node_id}", "DELETE")
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, socket.timeout) as exc:
                if not (isinstance(exc, urllib.error.HTTPError) and exc.code == 404):
                    detail = (exc.read().decode("utf-8", "replace")[:1000]
                              if isinstance(exc, urllib.error.HTTPError) else str(exc))
                    results.append({"panel_id": panel["panel_id"], "container": "",
                                    "status": "error", "node_id": node_id,
                                    "http_status": getattr(exc, "code", None), "detail": detail})
                    continue
            db.execute(
                "DELETE FROM o3_panel_node_registrations WHERE zone_id=? AND panel_id=? AND remote_node_id=?",
                (args.zone_id, panel["panel_id"], node_id),
            )
            results.append({"panel_id": panel["panel_id"], "container": "",
                            "status": "orphan-retired", "node_id": node_id})
    db.commit()
    db.close()
    print(json.dumps(results, ensure_ascii=False, indent=2))
    if any(result["status"] == "error" for result in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
