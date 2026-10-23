#!/usr/bin/env python3
from __future__ import annotations

import argparse
import http.cookiejar
import ipaddress
import json
import re
import ssl
import socket
import sys
import time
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

# A worker panel uses these ports for its own control and subscription servers.
# They cannot simultaneously be used by an Xray inbound inside that worker.
XUI_WORKER_RESERVED_PORTS = frozenset({2053, 2096})

# Keep this explicit. 3x-ui's inbound response contains derived and accounting
# fields which must not be replayed as part of a create request.
XUI_INBOUND_CREATE_FIELDS = (
    "total", "remark", "subSortIndex", "excludeFromSub", "enable",
    "expiryTime", "trafficReset", "trafficResetDay", "listen", "port",
    "protocol", "settings", "streamSettings", "tag", "sniffing",
    "shareAddrStrategy", "shareAddr", "disableFlow", "clientStats",
)


class XUISession:
    """Small session/CSRF client used only for native 3x-ui enrollment."""

    def __init__(self, base: str, username: str = "", password: str = "",
                 api_token: str = ""):
        self.base = base.rstrip("/")
        self.username = username
        self.password = password
        self.api_token = api_token
        self.csrf = ""
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=context),
        )

    def raw(self, path: str, method: str = "GET", value: Any = None,
            form: bool = False) -> Any:
        if form:
            data = urllib.parse.urlencode(value or {}).encode()
            content_type = "application/x-www-form-urlencoded"
        else:
            data = None if value is None else json.dumps(value, separators=(",", ":")).encode()
            content_type = "application/json"
        headers = {"Accept": "application/json", "User-Agent": PANEL_USER_AGENT}
        if self.api_token:
            headers["Authorization"] = "Bearer " + self.api_token
        if data is not None:
            headers["Content-Type"] = content_type
        if self.csrf and method not in {"GET", "HEAD"}:
            headers["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(self.base + "/" + path.lstrip("/"), data=data,
                                     headers=headers, method=method)
        with self.opener.open(req, timeout=90) as response:
            body = response.read()
            return json.loads(body) if body else {}

    def login(self) -> None:
        if self.api_token:
            return
        req = urllib.request.Request(self.base + "/", headers={"Accept": "text/html"})
        with self.opener.open(req, timeout=30) as response:
            html = response.read().decode("utf-8", "replace")
        match = re.search(r'name=["\']csrf-token["\']\s+content=["\']([^"\']+)', html)
        if not match:
            raise RuntimeError("3x-ui login page has no CSRF token")
        self.csrf = match.group(1)
        self.call("/login", "POST", {"username": self.username, "password": self.password})

    def call(self, path: str, method: str = "GET", value: Any = None,
             form: bool = False) -> Any:
        result = self.raw(path, method, value, form=form)
        if not isinstance(result, dict) or not result.get("success"):
            detail = result.get("msg") if isinstance(result, dict) else "invalid response"
            raise RuntimeError(f"3x-ui {method} {path} failed: {detail}")
        return result.get("obj")


def ensure_xui_node_inbounds(master: XUISession, remote_id: str) -> dict[str, Any]:
    """Create excluded node-owned copies of every active local inbound.

    Registering a native 3x-ui node only establishes the control channel; it
    does not clone panel-local inbounds. Creating the copies through the master
    is important because it gives 3x-ui ownership of client/traffic syncing and
    makes its normal dirty/reconcile path push the configuration to the worker.
    The copies are excluded from subscriptions, so existing customer links stay
    stable while O3 moves their backend route underneath the permanent lease.
    """
    node_id = int(remote_id)
    inbounds = master.call("/panel/api/inbounds/list") or []
    groups = master.call("/panel/api/hosts/list") or []

    def routable_host(value: Any) -> bool:
        raw = str(value or "").strip()
        if not raw:
            return False
        parsed = urllib.parse.urlsplit("//" + raw)
        hostname = str(parsed.hostname or "").rstrip(".").lower()
        if not hostname or hostname in {"localhost", "always.update.please"}:
            return False
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            return True
        return not (address.is_loopback or address.is_unspecified or address.is_link_local)

    # Native workers only need customer-routable listeners. Informational
    # subscription rows (for example 127.0.0.1/version notices) are deliberate
    # master-only entries and must never become O3 edge listeners.
    routable_inbound_ids = {
        int(value)
        for group in groups if isinstance(group, dict)
        and not bool(group.get("isDisabled", False))
        and any(routable_host(host) for host in group.get("hosts") or [])
        for value in group.get("inboundIds") or []
        if str(value).isdigit()
    }
    local = [
        item for item in inbounds
        if item.get("nodeId") in (None, 0)
        and bool(item.get("enable"))
        and int(item.get("id") or 0) in routable_inbound_ids
        and int(item.get("port") or 0) not in XUI_WORKER_RESERVED_PORTS
    ]
    existing = {
        (int(item.get("port") or 0), str(item.get("protocol") or ""))
        for item in inbounds if int(item.get("nodeId") or 0) == node_id
    }
    created: list[dict[str, Any]] = []
    for source in local:
        identity = (int(source.get("port") or 0), str(source.get("protocol") or ""))
        if identity in existing:
            continue
        payload = {key: source[key] for key in XUI_INBOUND_CREATE_FIELDS if key in source}
        payload.update({
            "nodeId": node_id,
            "excludeFromSub": True,
            # Let 3x-ui generate its n<node>-scoped tag. Reusing the local tag
            # would either collide or depend on an implementation-side fallback.
            "tag": "",
            # Node counters start from their own zero baseline. The shared
            # client records still carry limits and lifecycle state in settings.
            "clientStats": [],
        })
        try:
            result = master.call("/panel/api/inbounds/add", "POST", payload) or {}
        except RuntimeError:
            # 3x-ui may asynchronously clone native-node inbounds immediately
            # after node registration. That races this explicit repair pass:
            # the initial list can be empty while the subsequent add reports
            # that the port is already occupied by the now-created inbound.
            # Adopt the matching node-owned listener and continue. Re-raise
            # when no desired listener exists so genuine API errors remain
            # visible and retryable.
            refreshed = master.call("/panel/api/inbounds/list") or []
            adopted = next((
                item for item in refreshed
                if int(item.get("nodeId") or 0) == node_id
                and int(item.get("port") or 0) == identity[0]
                and str(item.get("protocol") or "") == identity[1]
            ), None)
            if adopted is None:
                raise
            existing.add(identity)
            continue
        created.append({
            "id": result.get("id"), "port": identity[0],
            "protocol": identity[1], "tag": result.get("tag"),
        })
        existing.add(identity)
    eligible_identities = {
        (int(item.get("port") or 0), str(item.get("protocol") or ""))
        for item in local
    }
    retired: list[dict[str, Any]] = []
    for item in inbounds:
        if int(item.get("nodeId") or 0) != node_id:
            continue
        identity = (int(item.get("port") or 0), str(item.get("protocol") or ""))
        if identity in eligible_identities:
            continue
        inbound_id = item.get("id")
        if inbound_id is None:
            continue
        master.call(f"/panel/api/inbounds/del/{int(inbound_id)}", "POST", {})
        retired.append({
            "id": int(inbound_id), "port": identity[0], "protocol": identity[1],
        })
    return {
        "expected": len(local), "present": len(existing & {
            (int(item.get("port") or 0), str(item.get("protocol") or "")) for item in local
        }),
        "created": created,
        "retired": retired,
        "reserved_skipped": sorted({
            int(item.get("port") or 0) for item in inbounds
            if item.get("nodeId") in (None, 0) and bool(item.get("enable"))
            and int(item.get("port") or 0) in XUI_WORKER_RESERVED_PORTS
        }),
    }


def retire_xui_native_node(master: XUISession, remote_id: str) -> dict[str, Any]:
    """Detach O3-owned worker inbounds before deleting a native 3x-ui node.

    3x-ui refuses to delete a node while inbounds are attached. Native O3
    worker copies are deliberately excluded from subscriptions, which gives
    us a narrow ownership boundary: never remove a subscription-visible
    inbound from this cleanup path.
    """
    node_id = int(remote_id)
    attached = [
        item for item in (master.call("/panel/api/inbounds/list") or [])
        if int(item.get("nodeId") or 0) == node_id
    ]
    unsafe = [item for item in attached if not bool(item.get("excludeFromSub"))]
    if unsafe:
        ids = ", ".join(str(item.get("id") or "?") for item in unsafe[:8])
        raise RuntimeError(
            "refusing native-node retirement because subscription-visible "
            f"inbound(s) remain attached: {ids}"
        )
    removed: list[int] = []
    for item in attached:
        inbound_id = item.get("id")
        if inbound_id is None:
            raise RuntimeError("attached native-node inbound has no id")
        master.call(f"/panel/api/inbounds/del/{int(inbound_id)}", "POST", {})
        removed.append(int(inbound_id))
    master.call(f"/panel/api/nodes/del/{node_id}", "POST", {})
    return {"node_id": str(node_id), "inbounds_removed": removed}


def reconcile_xui_native(db: Any, zone_id: str, panel: Any,
                         registration: dict[str, Any]) -> dict[str, Any]:
    """Bootstrap, test and register one native 3x-ui worker atomically."""
    worker = registration["worker"]
    worker_base = (
        f"{worker['scheme']}://{worker['address']}:{int(worker['port'])}"
        + str(worker["base_path"])
    )
    master = XUISession(
        str(panel["base_url"]), str(panel["username"] or ""), str(panel["password"] or ""),
        str(panel["api_token"] or ""),
    )
    node = XUISession(worker_base, str(worker["username"]), str(worker["password"]))
    master.login()
    node.login()

    # Parse the complete settings documents, but copy only values that affect
    # worker runtime behavior. Starting from the worker document preserves its
    # unique web identity, certificates, credentials, subscriptions and bots.
    master_settings = master.call("/panel/api/setting/all", "POST", {}) or {}
    worker_settings = node.call("/panel/api/setting/all", "POST", {}) or {}
    runtime_keys = (
        "timeLocation", "restartXrayOnClientDisable", "trafficDiff",
        "outboundDownThreshold", "warpUpdateInterval",
    )
    changed_settings = False
    for key in runtime_keys:
        if key in master_settings and worker_settings.get(key) != master_settings[key]:
            worker_settings[key] = master_settings[key]
            changed_settings = True
    if changed_settings:
        node.call("/panel/api/setting/update", "POST", worker_settings)

    # Mirror the node-relevant Xray template without copying panel identity,
    # users, TLS keys, subscriptions, bots or administrator credentials.
    template = master.call("/panel/api/xray/", "POST", {}) or {}
    if isinstance(template, str):
        template = json.loads(template)
    xray_setting = template.get("xraySetting") if isinstance(template, dict) else None
    if isinstance(xray_setting, (dict, list)):
        xray_setting = json.dumps(xray_setting, separators=(",", ":"))
    if isinstance(xray_setting, str) and xray_setting.strip():
        node.call(
            "/panel/api/xray/update", "POST",
            {"xraySetting": xray_setting,
             "outboundTestUrl": template.get("outboundTestUrl") or "https://www.google.com/generate_204"},
            form=True,
        )

    listed = master.call("/panel/api/nodes/list") or []
    body = dict(registration["body"])
    existing = next((item for item in listed if item.get("name") == body["name"]), None)
    if existing and endpoint_matches(existing, body):
        remote_id = str(existing["id"])
        status = "existing"
    else:
        token_name = f"o3-{panel['panel_id']}-{zone_id}-{int(datetime.now(timezone.utc).timestamp())}"
        token_view = node.call(
            "/panel/api/setting/apiTokens/create", "POST",
            {"name": token_name[:64], "scope": "node-sync", "expiresAt": 0},
        ) or {}
        api_token = str(token_view.get("token") or "")
        if not api_token:
            raise RuntimeError("3x-ui worker did not return its node-sync token")
        body["apiToken"] = api_token
        master.call("/panel/api/nodes/test", "POST", body)
        if existing:
            created = master.call(f"/panel/api/nodes/update/{existing['id']}", "POST", body) or {}
            remote_id = str(created.get("id") or existing["id"])
            status = "updated"
        else:
            created = master.call("/panel/api/nodes/add", "POST", body) or {}
            remote_id = str(created.get("id") or "")
            status = "created"
        if not remote_id:
            raise RuntimeError("3x-ui master did not return a node ID")

    # The master-side probe is authoritative: do not publish the ledger or
    # retire the dual management mapping until the native link is healthy.
    probe = master.call(f"/panel/api/nodes/probe/{remote_id}", "POST", {}) or {}
    if str(probe.get("status") or "").lower() not in {"online", "healthy", "running"}:
        raise RuntimeError(
            "3x-ui node probe failed: " + str(probe.get("error") or probe.get("status") or "unknown")
        )
    inbound_sync = ensure_xui_node_inbounds(master, remote_id)
    if inbound_sync["present"] != inbound_sync["expected"]:
        raise RuntimeError(
            "3x-ui node inbound staging incomplete: "
            f"{inbound_sync['present']}/{inbound_sync['expected']} present"
        )
    db.execute(
        """INSERT OR REPLACE INTO o3_panel_node_registrations
           (zone_id,panel_id,container_name,remote_node_id,remote_name,management_port,updated_at)
           VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
        (zone_id, panel["panel_id"], registration["container"], remote_id,
         body["name"], int(body["port"])),
    )
    mark_management_switched(db, zone_id, registration)
    return {"panel_id": panel["panel_id"], "container": registration["container"],
            "status": status, "node_id": remote_id, "probe": probe,
            "inbound_sync": inbound_sync}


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


def probe_management_ports(
    address: str, registration: dict, channels: set[str] | None = None,
) -> None:
    for mapping in registration.get("management_ports") or []:
        if channels is not None and str(mapping.get("channel")) not in channels:
            continue
        port = int(mapping["port"])
        try:
            with socket.create_connection((address, port), timeout=5):
                pass
        except OSError as exc:
            raise RuntimeError(
                f"new {mapping['channel']} mapping {address}:{port} is unreachable"
            ) from exc


def wait_for_management_ports(
    address: str, registration: dict, channels: set[str], timeout: float = 90.0,
) -> None:
    """Wait for panel-provisioned listeners after registering a fresh node.

    Marzban-node starts its control listener before registration, while its
    Xray API listener is created only after the master connects and provisions
    Xray. Requiring both before registration deadlocks fresh physical nodes.
    """
    if not any(
        str(mapping.get("channel")) in channels
        for mapping in registration.get("management_ports") or []
    ):
        return
    deadline = time.monotonic() + timeout
    while True:
        try:
            probe_management_ports(address, registration, channels)
            return
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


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
        if str(registration.get("kind") or "") == "xui-native":
            panel = db.execute(
                "SELECT * FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
                (str(registration["panel_id"]),),
            ).fetchone()
            if panel is None:
                results.append({"panel_id": registration["panel_id"],
                                "container": registration["container"], "status": "error",
                                "detail": "panel unavailable"})
                continue
            try:
                probe_management_ports(str(registration["body"]["address"]), registration)
                results.append(reconcile_xui_native(db, args.zone_id, panel, registration))
            except Exception as exc:
                results.append({"panel_id": panel["panel_id"],
                                "container": registration["container"], "status": "error",
                                "detail": str(exc)[:1000]})
            continue
        try:
            session = panel_session(str(registration["panel_id"]))
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc
        panel = session["panel"]
        token = session["token"]
        nodes = session["nodes"]
        body = registration["body"]
        try:
            # The service endpoint must exist before panel registration. The
            # Xray API endpoint is panel-provisioned and is verified afterward.
            probe_management_ports(str(body["address"]), registration, {"service"})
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
                # PasarGuard applies an updated node by reconnecting it as part
                # of the PUT. Sending a second reconnect immediately afterward
                # can overlap two Xray Start RPCs: the replacement process then
                # races the still-running process for the same listeners and
                # both lifecycle paths can leave the node without Xray.
                "explicit_reconnect": False,
            })
            continue
        if existing:
            try:
                wait_for_management_ports(
                    str(body["address"]), registration, {"xray-api"}
                )
            except RuntimeError as exc:
                results.append({
                    "panel_id": panel["panel_id"], "container": registration["container"],
                    "status": "error", "node_id": existing.get("id"), "detail": str(exc),
                })
                continue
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
            # A fresh node has no old Xray process with which this initial
            # reconnect can collide.
            "explicit_reconnect": True,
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
                try:
                    wait_for_management_ports(
                        str(pending["body"]["address"]), pending["registration"],
                        {"xray-api"},
                    )
                except RuntimeError as exc:
                    results[pending["result_index"]] = {
                        "panel_id": panel_id,
                        "container": pending["registration"]["container"],
                        "status": "error", "node_id": pending["node_id"],
                        "detail": str(exc),
                    }
                    continue
                db.execute(
                    """INSERT OR REPLACE INTO o3_panel_node_registrations
                       (zone_id,panel_id,container_name,remote_node_id,remote_name,management_port,updated_at)
                       VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                    (args.zone_id, panel_id, pending["registration"]["container"],
                     pending["node_id"], pending["body"]["name"],
                     int(pending["body"]["port"])),
                )
                if (
                    str(pending["registration"].get("kind") or "") == "pasarguard"
                    and bool(pending.get("explicit_reconnect"))
                ):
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
        tracked_panel = db.execute(
            "SELECT * FROM panel_registry WHERE panel_id=? AND enabled=1 AND deleted=0",
            (str(tracked["panel_id"]),),
        ).fetchone()
        if tracked_panel is not None and str(tracked_panel["panel_type"]) == "xui":
            try:
                native = XUISession(str(tracked_panel["base_url"]),
                                    str(tracked_panel["username"] or ""),
                                    str(tracked_panel["password"] or ""),
                                    str(tracked_panel["api_token"] or ""))
                native.login()
                retired_native = retire_xui_native_node(
                    native, str(tracked["remote_node_id"]),
                )
                db.execute(
                    "DELETE FROM o3_panel_node_registrations WHERE zone_id=? AND panel_id=? AND container_name=?",
                    (args.zone_id, tracked["panel_id"], tracked["container_name"]),
                )
                results.append({"panel_id": tracked["panel_id"],
                                "container": tracked["container_name"], "status": "retired",
                                "node_id": tracked["remote_node_id"],
                                "inbounds_removed": retired_native["inbounds_removed"]})
            except Exception as exc:
                results.append({"panel_id": tracked["panel_id"],
                                "container": tracked["container_name"], "status": "error",
                                "detail": "3x-ui node retirement failed: " + str(exc)[:900]})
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
