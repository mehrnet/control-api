#!/usr/bin/env python3
from __future__ import annotations

from o3_controller.bcdn_ingress import is_ingress_inbound
from o3_controller.worker_sniffing import protected_sniffing, ensure_owned_inbound

import argparse
import hashlib
import http.cookiejar
import ipaddress
import json
import re
import secrets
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
        and (int(item.get("id") or 0) in routable_inbound_ids or is_ingress_inbound(item))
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
            current = next(item for item in inbounds
                           if int(item.get("nodeId") or 0) == node_id
                           and (int(item.get("port") or 0), str(item.get("protocol") or "")) == identity)
            ensure_owned_inbound(master, current, XUI_INBOUND_CREATE_FIELDS)
            continue
        payload = {key: source[key] for key in XUI_INBOUND_CREATE_FIELDS if key in source}
        payload["sniffing"] = json.dumps(protected_sniffing(source.get("sniffing")), separators=(",", ":"))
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
        # Keep the authoritative, O3-owned identity set explicit. A worker
        # recovery must not infer desired listeners from arbitrary historical
        # node inbounds on the master.
        "identities": [
            {"port": port, "protocol": protocol}
            for port, protocol in sorted(eligible_identities)
        ],
        "created": created,
        "retired": retired,
        "reserved_skipped": sorted({
            int(item.get("port") or 0) for item in inbounds
            if item.get("nodeId") in (None, 0) and bool(item.get("enable"))
            and int(item.get("port") or 0) in XUI_WORKER_RESERVED_PORTS
        }),
    }


def ensure_xui_worker_inbounds(master: XUISession, worker: XUISession,
                               remote_id: str,
                               identities: list[dict[str, Any]]) -> dict[str, Any]:
    """Rehydrate only absent worker listeners from master-owned replicas.

    A native 3x-ui worker has an isolated database. It may lose its local
    Xray projection while the master still owns every node inbound. The master
    copy is canonical: this routine only materializes an existing node-owned
    inbound on the matching worker when its exact ``(port, protocol)`` is
    absent. It never creates a master inbound or invents client identities.
    """
    node_id = int(remote_id)
    desired = {
        (int(item.get("port") or 0), str(item.get("protocol") or ""))
        for item in identities
    }
    master_inbounds = master.call("/panel/api/inbounds/list") or []
    sources = {
        (int(item.get("port") or 0), str(item.get("protocol") or "")): item
        for item in master_inbounds
        if int(item.get("nodeId") or 0) == node_id
        and (int(item.get("port") or 0), str(item.get("protocol") or "")) in desired
    }
    missing_sources = desired - set(sources)
    if missing_sources:
        rendered = ", ".join(f"{port}/{protocol}" for port, protocol in sorted(missing_sources))
        raise RuntimeError(f"3x-ui master has no owned inbound replica for: {rendered}")

    worker_inbounds = worker.call("/panel/api/inbounds/list") or []
    present = {
        (int(item.get("port") or 0), str(item.get("protocol") or ""))
        for item in worker_inbounds
    }
    for existing_inbound in worker_inbounds:
        identity = (int(existing_inbound.get("port") or 0), str(existing_inbound.get("protocol") or ""))
        if identity in desired:
            ensure_owned_inbound(worker, existing_inbound, XUI_INBOUND_CREATE_FIELDS)
    created: list[dict[str, Any]] = []
    attach_by_inbound: list[tuple[int, list[str]]] = []
    for identity in sorted(desired - present):
        source = sources[identity]
        # The worker may retain client identities after losing its inbounds.
        # Creating a listener with the master client list then fails with
        # ``Duplicate email``. Create its transport empty, then attach the
        # already-known worker clients through 3x-ui's bulk client API.
        settings = source.get("settings")
        try:
            settings_value = json.loads(settings) if isinstance(settings, str) else dict(settings or {})
        except (TypeError, ValueError, json.JSONDecodeError):
            settings_value = {}
        client_emails = [
            str(client.get("email") or "").strip()
            for client in (settings_value.get("clients") or [])
            if isinstance(client, dict) and str(client.get("email") or "").strip()
        ]
        settings_value["clients"] = []
        # Excluding derived accounting stats and master-side node ownership
        # keeps the worker projection idempotent and scoped to this worker.
        payload = {
            key: source[key] for key in XUI_INBOUND_CREATE_FIELDS
            if key in source and key != "clientStats"
        }
        payload["sniffing"] = json.dumps(protected_sniffing(source.get("sniffing")), separators=(",", ":"))
        payload["settings"] = json.dumps(settings_value, separators=(",", ":"))
        try:
            row = worker.call("/panel/api/inbounds/add", "POST", payload) or {}
        except RuntimeError:
            # Native sync may win the race. Adopt only the exact listener,
            # otherwise retain the original error for a bounded retry.
            refreshed = worker.call("/panel/api/inbounds/list") or []
            if not any(
                (int(item.get("port") or 0), str(item.get("protocol") or "")) == identity
                for item in refreshed
            ):
                raise
        else:
            inbound_id = row.get("id")
            if inbound_id is None:
                raise RuntimeError(f"3x-ui worker created {identity[0]}/{identity[1]} without an id")
            created.append({
                "id": inbound_id, "port": identity[0],
                "protocol": identity[1], "tag": row.get("tag"),
            })
            if client_emails:
                attach_by_inbound.append((int(inbound_id), client_emails))
        present.add(identity)
    for inbound_id, emails in attach_by_inbound:
        worker.call("/panel/api/clients/bulkAttach", "POST", {
            "emails": emails, "inboundIds": [inbound_id],
        })
    confirmed = {
        (int(item.get("port") or 0), str(item.get("protocol") or ""))
        for item in (worker.call("/panel/api/inbounds/list") or [])
    }
    return {"expected": len(desired), "present": len(desired & confirmed), "created": created}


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
                         registration: dict[str, Any], *, commit: bool = True,
                         force_update_existing: bool = False) -> dict[str, Any]:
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
    tracked_id = tracked_remote_id(
        db, zone_id, str(panel["panel_id"]), str(registration["container"]),
    )
    desired_slot = node_slot(body["name"])
    existing = next(
        (item for item in listed if str(item.get("id")) == tracked_id), None
    ) or next(
        (item for item in listed if node_slot(item.get("name")) == desired_slot), None
    )
    # A native worker can lose its local Xray state while its master-side node
    # and node-owned inbounds remain perfectly valid.  In that case an exact
    # endpoint match is not proof of a healthy replica: force one *update*
    # through 3x-ui's node-sync channel.  This deliberately does not recreate
    # master inbounds (and therefore cannot duplicate clients); the inbound
    # pass below only adopts the existing node-owned copies.
    if existing and endpoint_matches(existing, body) and not force_update_existing:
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
    probes = []
    for sample_index in range(2):
        probe = master.call(f"/panel/api/nodes/probe/{remote_id}", "POST", {}) or {}
        probes.append(probe)
        if str(probe.get("status") or "").lower() not in {"online", "healthy", "running"}:
            raise RuntimeError(
                "3x-ui node probe failed: "
                + str(probe.get("error") or probe.get("status") or "unknown")
            )
        if sample_index == 0:
            time.sleep(1)
    inbound_sync = ensure_xui_node_inbounds(master, remote_id)
    if inbound_sync["present"] != inbound_sync["expected"]:
        raise RuntimeError(
            "3x-ui node inbound staging incomplete: "
            f"{inbound_sync['present']}/{inbound_sync['expected']} present"
        )
    worker_sync = ensure_xui_worker_inbounds(
        master, node, remote_id, list(inbound_sync.get("identities") or []),
    )
    if worker_sync["present"] != worker_sync["expected"]:
        raise RuntimeError(
            "3x-ui worker inbound rehydration incomplete: "
            f"{worker_sync['present']}/{worker_sync['expected']} present"
        )
    # Node-owned inbounds are persisted before the worker's running Xray
    # process observes them. A healthy panel process is not proof that customer
    # listeners exist, so reload Xray before the controller's listener gate.
    node.call("/panel/api/server/restartXrayService", "POST", {})
    if commit:
        db.execute(
            """INSERT OR REPLACE INTO o3_panel_node_registrations
               (zone_id,panel_id,container_name,remote_node_id,remote_name,management_port,updated_at)
               VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
            (zone_id, panel["panel_id"], registration["container"], remote_id,
             body["name"], int(body["port"])),
        )
        mark_management_switched(db, zone_id, registration)
    return {"panel_id": panel["panel_id"], "container": registration["container"],
            "status": status, "node_id": remote_id, "probe": probes[-1],
            "probe_samples": len(probes), "panel_stable": True,
            "mutation": registration.get("_mutation") or {}, "inbound_sync": inbound_sync,
            "worker_sync": worker_sync}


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


def node_slot(name: Any) -> str:
    """Stable panel-side identity with the mutable IPv4 removed."""
    return re.sub(
        r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
        "<ipv4>", str(name or "").strip().lower(), count=1,
    )


def tracked_remote_id(db: Any, zone_id: str, panel_id: str,
                      container_name: str) -> str:
    cursor = db.execute(
        """SELECT remote_node_id FROM o3_panel_node_registrations
           WHERE zone_id=? AND panel_id=? AND container_name=?""",
        (zone_id, panel_id, container_name),
    )
    row = cursor.fetchone() if cursor is not None and hasattr(cursor, "fetchone") else None
    return str(row["remote_node_id"]) if row else ""


def is_owned_node(node: dict, zone_id: str) -> bool:
    """Identify only nodes created by O3 for this physical zone.

    Address cannot be part of ownership: it is exactly the mutable value this
    reconciler repairs. Names generated by O3 include the stable zone id.
    """
    name, _, _ = node_identity(node)
    lowered = name.lower()
    stable = str(zone_id).lower()
    return lowered.startswith(f"o3-{stable}-") or bool(
        lowered.startswith("o3 ")
        and re.search(rf"(?<![a-z0-9]){re.escape(stable)}(?![a-z0-9])", lowered)
    )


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
    if body.get("core_config_id") is not None and str(
        node.get("core_config_id") or ""
    ) != str(body.get("core_config_id") or ""):
        return False
    return True


def stable_registration_hash(registration: dict[str, Any]) -> str:
    payload = json.dumps(registration, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--registrations", required=True)
    parser.add_argument("--zone-id", required=True)
    parser.add_argument("--generation", type=int, default=0)
    parser.add_argument("--operation-id")
    parser.add_argument("--only-panel-id")
    parser.add_argument("--only-container")
    parser.add_argument(
        "--defer-commit", action="store_true",
        help="Return fenced registration proofs; the controller commits after its agent gate.",
    )
    parser.add_argument(
        "--defer-listener-verification", action="store_true",
        help="Acknowledge the panel mutation without waiting for node listeners; the controller verifies asynchronously.",
    )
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
    # The long-lived controller owns schema migration and archival. This
    # short-lived mutation helper needs Store methods but must not serialize
    # every recovery behind the global schema initialization lock.
    store, db = open_controller_store(
        args.db, autocommit=True, initialize_schema=False,
    )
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
    db.execute(
        """CREATE TABLE IF NOT EXISTS panel_node_mutations (
               mutation_key TEXT PRIMARY KEY,panel_id TEXT NOT NULL,zone_id TEXT NOT NULL,
               core_key TEXT NOT NULL,generation INTEGER NOT NULL,idempotency_key TEXT NOT NULL,
               desired_hash TEXT NOT NULL,status TEXT NOT NULL,phase TEXT NOT NULL,
               operation_id TEXT,remote_node_id TEXT,acknowledged_generation INTEGER,
               acknowledged_hash TEXT,verification_json TEXT NOT NULL DEFAULT '{}',
               claim_token TEXT,claim_owner TEXT,lease_epoch INTEGER NOT NULL DEFAULT 0,
               lease_expires_at_ms INTEGER,error TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
               UNIQUE(panel_id,zone_id,core_key,idempotency_key)
           )"""
    )

    def claim_mutation(panel_id: str, core_key: str, generation: int,
                       idempotency_key: str, desired_hash: str) -> dict[str, Any] | None:
        if store is not None:
            return store.claim_panel_node_mutation(
                panel_id, args.zone_id, core_key, generation=generation,
                idempotency_key=idempotency_key, desired_hash=desired_hash,
                operation_id=args.operation_id, owner="register_nodes",
            )
        mutation_key = f"{panel_id}:{args.zone_id}:{core_key}"
        now = datetime.now(timezone.utc).isoformat()
        now_ms = int(time.time() * 1000)
        row = db.execute("SELECT * FROM panel_node_mutations WHERE mutation_key=?",
                         (mutation_key,)).fetchone()
        if row and row["lease_expires_at_ms"] and int(row["lease_expires_at_ms"]) > now_ms:
            return None
        token, epoch = secrets.token_hex(16), int(row["lease_epoch"] or 0) + 1 if row else 1
        db.execute(
            """INSERT OR REPLACE INTO panel_node_mutations
               (mutation_key,panel_id,zone_id,core_key,generation,idempotency_key,desired_hash,
                status,phase,operation_id,claim_token,claim_owner,lease_epoch,
                lease_expires_at_ms,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,'running','detected',?,?,'register_nodes',?,?,?,?)""",
            (mutation_key, panel_id, args.zone_id, core_key, generation, idempotency_key,
             desired_hash, args.operation_id, token, epoch, now_ms + 900_000,
             str(row["created_at"]) if row else now, now),
        )
        return dict(db.execute("SELECT * FROM panel_node_mutations WHERE mutation_key=?",
                               (mutation_key,)).fetchone())

    def transition_mutation(mutation: dict[str, Any], phase: str, *, failed: bool,
                            result: dict[str, Any]) -> None:
        committed = phase == "recovered"
        staged = phase == "staged"
        release = failed or committed or staged
        status = "failed" if failed else "committed" if committed else \
            "awaiting_verification" if staged else "running"
        if store is not None:
            store.transition_panel_node_mutation(
                mutation["mutation_key"], mutation["claim_token"], mutation["lease_epoch"],
                phase, status=status,
                remote_node_id=str(result.get("node_id") or "") or None,
                acknowledged_generation=int(mutation["generation"]),
                acknowledged_hash=str(mutation["desired_hash"]),
                verification={"panel_stable": bool(result.get("panel_stable"))},
                error=str(result.get("detail") or "") or None, release=release,
            )
            return
        db.execute(
            """UPDATE panel_node_mutations SET phase=?,status=?,remote_node_id=?,
               acknowledged_generation=?,acknowledged_hash=?,verification_json=?,error=?,
               claim_token=CASE WHEN ? THEN NULL ELSE claim_token END,
               lease_expires_at_ms=CASE WHEN ? THEN NULL ELSE lease_expires_at_ms END,
               updated_at=? WHERE mutation_key=? AND claim_token=? AND lease_epoch=?""",
            (phase, status,
             str(result.get("node_id") or "") or None,
             int(mutation["generation"]), str(mutation["desired_hash"]),
             json.dumps({"panel_stable": bool(result.get("panel_stable"))}),
             str(result.get("detail") or "") or None, release, release,
             datetime.now(timezone.utc).isoformat(), mutation["mutation_key"],
             mutation["claim_token"], int(mutation["lease_epoch"])),
        )
    registrations = [] if args.retire_all else json.loads(Path(args.registrations).read_text())
    targeted = bool(args.only_panel_id or args.only_container)
    if args.only_panel_id:
        registrations = [
            item for item in registrations
            if str(item.get("panel_id") or "") == str(args.only_panel_id)
        ]
    if args.only_container:
        registrations = [
            item for item in registrations
            if str(item.get("container") or "") == str(args.only_container)
        ]
    if targeted and not registrations:
        raise SystemExit("targeted registration does not exist in desired state")
    requested_registration_count = len(registrations)
    zone = db.execute(
        "SELECT address,role FROM o3_zones WHERE zone_id=?",
        (args.zone_id,),
    ).fetchone()
    if zone is None or not str(zone["address"] or "").strip() or (
        not args.retire_all and zone["role"] != "physical"
    ):
        raise SystemExit(f"physical zone unavailable: {args.zone_id}")
    results = []
    panel_sessions: dict[str, dict[str, Any]] = {}
    pending_verifications: list[dict[str, Any]] = []

    # Claim every tuple before the first remote mutation. A second controller
    # can read panel state, but it cannot update/reconnect the same core while
    # this fenced lease is alive.
    claimed_registrations: list[dict[str, Any]] = []
    run_generation = int(args.generation or time.time_ns())
    for registration in registrations:
        panel_id = str(registration["panel_id"])
        core_key = str(
            registration.get("body", {}).get("core_config_id")
            or registration.get("core_key") or registration["container"]
        )
        desired_hash = stable_registration_hash(registration)
        generation = run_generation
        idempotency_key = hashlib.sha256(
            f"{panel_id}:{args.zone_id}:{core_key}:{generation}:{desired_hash}".encode()
        ).hexdigest()
        claim = claim_mutation(panel_id, core_key, generation, idempotency_key, desired_hash)
        if claim is None:
            results.append({
                "panel_id": panel_id, "container": registration["container"],
                "status": "error", "detail": "panel/node/core mutation lease is busy",
            })
            continue
        registration["_mutation"] = {
            "mutation_key": claim["mutation_key"], "claim_token": claim.get("claim_token"),
            "lease_epoch": int(claim["lease_epoch"]), "generation": generation,
            "desired_hash": desired_hash, "idempotency_key": idempotency_key,
            "replayed": bool(claim.get("replayed")),
        }
        claimed_registrations.append(registration)
        if args.operation_id and store is not None:
            store.record_operation_event(args.operation_id, "detected",
                f"Detected registration mutation for {panel_id}/{core_key}",
                details={"zone_id": args.zone_id, "generation": generation,
                         "idempotency_key": idempotency_key})
    registrations = claimed_registrations

    # A physical-node registration is one fleet mutation. Continuing after a
    # lease conflict can publish only part of the node and makes the orphan
    # audit below interpret unclaimed desired registrations as deleted. Abort
    # before the first panel mutation and release leases already acquired.
    if not args.retire_all and len(registrations) != requested_registration_count:
        for registration in registrations:
            mutation = registration.get("_mutation") or {}
            if mutation:
                transition_mutation(
                    mutation, "failed", failed=True,
                    result={"detail": "registration batch aborted after lease conflict"},
                )
        print(json.dumps(results, indent=2))
        raise SystemExit(0)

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
                mutation = registration.get("_mutation") or {}
                if mutation and not mutation.get("replayed"):
                    transition_mutation(mutation, "repairing", failed=False, result={})
                if args.operation_id and store is not None:
                    store.record_operation_event(
                        args.operation_id, "repairing",
                        "Applying one native 3x-ui node registration",
                        details={"panel_id": panel["panel_id"], "zone_id": args.zone_id,
                                 "container": registration["container"],
                                 "operation": "update-or-create",
                                 "generation": mutation.get("generation")},
                    )
                probe_management_ports(
                    str(registration["body"]["address"]), registration,
                    {"service"} if args.defer_listener_verification else None,
                )
                results.append(reconcile_xui_native(
                    db, args.zone_id, panel, registration, commit=not args.defer_commit,
                    force_update_existing=args.force_update_existing,
                ))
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
        tracked_id = tracked_remote_id(
            db, args.zone_id, str(panel["panel_id"]), str(registration["container"]),
        )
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
        # A panel can legitimately have a node listening on the same address
        # or even the same management port.  Those records are not ours to
        # repair.  Only a record bearing this zone's O3 ownership marker may
        # ever be adopted or updated by this reconciliation path.
        existing = next(
            (
                node for node in nodes
                if is_owned_node(node, args.zone_id)
                and node.get("name") == body["name"]
                and node.get("address") == body["address"]
                and int(node.get("port", 0)) == int(body["port"])
            ),
            None,
        )
        desired_slot = node_slot(body["name"])
        tracked_node = next(
            (
                node for node in nodes
                if str(node.get("id")) == tracked_id
                and is_owned_node(node, args.zone_id)
            ),
            None,
        )
        same_name = next(
            (
                node for node in nodes
                if is_owned_node(node, args.zone_id)
                and node_slot(node.get("name")) == desired_slot
            ),
            None,
        )
        same_endpoint = next(
            (
                node for node in nodes
                if is_owned_node(node, args.zone_id)
                and node.get("address") == body["address"]
                and int(node.get("port", 0)) == int(body["port"])
            ),
            None,
        )
        update_target = tracked_node or same_name or same_endpoint
        if args.update_existing_by_name and update_target and (
            not existing or args.force_update_existing
        ):
            mutation = registration.get("_mutation") or {}
            if mutation and not mutation.get("replayed"):
                transition_mutation(mutation, "repairing", failed=False, result={})
            if args.operation_id and store is not None:
                store.record_operation_event(
                    args.operation_id, "repairing", "Updating one panel node registration",
                    details={"panel_id": panel["panel_id"], "zone_id": args.zone_id,
                             "container": registration["container"],
                             "operation": "update", "generation": mutation.get("generation")},
                )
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
            if not args.defer_listener_verification:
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
            # Even an unchanged panel row is not committed from this process:
            # the controller still has to prove customer listeners against the
            # exact desired generation.
            mutation = registration.get("_mutation") or {}
            results.append({"panel_id": panel["panel_id"], "container": registration["container"],
                            "status": "existing", "node_id": existing.get("id"),
                            "panel_stable": True, "mutation": mutation})
            if not args.defer_commit:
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
            mutation = registration.get("_mutation") or {}
            if mutation and not mutation.get("replayed"):
                transition_mutation(mutation, "repairing", failed=False, result={})
            if args.operation_id and store is not None:
                store.record_operation_event(
                    args.operation_id, "repairing", "Creating one panel node registration",
                    details={"panel_id": panel["panel_id"], "zone_id": args.zone_id,
                             "container": registration["container"],
                             "operation": "create", "generation": mutation.get("generation")},
                )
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
    # Require two independent fresh panel observations. One successful read
    # can be a stale cache or an intermediate reconnect response.
    changed_panels = {item["panel_id"] for item in pending_verifications}
    for panel_id in changed_panels:
        session = panel_sessions[panel_id]
        try:
            samples = []
            for sample_index in range(2):
                confirmed = request(session["panel"]["base_url"], session["token"], "/api/nodes")
                confirmed_nodes = confirmed.get("nodes", []) if isinstance(confirmed, dict) else confirmed
                samples.append(list(confirmed_nodes or []))
                if sample_index == 0:
                    time.sleep(1)
            session["nodes"] = samples[-1]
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
            live_samples = [next(
                (node for node in sample if str(node.get("id")) == pending["node_id"]),
                None,
            ) for sample in samples]
            if all(live is not None and endpoint_matches(live, pending["body"])
                   for live in live_samples):
                if not args.defer_listener_verification:
                    try:
                        for sample_index in range(2):
                            wait_for_management_ports(
                                str(pending["body"]["address"]), pending["registration"],
                                {"xray-api"},
                            )
                            if sample_index == 0:
                                time.sleep(1)
                    except RuntimeError as exc:
                        results[pending["result_index"]] = {
                            "panel_id": panel_id,
                            "container": pending["registration"]["container"],
                            "status": "error", "node_id": pending["node_id"],
                            "detail": str(exc),
                        }
                        continue
                mutation = pending["registration"].get("_mutation") or {}
                results[pending["result_index"]]["mutation"] = mutation
                results[pending["result_index"]]["panel_stable"] = True
                if not args.defer_commit:
                    db.execute(
                        """INSERT OR REPLACE INTO o3_panel_node_registrations
                           (zone_id,panel_id,container_name,remote_node_id,remote_name,management_port,updated_at)
                           VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)""",
                        (args.zone_id, panel_id, pending["registration"]["container"],
                         pending["node_id"], pending["body"]["name"],
                         int(pending["body"]["port"])),
                    )
                if not args.defer_commit:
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
    desired_keys = {(str(item["panel_id"]), str(item["container"])) for item in registrations}
    stale = db.execute(
        "SELECT * FROM o3_panel_node_registrations WHERE zone_id=?",
        (args.zone_id,),
    ).fetchall()
    for tracked in stale:
        if targeted:
            continue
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
        live_tracked = next(
            (node for node in session["nodes"]
             if str(node.get("id")) == str(tracked["remote_node_id"])),
            None,
        )
        if live_tracked is not None and not is_owned_node(live_tracked, args.zone_id):
            # A remote ID may be reused by a panel after O3's old record was
            # deleted.  Removing it based only on our stale ledger would be a
            # destructive cross-ownership mutation.  Forget the ledger entry
            # and leave the panel-owned node untouched.
            db.execute(
                "DELETE FROM o3_panel_node_registrations WHERE zone_id=? AND panel_id=? AND container_name=?",
                (args.zone_id, tracked["panel_id"], tracked["container_name"]),
            )
            results.append({"panel_id": panel["panel_id"], "container": tracked["container_name"],
                            "status": "ownership-lost", "node_id": tracked["remote_node_id"],
                            "detail": "tracked remote ID belongs to a non-O3 panel node"})
            continue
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
    panels = [] if targeted else db.execute(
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
            if not is_owned_node(node, args.zone_id) or node_identity(node) in wanted:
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
    # Persist the panel-side acknowledgement while retaining successful leases
    # for the controller's end-to-end listener gate. Failed work releases its
    # fence and remains explicitly retryable.
    registration_by_key = {
        (str(item["panel_id"]), str(item["container"])): item
        for item in registrations
    }
    for result in results:
        registration = registration_by_key.get((
            str(result.get("panel_id") or ""), str(result.get("container") or ""),
        ))
        mutation = (registration or {}).get("_mutation") or result.get("mutation") or {}
        if not mutation or mutation.get("replayed"):
            continue
        failed = str(result.get("status")) == "error"
        transition_mutation(mutation,
            "failed" if failed else "staged" if args.defer_listener_verification
            else "confirmed" if args.defer_commit else "recovered",
            failed=failed, result=result)
        if args.operation_id and store is not None:
            store.record_operation_event(
                args.operation_id, "failed" if failed else "confirmed",
                ("Registration mutation failed" if failed else
                 "Panel acknowledged the registration generation"),
                level="error" if failed else "info",
                details={"panel_id": result.get("panel_id"),
                         "container": result.get("container"),
                         "generation": mutation["generation"],
                         "error": result.get("detail")},
            )
    db.commit()
    db.close()
    print(json.dumps(results, ensure_ascii=False, indent=2))
    if any(result["status"] == "error" for result in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
