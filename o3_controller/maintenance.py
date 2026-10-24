from __future__ import annotations

import re
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from .client import PanelClient, PanelError, panel_client
from .store import Store


# Accept the current deterministic contract and the historical names so old
# registrations remain safely identifiable during rolling upgrades/cleanup.
O3_NODE_NAME = re.compile(
    r"^(?:o3-[a-z0-9_.-]+-\d{1,3}(?:\.\d{1,3}){3}(?:\s*·.*)?|"
    r"O3\s+o3-[a-z0-9_.-]+-\d{1,3}(?:\.\d{1,3}){3}(?:\s*·.*)?|"
    r"O3\s+.+\ssv(?:10|[0-9])(?:\s*·.*)?)$",
    re.IGNORECASE,
)


def _active_zone_node_prefixes(store: Store) -> set[str]:
    """Names that still belong to a live physical O3 zone.

    The durable registration ledger is normally the cleanup allow-list.  It
    can be temporarily absent while a registration repair is staged, though.
    A cleanup run must never turn that recoverable condition into customer
    downtime by deleting a node whose deterministic identity still resolves
    to an enabled physical zone.
    """
    loader = getattr(store, "zone_connections", None)
    if not callable(loader):
        return set()
    prefixes: set[str] = set()
    for zone in loader():
        if str(zone.get("role") or "") != "physical":
            continue
        if str(zone.get("lifecycle_state") or "active") in {"retiring", "retired"}:
            continue
        address = str(zone.get("observed_ipv4") or "").strip()
        if not address:
            address = str(urlsplit(str(zone.get("api_url") or "")).hostname or "").strip()
        if not address:
            continue
        prefixes.add(f"o3-{str(zone.get('zone_id') or '').lower()}-{address}".casefold())
    return prefixes


def belongs_to_active_o3_zone(node: dict[str, Any], prefixes: set[str]) -> bool:
    name = str(node.get("name") or "").strip().casefold()
    if name.startswith("o3 "):
        name = name[3:].lstrip()
    return any(name == prefix or name.startswith(prefix + " ") for prefix in prefixes)


def is_o3_node(node: dict[str, Any]) -> bool:
    """Match only node registrations owned by the O3 naming contract."""
    return bool(O3_NODE_NAME.match(str(node.get("name") or "").strip()))


def cleanup_orphan_panel_nodes(
    store: Store, panel_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Remove live panel nodes that no enabled O3 zone owns anymore.

    The panel is the source of truth for what still exists, while the active
    registration ledger is the allow-list. Failures are retryable: a later
    maintenance pass sees and removes the node again.
    """
    desired = store.desired_panel_node_ids()
    active_zone_prefixes = _active_zone_node_prefixes(store)
    removed: list[dict[str, str]] = []
    failures: list[dict[str, str]] = []
    for config in store.panel_configs():
        if config.panel_type not in {"managed", "xui"}:
            continue
        if panel_ids is not None and config.id not in panel_ids:
            continue
        prepared = replace(config, timeout_seconds=max(90, config.timeout_seconds))
        client = panel_client(prepared) if config.panel_type == "xui" else PanelClient(prepared)
        try:
            client.authenticate()
            payload = client.get(
                "/panel/api/nodes/list" if config.panel_type == "xui" else "/api/nodes"
            )
            nodes = payload.get("nodes", []) if isinstance(payload, dict) else payload
            if not isinstance(nodes, list):
                raise PanelError(f"{config.id}: invalid node list")
            inbounds = (
                client.get("/panel/api/inbounds/list") or []
                if config.panel_type == "xui" else []
            )
        except Exception as exc:
            failures.append({"panel_id": config.id, "node_id": "", "error": str(exc)})
            continue
        keep = desired.get(config.id, set())
        for node in nodes:
            node_id = str(node.get("id") or "")
            if (not node_id or not is_o3_node(node) or node_id in keep
                    or belongs_to_active_o3_zone(node, active_zone_prefixes)):
                continue
            try:
                if config.panel_type == "xui":
                    attached = [
                        item for item in inbounds
                        if str(item.get("nodeId") or "") == node_id
                    ]
                    unsafe = [
                        item for item in attached
                        if not bool(item.get("excludeFromSub"))
                    ]
                    if unsafe:
                        raise PanelError(
                            f"{config.id}: refusing to remove O3 server registration {node_id}; "
                            "subscription-visible inbounds remain attached"
                        )
                    inbound_ids = [int(inbound["id"]) for inbound in attached]
                    if inbound_ids:
                        client._post(
                            "/panel/api/inbounds/bulkDel", {"ids": inbound_ids}
                        )
                    client._post(f"/panel/api/nodes/del/{int(node_id)}", {})
                else:
                    client.delete(f"/api/node/{node_id}")
                store.forget_panel_node_registration(config.id, node_id)
                removed.append({
                    "panel_id": config.id, "node_id": node_id,
                    "name": str(node.get("name") or ""),
                })
            except Exception as exc:
                failures.append({
                    "panel_id": config.id, "node_id": node_id, "error": str(exc),
                })
    return {
        "status": "ok" if not failures else "partial",
        "removed": removed,
        "failures": failures,
    }
