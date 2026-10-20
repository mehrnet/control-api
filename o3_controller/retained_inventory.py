from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from .store import Store


_RESOURCE_TABLES = {
    "routing": ("hosts", "host_id"),
    "nodes": ("nodes", "node_id"),
    "inbounds": ("inbounds", "tag"),
}

_SORT_FIELDS = {
    "routing": {"host_id", "remark", "address", "port", "inbound_tag"},
    "nodes": {"node_id", "name", "address", "port", "status"},
    "inbounds": {"core_id", "core_name", "tag", "listen", "port", "protocol", "network", "security"},
}

_SAFE_PAYLOAD_FIELDS = {
    "routing": {
        "id", "remark", "address", "port", "inbound_tag", "sni", "host",
        "path", "security", "alpn", "fingerprint", "allowinsecure",
        "is_disabled", "priority", "status", "transport_settings",
        "_xui_routable", "_xui_inbound_ids", "_xui_inbound_tags",
    },
    "nodes": {
        "id", "name", "address", "port", "api_port", "status",
        "is_disabled", "core_config_id", "usage_coefficient", "uplink",
        "downlink", "last_status_change",
    },
    "inbounds": {
        "id", "tag", "remark", "protocol", "listen", "port", "enable",
        "expiryTime", "total", "up", "down", "streamSettings", "nodeId",
        "excludeFromSub", "core_id", "core_name", "network", "security",
    },
}


def _iso_ms(value: Any) -> int | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def _payload(value: Any) -> dict[str, Any]:
    try:
        decoded = json.loads(str(value or "{}"))
    except (TypeError, ValueError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


def _freshness(head: dict[str, Any] | None, *, now_ms: int) -> dict[str, Any]:
    if not head or head.get("source_scan_id") is None:
        return {
            "state": "missing", "age_ms": None, "last_good_at": None,
            "last_error": (head or {}).get("last_error"),
            "published_generation": int((head or {}).get("published_generation") or 0),
        }
    observed_ms = _iso_ms(head.get("last_good_at"))
    age_ms = max(0, now_ms - observed_ms) if observed_ms is not None else None
    # Resource reads remain available indefinitely; this state describes age,
    # not whether retained data may be discarded.
    state = "fresh"
    if age_ms is None or age_ms >= 30 * 60_000:
        state = "stale"
    elif age_ms >= 5 * 60_000:
        state = "delayed"
    if str(head.get("state") or "") == "failed" and state == "fresh":
        state = "delayed"
    return {
        "state": state, "age_ms": age_ms,
        "last_good_at": head.get("last_good_at"),
        "last_error": head.get("last_error"),
        "published_generation": int(head.get("published_generation") or 0),
        "desired_generation": int(head.get("desired_generation") or 0),
        "observed_generation": int(head.get("observed_generation") or 0),
    }


class RetainedPanelInventory:
    """Read panel resources exclusively from the last published generation."""

    def __init__(self, store: Store):
        self.store = store

    def list_resource(self, panel_id: str, resource: str,
                      query: dict[str, Any]) -> dict[str, Any]:
        if resource not in _RESOURCE_TABLES:
            raise ValueError(f"unsupported retained resource {resource}")
        offset = max(0, int(query.get("offset") or 0))
        limit = min(500, max(1, int(query.get("limit") or 100)))
        search = str(query.get("search") or "").strip().lower()
        status = str(query.get("status") or "").strip().lower()
        sort_value = str(query.get("sort") or "").strip()
        descending = sort_value.startswith("-")
        sort_field = sort_value.lstrip("-")
        if sort_field not in _SORT_FIELDS[resource]:
            sort_field = _RESOURCE_TABLES[resource][1]

        table, identity = _RESOURCE_TABLES[resource]
        with self.store.connect() as db:
            head_row = db.execute(
                "SELECT * FROM panel_inventory_heads WHERE panel_id=?",
                (str(panel_id),),
            ).fetchone()
            head = dict(head_row) if head_row else None
            scan_id = int(head["source_scan_id"]) if head and head.get("source_scan_id") is not None else None
            rows = [] if scan_id is None else db.execute(
                f"SELECT * FROM {table} WHERE scan_id=? AND panel_id=?",
                (scan_id, str(panel_id)),
            ).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            raw = dict(row)
            decoded = _payload(raw.pop("payload", "{}"))
            item = {
                key: value for key, value in decoded.items()
                if key in _SAFE_PAYLOAD_FIELDS[resource]
            }
            for key, value in raw.items():
                if key not in {"scan_id", "panel_id"} and value is not None:
                    item[key] = value
            if resource == "routing":
                item["id"] = str(item.get("id") or item.get("host_id") or "")
                item["host_id"] = str(item.get("host_id") or item.get("id") or "")
            elif resource == "nodes":
                item["id"] = str(item.get("id") or item.get("node_id") or "")
            elif resource == "inbounds":
                item["id"] = str(item.get("id") or f"{item.get('core_id')}:{item.get('tag')}")
            items.append(item)

        if resource == "routing":
            states = self.store.panel_managed_host_states(str(panel_id))
            assignments = {
                str(row.get("host_id")): row
                for row in (self.store.routing_overview().get("assignments") or [])
                if str(row.get("panel_id")) == str(panel_id)
            }
            for item in items:
                host_id = str(item.get("host_id") or item.get("id") or "")
                item.update(states.get(host_id, {
                    "desired_managed": False, "applied_managed": False,
                    "lifecycle_state": "unmanaged", "o3_managed": False,
                    "o3_status": "unmanaged", "o3_error": None,
                    "o3_updated_at": None,
                }))
                assignment = assignments.get(host_id)
                if assignment:
                    item["o3_assignment"] = {
                        key: assignment.get(key) for key in (
                            "route_host", "relay_zone", "physical_zone",
                            "public_port", "path_mode", "destination_type",
                        )
                    }

        if search:
            items = [
                item for item in items
                if search in json.dumps(item, ensure_ascii=False, default=str).lower()
            ]
        if status:
            items = [
                item for item in items
                if str(item.get("status") or item.get("lifecycle_state") or "").lower() == status
            ]
        items.sort(
            key=lambda item: (item.get(sort_field) is None, str(item.get(sort_field) or "").lower()),
            reverse=descending,
        )
        total = len(items)
        page = items[offset:offset + limit]
        now_ms = int(time.time() * 1000)
        return {
            "resource": resource,
            "source": "controller_inventory",
            "retained": True,
            "scan_id": scan_id,
            "observed_at": head.get("last_good_at") if head else None,
            "freshness": _freshness(head, now_ms=now_ms),
            "items": page,
            "total": total,
            "offset": offset,
            "limit": limit,
        }
