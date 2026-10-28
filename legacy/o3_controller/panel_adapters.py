from __future__ import annotations

import json
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Iterable

from .client import (
    PanelClient, PanelError, XUIClient, flatten_marzban_hosts,
    parse_marzban_host_id,
)


_LIST_ENDPOINTS = {
    "users": ("/api/users", "users"),
    "hosts": ("/api/hosts", "hosts"),
    "nodes": ("/api/nodes", "nodes"),
    "cores": ("/api/cores", "cores"),
    "groups": ("/api/groups", "groups"),
    "admins": ("/api/admins", "admins"),
}

_NATIVE_BATCH = {
    ("users", "enable"): ("POST", "/api/users/bulk/enable"),
    ("users", "disable"): ("POST", "/api/users/bulk/disable"),
    ("users", "reset"): ("POST", "/api/users/bulk/reset"),
    ("users", "revoke"): ("POST", "/api/users/bulk/revoke_sub"),
    ("users", "delete"): ("POST", "/api/users/bulk/delete"),
    ("hosts", "enable"): ("POST", "/api/hosts/bulk/enable"),
    ("hosts", "disable"): ("POST", "/api/hosts/bulk/disable"),
    ("hosts", "delete"): ("POST", "/api/hosts/bulk/delete"),
    ("nodes", "enable"): ("POST", "/api/nodes/bulk/enable"),
    ("nodes", "disable"): ("POST", "/api/nodes/bulk/disable"),
    ("nodes", "reset"): ("POST", "/api/nodes/bulk/reset"),
    ("nodes", "reconnect"): ("POST", "/api/nodes/bulk/reconnect"),
    ("nodes", "update"): ("POST", "/api/nodes/bulk/update"),
    ("nodes", "delete"): ("POST", "/api/nodes/bulk/delete"),
    ("cores", "delete"): ("POST", "/api/cores/bulk/delete"),
    ("groups", "enable"): ("POST", "/api/groups/bulk/enable"),
    ("groups", "disable"): ("POST", "/api/groups/bulk/disable"),
    ("groups", "delete"): ("POST", "/api/groups/bulk/delete"),
    ("admins", "enable"): ("POST", "/api/admins/bulk/enable"),
    ("admins", "disable"): ("POST", "/api/admins/bulk/disable"),
    ("admins", "reset"): ("POST", "/api/admins/bulk/reset"),
    ("admins", "delete"): ("POST", "/api/admins/bulk/delete"),
}

_QUERY_FIELDS = {
    "offset", "limit", "search", "status", "sort", "username", "admin",
    "owner", "group", "group_id", "expired", "online", "enabled",
}

_SAFE_FIELDS = {
    "users": {
        "id", "username", "status", "used_traffic", "lifetime_used_traffic",
        "data_limit", "expire", "created_at", "edit_at", "online_at",
        "note", "admin", "group_ids", "hwid_limit",
        "inbound_ids",
    },
    "hosts": {
        "id", "remark", "address", "inbound_tag", "port", "sni", "host",
        "path", "security", "alpn", "fingerprint", "allowinsecure",
        "is_disabled", "priority", "status", "transport_settings",
        "_xui_routable", "_xui_inbound_ids", "_xui_inbound_tags",
    },
    "nodes": {
        "id", "name", "address", "port", "api_port", "status", "is_disabled",
        "core_config_id", "usage_coefficient", "uplink", "downlink", "last_status_change",
    },
    "cores": {"id", "name", "backend_type", "created_at", "updated_at"},
    "groups": {"id", "name", "is_disabled", "user_count", "admin_count"},
    "admins": {
        "id", "username", "status", "is_sudo", "is_disabled", "used_traffic",
        "data_limit", "expire", "created_at", "role", "users_count",
    },
    "inbounds": {
        "id", "tag", "remark", "protocol", "listen", "port", "enable",
        "expiryTime", "total", "up", "down", "streamSettings", "nodeId",
        "excludeFromSub",
    },
}

# Public capability declarations are consumed by contracts and conformance
# tests. Backend differences stay explicit instead of being inferred from
# concrete client types throughout orchestration code.
ADAPTER_CAPABILITIES = {
    "marzban": {
        "resources": ("users", "hosts", "nodes", "cores", "groups", "admins"),
        "host_mutation": "document", "batch_mutation": "adaptive",
    },
    "pasarguard": {
        "resources": ("users", "hosts", "nodes", "cores", "groups", "admins"),
        "host_mutation": "native", "batch_mutation": "native",
    },
    "xui": {
        "resources": ("users", "hosts", "inbounds"),
        "host_mutation": "serialized", "batch_mutation": "serialized",
    },
}


def adapter_capabilities(adapter: str) -> dict[str, Any]:
    value = ADAPTER_CAPABILITIES.get(str(adapter))
    if value is None:
        return {"resources": [], "host_mutation": "unsupported",
                "batch_mutation": "unsupported"}
    return {**value, "resources": list(value["resources"])}


def _project(resource: str, row: dict[str, Any]) -> dict[str, Any]:
    allowed = _SAFE_FIELDS.get(resource, set())
    return {key: row.get(key) for key in allowed if key in row}


def _unique_ids(values: Iterable[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[str] = set()
    for value in values:
        key = str(value)
        if not key or key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result


def _page(items: list[dict[str, Any]], offset: int, limit: int) -> tuple[list[dict[str, Any]], int]:
    return items[offset:offset + limit], len(items)


@dataclass
class PanelResourceAdapter:
    client: PanelClient | XUIClient
    adapter: str
    max_workers: int = 4

    @property
    def capabilities(self) -> dict[str, Any]:
        return adapter_capabilities(self.adapter)

    def list_resource(self, resource: str, query: dict[str, Any]) -> dict[str, Any]:
        if resource not in self.capabilities["resources"]:
            raise PanelError(f"{self.client.config.id}: unsupported resource {resource}")
        offset = max(0, int(query.get("offset") or 0))
        limit = min(500, max(1, int(query.get("limit") or 100)))
        if isinstance(self.client, XUIClient):
            return self._list_xui(resource, query, offset, limit)
        if resource not in _LIST_ENDPOINTS:
            raise PanelError(f"{self.client.config.id}: unsupported resource {resource}")
        path, collection_key = _LIST_ENDPOINTS[resource]
        forwarded = {
            key: value for key, value in query.items()
            if key in _QUERY_FIELDS and value not in (None, "")
        }
        forwarded["offset"] = offset
        forwarded["limit"] = limit
        suffix = urllib.parse.urlencode(forwarded, doseq=True)
        document = self.client.get(path + ("?" + suffix if suffix else ""))
        if resource == "hosts" and isinstance(document, dict) and collection_key not in document:
            rows = flatten_marzban_hosts(document)
            rows, total = _page(rows, offset, limit)
        elif isinstance(document, dict):
            raw = document.get(collection_key, [])
            rows = [row for row in raw if isinstance(row, dict)] if isinstance(raw, list) else []
            total = int(document.get("total", len(rows)) or 0)
        elif isinstance(document, list):
            rows = [row for row in document if isinstance(row, dict)]
            total = len(rows)
        else:
            raise PanelError(f"{self.client.config.id}: invalid {resource} response")
        return {
            "resource": resource, "adapter": self.adapter,
            "items": [_project(resource, row) for row in rows],
            "total": total, "offset": offset, "limit": limit,
        }

    def _list_xui(self, resource: str, query: dict[str, Any], offset: int,
                  limit: int) -> dict[str, Any]:
        inbounds, groups = self.client._inventory()
        if resource == "inbounds":
            rows = [_project("inbounds", row) for row in inbounds]
        elif resource == "hosts":
            rows = [
                _project("hosts", self.client._host_from_inventory(
                    str(group.get("groupId") or group.get("id") or ""), inbounds, groups,
                ))
                for group in groups if isinstance(group, dict)
            ]
        elif resource == "users":
            rows = self._xui_users(inbounds)
        else:
            raise PanelError(f"{self.client.config.id}: 3x-ui does not expose {resource}")
        search = str(query.get("search") or "").strip().lower()
        status = str(query.get("status") or "").strip().lower()
        if search:
            rows = [row for row in rows if search in json.dumps(row, default=str).lower()]
        if status:
            rows = [row for row in rows if str(row.get("status") or "").lower() == status]
        page, total = _page(rows, offset, limit)
        return {
            "resource": resource, "adapter": self.adapter, "items": page,
            "total": total, "offset": offset, "limit": limit,
        }

    @staticmethod
    def _xui_users(inbounds: list[dict[str, Any]]) -> list[dict[str, Any]]:
        users: dict[str, dict[str, Any]] = {}
        for inbound in inbounds:
            settings = XUIClient._json_object(inbound.get("settings"))
            stats = {
                str(item.get("email") or item.get("id") or ""): item
                for item in inbound.get("clientStats") or [] if isinstance(item, dict)
            }
            for client in settings.get("clients") or []:
                if not isinstance(client, dict):
                    continue
                key = str(client.get("email") or client.get("id") or "").strip()
                if not key:
                    continue
                current = users.setdefault(key, {
                    "id": key, "username": client.get("email") or key,
                    "status": "active", "used_traffic": 0,
                    "data_limit": client.get("totalGB") or 0,
                    "expire": client.get("expiryTime") or 0,
                    "online_at": None, "inbound_ids": [],
                })
                if client.get("enable") is False:
                    current["status"] = "disabled"
                current["inbound_ids"].append(inbound.get("id"))
                stat = stats.get(key) or {}
                current["used_traffic"] += int(stat.get("up") or 0) + int(stat.get("down") or 0)
                current["online_at"] = stat.get("lastOnline") or current.get("online_at")
        return list(users.values())

    def batch_action(self, resource: str, action: str, ids: list[Any],
                     params: dict[str, Any] | None = None) -> dict[str, Any]:
        selected = _unique_ids(ids)
        if not selected:
            raise PanelError("at least one resource id is required")
        params = dict(params or {})
        if isinstance(self.client, XUIClient):
            result = self._xui_batch(resource, action, selected)
            return self._result(resource, action, selected, result, "serialized")
        native = _NATIVE_BATCH.get((resource, action))
        if native and all(str(value).isdigit() for value in selected):
            method, path = native
            payload = {**params, "ids": [int(value) for value in selected]}
            result = self.client.request_json(path, method=method, value=payload)
            return self._result(resource, action, selected, result, "native")
        if resource == "hosts" and action in {"enable", "disable"}:
            current = self.client.read_hosts([str(value) for value in selected])
            desired = {
                host_id: {**host, "is_disabled": action == "disable"}
                for host_id, host in current.items()
            }
            self.client.bulk_update_hosts(desired)
            return self._result(resource, action, selected, {"count": len(desired)}, "document")
        if resource == "hosts" and action == "delete":
            self._delete_document_hosts([str(value) for value in selected])
            return self._result(resource, action, selected, {"count": len(selected)}, "document")
        if resource == "users" and action in {"enable", "disable", "reset", "revoke", "delete"}:
            result = self._managed_user_fallback(action, selected)
            return self._result(resource, action, selected, result, "bounded")
        raise PanelError(f"{self.client.config.id}: unsupported {resource}.{action} action")

    @staticmethod
    def _result(resource: str, action: str, selected: list[Any], result: Any,
                mode: str) -> dict[str, Any]:
        affected = len(selected)
        if isinstance(result, dict) and isinstance(result.get("count"), int):
            affected = result["count"]
        return {
            "resource": resource, "action": action, "requested": len(selected),
            "affected": affected, "batch_mode": mode, "result": result,
        }

    def _serial_writes(self, calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
        if not calls:
            return []
        # 3x-ui rebuilds shared Xray state after many writes. Its API has no
        # transactional batch endpoint, so preserve one shared inventory read
        # but serialize mutations to avoid overlapping regenerations.
        return [self.client._post(path, payload) for path, payload in calls]

    def _apply_xui_writes(
        self,
        calls: list[tuple[str, dict[str, Any]]],
        rollbacks: list[tuple[str, dict[str, Any]]],
    ) -> list[Any]:
        """Apply shared-state 3x-ui writes serially and undo a partial batch.

        3x-ui does not expose an atomic batch endpoint and each inbound write
        can regenerate shared Xray state.  Serial writes are intentional here;
        the rollback journal keeps a failed multi-row operation from leaving a
        half-applied panel configuration.
        """
        results: list[Any] = []
        applied = 0
        try:
            for path, payload in calls:
                results.append(self.client._post(path, payload))
                applied += 1
        except Exception:
            for path, payload in reversed(rollbacks[:applied]):
                try:
                    self.client._post(path, payload)
                except Exception:
                    # Preserve the original failure. A later inventory scan
                    # exposes any rollback drift for operator repair.
                    pass
            raise
        return results

    def _xui_batch(self, resource: str, action: str, ids: list[Any]) -> dict[str, Any]:
        if action not in {"enable", "disable"} or resource not in {"users", "hosts", "inbounds"}:
            raise PanelError(f"{self.client.config.id}: unsupported 3x-ui {resource}.{action}")
        inbounds, groups = self.client._inventory()
        enabled = action == "enable"
        calls: list[tuple[str, dict[str, Any]]] = []
        rollbacks: list[tuple[str, dict[str, Any]]] = []
        if resource == "hosts":
            wanted = {str(value) for value in ids}
            for group in groups:
                group_id = str(group.get("groupId") or group.get("id") or "")
                if group_id in wanted and bool(group.get("isDisabled", False)) == enabled:
                    payload = {**group, "isDisabled": not enabled}
                    path = f"/panel/api/hosts/update/{urllib.parse.quote(group_id, safe='')}"
                    calls.append((path, payload))
                    rollbacks.append((path, dict(group)))
        elif resource == "inbounds":
            wanted = {str(value) for value in ids}
            for inbound in inbounds:
                inbound_id = str(inbound.get("id") or "")
                if inbound_id in wanted and bool(inbound.get("enable", True)) != enabled:
                    path = f"/panel/api/inbounds/update/{inbound_id}"
                    calls.append((path, {**inbound, "enable": enabled}))
                    rollbacks.append((path, dict(inbound)))
        else:
            wanted = {str(value) for value in ids}
            for inbound in inbounds:
                settings = XUIClient._json_object(inbound.get("settings"))
                changed = False
                clients = []
                for client in settings.get("clients") or []:
                    if not isinstance(client, dict):
                        continue
                    key = str(client.get("email") or client.get("id") or "")
                    updated = dict(client)
                    if key in wanted and bool(client.get("enable", True)) != enabled:
                        updated["enable"] = enabled
                        changed = True
                    clients.append(updated)
                if changed:
                    payload = dict(inbound)
                    payload["settings"] = json.dumps({**settings, "clients": clients}, separators=(",", ":"))
                    path = f"/panel/api/inbounds/update/{inbound.get('id')}"
                    calls.append((path, payload))
                    rollbacks.append((path, dict(inbound)))
        self._apply_xui_writes(calls, rollbacks)
        return {"count": len(ids), "writes": len(calls)}

    def _managed_user_fallback(self, action: str, ids: list[Any]) -> dict[str, Any]:
        def apply(value: Any) -> Any:
            username = urllib.parse.quote(str(value), safe="")
            if action in {"enable", "disable"}:
                return self.client.put_json(
                    f"/api/user/{username}",
                    {"status": "active" if action == "enable" else "disabled"},
                )
            if action == "delete":
                return self.client.delete(f"/api/user/{username}")
            suffix = "reset" if action == "reset" else "revoke_sub"
            return self.client.request_json(f"/api/user/{username}/{suffix}", method="POST", value={})

        workers = max(1, min(self.max_workers, len(ids)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="o3-panel-batch") as pool:
            results = list(pool.map(apply, ids))
        return {"count": len(results)}

    def _delete_document_hosts(self, ids: list[str]) -> None:
        parsed = {host_id: parse_marzban_host_id(host_id) for host_id in ids}
        if not all(value is not None for value in parsed.values()):
            raise PanelError(f"{self.client.config.id}: host deletion requires stable host IDs")
        document = self.client.get("/api/hosts")
        if not isinstance(document, dict):
            raise PanelError(f"{self.client.config.id}: invalid Marzban hosts response")
        grouped: dict[str, list[int]] = {}
        for value in parsed.values():
            inbound_tag, index = value  # type: ignore[misc]
            grouped.setdefault(inbound_tag, []).append(index)
        for inbound_tag, indexes in grouped.items():
            hosts = document.get(inbound_tag)
            if not isinstance(hosts, list):
                raise PanelError(f"{self.client.config.id}: inbound {inbound_tag} no longer exists")
            for index in sorted(set(indexes), reverse=True):
                if index < 0 or index >= len(hosts):
                    raise PanelError(f"{self.client.config.id}: host index {index} no longer exists")
                del hosts[index]
        self.client.put_json("/api/hosts", document)
