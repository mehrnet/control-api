from __future__ import annotations

from typing import Any

from .config import PanelConfig


_SUPERUSER_KEYS = ("is_sudo", "is_superuser", "superuser")


def _role_permissions(admin: Any) -> tuple[str | None, dict[str, Any] | None]:
    if not isinstance(admin, dict) or not isinstance(admin.get("role"), dict):
        return None, None
    role = admin["role"]
    name = role.get("name")
    role_name = str(name).strip() if isinstance(name, (str, int)) and str(name).strip() else None
    permissions = role.get("permissions")
    return role_name, permissions if isinstance(permissions, dict) else None


def panel_adapter(config: PanelConfig, snapshot: dict[str, Any] | None = None) -> str:
    """Return the stable public adapter name without exposing panel internals."""
    if config.panel_type == "xui":
        return "xui"
    marker = str((snapshot or {}).get("adapter") or "").lower()
    if marker in {"pasarguard", "marzban"}:
        return marker
    # Existing managed registrations predate the adapter marker. PasarGuard's
    # admin document commonly exposes scoped permissions; Marzban does not.
    admin = (snapshot or {}).get("panel") or {}
    if _role_permissions(admin)[1] is not None:
        return "pasarguard"
    return "marzban" if config.panel_type == "marzban" else "managed" if config.panel_type == "managed" else "unknown"


def safe_permissions(admin: Any) -> dict[str, Any]:
    """Project only authorization metadata from an upstream admin response."""
    empty = {"mode": "unknown", "authoritative": False, "granted": [],
             "scopes": {}, "role_name": None, "source": "unavailable"}
    if not isinstance(admin, dict):
        return empty
    superuser = next((admin[key] for key in _SUPERUSER_KEYS
                      if isinstance(admin.get(key), bool)), None)
    role_name, permissions = _role_permissions(admin)
    granted: set[str] = set()
    scopes: dict[str, int | float] = {}
    if permissions is not None:
        for resource, operations in permissions.items():
            if not isinstance(resource, str) or not resource.strip():
                continue
            resource = resource.strip()
            if operations is True:
                granted.add("*" if resource == "*" else resource)
                continue
            if not isinstance(operations, dict):
                continue
            for operation, entry in operations.items():
                if not isinstance(operation, str) or not operation.strip():
                    continue
                operation = operation.strip()
                permission = "*" if resource == "*" and operation == "*" else f"{resource}.{operation}"
                if entry is True:
                    granted.add(permission)
                elif isinstance(entry, dict):
                    enabled = entry.get("enabled")
                    scope = entry.get("scope")
                    scoped = isinstance(scope, (int, float)) and not isinstance(scope, bool)
                    if enabled is False or enabled is not True and not scoped:
                        continue
                    granted.add(permission)
                    if scoped:
                        scopes[permission] = scope
    if superuser is True:
        granted.add("*")
    authoritative = superuser is not None or permissions is not None
    return {
        "mode": "superuser" if superuser is True else "scoped" if permissions is not None else "restricted" if superuser is False else "unknown",
        "authoritative": authoritative,
        "granted": sorted(granted),
        "scopes": {name: scopes[name] for name in sorted(scopes)},
        "role_name": role_name,
        "source": "upstream_admin" if authoritative else "unavailable",
    }


def build_panel_contract(config: PanelConfig, snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    snapshot = snapshot or {}
    adapter = panel_adapter(config, snapshot)
    permissions = safe_permissions(snapshot.get("panel"))
    external = adapter == "xui"
    if external:
        permissions = {"mode": "adapter-auth", "authoritative": True, "granted": ["*"],
                       "scopes": {}, "role_name": "authenticated session",
                       "source": "adapter_session"}
    granted = set(permissions["granted"])
    def permits(name: str) -> bool:
        return permissions["authoritative"] and ("*" in granted or name in granted)

    hosts_manage = permissions["authoritative"] and (
        external or "*" in granted or "hosts.update" in granted
    )
    hosts_reason = None if hosts_manage else (
        "PasarGuard role permission hosts.update is required."
        if adapter == "pasarguard" else
        "The authenticated panel session does not grant host updates."
    )
    users_read = external or permits("users.read")
    users_write = external or permits("users.update")
    users_reset = not external and permits("users.reset_usage")
    users_revoke = not external and permits("users.revoke_sub")
    users_delete = not external and permits("users.delete")
    users_reason = None if users_read else "The upstream role requires users.read."
    resources = [
        {"id": "overview", "label": "Overview", "icon": "overview", "access": "read",
         "operations": ["read"], "reason": None},
        {"id": "monitoring", "label": "Monitoring / Health", "icon": "activity",
         "access": "read", "operations": ["read"], "reason": None},
        {"id": "users", "label": "Users", "icon": "users",
         "access": "write" if users_write else "read" if users_read else "unavailable",
         "operations": (["read"] if users_read else []) + (
             ["enable", "disable"] if users_write else []
         ) + (["reset"] if users_reset else []) + (
             ["revoke"] if users_revoke else []
         ) + (["delete"] if users_delete else []), "reason": users_reason,
         "batch_mode": "serialized" if external else "native" if adapter == "pasarguard" else "adaptive"},
        {"id": "inbounds", "label": "Inbounds", "icon": "inbounds", "access": "write",
         "operations": ["read", "o3.toggle"] if not external else ["read", "enable", "disable"],
         "reason": None, "batch_mode": "serialized" if external else "document"},
    ]
    if not external:
        resources.append({"id": "nodes", "label": "Panel nodes", "icon": "nodes", "access": "write",
                          "operations": ["read", "o3.toggle", "profiles.manage"] + (
                              ["enable", "disable", "reset", "update"] if permits("nodes.update") else []
                          ) + (["reconnect"] if permits("nodes.reconnect") else []) + (
                              ["delete"] if permits("nodes.delete") else []
                          ),
                          "reason": None, "batch_mode": "native"})
    resources.extend([
        {"id": "routing", "label": "Routing & hosts", "icon": "routing",
         "access": "write" if hosts_manage else "read",
         "operations": (["read", "hosts.manage", "enable", "disable"] + (
             ["delete"] if not external else []
         )) if hosts_manage else ["read"],
         "reason": hosts_reason,
         "batch_mode": "serialized" if external else "document" if adapter == "marzban" else "native"},
        {"id": "traffic", "label": "Traffic / Usage", "icon": "traffic", "access": "read",
         "operations": ["read"], "reason": None},
        {"id": "access", "label": "Access activity", "icon": "access", "access": "read",
         "operations": ["read"], "reason": None},
        {"id": "logs", "label": "Logs", "icon": "logs", "access": "read",
         "operations": ["read"], "reason": None},
        {"id": "settings", "label": "Settings", "icon": "settings", "access": "write",
         "operations": ["panel.test", "panel.scan", "panel.edit", "automation.manage"], "reason": None},
    ])
    def action(action_id: str, resource: str, *, enabled: bool = True,
               reason: str | None = None, authority: str = "controller",
               batch_mode: str | None = None) -> dict[str, Any]:
        # These mutations change controller-owned desired state or credentials.
        # They do not imply an unverified upstream permission. Upstream writes
        # must be added explicitly with authority="upstream" and a verified
        # scope before they may be enabled.
        result = {"id": action_id, "resource": resource, "enabled": enabled,
                  "authority": authority, "reason": reason}
        if batch_mode:
            result["batch_mode"] = batch_mode
        return result

    actions = [
        action("panel.test", "overview"),
        action("panel.scan", "overview"),
        action("panel.edit", "settings"),
        action("access.read", "access"),
        action("traffic.read", "traffic"),
        action("logs.read", "logs"),
        action("hosts.manage", "routing", enabled=hosts_manage, reason=hosts_reason,
               authority="upstream"),
        action("automation.manage", "settings"),
        action("o3.panel.toggle", "nodes", enabled=not external,
               reason="External panels do not run O3 container nodes." if external else None),
        action("o3.core.toggle", "inbounds", enabled=not external,
               reason="External panels expose routed inbounds only." if external else None),
        action("o3.inbound.toggle", "inbounds", enabled=not external,
               reason="External panels expose routed inbounds only." if external else None),
        action("profiles.manage", "nodes", enabled=not external,
               reason="Ratio profiles apply only to managed panel nodes." if external else None),
    ]
    adapter_batch = "serialized" if external else "native" if adapter == "pasarguard" else "adaptive"
    for operation in ("enable", "disable"):
        actions.append(action(
            f"users.{operation}", "users", enabled=users_write,
            reason=None if users_write else "The upstream role requires users.update.",
            authority="upstream", batch_mode=adapter_batch,
        ))
    actions.extend([
        action("users.reset", "users", enabled=users_reset,
               reason=None if users_reset else (
                   "3x-ui does not expose a safe bulk traffic reset."
                   if external else "The upstream role requires users.reset_usage."
               ),
               authority="upstream", batch_mode=adapter_batch),
        action("users.revoke", "users", enabled=users_revoke,
               reason=None if users_revoke else (
                   "3x-ui does not expose a safe bulk subscription revoke."
                   if external else "The upstream role requires users.revoke_sub."
               ),
               authority="upstream", batch_mode=adapter_batch),
        action("users.delete", "users", enabled=users_delete,
               reason=None if users_delete else (
                   "3x-ui user deletion is not exposed by this adapter."
                   if external else "The upstream role requires users.delete."
               ), authority="upstream", batch_mode=adapter_batch),
    ])
    for operation in ("enable", "disable", "delete"):
        enabled = hosts_manage and (operation != "delete" or not external)
        actions.append(action(
            f"hosts.{operation}", "routing", enabled=enabled,
            reason=(hosts_reason if not hosts_manage else
                    "3x-ui host deletion is not exposed by this adapter."
                    if operation == "delete" and external else None), authority="upstream",
            batch_mode="serialized" if external else "document" if adapter == "marzban" else "native",
        ))
    if external:
        for operation in ("enable", "disable"):
            actions.append(action(
                f"inbounds.{operation}", "inbounds", authority="upstream",
                batch_mode="serialized",
            ))
    else:
        for operation, permission in (
            ("enable", "nodes.update"), ("disable", "nodes.update"),
            ("reset", "nodes.update"), ("update", "nodes.update"),
            ("reconnect", "nodes.reconnect"),
            ("delete", "nodes.delete"),
        ):
            allowed = permits(permission)
            actions.append(action(
                f"nodes.{operation}", "nodes", enabled=allowed,
                reason=None if allowed else f"The upstream role requires {permission}.",
                authority="upstream", batch_mode="native",
            ))
    retained_columns = {
        "routing": ["remark", "address", "port", "inbound_tag", "status"],
        "nodes": ["name", "address", "port", "status", "uplink", "downlink"],
        "inbounds": ["core_name", "remark", "protocol", "network", "security", "port"],
    }
    for resource in resources:
        resource_id = str(resource["id"])
        retained = resource_id in retained_columns
        resource["source"] = "controller_inventory" if retained else "upstream"
        resource["freshness"] = retained
        if retained:
            resource["columns"] = retained_columns[resource_id]
        resource["status_vocabulary"] = [
            "pending", "applying", "applied", "degraded", "failed",
            "retiring", "suspended", "disabled",
        ]
    return {"version": 2, "panel_id": config.id, "adapter": adapter,
            "permissions": permissions, "resources": resources, "actions": actions}
