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
    return "marzban" if config.panel_type in {"managed", "marzban"} else "unknown"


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
    hosts_manage = permissions["authoritative"] and (
        external or "*" in granted or adapter == "pasarguard" and "hosts.update" in granted
    )
    hosts_reason = None if hosts_manage else (
        "PasarGuard role permission hosts.update is required."
        if adapter == "pasarguard" else
        "The authenticated panel session does not grant host updates."
    )
    resources = [
        {"id": "overview", "label": "Overview", "icon": "panel", "access": "read",
         "operations": ["read"], "reason": None},
        {"id": "monitoring", "label": "Monitoring / Health", "icon": "meter",
         "access": "read", "operations": ["read"], "reason": None},
        {"id": "users", "label": "Users", "icon": "users", "access": "unavailable",
         "operations": [], "reason": "User operations are not registered for this adapter yet."},
        {"id": "inbounds", "label": "Inbounds", "icon": "inbounds", "access": "write",
         "operations": ["read", "o3.toggle"] if not external else ["read"], "reason": None},
    ]
    if not external:
        resources.append({"id": "nodes", "label": "Nodes / O3", "icon": "nodes", "access": "write",
                          "operations": ["read", "o3.toggle", "profiles.manage"], "reason": None})
    resources.extend([
        {"id": "routing", "label": "Routing & hosts", "icon": "route",
         "access": "write" if hosts_manage else "read",
         "operations": ["read", "hosts.manage"] if hosts_manage else ["read"],
         "reason": hosts_reason},
        {"id": "access", "label": "Access activity", "icon": "meter", "access": "read",
         "operations": ["read"], "reason": None},
        {"id": "settings", "label": "Settings", "icon": "settings", "access": "write",
         "operations": ["panel.test", "panel.scan", "panel.edit", "automation.manage"], "reason": None},
    ])
    def action(action_id: str, resource: str, *, enabled: bool = True,
               reason: str | None = None, authority: str = "controller") -> dict[str, Any]:
        # These mutations change controller-owned desired state or credentials.
        # They do not imply an unverified upstream permission. Upstream writes
        # must be added explicitly with authority="upstream" and a verified
        # scope before they may be enabled.
        return {"id": action_id, "resource": resource, "enabled": enabled,
                "authority": authority, "reason": reason}

    actions = [
        action("panel.test", "overview"),
        action("panel.scan", "overview"),
        action("panel.edit", "settings"),
        action("access.read", "access"),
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
    return {"version": 1, "panel_id": config.id, "adapter": adapter,
            "permissions": permissions, "resources": resources, "actions": actions}
