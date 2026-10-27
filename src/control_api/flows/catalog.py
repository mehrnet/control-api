from __future__ import annotations

from typing import Any, Iterable


def _operation(
    operation_id: str,
    title: str,
    kind: str,
    *,
    mutating: bool = False,
    description: str = "",
    executable: bool = False,
    idempotency: str | None = None,
) -> dict[str, Any]:
    return {
        "id": operation_id,
        "title": title,
        "kind": kind,
        "mutating": mutating,
        "dry_run": True,
        "executable": executable,
        "execution": ({
            "idempotency": idempotency or "read-only",
            "leased": True,
            "retry": "durable-queue",
        } if executable else None),
        "description": description,
    }


CORE_MODULES: tuple[dict[str, Any], ...] = (
    {
        "id": "core",
        "title": "Flow control",
        "icon": "flow",
        "required_scopes": ("flows", "flows:admin"),
        "operations": (
            _operation("manual", "Manual start", "trigger"),
            _operation("schedule", "Schedule", "trigger", executable=True,
                       idempotency="flow-version-interval-slot"),
            _operation("event", "Event", "trigger", executable=True,
                       idempotency="account-event-id"),
            _operation("compare", "Compare values", "condition", executable=True),
            _operation("delay", "Wait", "control", executable=True),
        ),
    },
    {
        "id": "panels",
        "title": "Panels",
        "icon": "groups",
        "required_scopes": ("panels", "panels:admin"),
        "mutation_scopes": ("panels:admin",),
        "operations": (
            _operation("inventory.read", "Read retained inventory", "query", executable=True),
            _operation("resource.read", "Read panel resource", "query", executable=True),
            _operation(
                "scan.request", "Request inventory scan", "action", mutating=True,
                executable=True, idempotency="coalesced-panel-generation",
            ),
            _operation(
                "resource.mutate", "Mutate panel resource", "action", mutating=True,
                executable=True, idempotency="flow-step-panel-mutation",
            ),
        ),
    },
    {
        "id": "radar",
        "title": "Mehr Radar",
        "icon": "activity",
        "required_scopes": ("monitoring", "radar"),
        "operations": (
            _operation("checks.latest", "Read latest checks", "query", executable=True),
            _operation("checks.window", "Read a check window", "query", executable=True),
            _operation("probe.status", "Read probe status", "query", executable=True),
        ),
    },
    {
        "id": "operations",
        "title": "Operations",
        "icon": "activity",
        "required_scopes": ("operations", "fleet:admin", "o3:admin"),
        "operations": (
            _operation("runs.list", "Read operation runs", "query", executable=True),
            _operation("runs.get", "Read operation details", "query", executable=True),
        ),
    },
    {
        "id": "domains",
        "title": "Domains",
        "icon": "globe",
        "required_scopes": ("domains", "domains:admin", "providers:admin"),
        "mutation_scopes": ("domains:admin", "providers:admin"),
        "operations": (
            _operation("records.list", "List DNS records", "query", executable=True),
            _operation(
                "records.upsert", "Create or update record", "action", mutating=True,
                executable=True, idempotency="flow-step-dns-mutation",
            ),
            _operation(
                "records.delete", "Delete record", "action", mutating=True,
                executable=True, idempotency="flow-step-dns-mutation",
            ),
        ),
    },
    {
        "id": "compute",
        "title": "Compute",
        "icon": "server",
        "required_scopes": (
            "compute", "compute:admin", "servers", "servers:admin", "providers:admin",
        ),
        "mutation_scopes": ("compute:admin", "servers:admin", "providers:admin"),
        "operations": (
            _operation("instances.list", "List instances", "query", executable=True),
            _operation(
                "instances.power", "Change power state", "action", mutating=True,
                executable=True, idempotency="flow-step-provider-mutation",
            ),
            _operation(
                "ipv4.rotate", "Rotate primary IPv4", "action", mutating=True,
                executable=True, idempotency="flow-step-native-ip-rotation",
            ),
            _operation(
                "floating-ip.allocate", "Allocate floating IPv4", "action", mutating=True,
                executable=True, idempotency="flow-step-floating-ip-allocation",
            ),
        ),
    },
    {
        "id": "servers",
        "title": "MehrControl servers",
        "icon": "server",
        "required_scopes": ("fleet:admin", "o3:admin", "servers:admin"),
        "mutation_scopes": ("fleet:admin", "o3:admin", "servers:admin"),
        "operations": (
            _operation("status.read", "Read agent status", "query", executable=True),
            _operation(
                "reconcile.request", "Request reconciliation", "action", mutating=True,
                executable=True, idempotency="coalesced-server-generation",
            ),
        ),
    },
    {
        "id": "notifications",
        "title": "Notifications",
        "icon": "bell",
        "required_scopes": ("notifications", "notifications:admin", "admin"),
        "mutation_scopes": ("notifications:admin", "admin"),
        "operations": (
            _operation("destinations.list", "List destinations", "query", executable=True),
            _operation(
                "message.send", "Send message", "action", mutating=True,
                executable=True, idempotency="flow-step-notification-delivery",
            ),
        ),
    },
)


def _allowed(module: dict[str, Any], role: str, scopes: set[str]) -> bool:
    return role == "root" or "admin" in scopes or bool(
        scopes.intersection(module["required_scopes"])
    )


def _operation_allowed(
    module: dict[str, Any], operation: dict[str, Any], role: str, scopes: set[str],
) -> bool:
    if not operation.get("mutating"):
        return True
    return role == "root" or "admin" in scopes or bool(
        scopes.intersection(module.get("mutation_scopes") or ())
    )


def build_module_catalog(
    *,
    principal: dict[str, Any],
    connections: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Build a secret-free catalog from already-authorized connections.

    The caller owns resource authorization.  This function only applies the
    principal's coarse module grants and never broadens a supplied connection.
    """
    role = str(principal.get("role") or "")
    scopes = {
        str(value).strip().lower()
        for value in principal.get("capabilities") or []
        if str(value).strip()
    }
    # Every authenticated account may use the flow-control primitives.  Flow
    # storage authorization remains independently enforced by the API.
    scopes.add("flows")
    supplied_connections = [dict(connection) for connection in connections]
    modules = []
    allowed_ids: set[str] = set()
    for descriptor in CORE_MODULES:
        if descriptor["id"] != "core" and not _allowed(descriptor, role, scopes):
            continue
        operations = [
            dict(operation) for operation in descriptor["operations"]
            if _operation_allowed(descriptor, operation, role, scopes)
        ]
        if not operations:
            continue
        allowed_ids.add(str(descriptor["id"]))
        modules.append({
            **descriptor,
            "required_scopes": list(descriptor["required_scopes"]),
            "mutation_scopes": list(descriptor.get("mutation_scopes") or ()),
            "operations": operations,
        })
    visible_connections = [
        connection
        for connection in supplied_connections
        if str(connection.get("module") or "") in allowed_ids
    ]
    return {
        "schema_version": 1,
        "account_id": str(principal.get("account_id") or ""),
        "modules": modules,
        "connections": visible_connections,
    }
