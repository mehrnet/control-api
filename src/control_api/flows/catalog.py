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
    fields: Iterable[dict[str, Any]] = (),
    outputs: Iterable[dict[str, Any]] = (),
    sections: Iterable[dict[str, Any]] = (),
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
        "fields": [dict(field) for field in fields],
        "outputs": [dict(output) for output in outputs],
        "sections": [dict(section) for section in sections],
    }


def _field(key: str, label: str, field_type: str = "text", **options: Any) -> dict[str, Any]:
    return {"key": key, "label": label, "type": field_type, **options}


REF = {"reference": True, "help": "A literal value or an output from an earlier step."}


def _outputs(*paths: str) -> tuple[dict[str, Any], ...]:
    return tuple({"path": path, "label": path.replace("_", " ").title()} for path in paths)


CORE_MODULES: tuple[dict[str, Any], ...] = (
    {
        "id": "core",
        "title": "Flow control",
        "icon": "flow",
        "required_scopes": ("flows", "flows:admin"),
        "operations": (
            _operation("manual", "Manual start", "trigger"),
            _operation("schedule", "Schedule", "trigger", executable=True,
                       idempotency="flow-version-interval-slot", fields=(
                           _field("every_seconds", "Every", "duration", required=True,
                                  default=300, min=30, max=2592000),
                           _field("offset_seconds", "Offset", "duration", default=0, min=0),
                       )),
            _operation("event", "Event", "trigger", executable=True,
                       idempotency="account-event-id", fields=(
                           _field("event", "Event name", required=True,
                                  placeholder="server.unhealthy", pattern=r"[a-z][a-z0-9_.-]{0,119}"),
                       )),
            _operation("compare", "Compare values", "condition", executable=True, fields=(
                _field("left", "Left value", "reference", required=True, **REF),
                _field("operator", "Operator", "select", required=True, default="eq",
                       options=["eq", "ne", "gt", "gte", "lt", "lte", "contains", "in", "exists"]),
                _field("right", "Right value", "reference", **REF),
            ), outputs=_outputs("result")),
            _operation("delay", "Wait", "control", executable=True, fields=(
                _field("seconds", "Duration", "duration", required=True, default=5,
                       min=0, max=2592000),
            ), outputs=_outputs("waited_seconds")),
        ),
    },
    {
        "id": "panels",
        "title": "Panels",
        "icon": "groups",
        "required_scopes": ("panels", "panels:admin"),
        "mutation_scopes": ("panels:admin",),
        "operations": (
            _operation("inventory.read", "Read retained inventory", "query", executable=True,
                       outputs=_outputs("panel_id", "inventory")),
            _operation("resource.read", "Read panel resource", "query", executable=True, fields=(
                _field("resource", "Resource", "connection-option", required=True,
                       source="metadata.resources", value_key="id", label_key="id"),
                _field("query", "Query", "json", default={}),
            ), outputs=_outputs("items", "total", "next_cursor")),
            _operation(
                "scan.request", "Request inventory scan", "action", mutating=True,
                executable=True, idempotency="coalesced-panel-generation", fields=(
                    _field("priority", "Priority", "number", default=80, min=1, max=120),
                ), outputs=_outputs("panel_id", "status", "work_key", "generation"),
            ),
            _operation(
                "resource.mutate", "Mutate panel resource", "action", mutating=True,
                executable=True, idempotency="flow-step-panel-mutation", fields=(
                    _field("action_id", "Action", "connection-option", required=True,
                           source="metadata.actions", section="selection"),
                    _field("ids", "Resource IDs", "string-list", required=True, default=[],
                           section="selection"),
                    _field("params", "Parameters", "json", default={}, section="parameters"),
                ), sections=(
                    {"id": "selection", "title": "Resource selection"},
                    {"id": "parameters", "title": "Mutation parameters", "danger": True},
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
            ),
        ),
    },
    {
        "id": "radar",
        "title": "Mehr Radar",
        "icon": "activity",
        "required_scopes": ("monitoring", "radar"),
        "operations": (
            _operation("checks.latest", "Read latest checks", "query", executable=True, fields=(
                _field("samples", "Samples", "number", default=3, min=1, max=20),
                _field("lookback_seconds", "Lookback", "duration", default=86400,
                       min=300, max=604800),
            ), outputs=_outputs("panel_id", "samples_per_probe", "probes")),
            _operation("checks.window", "Read a check window", "query", executable=True, fields=(
                _field("range_seconds", "Range", "duration", default=3600, min=60, max=604800),
            ), outputs=_outputs("panel_id", "range_seconds", "checks", "truncated")),
            _operation("probe.status", "Read probe status", "query", executable=True,
                       outputs=_outputs("panel_id", "source", "configurations")),
        ),
    },
    {
        "id": "operations",
        "title": "Operations",
        "icon": "activity",
        "required_scopes": ("operations", "fleet:admin", "o3:admin"),
        "operations": (
            _operation("runs.list", "Read operation runs", "query", executable=True, fields=(
                _field("limit", "Limit", "number", default=50, min=1, max=200),
                _field("panel_id", "Panel ID", **REF),
                _field("status", "Status", **REF),
                _field("kind", "Kind", **REF),
                _field("reason", "Reason", **REF),
                _field("since", "Since", "datetime", **REF),
                _field("until", "Until", "datetime", **REF),
                _field("cursor", "Cursor", **REF),
                _field("include_events", "Include events", "boolean", default=False),
            ), outputs=_outputs("operations", "count", "next_cursor")),
            _operation("runs.get", "Read operation details", "query", executable=True, fields=(
                _field("operation_id", "Operation ID", required=True, **REF),
            ), outputs=_outputs("operation")),
        ),
    },
    {
        "id": "domains",
        "title": "Domains",
        "icon": "globe",
        "required_scopes": ("domains", "domains:admin", "providers:admin"),
        "mutation_scopes": ("domains:admin", "providers:admin"),
        "operations": (
            _operation("records.list", "List DNS records", "query", executable=True, fields=(
                _field("zone_id", "Zone ID", required=True, **REF),
            ), outputs=_outputs("provider_id", "zone_id", "records")),
            _operation(
                "records.upsert", "Create or update record", "action", mutating=True,
                executable=True, idempotency="flow-step-dns-mutation", fields=(
                    _field("zone_id", "Zone ID", required=True, section="scope", **REF),
                    _field("record_id", "Record ID", section="scope", **REF),
                    _field("record", "Record", "json", required=True, default={}, section="record"),
                ), sections=(
                    {"id": "scope", "title": "DNS scope"},
                    {"id": "record", "title": "Record data", "danger": True},
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
            ),
            _operation(
                "records.delete", "Delete record", "action", mutating=True,
                executable=True, idempotency="flow-step-dns-mutation", fields=(
                    _field("zone_id", "Zone ID", required=True, **REF),
                    _field("record_id", "Record ID", required=True, **REF),
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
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
            _operation("instances.list", "List instances", "query", executable=True,
                       outputs=_outputs("provider_id", "instances")),
            _operation(
                "instances.power", "Change power state", "action", mutating=True,
                executable=True, idempotency="flow-step-provider-mutation", fields=(
                    _field("server_id", "Provider server ID", required=True, section="target", **REF),
                    _field("action", "Power action", "select", required=True,
                           section="change", danger=True,
                           options=["server.poweron", "server.poweroff", "server.start",
                                    "server.stop", "server.reboot"]),
                    _field("reason", "Reason", section="change", **REF),
                ), sections=(
                    {"id": "target", "title": "Target"},
                    {"id": "change", "title": "Power change", "danger": True},
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
            ),
            _operation(
                "ipv4.rotate", "Rotate primary IPv4", "action", mutating=True,
                executable=True, idempotency="flow-step-native-ip-rotation", fields=(
                    _field("server_id", "Provider server ID", required=True, section="target", **REF),
                    _field("old_address", "Current IPv4", section="target", **REF),
                    _field("preferred_locations", "Preferred locations", "string-list", default=[], section="policy"),
                    _field("home_location", "Home location", section="policy", **REF),
                    _field("release_mode", "Previous address", "select", default="hold",
                           section="policy",
                           options=[{"value": "hold", "label": "Hold"}, {"value": "delete", "label": "Delete"}]),
                    _field("hold_hours", "Hold duration", "number", min=0, max=168,
                           section="policy",
                           visible_when={"field": "release_mode", "equals": "hold"}),
                    _field("reason", "Reason", section="safety", **REF),
                    _field("dry_run", "Dry run", "boolean", default=True, section="safety"),
                    _field("confirm", "Confirm rotation", "boolean", default=False, danger=True, section="safety"),
                ), sections=(
                    {"id": "target", "title": "Target"},
                    {"id": "policy", "title": "Address policy"},
                    {"id": "safety", "title": "Safety gate", "danger": True},
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
            ),
            _operation(
                "floating-ip.allocate", "Allocate floating IPv4", "action", mutating=True,
                executable=True, idempotency="flow-step-floating-ip-allocation", fields=(
                    _field("server_id", "Provider server ID", required=True, **REF),
                    _field("preferred_locations", "Preferred locations", "string-list", default=[]),
                    _field("home_location", "Home location", **REF),
                    _field("strategy", "Selection strategy", "select",
                           default="preferred_location_then_allocate",
                           options=["preferred_location_then_allocate"]),
                    _field("assign", "Assign to server", "boolean", default=True),
                    _field("avoid_addresses", "Avoid addresses", "string-list", default=[]),
                    _field("avoid_prefixes", "Avoid prefixes", "string-list", default=[]),
                    _field("apply_netplan", "Apply to server netplan", "boolean", default=False),
                    _field("zone_id", "MehrControl server ID", **REF,
                           visible_when={"field": "apply_netplan", "equals": True}),
                    _field("netplan_addresses", "Persistent addresses", "string-list", default=[],
                           visible_when={"field": "apply_netplan", "equals": True}),
                    _field("interface", "Network interface", default="eth0",
                           visible_when={"field": "apply_netplan", "equals": True}),
                    _field("dry_run", "Dry run", "boolean", default=True),
                    _field("confirm", "Confirm allocation", "boolean", default=False, danger=True),
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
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
            _operation("status.read", "Read agent status", "query", executable=True,
                       outputs=_outputs("server_id", "status")),
            _operation(
                "reconcile.request", "Request reconciliation", "action", mutating=True,
                executable=True, idempotency="coalesced-server-generation", fields=(
                    _field("force_node_refresh", "Refresh panel nodes", "boolean", default=False),
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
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
            _operation("destinations.list", "List destinations", "query", executable=True,
                       outputs=_outputs("panel_id", "destinations")),
            _operation(
                "message.send", "Send message", "action", mutating=True,
                executable=True, idempotency="flow-step-notification-delivery", fields=(
                    _field("text", "Message", "textarea", required=True,
                           section="content", help="Use {{name}} placeholders and bind each name below."),
                    _field("variables", "Template values", "reference-map", default={}, section="content"),
                    _field("parse_mode", "Parse mode", "select", default="HTML",
                           options=["HTML", "plain"], section="delivery"),
                    _field("disable_notification", "Send silently", "boolean", default=False,
                           section="delivery"),
                ), sections=(
                    {"id": "content", "title": "Message content"},
                    {"id": "delivery", "title": "Delivery"},
                ), outputs=_outputs("status", "work_key", "accepted", "result"),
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
        # Control-only product: legacy panel and radar modules are not flows.
        if descriptor["id"] in {"panels", "radar"}:
            continue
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
        "schema_version": 2,
        "account_id": str(principal.get("account_id") or ""),
        "modules": modules,
        "connections": visible_connections,
    }
