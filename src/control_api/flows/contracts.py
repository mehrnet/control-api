from __future__ import annotations

import hashlib
import json
import re
from typing import Any


FLOW_NAME_LIMIT = 120
STEP_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
FLOW_STATUSES = {"draft", "published", "disabled"}
COMPARATORS = {"eq", "ne", "gt", "gte", "lt", "lte", "contains", "in", "exists"}
REFERENCE = re.compile(r"^(?:inputs|[a-z][a-z0-9_-]{0,63})(?:\.[A-Za-z0-9_-]+)*$")
TEMPLATE_VARIABLE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\s*\}\}")


def _references(value: Any, path: str) -> list[tuple[str, str]]:
    if isinstance(value, dict):
        if set(value) == {"ref"}:
            return [(path + ".ref", str(value.get("ref") or ""))]
        result: list[tuple[str, str]] = []
        for key, nested in value.items():
            result.extend(_references(nested, f"{path}.{key}"))
        return result
    if isinstance(value, list):
        result = []
        for index, nested in enumerate(value):
            result.extend(_references(nested, f"{path}[{index}]"))
        return result
    return []


def _validate_operation_fields(
    operation: dict[str, Any] | None, config: dict[str, Any], path: str,
    errors: list[dict[str, str]],
) -> None:
    if not operation:
        return
    for field in operation.get("fields") or []:
        key = str(field.get("key") or "")
        if not key:
            continue
        value = config.get(key)
        if field.get("required") and (
            value is None or value == "" or value == [] or value == {}
        ):
            errors.append({"path": f"{path}.{key}", "message": f"{field.get('label') or key} is required."})
            continue
        if value is None or value == "" or isinstance(value, dict) and set(value) == {"ref"}:
            continue
        field_type = str(field.get("type") or "text")
        if field_type in {"number", "duration"}:
            try:
                numeric = float(value)
            except (TypeError, ValueError):
                errors.append({"path": f"{path}.{key}", "message": "Enter a number."})
                continue
            if field.get("min") is not None and numeric < float(field["min"]):
                errors.append({"path": f"{path}.{key}", "message": f"Value must be at least {field['min']}."})
            if field.get("max") is not None and numeric > float(field["max"]):
                errors.append({"path": f"{path}.{key}", "message": f"Value must be at most {field['max']}."})
        elif field_type == "boolean" and not isinstance(value, bool):
            errors.append({"path": f"{path}.{key}", "message": "Value must be true or false."})
        elif field_type == "string-list" and (
            not isinstance(value, list) or any(not isinstance(item, str) for item in value)
        ):
            errors.append({"path": f"{path}.{key}", "message": "Value must be a list of text values."})
        elif field_type in {"json", "reference-map"} and not isinstance(value, (dict, list)):
            errors.append({"path": f"{path}.{key}", "message": "Value must be structured JSON."})
        pattern = field.get("pattern")
        if pattern and not re.fullmatch(str(pattern), str(value)):
            errors.append({"path": f"{path}.{key}", "message": "Value does not match the required format."})
        options = field.get("options") or []
        allowed = {
            str(option.get("value")) if isinstance(option, dict) else str(option)
            for option in options
        }
        if allowed and str(value) not in allowed:
            errors.append({"path": f"{path}.{key}", "message": "Select one of the available values."})


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def definition_checksum(definition: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(definition).encode()).hexdigest()


def operation_index(catalog: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for module in catalog.get("modules") or []:
        module_id = str(module.get("id") or "")
        for operation in module.get("operations") or []:
            operation_id = str(operation.get("id") or "")
            if module_id and operation_id:
                result[(module_id, operation_id)] = dict(operation)
    return result


def validate_definition(
    definition: Any,
    catalog: dict[str, Any],
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    if not isinstance(definition, dict):
        return {"valid": False, "errors": [{"path": "$", "message": "Definition must be an object."}], "warnings": []}

    name = str(definition.get("name") or "").strip()
    if not name:
        errors.append({"path": "name", "message": "A flow name is required."})
    elif len(name) > FLOW_NAME_LIMIT:
        errors.append({"path": "name", "message": f"Flow names are limited to {FLOW_NAME_LIMIT} characters."})

    operations = operation_index(catalog)
    connection_index = {
        str(connection.get("id") or ""): dict(connection)
        for connection in catalog.get("connections") or []
        if connection.get("id")
    }
    trigger = definition.get("trigger")
    if not isinstance(trigger, dict):
        errors.append({"path": "trigger", "message": "A trigger is required."})
    else:
        key = (str(trigger.get("module") or ""), str(trigger.get("operation") or ""))
        operation = operations.get(key)
        if operation is None or operation.get("kind") != "trigger":
            errors.append({"path": "trigger.operation", "message": "The trigger is not available to this account."})
        config = trigger.get("config") or {}
        if not isinstance(config, dict):
            errors.append({"path": "trigger.config", "message": "Trigger config must be an object."})
            config = {}
        if key == ("core", "schedule"):
            try:
                every_seconds = int(config.get("every_seconds"))
            except (TypeError, ValueError):
                every_seconds = 0
            if every_seconds < 30 or every_seconds > 30 * 24 * 60 * 60:
                errors.append({
                    "path": "trigger.config.every_seconds",
                    "message": "Schedule interval must be between 30 seconds and 30 days.",
                })
            try:
                offset_seconds = int(config.get("offset_seconds") or 0)
            except (TypeError, ValueError):
                offset_seconds = -1
            if offset_seconds < 0 or (every_seconds > 0 and offset_seconds >= every_seconds):
                errors.append({
                    "path": "trigger.config.offset_seconds",
                    "message": "Schedule offset must be non-negative and smaller than the interval.",
                })
        if key == ("core", "event"):
            event = str(config.get("event") or "").strip()
            if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,119}", event):
                errors.append({
                    "path": "trigger.config.event",
                    "message": "Event names must be lowercase identifiers such as server.unhealthy.",
                })
        _validate_operation_fields(operation, config, "trigger.config", errors)

    steps = definition.get("steps")
    if not isinstance(steps, list):
        errors.append({"path": "steps", "message": "Steps must be an array."})
        steps = []
    if len(steps) > 100:
        errors.append({"path": "steps", "message": "A flow may contain at most 100 steps."})

    seen: set[str] = set()
    condition_steps: set[str] = set()
    mutating = 0
    for index, raw in enumerate(steps):
        path = f"steps[{index}]"
        if not isinstance(raw, dict):
            errors.append({"path": path, "message": "A step must be an object."})
            continue
        step_id = str(raw.get("id") or "")
        if not STEP_ID.fullmatch(step_id):
            errors.append({"path": f"{path}.id", "message": "Use a unique lowercase step ID."})
        elif step_id in seen:
            errors.append({"path": f"{path}.id", "message": "Step IDs must be unique."})
        module_id = str(raw.get("module") or "")
        operation_id = str(raw.get("operation") or "")
        operation = operations.get((module_id, operation_id))
        if operation is None or operation.get("kind") == "trigger":
            errors.append({"path": f"{path}.operation", "message": "The operation is not available to this account."})
        elif operation.get("mutating"):
            mutating += 1
        connection_id = str(raw.get("connection_id") or "")
        connection = connection_index.get(connection_id)
        if connection_id and str((connection or {}).get("module") or "") != module_id:
            errors.append({
                "path": f"{path}.connection_id",
                "message": "The connection is unavailable or belongs to another module.",
            })
        elif not connection_id and operation and operation.get("mutating"):
            errors.append({
                "path": f"{path}.connection_id",
                "message": "Mutating operations must target one authorized connection.",
            })
        elif not connection_id and module_id not in {"core"}:
            warnings.append({
                "path": f"{path}.connection_id",
                "message": "No connection is selected; the operation will use account-wide scope.",
            })
        if connection and module_id == "panels":
            metadata = connection.get("metadata") or {}
            config = raw.get("config") or {}
            if operation_id == "resource.read" and config.get("resource"):
                readable = {
                    str(resource.get("id") or "")
                    for resource in metadata.get("resources") or []
                }
                if str(config["resource"]) not in readable:
                    errors.append({
                        "path": f"{path}.config.resource",
                        "message": "The selected panel adapter does not expose this resource.",
                    })
            if operation_id == "resource.mutate":
                action_id = str(config.get("action_id") or "")
                if not action_id:
                    errors.append({
                        "path": f"{path}.config.action_id",
                        "message": "A panel adapter action is required.",
                    })
                elif action_id not in {
                    str(value) for value in metadata.get("actions") or []
                }:
                    errors.append({
                        "path": f"{path}.config.action_id",
                        "message": "The selected panel adapter does not permit this action.",
                    })
            if operation_id == "scan.request" and "panel.scan" not in {
                str(value) for value in metadata.get("actions") or []
            }:
                errors.append({
                    "path": f"{path}.operation",
                    "message": "The selected panel connection cannot request scans.",
                })
        if connection and module_id == "compute":
            metadata = connection.get("metadata") or {}
            config = raw.get("config") or {}
            actions = {str(value) for value in metadata.get("actions") or []}
            if operation_id == "instances.power":
                action_id = str(config.get("action") or "")
                allowed = {
                    "server.poweron", "server.poweroff", "server.start",
                    "server.stop", "server.reboot",
                }
                if action_id not in allowed:
                    errors.append({
                        "path": f"{path}.config.action",
                        "message": "Select a supported power action.",
                    })
                elif action_id not in actions:
                    errors.append({
                        "path": f"{path}.config.action",
                        "message": "The selected compute provider does not expose this power action.",
                    })
                if not str(config.get("server_id") or config.get("resource_id") or "").strip():
                    errors.append({
                        "path": f"{path}.config.server_id",
                        "message": "A compute server ID is required.",
                    })
            if operation_id in {"ipv4.rotate", "floating-ip.allocate"} and not str(
                config.get("server_id") or config.get("resource_id") or ""
            ).strip():
                errors.append({
                    "path": f"{path}.config.server_id",
                    "message": "A compute server ID is required.",
                })
            if operation_id in {"ipv4.rotate", "floating-ip.allocate"}:
                if str(connection.get("kind") or "") != "hetzner":
                    errors.append({
                        "path": f"{path}.operation",
                        "message": "This IP operation currently requires a Hetzner connection.",
                    })
                preferred = config.get("preferred_locations") or []
                if not isinstance(preferred, list) or not any(
                    str(value).strip() for value in preferred
                ):
                    if not str(config.get("home_location") or "").strip():
                        errors.append({
                            "path": f"{path}.config.preferred_locations",
                            "message": "At least one preferred location is required.",
                        })
            if operation_id == "ipv4.rotate":
                if str(config.get("release_mode") or "hold") not in {"hold", "delete"}:
                    errors.append({
                        "path": f"{path}.config.release_mode",
                        "message": "Release mode must be hold or delete.",
                    })
                if bool(config.get("confirm")) and bool(config.get("dry_run", True)):
                    warnings.append({
                        "path": f"{path}.config.dry_run",
                        "message": "Confirmation is set, but dry-run still prevents address rotation.",
                    })
            if operation_id == "floating-ip.allocate" and bool(config.get("apply_netplan")):
                if not str(config.get("zone_id") or "").strip():
                    errors.append({
                        "path": f"{path}.config.zone_id",
                        "message": "A MehrControl server ID is required to apply netplan.",
                    })
                addresses = config.get("netplan_addresses")
                if not isinstance(addresses, list) or not any(
                    str(value).strip() for value in (addresses or [])
                ):
                    errors.append({
                        "path": f"{path}.config.netplan_addresses",
                        "message": "Existing persistent addresses are required to apply netplan safely.",
                    })
        if connection and module_id == "notifications" and operation_id == "message.send":
            config = raw.get("config") or {}
            text = str(config.get("text") or "")
            if not text.strip() or len(text) > 4096:
                errors.append({
                    "path": f"{path}.config.text",
                    "message": "Notification text must contain 1 to 4096 characters.",
                })
            if str(config.get("parse_mode") or "HTML") not in {"HTML", "plain"}:
                errors.append({
                    "path": f"{path}.config.parse_mode",
                    "message": "Notification parse mode must be HTML or plain.",
                })
        dependencies = raw.get("depends_on") or []
        if not isinstance(dependencies, list) or any(not isinstance(item, str) for item in dependencies):
            errors.append({"path": f"{path}.depends_on", "message": "Dependencies must be an array of step IDs."})
        else:
            for dependency in dependencies:
                if dependency not in seen:
                    errors.append({"path": f"{path}.depends_on", "message": f"Dependency {dependency!r} must refer to an earlier step."})
        if step_id:
            seen.add(step_id)
        config = raw.get("config") or {}
        if not isinstance(config, dict):
            errors.append({"path": f"{path}.config", "message": "Operation config must be an object."})
            config = {}
        _validate_operation_fields(operation, config, f"{path}.config", errors)
        for reference_path, reference in _references(config, f"{path}.config"):
            root = reference.split(".", 1)[0]
            if not REFERENCE.fullmatch(reference):
                errors.append({
                    "path": reference_path,
                    "message": "Output references must use inputs.value or earlier_step.output.value.",
                })
            elif root != "inputs" and root not in (seen - {step_id}):
                errors.append({
                    "path": reference_path,
                    "message": "Output references must start with inputs or an earlier step ID.",
                })
        if module_id == "core" and operation_id == "compare":
            if not isinstance(config, dict):
                errors.append({"path": f"{path}.config", "message": "Condition config must be an object."})
            else:
                comparator = str(config.get("operator") or "")
                left = config.get("left")
                if comparator not in COMPARATORS:
                    errors.append({
                        "path": f"{path}.config.operator",
                        "message": "Select a supported comparison operator.",
                    })
                if not isinstance(left, dict) or not str(left.get("ref") or "").strip():
                    errors.append({
                        "path": f"{path}.config.left",
                        "message": "The left side must reference an earlier step output.",
                    })
                # Generic reference validation above permits inputs and earlier
                # step outputs and rejects forward/self references.
        if module_id == "core" and operation_id == "delay":
            try:
                seconds = float(config.get("seconds"))
            except (TypeError, ValueError):
                seconds = -1
            if seconds < 0 or seconds > 30 * 24 * 60 * 60:
                errors.append({
                    "path": f"{path}.config.seconds",
                    "message": "Delay must be between 0 seconds and 30 days.",
                })
        if module_id == "notifications" and operation_id == "message.send":
            variables = config.get("variables") or {}
            if not isinstance(variables, dict):
                errors.append({
                    "path": f"{path}.config.variables",
                    "message": "Notification template values must be an object.",
                })
                variables = {}
            invalid_names = [
                str(name) for name in variables
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", str(name))
            ]
            if invalid_names:
                errors.append({
                    "path": f"{path}.config.variables",
                    "message": "Template value names must be simple identifiers.",
                })
            placeholders = set(TEMPLATE_VARIABLE.findall(str(config.get("text") or "")))
            missing = sorted(placeholders - {str(name) for name in variables})
            if missing:
                errors.append({
                    "path": f"{path}.config.variables",
                    "message": "Bind every message placeholder: " + ", ".join(missing),
                })
        when = raw.get("when")
        if when is not None:
            if not isinstance(when, dict):
                errors.append({"path": f"{path}.when", "message": "Step condition must be an object."})
            elif str(when.get("step") or "") not in condition_steps:
                errors.append({
                    "path": f"{path}.when.step",
                    "message": "Step condition must reference an earlier comparison step.",
                })
        if module_id == "core" and operation_id == "compare" and step_id:
            condition_steps.add(step_id)

    if not steps:
        warnings.append({"path": "steps", "message": "This flow has no steps yet."})
    if mutating:
        warnings.append({
            "path": "steps",
            "message": f"{mutating} mutating step(s) will be planned but not executed while the engine is in dry-run mode.",
        })
    return {"valid": not errors, "errors": errors, "warnings": warnings}


def build_dry_run_plan(
    definition: dict[str, Any],
    catalog: dict[str, Any],
    inputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    validation = validate_definition(definition, catalog)
    if not validation["valid"]:
        raise ValueError("flow definition is invalid")
    operations = operation_index(catalog)
    planned = []
    for index, step in enumerate(definition.get("steps") or []):
        operation = operations[(str(step["module"]), str(step["operation"]))]
        planned.append({
            "index": index,
            "step_id": str(step["id"]),
            "module": str(step["module"]),
            "operation": str(step["operation"]),
            "kind": operation["kind"],
            "connection_id": step.get("connection_id"),
            "depends_on": list(step.get("depends_on") or []),
            "when": dict(step.get("when") or {}) or None,
            "status": "would_execute" if operation.get("mutating") else "deferred_read",
            "mutating": bool(operation.get("mutating")),
        })
    return {
        "mode": "dry-run",
        "trigger": dict(definition["trigger"]),
        "inputs": dict(inputs or {}),
        "steps": planned,
        "summary": {
            "steps": len(planned),
            "reads": sum(not row["mutating"] for row in planned),
            "mutations": sum(row["mutating"] for row in planned),
        },
        "validation": validation,
    }
