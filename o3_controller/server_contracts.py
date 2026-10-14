"""Strict XML UI contracts for cloud-server provisioning.

The XML is an authoring format only.  Browsers receive the normalized JSON
tree produced here and provider adapters remain the execution authority.
"""
from __future__ import annotations

import re
import string
import xml.etree.ElementTree as ET
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class ServerContractError(ValueError):
    pass


_ROOT_ATTRS = {"version", "provider"}
_ACTION_ATTRS = {
    "id", "label", "description", "submit-label", "disabled", "disabled-reason",
    "result-selectors",
}
_LAYOUT_ATTRS = {
    "form": set(),
    "section": {"title", "description"},
    "card": {"title", "description", "tone"},
    "grid": {"columns"},
    "group": {"title", "description"},
}
_FIELD_ATTRS = {
    "key", "label", "type", "required", "placeholder", "default", "pattern", "regex",
    "min", "max", "autocomplete", "monospace", "rows",
}
_OPTION_ATTRS = {"source", "value", "label", "group", "depends-on", "optional"}
_WHEN_ATTRS = {"field", "equals", "in"}
_LINK_ATTRS = {"href"}
_ACTION_LINK_ATTRS = {"action", "source", "select", "label"}
_FIELD_TYPES = {"text", "password", "number", "textarea", "select", "multiselect", "toggle", "boolean"}
_LAYOUT_TAGS = set(_LAYOUT_ATTRS)
_SAFE_TONES = {"default", "info", "warning"}
_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_REF = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")


def _attributes(element: ET.Element, allowed: set[str]) -> None:
    unknown = set(element.attrib) - allowed
    if unknown:
        raise ServerContractError(
            f"<{element.tag}> has unsupported attribute(s): {', '.join(sorted(unknown))}"
        )


def _text(element: ET.Element, *, required: bool = False) -> str:
    value = " ".join("".join(element.itertext()).split())
    if required and not value:
        raise ServerContractError(f"<{element.tag}> must contain text")
    return value


def _boolean(value: str | None, *, default: bool = False) -> bool:
    if value is None:
        return default
    if value.lower() not in {"true", "false"}:
        raise ServerContractError(f"Expected true or false, got {value!r}")
    return value.lower() == "true"


def _number(value: str | None, name: str) -> int | float | None:
    if value in (None, ""):
        return None
    try:
        number = float(value)
    except ValueError as exc:
        raise ServerContractError(f"{name} must be numeric") from exc
    return int(number) if number.is_integer() else number


def _safe_link(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ServerContractError("Help links must be absolute credential-free HTTPS URLs")
    return value


def _condition(element: ET.Element) -> dict[str, Any]:
    _attributes(element, _WHEN_ATTRS)
    field = element.get("field", "")
    if not _REF.fullmatch(field):
        raise ServerContractError("Conditional rules require a valid field reference")
    equals, values = element.get("equals"), element.get("in")
    if (equals is None) == (values is None):
        raise ServerContractError("Conditional rules require exactly one of equals or in")
    result: dict[str, Any] = {"field": field}
    if equals is not None:
        result["equals"] = equals
    else:
        result["in"] = [item.strip() for item in values.split(",") if item.strip()]
    return result


def _field(element: ET.Element, keys: set[str]) -> dict[str, Any]:
    _attributes(element, _FIELD_ATTRS)
    key = element.get("key", "")
    if not _KEY.fullmatch(key):
        raise ServerContractError(f"Invalid field key {key!r}")
    if key in keys:
        raise ServerContractError(f"Duplicate field key {key!r}")
    keys.add(key)
    kind = element.get("type", "text")
    if kind not in _FIELD_TYPES:
        raise ServerContractError(f"Unsupported field type {kind!r}")
    pattern = element.get("pattern") or element.get("regex")
    if pattern:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ServerContractError(f"Invalid pattern for {key}: {exc}") from exc
    field: dict[str, Any] = {
        "kind": "field", "key": key, "label": element.get("label") or key.replace("_", " ").title(),
        "type": "toggle" if kind == "boolean" else kind,
        "required": _boolean(element.get("required")),
    }
    for source, target in (
        ("placeholder", "placeholder"), ("default", "default"),
        ("autocomplete", "autocomplete"),
    ):
        if element.get(source) is not None:
            field[target] = (_boolean(element.get(source)) if source == "default" and kind in {"toggle", "boolean"}
                             else element.get(source))
    if pattern:
        field["pattern"] = pattern
    for name in ("min", "max", "rows"):
        value = _number(element.get(name), name)
        if value is not None:
            field[name] = value
    if _boolean(element.get("monospace")):
        field["monospace"] = True

    seen: set[str] = set()
    for child in element:
        if child.tag in seen and child.tag not in {"link", "action-link"}:
            raise ServerContractError(f"Field {key!r} contains duplicate <{child.tag}>")
        seen.add(child.tag)
        if child.tag in {"hint", "info"}:
            _attributes(child, set())
            if list(child):
                raise ServerContractError(
                    f"Field {key!r} <{child.tag}> must contain plain text only"
                )
            field[child.tag] = _text(child, required=True)
        elif child.tag == "options":
            _attributes(child, _OPTION_ATTRS)
            source = child.get("source", "")
            if not _REF.fullmatch(source):
                raise ServerContractError(f"Field {key!r} has an invalid option source")
            option = {
                "source": source, "value": child.get("value") or "id",
                "label": child.get("label") or "{name}",
                "optional": _boolean(child.get("optional")),
            }
            for name in ("group", "depends-on"):
                if child.get(name):
                    option[name.replace("-", "_")] = child.get(name)
            field["option_source"] = option
        elif child.tag in {"visible-when", "required-when"}:
            field[child.tag.replace("-", "_")] = _condition(child)
        elif child.tag == "link":
            _attributes(child, _LINK_ATTRS)
            field.setdefault("links", []).append({"label": _text(child, required=True),
                                                   "href": _safe_link(child.get("href", ""))})
        elif child.tag == "action-link":
            _attributes(child, _ACTION_LINK_ATTRS)
            action = child.get("action", "")
            if not _REF.fullmatch(action):
                raise ServerContractError(f"Field {key!r} has an invalid action reference")
            link = {"action": action, "label": child.get("label") or _text(child, required=True)}
            if child.get("source"):
                if not _REF.fullmatch(child.get("source", "")):
                    raise ServerContractError(f"Field {key!r} has an invalid action resource source")
                link["source"] = child.get("source")
            if child.get("select"):
                if not _REF.fullmatch(child.get("select", "")):
                    raise ServerContractError(f"Field {key!r} has an invalid action selection path")
                link["select"] = child.get("select")
            field.setdefault("actions", []).append(link)
        else:
            raise ServerContractError(f"Unsupported <{child.tag}> inside field {key!r}")
    if kind in {"select", "multiselect"} and "option_source" not in field:
        raise ServerContractError(f"Select field {key!r} requires an <options> source")
    return field


def _layout(element: ET.Element, keys: set[str]) -> dict[str, Any]:
    if element.tag == "field":
        return _field(element, keys)
    if element.tag not in _LAYOUT_TAGS:
        raise ServerContractError(f"Unsupported layout node <{element.tag}>")
    _attributes(element, _LAYOUT_ATTRS[element.tag])
    node: dict[str, Any] = {"kind": element.tag, "children": []}
    if element.tag == "grid":
        try:
            columns = int(element.get("columns", "2"))
        except (TypeError, ValueError) as exc:
            raise ServerContractError("Grid columns must be an integer between 1 and 3") from exc
        if columns not in {1, 2, 3}:
            raise ServerContractError("Grid columns must be between 1 and 3")
        node["columns"] = columns
    for name in ("title", "description", "tone"):
        if element.get(name):
            node[name] = element.get(name)
    if node.get("tone") not in (None, *_SAFE_TONES):
        raise ServerContractError(f"Unsupported card tone {node['tone']!r}")
    for child in element:
        node["children"].append(_layout(child, keys))
    if not node["children"]:
        raise ServerContractError(f"<{element.tag}> must contain fields or layout nodes")
    return node


def load_server_contract(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    try:
        root = ET.parse(source).getroot()
    except (ET.ParseError, OSError) as exc:
        raise ServerContractError(f"Could not read server contract {source.name}: {exc}") from exc
    if root.tag != "contract":
        raise ServerContractError("Server contract root must be <contract>")
    _attributes(root, _ROOT_ATTRS)
    provider, version = root.get("provider", ""), root.get("version", "")
    if not _REF.fullmatch(provider) or not version.isdigit():
        raise ServerContractError("Contract requires a valid provider and numeric version")
    actions: list[dict[str, Any]] = []
    action_ids: set[str] = set()
    for element in root:
        if element.tag != "action":
            raise ServerContractError(f"Unsupported contract node <{element.tag}>")
        _attributes(element, _ACTION_ATTRS)
        action_id = element.get("id", "")
        if not _REF.fullmatch(action_id) or action_id in action_ids:
            raise ServerContractError(f"Invalid or duplicate action id {action_id!r}")
        action_ids.add(action_id)
        children = list(element)
        if len(children) != 1 or children[0].tag != "form":
            raise ServerContractError(f"Action {action_id!r} must contain exactly one <form>")
        keys: set[str] = set()
        action = {
            "id": action_id,
            "label": element.get("label") or action_id.replace(".", " ").title(),
            "description": element.get("description") or "",
            "submit_label": element.get("submit-label") or element.get("label") or "Continue",
            "enabled": not _boolean(element.get("disabled")),
            "ui": _layout(children[0], keys),
        }
        selectors = [item.strip() for item in element.get("result-selectors", "").split(",")
                     if item.strip()]
        if any(not _REF.fullmatch(selector) for selector in selectors):
            raise ServerContractError(f"Action {action_id!r} has an invalid result selector")
        action["result_selectors"] = selectors
        if not action["enabled"]:
            action["disabled_reason"] = element.get("disabled-reason") or "This provider cannot create servers yet."
        action["fields"] = sorted(keys)
        actions.append(action)
    if not actions:
        raise ServerContractError("Contract must declare at least one action")
    # Validate references after all action IDs are known.
    actions_by_id = {str(action["id"]): action for action in actions}

    def walk(node: dict[str, Any]) -> None:
        if node.get("kind") == "field":
            for link in node.get("actions") or []:
                if link["action"] not in action_ids:
                    raise ServerContractError(
                        f"Field {node['key']!r} references missing action {link['action']!r}"
                    )
                if link.get("select") and link["select"] not in set(
                    actions_by_id[link["action"]].get("result_selectors") or []
                ):
                    raise ServerContractError(
                        f"Field {node['key']!r} selects undeclared result {link['select']!r} "
                        f"from action {link['action']!r}"
                    )
        for child in node.get("children") or []:
            walk(child)
    for action in actions:
        walk(action["ui"])
        fields: dict[str, dict[str, Any]] = {}
        def collect(node: dict[str, Any]) -> None:
            if node.get("kind") == "field":
                fields[node["key"]] = node
            for child in node.get("children") or []:
                collect(child)
        collect(action["ui"])
        for field in fields.values():
            references: list[tuple[str, dict[str, Any]]] = []
            for name in ("visible_when", "required_when"):
                if field.get(name):
                    references.append((name, field[name]))
            option_source = field.get("option_source") or {}
            if option_source.get("depends_on"):
                references.append(("depends_on", {"field": option_source["depends_on"]}))
            for name, reference in references:
                target = fields.get(reference["field"])
                if target is None:
                    raise ServerContractError(
                        f"Field {field['key']!r} {name} references missing field {reference['field']!r}"
                    )
                if target["key"] == field["key"]:
                    raise ServerContractError(f"Field {field['key']!r} cannot depend on itself")
                if target.get("type") == "toggle" and name != "depends_on":
                    if "equals" in reference:
                        reference["equals"] = _boolean(str(reference["equals"]))
                    if "in" in reference:
                        reference["in"] = [_boolean(str(value)) for value in reference["in"]]
    return {"version": int(version), "provider": provider, "actions": actions}


class ServerContractRegistry:
    def __init__(self, directory: str | Path | None = None):
        self.directory = Path(directory or Path(__file__).with_name("server_contracts"))
        self._cache: dict[str, tuple[int, dict[str, Any]]] = {}

    def get(self, provider: str) -> dict[str, Any]:
        path = self.directory / f"{provider}.xml"
        stamp = path.stat().st_mtime_ns
        cached = self._cache.get(provider)
        if cached and cached[0] == stamp:
            return deepcopy(cached[1])
        contract = load_server_contract(path)
        if contract["provider"] != provider:
            raise ServerContractError(f"Contract provider mismatch for {provider}")
        self._cache[provider] = (stamp, contract)
        return deepcopy(contract)


def contract_fields(action: dict[str, Any]) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    def walk(node: dict[str, Any]) -> None:
        if node.get("kind") == "field":
            fields.append(node)
        for child in node.get("children") or []:
            walk(child)
    walk(action.get("ui") or {})
    return fields


def value_at(item: dict[str, Any], path: str) -> Any:
    value: Any = item
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def option_label(template: str, item: dict[str, Any]) -> str:
    values = {name: value_at(item, name) for _, name, _, _ in string.Formatter().parse(template) if name}
    safe = {key: "—" if value in (None, "") else value for key, value in values.items()}
    try:
        return template.format_map(safe)
    except (KeyError, ValueError):
        return str(item.get("name") or item.get("label") or item.get("id") or "Option")
