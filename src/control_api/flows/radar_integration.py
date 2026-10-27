from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable


RadarScopeDefault = tuple[str, str, tuple[str, ...], str]


@dataclass(frozen=True)
class RadarIntegrationServices:
    store: Any
    setting_key: str
    scope_defaults: Iterable[RadarScopeDefault]
    client_factory: Callable[[str, str], Any]
    error_type: type[Exception] = RuntimeError


class RadarMonitoringIntegration:
    """Own Radar configuration projection and remote topology convergence."""

    def __init__(self, services: RadarIntegrationServices) -> None:
        self.services = services

    def load_setting(self) -> dict[str, Any]:
        service = self.services
        raw = service.store.controller_setting(service.setting_key, {})
        value = dict(raw) if isinstance(raw, dict) else {}
        scopes = [
            dict(row) for row in value.get("scopes") or []
            if isinstance(row, dict)
        ]
        known = {str(row.get("scope_id") or "") for row in scopes}
        defaults = {
            scope_id: (name, panels, provider_name)
            for scope_id, name, panels, provider_name in service.scope_defaults
        }
        for scope_id, name, panels, provider_name in service.scope_defaults:
            if scope_id not in known:
                scopes.append({
                    "scope_id": scope_id,
                    "name": name,
                    "panel_ids": list(panels),
                    "radar_group_id": "",
                    "probe_ids": {},
                    "domain_provider_name": provider_name,
                })
        for scope in scopes:
            default = defaults.get(str(scope.get("scope_id") or ""))
            if default:
                scope["name"], _panels, scope["domain_provider_name"] = default
            scope["group_name"] = str(
                scope.get("group_name") or scope.get("name") or ""
            )
            subscriptions = scope.get("subscriptions")
            if not isinstance(subscriptions, dict):
                subscriptions = dict(scope.get("subscription_groups") or {})
            for panel_id, probe_id in dict(scope.get("probe_ids") or {}).items():
                panel_key = str(panel_id)
                current = dict(subscriptions.get(panel_key) or {})
                current.setdefault(
                    "radar_group_id", str(scope.get("radar_group_id") or ""),
                )
                current.setdefault("probe_id", str(probe_id or ""))
                current.setdefault(
                    "group_name",
                    f"{scope.get('scope_id') or 'scope'} / {panel_key}",
                )
                subscriptions[panel_key] = current
            scope["subscriptions"] = subscriptions
        value["api_url"] = str(
            value.get("api_url") or "https://radar-api.mehrnet.com"
        ).rstrip("/")
        value["mode"] = str(value.get("mode") or "authoritative")
        value["enabled"] = bool(value.get("enabled", False))
        configured = value.get("node_ids")
        configured_node_ids = configured if isinstance(configured, list) else []
        legacy_node_id = str(value.get("node_id") or "").strip()
        node_ids: list[str] = []
        for candidate in [*configured_node_ids, legacy_node_id]:
            node_id = str(candidate or "").strip()
            if node_id and node_id not in node_ids:
                node_ids.append(node_id)
        value["node_ids"] = node_ids
        value["node_id"] = node_ids[0] if node_ids else ""
        value["scopes"] = scopes
        return value

    @staticmethod
    def public_setting(value: dict[str, Any]) -> dict[str, Any]:
        return {
            "enabled": bool(value.get("enabled")),
            "mode": str(value.get("mode") or "authoritative"),
            "api_url": str(value.get("api_url") or ""),
            "token_configured": bool(value.get("api_token")),
            "node_id": str(value.get("node_id") or ""),
            "node_ids": list(value.get("node_ids") or []),
            "scopes": [{
                "scope_id": str(scope.get("scope_id") or ""),
                "name": str(scope.get("name") or ""),
                "group_name": str(scope.get("group_name") or ""),
                "panel_ids": list(scope.get("panel_ids") or []),
                "domain_provider_name": str(
                    scope.get("domain_provider_name") or ""
                ),
                "radar_group_id": str(scope.get("radar_group_id") or ""),
                "probe_ids": dict(scope.get("probe_ids") or {}),
                "subscriptions": {
                    str(panel_id): {
                        "radar_group_id": str(
                            (entry or {}).get("radar_group_id") or ""
                        ),
                        "probe_id": str((entry or {}).get("probe_id") or ""),
                        "group_name": str(
                            (entry or {}).get("group_name") or ""
                        ),
                    }
                    for panel_id, entry in dict(
                        scope.get("subscriptions") or {}
                    ).items()
                    if isinstance(entry, dict)
                },
            } for scope in value.get("scopes") or []],
        }

    def sync(self, value: dict[str, Any], *, dry_run: bool) -> dict[str, Any]:
        service = self.services
        store = service.store
        token = str(value.get("api_token") or "").strip()
        if not token:
            raise ValueError("Radar API token is not configured")
        client = service.client_factory(str(value["api_url"]), token)
        identity = client.identity()
        if str(identity.get("role") or "") not in {"user", "root"}:
            raise ValueError("Radar credential cannot manage probe groups")
        node_ids = [
            str(item).strip() for item in value.get("node_ids") or []
            if str(item).strip()
        ]
        if node_ids:
            for node_id in node_ids:
                missing = {"fetch", "xray"} - client.node_probers(node_id)
                if missing:
                    raise ValueError(
                        f"Radar node {node_id} cannot run this shadow group; "
                        "missing installed " + ", ".join(sorted(missing))
                        + " prober(s)"
                    )
        elif not client.nodes_with_prober("fetch"):
            raise ValueError(
                'Radar has no active node with the "fetch" prober; install it '
                "on at least one eligible Radar node before synchronizing subscriptions"
            )
        remote_groups = {
            str(group.get("id") or ""): group for group in client.groups()
        }
        groups_by_name: dict[str, list[str]] = {}
        for group_id, group in remote_groups.items():
            groups_by_name.setdefault(str(group.get("name") or ""), []).append(
                group_id
            )
        remote_probes = {
            str(probe.get("id") or ""): probe for probe in client.probes()
        }
        known_panels = {panel.id: panel for panel in store.panel_configs()}
        actions: list[dict[str, Any]] = []
        for scope in value["scopes"]:
            scope_id = str(scope.get("scope_id") or "")
            subscriptions = dict(scope.get("subscriptions") or {})
            for panel_id in scope.get("panel_ids") or []:
                panel = known_panels.get(str(panel_id))
                if panel is None:
                    actions.append({
                        "action": "skip_missing_panel", "scope_id": scope_id,
                        "panel_id": panel_id,
                    })
                    continue
                subscription_url = store.monitored_subscription_url(panel.id).strip()
                if not subscription_url:
                    actions.append({
                        "action": "skip_no_subscription", "scope_id": scope_id,
                        "panel_id": panel.id,
                    })
                    continue
                entry = dict(subscriptions.get(panel.id) or {})
                group_name = str(
                    entry.get("group_name") or f"{scope_id} / {panel.id}"
                )
                group_id = str(entry.get("radar_group_id") or "")
                probe_id = str(entry.get("probe_id") or "")
                if not group_id or group_id not in remote_groups:
                    matching = groups_by_name.get(group_name, [])
                    if len(matching) == 1:
                        group_id = matching[0]
                        actions.append({
                            "action": "adopt_exact_named_group",
                            "scope_id": scope_id, "panel_id": panel.id,
                            "group_id": group_id,
                        })
                        if not dry_run and node_ids:
                            client.update_group_nodes(group_id, node_ids)
                    else:
                        actions.append({
                            "action": "create_group", "scope_id": scope_id,
                            "panel_id": panel.id, "name": group_name,
                        })
                        if not dry_run:
                            group_id = str(client.create_group(
                                group_name, node_ids=node_ids or None,
                            ).get("id") or "")
                            if not group_id:
                                raise service.error_type(
                                    "Radar did not return a group id for "
                                    f"{scope_id}/{panel.id}"
                                )
                            remote_groups[group_id] = {
                                "id": group_id, "name": group_name,
                            }
                if group_id:
                    group = remote_groups.get(group_id) or {}
                    if str(group.get("name") or "") != group_name:
                        actions.append({
                            "action": "rename_group", "scope_id": scope_id,
                            "panel_id": panel.id, "group_id": group_id,
                            "name": group_name,
                        })
                        if not dry_run:
                            remote_groups[group_id] = (
                                client.rename_group(group_id, group_name)
                                or {"id": group_id, "name": group_name}
                            )
                    group = remote_groups.get(group_id) or {}
                    current_node_ids = {
                        str(item) for item in (
                            group.get("node_ids") or group.get("nodeIds") or []
                        )
                    }
                    if node_ids and (
                        bool(group.get("uses_all_nodes", False))
                        or current_node_ids != set(node_ids)
                    ):
                        actions.append({
                            "action": "pin_group_nodes", "scope_id": scope_id,
                            "panel_id": panel.id, "group_id": group_id,
                            "node_ids": node_ids,
                        })
                        if not dry_run:
                            remote_groups[group_id] = (
                                client.update_group_nodes(group_id, node_ids)
                                or {"id": group_id, "node_ids": node_ids}
                            )
                if probe_id and probe_id in remote_probes:
                    actions.append({
                        "action": "update_subscription", "scope_id": scope_id,
                        "panel_id": panel.id, "probe_id": probe_id,
                    })
                    if not dry_run:
                        client.update_subscription_probe(
                            probe_id, group_id, panel.id, subscription_url,
                            node_ids=node_ids or None,
                        )
                else:
                    actions.append({
                        "action": "create_subscription", "scope_id": scope_id,
                        "panel_id": panel.id,
                    })
                    if not dry_run:
                        probe_id = str(client.create_subscription_probe(
                            group_id, panel.id, subscription_url,
                            node_ids=node_ids or None,
                        ).get("id") or "")
                        if not probe_id:
                            raise service.error_type(
                                f"Radar did not return a probe id for {panel.id}"
                            )
                duplicates: list[str] = []
                for remote_probe in remote_probes.values():
                    params = remote_probe.get("params") or {}
                    managed = (
                        params.get("mehrcontrol")
                        if isinstance(params, dict) else {}
                    )
                    if (
                        str(remote_probe.get("id") or "") != probe_id
                        and str(remote_probe.get("group_id") or "") == group_id
                        and str(remote_probe.get("prober") or "") == "fetch"
                        and isinstance(managed, dict)
                        and managed.get("managed") is True
                        and str(managed.get("panel_id") or "") == panel.id
                        and str(remote_probe.get("status") or "") != "deactivated"
                    ):
                        duplicates.append(str(remote_probe.get("id") or ""))
                for duplicate_id in duplicates:
                    actions.append({
                        "action": "deactivate_duplicate_subscription",
                        "scope_id": scope_id, "panel_id": panel.id,
                        "probe_id": duplicate_id,
                        "retained_probe_id": probe_id,
                    })
                    if not dry_run:
                        client.set_probe_status(duplicate_id, "deactivated")
                entry.update({
                    "radar_group_id": group_id, "probe_id": probe_id,
                    "group_name": group_name,
                })
                subscriptions[panel.id] = entry
            scope["subscriptions"] = subscriptions
            scope["probe_ids"] = {}
            scope["radar_group_id"] = ""
        if not dry_run:
            value["last_sync_at"] = datetime.now(timezone.utc).isoformat()
            value["last_sync_status"] = "ok"
            store.save_controller_setting(service.setting_key, value)
        return {
            "identity": {
                "id": identity.get("id"), "name": identity.get("name"),
                "role": identity.get("role"),
            },
            "dry_run": dry_run,
            "mode": value.get("mode"),
            "actions": actions,
            "configuration": self.public_setting(value),
        }


__all__ = [
    "RadarIntegrationServices", "RadarMonitoringIntegration",
    "RadarScopeDefault",
]
