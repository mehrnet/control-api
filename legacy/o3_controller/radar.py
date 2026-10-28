"""Narrow, ownership-safe Radar subscription monitoring integration.

Radar owns probe execution and history.  MehrControl only owns the mapping
between a customer scope/panel and the Radar objects it created.  This module
therefore never bulk-deletes groups or probes and never changes objects not
recorded in the integration mapping.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


class RadarError(RuntimeError):
    pass


def _subscription_config_address(probe: dict[str, Any]) -> str:
    """Return the customer-facing address embedded in one Xray probe."""
    try:
        outbound = (probe.get("params") or {})["config"]["outbounds"][0]
        settings = outbound.get("settings") or {}
        endpoint = (settings.get("vnext") or settings.get("servers") or [])[0]
        return str(endpoint.get("address") or "").strip()
    except (KeyError, IndexError, TypeError):
        return ""


def subscription_config_metadata(probe: dict[str, Any]) -> dict[str, Any]:
    """Normalize one Radar-materialized Xray probe for MehrControl.

    Radar probe ids are materialization ids and can change whenever a source
    subscription is refreshed.  Monitoring history instead follows the
    durable source/position tuple.  The raw Radar id and content hash remain
    attached as provenance, never as the customer-facing identity.
    """
    source_id = str(probe.get("subscription_source_probe_id") or "").strip()
    order = probe.get("subscription_order")
    position = str(order) if order is not None else str(probe.get("content_hash") or probe.get("id") or "")
    durable_seed = f"{source_id}:{position}"
    config_id = "radar-" + hashlib.sha256(durable_seed.encode()).hexdigest()[:24]

    params = probe.get("params") if isinstance(probe.get("params"), dict) else {}
    config = params.get("config") if isinstance(params.get("config"), dict) else {}
    outbounds = config.get("outbounds") if isinstance(config.get("outbounds"), list) else []
    outbound = next((row for row in outbounds if isinstance(row, dict)), {})
    protocol = str(outbound.get("protocol") or "").lower()
    settings = outbound.get("settings") if isinstance(outbound.get("settings"), dict) else {}
    candidates = settings.get("vnext") or settings.get("servers") or []
    endpoint = next((row for row in candidates if isinstance(row, dict)), {})
    stream = outbound.get("streamSettings") if isinstance(outbound.get("streamSettings"), dict) else {}
    transport = str(stream.get("network") or "").lower()
    security = str(stream.get("security") or "").lower()
    return {
        "config_id": config_id,
        "remark": str(probe.get("name") or "").strip(),
        "protocol": protocol,
        "transport": transport,
        "security": security,
        "endpoint_host": str(endpoint.get("address") or "").strip(),
        "endpoint_port": int(endpoint.get("port") or 0) or None,
        "subscription_index": int(order) if isinstance(order, int) else None,
        "radar_probe_id": str(probe.get("id") or ""),
        "radar_source_probe_id": source_id,
        "content_hash": str(probe.get("content_hash") or ""),
    }


def skipped_subscription_config(probe: dict[str, Any]) -> bool:
    """Exclude subscription decoration and deliberately non-routable rows."""
    address = _subscription_config_address(probe).strip("[]").rstrip(".").lower()
    if not address:
        return False
    if address in {"localhost", "localhost.localdomain", "always.update.please"}:
        return True
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.is_loopback or parsed.is_unspecified


def current_subscription_config_probes(
    probes: list[dict[str, Any]],
    subscriptions: dict[str, tuple[str, str]],
    group_sources: dict[str, list[tuple[str, str]]],
) -> dict[str, str]:
    """Select one live materialization for each subscription position.

    Radar retains old materializations long enough for history and safe
    replacement. They can carry the same source id and subscription order as
    their successor, so importing every active row makes stale credentials
    look like current outages. Prefer exact source provenance, use legacy
    group inference only when that group has no exact rows, and retain the
    newest probe for each source/order tuple.
    """
    exact_groups = {
        str(probe.get("group_id") or "")
        for probe in probes
        if probe.get("content_hash")
        and str(probe.get("subscription_source_probe_id") or "") in subscriptions
    }
    selected: dict[tuple[str, str], tuple[tuple[int, str], str, str]] = {}
    for probe in probes:
        if not probe.get("content_hash"):
            continue
        if str(probe.get("status") or "active") == "deactivated":
            continue
        if probe.get("auto_archived_at") is not None:
            continue
        group_id = str(probe.get("group_id") or "")
        source_id = str(probe.get("subscription_source_probe_id") or "")
        panel_id = subscriptions.get(source_id, ("", ""))[0]
        if not panel_id:
            sources = group_sources.get(group_id) or []
            if group_id in exact_groups or len(sources) != 1:
                continue
            source_id, panel_id = sources[0]
        if skipped_subscription_config(probe):
            continue
        order = probe.get("subscription_order")
        position = str(order) if order is not None else str(probe.get("content_hash") or "")
        probe_id = str(probe.get("id") or "")
        if not probe_id:
            continue
        rank = (int(probe.get("created_at") or 0), probe_id)
        key = (source_id, position)
        if key not in selected or rank > selected[key][0]:
            selected[key] = (rank, probe_id, panel_id)
    return {probe_id: panel_id for _, probe_id, panel_id in selected.values()}


@dataclass(frozen=True)
class RadarClient:
    base_url: str
    token: str
    timeout: int = 15

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        request = urllib.request.Request(
            self.base_url.rstrip("/") + path,
            data=data,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.token}",
                # Radar is behind Cloudflare.  A stable service UA prevents a
                # bot challenge from being mistaken for monitoring failure.
                "User-Agent": "MehrControl/1.0",
                **({"Content-Type": "application/json"} if data is not None else {}),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8"))
            except Exception:
                detail = {}
            raise RadarError(str(detail.get("error") or detail.get("message") or f"Radar returned HTTP {exc.code}")) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RadarError(f"Radar request failed: {exc}") from exc
        try:
            value = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RadarError("Radar returned invalid JSON") from exc
        if not isinstance(value, dict):
            raise RadarError("Radar returned an invalid response")
        return value

    def identity(self) -> dict[str, Any]:
        return self.request("GET", "/v1/accounts/me")

    def groups(self) -> list[dict[str, Any]]:
        return list(self.request("GET", "/v1/probe-groups").get("groups") or [])

    def create_group(self, name: str, *, node_ids: list[str] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": name, "probeCount": 2, "timeoutMs": 12_000,
            "schedule": {"type": "interval", "intervalSeconds": 300},
        }
        if node_ids is not None:
            payload["nodeIds"] = node_ids
        return dict(self.request("POST", "/v1/probe-groups", payload).get("group") or {})

    def update_group_nodes(self, group_id: str, node_ids: list[str]) -> dict[str, Any]:
        return dict(self.request("PATCH", f"/v1/probe-groups/{group_id}", {
            "nodeIds": node_ids,
        }).get("group") or {})

    def rename_group(self, group_id: str, name: str) -> dict[str, Any]:
        return dict(self.request("PATCH", f"/v1/probe-groups/{group_id}", {
            "name": name,
        }).get("group") or {})

    def probes(self) -> list[dict[str, Any]]:
        # Radar's normal UI endpoint is paginated. Import/sync correctness
        # must not silently depend on the first page when a subscription
        # materializes hundreds of configurations.
        probes: list[dict[str, Any]] = []
        offset = 0
        limit = 500
        while True:
            page = self.request("GET", f"/v1/probes?limit={limit}&offset={offset}")
            items = list(page.get("probes") or [])
            probes.extend(item for item in items if isinstance(item, dict))
            total = int(page.get("total") or 0)
            offset += len(items)
            if not items or offset >= total:
                return probes

    def nodes(self) -> list[dict[str, Any]]:
        return list(self.request("GET", "/v1/nodes").get("nodes") or [])

    def checks(self, probe_ids: list[str], *, since_ms: int | None = None,
               latest_only: bool = False) -> list[dict[str, Any]]:
        if not probe_ids:
            return []
        query: dict[str, str] = {"probe_ids": ",".join(probe_ids)}
        if since_ms is not None:
            query["since"] = str(max(0, int(since_ms)))
        if latest_only:
            query["latest_only"] = "1"
        path = "/v1/accounts/me/checks?" + urllib.parse.urlencode(query)
        return list(self.request("GET", path).get("checks") or [])

    def set_probe_status(self, probe_id: str, status: str) -> dict[str, Any]:
        """Transition one probe without touching any other Radar object."""
        return dict(self.request("POST", f"/v1/probes/{probe_id}/status", {
            "status": status,
        }).get("probe") or {"id": probe_id, "status": status})

    def nodes_with_prober(self, prober_id: str) -> list[str]:
        """Return active account nodes that have the required module loaded."""
        nodes = list(self.request("GET", "/v1/nodes").get("nodes") or [])
        ids = [str(node.get("id") or "") for node in nodes
               if str(node.get("status") or "") == "active" and node.get("id")]
        if not ids:
            return []
        inventory = self.request("GET", "/v1/nodes/modules?ids=" + ",".join(ids))
        by_node = inventory.get("nodes") if isinstance(inventory.get("nodes"), dict) else {}
        return [node_id for node_id in ids if any(
            str(module.get("prober_id") or "") == prober_id
            for module in list(by_node.get(node_id) or []) if isinstance(module, dict)
        )]

    def node_public_probers(self, node_id: str) -> set[str]:
        modules = self.request("GET", f"/v1/nodes/{node_id}/modules").get("modules") or []
        return {
            str(module.get("prober_id") or "") for module in modules
            if isinstance(module, dict) and module.get("public") is True
        }

    def node_probers(self, node_id: str) -> set[str]:
        """Installed modules for an account-owned node.

        Public visibility is only an access-control property for strangers.
        MehrControl's private MCI/MTN nodes are owned by this Radar account,
        so their installed modules are the correct capability evidence.
        """
        modules = self.request("GET", f"/v1/nodes/{node_id}/modules").get("modules") or []
        return {
            str(module.get("prober_id") or "") for module in modules
            if isinstance(module, dict) and str(module.get("prober_id") or "")
        }

    def create_subscription_probe(self, group_id: str, panel_id: str, url: str,
                                  *, node_ids: list[str] | None = None) -> dict[str, Any]:
        # The fetch module returns the exact body.  Radar then materializes
        # Xray configurations and runs its native Xray checks for us.
        payload: dict[str, Any] = {
            "groupId": group_id,
            "name": f"MehrControl subscription · {panel_id}",
            "target": url,
            "prober": "fetch",
            "params": {
                "subscription_type": "base64-xray",
                # radar-node's generic fetch prober publishes parsed fields
                # under their requested field name. `decoded` is the raw
                # base64-decoded subscription string consumed by Radar.
                "fields": {"decoded": {"parser": "base64"}},
                "mehrcontrol": {"managed": True, "panel_id": panel_id},
            },
        }
        if node_ids is not None:
            payload["nodeIds"] = node_ids
        value = self.request("POST", "/v1/probes", payload)
        # Radar intentionally returns a compact creation acknowledgement.
        # Do not expect a serialized probe object here.
        probe_id = str(value.get("probe_id") or "")
        return {"id": probe_id} if probe_id else {}

    def update_subscription_probe(self, probe_id: str, group_id: str, panel_id: str, url: str,
                                  *, node_ids: list[str] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "groupId": group_id,
            "name": f"MehrControl subscription · {panel_id}",
            "target": url,
            "params": {
                "subscription_type": "base64-xray",
                "fields": {"decoded": {"parser": "base64"}},
                "mehrcontrol": {"managed": True, "panel_id": panel_id},
            },
        }
        if node_ids is not None:
            payload["nodeIds"] = node_ids
        value = self.request("PATCH", f"/v1/probes/{probe_id}", payload)
        # PATCH currently returns the same compact acknowledgement on Radar
        # deployments; the caller already has the durable probe id.
        return dict(value.get("probe") or {"id": probe_id})
