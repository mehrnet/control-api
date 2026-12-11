"""Cloud server provider connections and normalized read-only inventory."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .proxy import build_proxy_opener, proxy_hint, proxy_value
from .public_ids import allocate_public_id, ensure_public_ids
from .server_contracts import (
    ServerContractError, ServerContractRegistry, contract_fields, option_label, value_at,
)
from .store import Store, utc_now


class ServerProviderError(RuntimeError):
    pass


class ServerProviderValidationError(ServerProviderError):
    def __init__(self, message: str, field_errors: dict[str, str]):
        super().__init__(message)
        self.field_errors = field_errors


class ServerProviderConflictError(ServerProviderError):
    pass


def _looks_like_uuid(value: Any) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def _json_request(url: str, *, headers: dict[str, str] | None = None,
                  form: dict[str, Any] | None = None, json_body: Any = None,
                  method: str | None = None, timeout: int = 20,
                  proxy_url: str | None = None, return_headers: bool = False) -> Any:
    if form is not None and json_body is not None:
        raise ValueError("form and json_body are mutually exclusive")
    body = (urllib.parse.urlencode(form, doseq=True).encode() if form is not None else
            json.dumps(json_body, separators=(",", ":")).encode() if json_body is not None else None)
    request_headers = {"Accept": "application/json", "User-Agent": "o3-controller/1", **(headers or {})}
    if json_body is not None:
        request_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(
        url, data=body, headers=request_headers,
        method=method or ("POST" if body is not None else "GET"),
    )
    try:
        with build_proxy_opener(proxy_url).open(request, timeout=timeout) as response:
            raw = response.read()
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            return (payload, dict(response.headers.items())) if return_headers else payload
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8"))
            error = payload.get("error") if isinstance(payload, dict) else None
            message = ((error.get("message") if isinstance(error, dict) else str(error) if error else None)
                       or (payload.get("message") if isinstance(payload, dict) else None))
        except Exception:
            message = None
        raise ServerProviderError(message or f"Provider returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise ServerProviderError(f"Provider request failed: {exc}") from exc


def _addresses(values: Any) -> list[str]:
    found: list[str] = []
    if isinstance(values, str):
        return [values] if values else []
    if isinstance(values, dict):
        values = values.values()
    if isinstance(values, (list, tuple)):
        for value in values:
            if isinstance(value, str) and value:
                found.append(value)
            elif isinstance(value, dict):
                address = value.get("ip") or value.get("IP") or value.get("address") or value.get("addr")
                if address:
                    found.append(str(address))
    return list(dict.fromkeys(found))


class HetznerCloudAdapter:
    def __init__(self, token: str, request: Callable[..., Any] = _json_request, *, proxy_url: str = ""):
        self.token, self.proxy_url, self.request = token, proxy_url, request

    def inventory(self) -> dict[str, Any]:
        page, servers = 1, []
        while True:
            payload = self.request(
                f"https://api.hetzner.cloud/v1/servers?per_page=50&page={page}",
                headers={"Authorization": f"Bearer {self.token}"},
                proxy_url=self.proxy_url,
            )
            batch = payload.get("servers") or []
            servers.extend(batch)
            next_page = (payload.get("meta") or {}).get("pagination", {}).get("next_page")
            if not next_page or page >= 100:
                break
            page = int(next_page)
        # Pricing is intentionally best-effort: a temporary pricing endpoint
        # failure must never hide otherwise healthy server inventory.  The
        # dedicated endpoint is authoritative for the project owner's
        # currency and VAT; individual server-type rows do not repeat those
        # account-level fields.
        prices: dict[tuple[str, str], dict[str, Any]] = {}
        pricing: dict[str, Any] = {}
        try:
            pricing_payload = self.request(
                "https://api.hetzner.cloud/v1/pricing",
                headers={"Authorization": f"Bearer {self.token}"},
                proxy_url=self.proxy_url,
            )
            pricing = pricing_payload.get("pricing") or pricing_payload
            for server_type in pricing.get("server_types") or []:
                type_name = str(server_type.get("name") or "")
                for price in server_type.get("prices") or []:
                    location = str(price.get("location") or "")
                    if type_name and location:
                        prices[(type_name, location)] = price
        except Exception:
            prices = {}
        normalized = []
        currency = str(pricing.get("currency") or "").strip().upper()
        vat_rate = str(pricing.get("vat_rate") or "").strip()
        for item in servers:
            public_net = item.get("public_net") or {}
            addresses = _addresses([public_net.get("ipv4") or {}, public_net.get("ipv6") or {}])
            server_type = item.get("server_type") or {}
            # Newer Hetzner responses expose location directly and may return
            # ``datacenter: null``. Retain the older nested shape for accounts
            # and fixtures that still use it.
            location_data = item.get("location") or (item.get("datacenter") or {}).get("location") or {}
            if not isinstance(location_data, dict):
                location_data = {"name": str(location_data)}
            location = location_data.get("name") or (item.get("datacenter") or {}).get("name") or ""
            type_name = str(server_type.get("name") or "")
            price = prices.get((type_name, str(location))) or next(
                (candidate for candidate in server_type.get("prices") or []
                 if str(candidate.get("location") or "") == str(location)),
                {},
            )
            hourly = price.get("price_hourly") or {}
            monthly = price.get("price_monthly") or {}
            row_currency = str(price.get("currency") or currency or "").strip().upper()
            normalized.append({
                "id": str(item.get("id") or ""), "name": item.get("name") or str(item.get("id") or "Server"),
                "status": item.get("status") or "unknown", "project_id": "project",
                "location": location, "country": location_data.get("country") or "",
                "type": server_type.get("name") or "",
                "cpu": server_type.get("cores"),
                "memory_gb": server_type.get("memory"),
                "disk_gb": server_type.get("disk"),
                "addresses": addresses,
                "price_hourly": hourly.get("gross") or hourly.get("net"),
                "price_monthly": monthly.get("gross") or monthly.get("net"),
                "price_net_hourly": hourly.get("net"),
                "price_gross_hourly": hourly.get("gross"),
                "price_net_monthly": monthly.get("net"),
                "price_gross_monthly": monthly.get("gross"),
                "currency": row_currency or None,
                "vat_rate": vat_rate or None,
                "price_source": "current_catalog" if price else None,
                "legacy_price_available": False,
                "provider_traffic": {
                    "ingress_bytes": item.get("ingoing_traffic"),
                    "egress_bytes": item.get("outgoing_traffic"),
                    "included_egress_bytes": item.get("included_traffic"),
                    "source": "hetzner_inventory",
                    "scope": "provider_billing_counter",
                },
            })
        return {
            "projects": [{"id": "project", "name": "Token project", "status": "active"}],
            "servers": normalized,
            "pricing": {
                "currency": currency or None,
                "vat_rate": vat_rate or None,
                "source": "hetzner_pricing_api",
                "price_scope": "current_catalog",
                "legacy_price_available": False,
                "available": bool(pricing),
            },
        }

    @staticmethod
    def catalog() -> dict[str, Any]:
        return {"categories": [
            {"id": "servers", "label": "Servers", "icon": "server", "source": "inventory",
             "actions": [
                 {"id": "server.create", "label": "Create server", "scope": "collection", "tone": "primary",
                  "fields": [
                      {"key": "name", "label": "Name", "type": "text", "required": True},
                      {"key": "server_type", "label": "Server type", "type": "text", "required": True},
                      {"key": "image", "label": "Image", "type": "text", "required": True},
                      {"key": "location", "label": "Location", "type": "text"},
                      {"key": "ssh_keys", "label": "SSH key IDs", "type": "text"},
                  ]},
                 {"id": "server.rename", "label": "Rename", "scope": "resource", "fields": [
                     {"key": "name", "label": "New name", "type": "text", "required": True}]},
                 {"id": "server.poweron", "label": "Power on", "scope": "resource"},
                 {"id": "server.poweroff", "label": "Power off", "scope": "resource", "tone": "warning"},
                 {"id": "server.reboot", "label": "Reboot", "scope": "resource", "tone": "warning"},
                 {"id": "server.reset", "label": "Hard reset", "scope": "resource", "tone": "danger"},
                 {"id": "server.delete", "label": "Delete", "scope": "resource", "tone": "danger"},
             ]},
            {"id": "ip_addresses", "label": "IP addresses", "icon": "globe",
             "actions": [
                 {"id": "floating_ip.create", "label": "Create floating IPv4", "scope": "collection"},
                 {"id": "floating_ip.assign", "label": "Assign floating IPv4", "scope": "resource"},
                 {"id": "floating_ip.unassign", "label": "Unassign floating IPv4", "scope": "resource", "tone": "warning"},
                 {"id": "floating_ip.delete", "label": "Delete floating IPv4", "scope": "resource", "tone": "danger"},
                 {"id": "primary_ip.create", "label": "Create primary IPv4", "scope": "resource"},
                 {"id": "primary_ip.assign", "label": "Assign primary IP", "scope": "resource"},
                 {"id": "primary_ip.unassign", "label": "Unassign primary IP", "scope": "resource", "tone": "warning"},
                 {"id": "primary_ip.delete", "label": "Delete primary IP", "scope": "resource", "tone": "danger"},
             ]},
            {"id": "locations", "label": "Locations", "icon": "globe"},
            {"id": "server_types", "label": "Server types", "icon": "cpu"},
            {"id": "images", "label": "Images", "icon": "box"},
            {"id": "networks", "label": "Networks", "icon": "network"},
            {"id": "ssh_keys", "label": "SSH keys", "icon": "key"},
            {"id": "metrics", "label": "Metrics", "icon": "activity", "resource": "server"},
        ], "metrics": {"supported": True, "resource": "server"}}

    def metrics(self, servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Collect metrics for retained inventory without refreshing inventory or pricing."""
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=24)
        query = urllib.parse.urlencode({"type": "cpu,disk,network", "start": start.isoformat(),
                                        "end": end.isoformat(), "step": 300})

        def load(server: dict[str, Any]) -> dict[str, Any]:
            server_id = str(server.get("id") or "")
            try:
                payload = self.request(
                    f"https://api.hetzner.cloud/v1/servers/{urllib.parse.quote(server_id, safe='')}/metrics?{query}",
                    headers={"Authorization": f"Bearer {self.token}"}, proxy_url=self.proxy_url,
                )
                metrics = payload.get("metrics") or {}
                return {"id": server_id, "name": server.get("name") or server_id,
                        "status": server.get("status") or "unknown",
                        "series": metrics.get("time_series") or {},
                        "period_started_at": metrics.get("start") or start.isoformat(),
                        "period_ended_at": metrics.get("end") or end.isoformat()}
            except Exception as exc:
                return {"id": server_id, "name": server.get("name") or server_id,
                        "status": server.get("status") or "unknown", "_error": str(exc)[:1000]}

        candidates = [server for server in servers if str(server.get("id") or "")]
        if not candidates:
            return []
        with ThreadPoolExecutor(max_workers=min(6, len(candidates))) as pool:
            return list(pool.map(load, candidates))

    def resources(self, category: str) -> list[dict[str, Any]]:
        if category == "metrics":
            raise ServerProviderError("Hetzner metrics are refreshed from retained inventory in the background")
        endpoints = {
            "locations": ("locations", "locations"),
            "server_types": ("server_types?per_page=50", "server_types"),
            "images": ("images?type=system&per_page=50", "images"),
            "networks": ("networks?per_page=50", "networks"),
            "ssh_keys": ("ssh_keys?per_page=50", "ssh_keys"),
            "floating_ips": ("floating_ips?per_page=50", "floating_ips"),
            "primary_ips": ("primary_ips?per_page=50", "primary_ips"),
        }
        if category not in endpoints:
            raise ServerProviderError(f"Unsupported Hetzner resource category: {category}")
        endpoint, key = endpoints[category]
        payload = self.request(
            "https://api.hetzner.cloud/v1/" + endpoint,
            headers={"Authorization": f"Bearer {self.token}"}, proxy_url=self.proxy_url,
        )
        return payload.get(key) or []

    def action(self, action: str, data: dict[str, Any]) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.token}"}
        server_id = str(data.get("resource_id") or data.get("server_id") or "").strip()
        payload = {key: value for key, value in data.items() if key not in {"resource_id", "server_id"}}
        if action == "server.create":
            if isinstance(payload.get("ssh_keys"), str):
                payload["ssh_keys"] = [value.strip() for value in payload["ssh_keys"].split(",") if value.strip()]
            return self.request("https://api.hetzner.cloud/v1/servers", headers=headers,
                                json_body=payload, method="POST", proxy_url=self.proxy_url)
        if action == "ssh_key.import":
            return self.request("https://api.hetzner.cloud/v1/ssh_keys", headers=headers,
                                json_body={"name": payload.get("name"),
                                           "public_key": payload.get("public_key")},
                                method="POST", proxy_url=self.proxy_url)
        if action == "floating_ip.create":
            location = str(data.get("home_location") or data.get("location") or "").strip()
            if not location:
                raise ServerProviderError("A home location is required for a floating IP")
            body = {"type": "ipv4", "home_location": location}
            if data.get("description"):
                body["description"] = str(data["description"])
            if data.get("labels"):
                body["labels"] = data["labels"]
            return self.request("https://api.hetzner.cloud/v1/floating_ips", headers=headers,
                                json_body=body, method="POST", proxy_url=self.proxy_url)
        if not server_id:
            raise ServerProviderError("Server ID is required")
        base = "https://api.hetzner.cloud/v1/servers/" + urllib.parse.quote(server_id, safe="")
        if action == "server.rename":
            return self.request(base, headers=headers, json_body={"name": payload.get("name")},
                                method="PUT", proxy_url=self.proxy_url)
        if action == "server.delete":
            return self.request(base, headers=headers, method="DELETE", proxy_url=self.proxy_url)
        if action in {"floating_ip.assign", "floating_ip.unassign", "floating_ip.delete"}:
            floating_id = str(data.get("floating_ip_id") or data.get("ip_id") or "").strip()
            if not floating_id:
                raise ServerProviderError("Floating IP ID is required")
            floating_base = "https://api.hetzner.cloud/v1/floating_ips/" + urllib.parse.quote(floating_id, safe="")
            if action == "floating_ip.delete":
                return self.request(floating_base, headers=headers, method="DELETE", proxy_url=self.proxy_url)
            endpoint = "assign" if action == "floating_ip.assign" else "unassign"
            body = {} if endpoint == "unassign" else {"server": int(server_id)}
            return self.request(floating_base + "/actions/" + endpoint, headers=headers,
                                json_body=body, method="POST", proxy_url=self.proxy_url)
        if action in {"primary_ip.create", "primary_ip.assign", "primary_ip.unassign", "primary_ip.delete"}:
            primary_id = str(data.get("primary_ip_id") or data.get("ip_id") or "").strip()
            if action == "primary_ip.create":
                location = str(data.get("home_location") or data.get("location") or "").strip()
                if not location:
                    raise ServerProviderError("A home location is required for a primary IP")
                body = {"type": str(data.get("type") or "ipv4"), "assignee_type": "server",
                        "assignee_id": int(server_id), "home_location": location,
                        "auto_delete": bool(data.get("auto_delete", False))}
                if data.get("description"):
                    body["description"] = str(data["description"])
                return self.request("https://api.hetzner.cloud/v1/primary_ips", headers=headers,
                                    json_body=body, method="POST", proxy_url=self.proxy_url)
            if not primary_id:
                raise ServerProviderError("Primary IP ID is required")
            primary_base = "https://api.hetzner.cloud/v1/primary_ips/" + urllib.parse.quote(primary_id, safe="")
            if action == "primary_ip.delete":
                return self.request(primary_base, headers=headers, method="DELETE", proxy_url=self.proxy_url)
            endpoint = "assign" if action == "primary_ip.assign" else "unassign"
            body = {} if endpoint == "unassign" else {"assignee_type": "server", "assignee_id": int(server_id)}
            return self.request(primary_base + "/actions/" + endpoint, headers=headers,
                                json_body=body, method="POST", proxy_url=self.proxy_url)
        action_name = {"server.poweron": "poweron", "server.poweroff": "poweroff",
                       "server.reboot": "reboot", "server.reset": "reset"}.get(action)
        if not action_name:
            raise ServerProviderError(f"Unsupported Hetzner action: {action}")
        return self.request(base + "/actions/" + action_name, headers=headers, json_body={}, method="POST",
                            proxy_url=self.proxy_url)


class OpenStackAdapter:
    """Keystone v3 + Nova adapter with regional service-catalog discovery."""

    # OpenStack region and availability-zone names are intentionally opaque;
    # neither API guarantees a geographic country.  Provider-owned identity
    # endpoints are a stronger signal than guessing from a VM address and do
    # not introduce a third-party lookup dependency on the inventory path.
    _PROVIDER_COUNTRIES = {
        "infomaniak.cloud": "CH",
    }

    def __init__(self, config: dict[str, Any], credentials: dict[str, Any],
                 request: Callable[..., Any] = _json_request, *, proxy_url: str = ""):
        self.config, self.credentials = config, credentials
        self.proxy_url, self.request = proxy_url, request
        self._provisioning_auth: tuple[str, dict[str, Any]] | None = None
        self._provisioning_auth_lock = threading.Lock()

    def _provisioning_session(self) -> tuple[str, dict[str, Any]]:
        if self._provisioning_auth is not None:
            return self._provisioning_auth
        with self._provisioning_auth_lock:
            if self._provisioning_auth is None:
                self._provisioning_auth = self._auth()
        return self._provisioning_auth

    def _auth_urls(self) -> list[str]:
        auth_url = str(self.config.get("auth_url") or "").strip().rstrip("/")
        if not auth_url:
            raise ServerProviderError("OpenStack Keystone URL is required")
        parsed = urllib.parse.urlsplit(auth_url)
        path = parsed.path.rstrip("/")
        if path:
            return [auth_url if path.endswith("/v3") else auth_url + "/v3"]
        # OpenStack deployments expose Keystone either directly at /v3 or
        # behind the conventional /identity/v3 service prefix.  A bare host is
        # ambiguous, so try the service-prefixed endpoint first and retain the
        # direct endpoint as a compatibility fallback.
        return [auth_url + "/identity/v3", auth_url + "/v3"]

    def _auth(self) -> tuple[str, dict[str, Any]]:
        auth_type = str(self.config.get("auth_type") or "application_credential")
        if auth_type == "application_credential":
            identity = {"methods": ["application_credential"], "application_credential": {
                "id": self.config.get("application_credential_id"),
                "secret": self.credentials.get("application_credential_secret"),
            }}
            auth: dict[str, Any] = {"identity": identity}
        elif auth_type == "password":
            user_domain = self.config.get("user_domain") or "Default"
            project_domain = self.config.get("project_domain") or "Default"
            identity = {"methods": ["password"], "password": {"user": {
                "name": self.config.get("username"), "password": self.credentials.get("password"),
                "domain": {"id" if _looks_like_uuid(user_domain) else "name": user_domain},
            }}}
            project: dict[str, Any] = {}
            if self.config.get("project_id"):
                project["id"] = self.config["project_id"]
            else:
                project.update({"name": self.config.get("project_name"),
                                "domain": {"id" if _looks_like_uuid(project_domain) else "name": project_domain}})
            auth = {"identity": identity, "scope": {"project": project}}
        else:
            raise ServerProviderError("OpenStack auth type must be application_credential or password")

        def authenticate(candidate_auth: dict[str, Any]) -> tuple[str, dict[str, Any], str]:
            errors: list[str] = []
            for auth_url in self._auth_urls():
                try:
                    response = self.request(auth_url + "/auth/tokens", json_body={"auth": candidate_auth},
                                            method="POST", proxy_url=self.proxy_url, return_headers=True)
                    payload, headers = response if isinstance(response, tuple) else (response, {})
                    token = next((value for key, value in headers.items()
                                  if key.lower() == "x-subject-token"), "")
                    if not token:
                        raise ServerProviderError("OpenStack did not return X-Subject-Token")
                    return token, payload.get("token") or {}, auth_url
                except ServerProviderError as exc:
                    errors.append(f"{auth_url}: {exc}")
            raise ServerProviderError("OpenStack authentication failed at all candidate endpoints: "
                                      + "; ".join(errors))

        scoped_error: ServerProviderError | None = None
        try:
            token, token_data, _ = authenticate(auth)
            return token, token_data
        except ServerProviderError as exc:
            if auth_type != "password":
                raise
            scoped_error = exc

        # Password credentials may be valid while the supplied project name is
        # stale or mistaken (for example an account/user identifier). Discover
        # projects with an unscoped token and retry only when the target can be
        # selected without ambiguity.
        unscoped = {"identity": auth["identity"]}
        try:
            unscoped_token, _, auth_url = authenticate(unscoped)
            project_payload = self.request(auth_url + "/auth/projects",
                                           headers={"X-Auth-Token": unscoped_token},
                                           proxy_url=self.proxy_url)
        except ServerProviderError:
            raise scoped_error
        projects = [item for item in project_payload.get("projects") or [] if isinstance(item, dict)]
        requested = str(self.config.get("project_id") or self.config.get("project_name") or "").strip()
        matches = [item for item in projects if requested and requested in {
            str(item.get("id") or ""), str(item.get("name") or "")
        }]
        selected = matches[0] if len(matches) == 1 else projects[0] if len(projects) == 1 else None
        if selected is None:
            names = ", ".join(str(item.get("name") or item.get("id") or "unknown") for item in projects[:10])
            suffix = f" Available projects: {names}." if names else " No accessible projects were found."
            raise ServerProviderError("OpenStack credentials are valid, but the project scope is invalid or ambiguous."
                                      + suffix) from scoped_error
        discovered_auth = dict(unscoped)
        discovered_auth["scope"] = {"project": {"id": str(selected.get("id") or "")}}
        token, token_data, _ = authenticate(discovered_auth)
        return token, token_data

    def _endpoints(self, token_data: dict[str, Any], service_type: str) -> list[dict[str, str]]:
        interface = str(self.config.get("interface") or "public")
        allowed = {str(value).strip() for value in self.config.get("region_allowlist") or [] if str(value).strip()}
        found = []
        for service in token_data.get("catalog") or []:
            if service.get("type") != service_type:
                continue
            for endpoint in service.get("endpoints") or []:
                region = str(endpoint.get("region_id") or endpoint.get("region") or "default")
                if endpoint.get("interface") == interface and (not allowed or region in allowed):
                    found.append({"region": region, "url": str(endpoint.get("url") or "").rstrip("/")})
        return found

    def _provider_country(self, endpoint_url: str = "") -> str:
        for value in (self.config.get("auth_url"), endpoint_url):
            hostname = (urllib.parse.urlsplit(str(value or "")).hostname or "").lower()
            for suffix, country in self._PROVIDER_COUNTRIES.items():
                if hostname == suffix or hostname.endswith("." + suffix):
                    return country
        return ""

    def _compute_servers(self, token: str, endpoint: dict[str, str], project: dict[str, Any],
                         flavors: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        payload = self.request(endpoint["url"] + "/servers/detail", headers={"X-Auth-Token": token},
                               proxy_url=self.proxy_url)
        # Flavor discovery is deliberately never performed on this request
        # path. The controller supplies a persistent, asynchronously refreshed
        # regional catalog. A missing cache degrades enrichment instead of
        # turning a user inventory request into another OpenStack round trip.
        flavors = flavors or {}
        normalized = []
        for item in payload.get("servers") or []:
            addresses = []
            for values in (item.get("addresses") or {}).values():
                addresses.extend(_addresses(values))
            flavor_ref = item.get("flavor") or {}
            if not isinstance(flavor_ref, dict):
                flavor_ref = {"id": flavor_ref}
            flavor_id = str(flavor_ref.get("id") or item.get("flavorRef") or "")
            # Embedded values describe the server as provisioned and therefore
            # take precedence over a mutable flavor catalog entry.
            flavor = {**flavors.get(flavor_id, {}), **flavor_ref}
            ram_mb = flavor.get("ram")
            try:
                memory_gb = float(ram_mb) / 1024 if ram_mb not in (None, "") else None
                if memory_gb is not None and memory_gb.is_integer():
                    memory_gb = int(memory_gb)
            except (TypeError, ValueError):
                memory_gb = None
            region = str(endpoint.get("region") or "default")
            availability_zone = str(
                item.get("OS-EXT-AZ:availability_zone")
                or item.get("availability_zone")
                or item.get("availabilityZone")
                or ""
            ).strip()
            # The conventional `nova` AZ is not a useful physical location;
            # retain it as metadata while keeping the service-catalog region
            # as the operator-facing location.
            location = availability_zone if availability_zone and availability_zone.lower() != "nova" else region
            country = str(item.get("country") or item.get("country_code") or "").strip().upper()
            if not country:
                country = self._provider_country(endpoint.get("url") or "")
            normalized.append({
                "id": f"{region}:{project.get('id') or 'project'}:{item.get('id')}",
                "provider_id": str(item.get("id") or ""), "name": item.get("name") or str(item.get("id")),
                "status": str(item.get("status") or "unknown").lower(),
                "project_id": f"{region}:{project.get('id') or 'project'}",
                "region": region, "location": location, "country": country,
                "availability_zone": availability_zone, "addresses": addresses,
                "type": flavor.get("original_name") or flavor.get("name") or flavor_id,
                "cpu": flavor.get("vcpus") if flavor.get("vcpus") is not None else flavor.get("cores"),
                "memory_gb": memory_gb,
                "disk_gb": flavor.get("disk"),
                "flavor": flavor, "created": item.get("created"), "updated": item.get("updated"),
            })
        return normalized

    def inventory(self, *, flavor_cache: dict[str, list[dict[str, Any]]] | None = None) -> dict[str, Any]:
        token, token_data = self._auth()
        endpoints = self._endpoints(token_data, "compute")
        if not endpoints:
            raise ServerProviderError("OpenStack service catalog has no matching Compute endpoints")
        project = token_data.get("project") or {"id": "project", "name": "Scoped project"}
        servers, errors = [], []
        with ThreadPoolExecutor(max_workers=min(8, len(endpoints))) as pool:
            futures = []
            for endpoint in endpoints:
                regional = {
                    str(flavor.get("id")): flavor
                    for flavor in (flavor_cache or {}).get(endpoint["region"], [])
                    if isinstance(flavor, dict) and flavor.get("id") not in (None, "")
                }
                futures.append((endpoint, pool.submit(
                    self._compute_servers, token, endpoint, project, regional,
                )))
            for endpoint, future in futures:
                try:
                    servers.extend(future.result())
                except Exception as exc:
                    errors.append({"region": endpoint["region"], "error": str(exc)[:500]})
        if errors and len(errors) == len(endpoints):
            raise ServerProviderError("All OpenStack regions failed inventory discovery")
        projects = [{"id": f"{endpoint['region']}:{project.get('id') or 'project'}",
                     "project_id": project.get("id") or "project", "name": project.get("name") or "Scoped project",
                     "region": endpoint["region"], "status": "active"} for endpoint in endpoints]
        return {"regions": sorted({endpoint["region"] for endpoint in endpoints}), "projects": projects,
                "servers": servers, "partial_errors": errors}

    def refresh_flavors(self) -> dict[str, Any]:
        """Fetch exact regional flavor payloads for the background cache worker."""
        token, token_data = self._auth()
        endpoints = self._endpoints(token_data, "compute")
        if not endpoints:
            raise ServerProviderError("OpenStack service catalog has no matching Compute endpoints")

        def load(endpoint: dict[str, str]) -> list[dict[str, Any]]:
            payload = self.request(
                endpoint["url"] + "/flavors/detail",
                headers={"X-Auth-Token": token}, proxy_url=self.proxy_url,
            )
            return [dict(item) for item in payload.get("flavors") or [] if isinstance(item, dict)]

        regions: dict[str, list[dict[str, Any]]] = {}
        errors: list[dict[str, str]] = []
        with ThreadPoolExecutor(max_workers=min(8, len(endpoints))) as pool:
            futures = [(endpoint, pool.submit(load, endpoint)) for endpoint in endpoints]
            for endpoint, future in futures:
                try:
                    regions[endpoint["region"]] = future.result()
                except Exception as exc:
                    errors.append({"region": endpoint["region"], "error": str(exc)[:500]})
        if errors and len(errors) == len(endpoints):
            raise ServerProviderError("All OpenStack regions failed flavor discovery")
        return {"regions": regions, "partial_errors": errors}

    def catalog(self) -> dict[str, Any]:
        _, token_data = self._provisioning_session()
        service_types = {service.get("type") for service in token_data.get("catalog") or []}
        return {"categories": [
            {"id": "regions", "label": "Regions", "icon": "globe", "source": "inventory"},
            {"id": "projects", "label": "Projects", "icon": "box", "source": "inventory"},
            {"id": "servers", "label": "Servers", "icon": "server", "source": "inventory",
             "actions": [
                 {"id": "server.create", "label": "Create server", "scope": "collection", "tone": "primary",
                  "fields": [{"key": "region", "label": "Region", "type": "text", "required": True},
                             {"key": "name", "label": "Name", "type": "text", "required": True},
                             {"key": "imageRef", "label": "Image ID", "type": "text", "required": True},
                             {"key": "flavorRef", "label": "Flavor ID", "type": "text", "required": True},
                             {"key": "network", "label": "Network UUID", "type": "text"},
                             {"key": "key_name", "label": "SSH key name", "type": "text"}]},
                 {"id": "server.rename", "label": "Rename", "scope": "resource",
                  "fields": [{"key": "name", "label": "New name", "type": "text", "required": True}]},
                 {"id": "server.start", "label": "Start", "scope": "resource"},
                 {"id": "server.stop", "label": "Stop", "scope": "resource", "tone": "warning"},
                 {"id": "server.reboot", "label": "Reboot", "scope": "resource", "tone": "warning"},
                 {"id": "server.delete", "label": "Delete", "scope": "resource", "tone": "danger"}]},
            {"id": "flavors", "label": "Flavors", "icon": "cpu"},
            *([{"id": "images", "label": "Images", "icon": "box"}] if "image" in service_types else []),
            *([{"id": "networks", "label": "Networks", "icon": "network"}] if "network" in service_types else []),
            {"id": "keypairs", "label": "SSH keys", "icon": "key"},
        ], "metrics": {"supported": bool({"metric", "metering"} & service_types),
                        "reason": "Requires a Keystone-advertised metric service"}}

    def _regional_endpoint(self, token_data: dict[str, Any], service_type: str, region: str) -> str:
        endpoints = self._endpoints(token_data, service_type)
        match = next((item for item in endpoints if item["region"] == region), None)
        if not match:
            raise ServerProviderError(f"No {service_type} endpoint is available in region {region}")
        return match["url"]

    def resources(self, category: str) -> list[dict[str, Any]]:
        # Catalog hydration creates one short-lived adapter and calls catalog()
        # before loading its option sources. Reuse that Keystone token and
        # service catalog across the bounded hydration workers.
        token, token_data = self._provisioning_session()
        if category == "regions":
            return [{"id": item["region"], "name": item["region"], "status": "available"}
                    for item in self._endpoints(token_data, "compute")]
        results = []
        service, suffix, key = {
            "keypairs": ("compute", "/os-keypairs", "keypairs"),
            "images": ("image", "/v2/images", "images"),
            "networks": ("network", "/v2.0/networks", "networks"),
        }.get(category, (None, None, None))
        if category == "flavors":
            service, suffix, key = "compute", "/flavors/detail", "flavors"
        if not service:
            raise ServerProviderError(f"Unsupported OpenStack resource category: {category}")
        for endpoint in self._endpoints(token_data, service):
            payload = self.request(endpoint["url"] + suffix, headers={"X-Auth-Token": token},
                                   proxy_url=self.proxy_url)
            for item in payload.get(key) or []:
                value = item.get("keypair") if isinstance(item, dict) and isinstance(item.get("keypair"), dict) else item
                if isinstance(value, dict):
                    results.append({**value, "region": endpoint["region"]})
        return results

    def action(self, action: str, data: dict[str, Any]) -> dict[str, Any]:
        token, token_data = self._auth()
        region = str(data.get("region") or "").strip()
        endpoint = self._regional_endpoint(token_data, "compute", region)
        headers = {"X-Auth-Token": token, "OpenStack-API-Version": "compute 2.79"}
        resource_id = str(data.get("resource_id") or data.get("server_id") or "").strip()
        if action == "server.create":
            server = {key: value for key, value in data.items()
                      if key in {"name", "imageRef", "flavorRef", "key_name", "user_data"} and value not in (None, "")}
            if data.get("network"):
                server["networks"] = [{"uuid": data["network"]}]
            return self.request(endpoint + "/servers", headers=headers, json_body={"server": server},
                                method="POST", proxy_url=self.proxy_url)
        if action == "ssh_key.import":
            keypair = {key: data.get(key) for key in ("name", "public_key") if data.get(key)}
            return self.request(endpoint + "/os-keypairs", headers=headers,
                                json_body={"keypair": keypair}, method="POST", proxy_url=self.proxy_url)
        if not resource_id:
            raise ServerProviderError("Server ID is required")
        base = endpoint + "/servers/" + urllib.parse.quote(resource_id, safe="")
        if action == "server.rename":
            return self.request(base, headers=headers, json_body={"server": {"name": data.get("name")}},
                                method="PUT", proxy_url=self.proxy_url)
        if action == "server.delete":
            return self.request(base, headers=headers, method="DELETE", proxy_url=self.proxy_url)
        body = {"server.start": {"os-start": None}, "server.stop": {"os-stop": None},
                "server.reboot": {"reboot": {"type": "SOFT"}}}.get(action)
        if body is None:
            raise ServerProviderError(f"Unsupported OpenStack action: {action}")
        return self.request(base + "/action", headers=headers, json_body=body, method="POST",
                            proxy_url=self.proxy_url)


class GcoreCloudAdapter:
    def __init__(self, token: str, project_id: str = "", request: Callable[..., Any] = _json_request, *,
                 proxy_url: str = ""):
        self.token, self.project_id, self.proxy_url, self.request = token, project_id, proxy_url, request

    def inventory(self) -> dict[str, Any]:
        payload = self.request(
            "https://api.gcore.com/cloud/v1/projects?limit=1000",
            headers={"Authorization": f"apikey {self.token}"},
            proxy_url=self.proxy_url,
        )
        projects = payload.get("results") or []
        if self.project_id:
            projects = [item for item in projects if str(item.get("id")) == self.project_id]
            if not projects:
                raise ServerProviderError("Configured Gcore project ID was not found")
        return {
            "projects": [{"id": str(item.get("id") or ""), "name": item.get("name") or str(item.get("id")),
                          "status": str(item.get("state") or "unknown").lower()} for item in projects],
            "servers": [],
            "note": "Project discovery is available; regional instance discovery is added after a project and region are selected.",
        }

    @staticmethod
    def catalog() -> dict[str, Any]:
        return {"categories": [
            {"id": "projects", "label": "Projects", "icon": "box", "source": "inventory"},
        ], "metrics": {"supported": False, "reason": "Select a Gcore project and region first"}}


class NetlenAdapter:
    """Netlen API v2 adapter with bounded server-detail hydration."""
    base = "https://api.netlen.com.tr/v2"

    def __init__(self, token: str, request: Callable[..., Any] = _json_request, *, proxy_url: str = ""):
        self.token, self.proxy_url, self.request = token, proxy_url, request

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    @staticmethod
    def _data(payload: Any) -> Any:
        return payload.get("data") if isinstance(payload, dict) and "data" in payload else payload

    def _get(self, path: str) -> Any:
        return self._data(self.request(self.base + path, headers=self.headers, proxy_url=self.proxy_url))

    @staticmethod
    def _server(item: dict[str, Any], locations: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
        specs, network = item.get("specs") or {}, item.get("network") or {}
        billing, plan = item.get("billing") or {}, item.get("plan") or {}
        location = (locations or {}).get(str(item.get("location_id") or ""), {})
        addresses = _addresses([network.get("ipv4") or {}, network.get("ipv6") or {},
                                network.get("extra_ips") or []])
        status = item.get("power_state") or item.get("status") or "unknown"
        return {
            "id": str(item.get("id") or ""),
            "name": item.get("name") or str(item.get("id") or "Server"),
            "status": str(status).lower(), "project_id": "account",
            "location": location.get("name") or location.get("city") or str(item.get("location_id") or ""),
            "country": location.get("country") or location.get("country_code") or "",
            "type": plan.get("name") or "", "cpu": specs.get("cpu_cores"),
            "memory_gb": (float(specs["ram_mb"]) / 1024 if specs.get("ram_mb") is not None else None),
            "disk_gb": specs.get("storage_gb"), "addresses": addresses,
            "os": item.get("os"), "created_at": item.get("created_at"),
            "price_monthly": billing.get("amount") if billing.get("cycle") == "monthly" else None,
            "price_yearly": billing.get("amount") if billing.get("cycle") == "yearly" else None,
            "currency": billing.get("currency"), "billing_cycle": billing.get("cycle"),
            "deletable": billing.get("deletable"), "price_source": "account_billing",
        }

    def inventory(self) -> dict[str, Any]:
        page, listed = 1, []
        while page <= 100:
            payload = self.request(f"{self.base}/servers?page={page}&per_page=100",
                                   headers=self.headers, proxy_url=self.proxy_url)
            listed.extend(item for item in payload.get("data") or [] if isinstance(item, dict))
            pagination = (payload.get("meta") or {}).get("pagination") or {}
            if page >= int(pagination.get("total_pages") or page):
                break
            page += 1

        def hydrate(item: dict[str, Any]) -> dict[str, Any]:
            server_id = urllib.parse.quote(str(item.get("id") or ""), safe="")
            if not server_id:
                return item
            try:
                detail = self._get(f"/servers/{server_id}")
                return detail if isinstance(detail, dict) else item
            except ServerProviderError:
                return item

        try:
            location_rows = self._get("/locations")
            locations = {str(item.get("id") or ""): item for item in location_rows
                         if isinstance(item, dict) and item.get("id") not in (None, "")}
        except ServerProviderError:
            locations = {}
        if listed:
            with ThreadPoolExecutor(max_workers=min(8, len(listed))) as pool:
                details = list(pool.map(hydrate, listed))
        else:
            details = []
        return {"projects": [{"id": "account", "name": "Netlen account", "status": "active"}],
                "servers": [self._server(item, locations) for item in details]}

    @staticmethod
    def catalog() -> dict[str, Any]:
        return {"categories": [
            {"id": "servers", "label": "Servers", "icon": "server", "source": "inventory",
             "actions": [
                 {"id": "server.create", "label": "Create server", "scope": "collection", "tone": "primary"},
                 {"id": "server.rename", "label": "Rename", "scope": "resource"},
                 {"id": "server.start", "label": "Start", "scope": "resource"},
                 {"id": "server.stop", "label": "Stop", "scope": "resource", "tone": "warning"},
                 {"id": "server.reboot", "label": "Reboot", "scope": "resource", "tone": "warning"},
                 {"id": "server.delete", "label": "Delete", "scope": "resource", "tone": "danger"},
             ]},
            {"id": "locations", "label": "Locations", "icon": "globe"},
            {"id": "plans", "label": "Server plans", "icon": "cpu"},
            {"id": "operating_systems", "label": "Operating systems", "icon": "box"},
            {"id": "ssh_keys", "label": "SSH keys", "icon": "key"},
            {"id": "billing_cycles", "label": "Billing cycles", "icon": "box"},
        ], "metrics": {"supported": False, "reason": "Netlen metrics are loaded on demand per server"}}

    def resources(self, category: str) -> list[dict[str, Any]]:
        if category == "billing_cycles":
            return [{"id": "monthly", "name": "Monthly"}, {"id": "yearly", "name": "Yearly"}]
        path = {"locations": "/locations", "plans": "/plans",
                "operating_systems": "/operating-systems", "ssh_keys": "/ssh-keys"}.get(category)
        if not path:
            raise ServerProviderError(f"Unsupported Netlen resource category: {category}")
        payload = self._get(path)
        if not isinstance(payload, list):
            raise ServerProviderError(f"Netlen did not return {category}")
        return [dict(item) for item in payload if isinstance(item, dict)]

    def action(self, action: str, data: dict[str, Any]) -> dict[str, Any]:
        server_id = urllib.parse.quote(str(data.get("resource_id") or data.get("server_id") or ""), safe="")
        if action == "server.create":
            body = {key: value for key, value in data.items() if not key.startswith("_") and value not in (None, "")}
            for key in ("location_id", "plan_id", "os_version_id", "ipv4_count", "ipv6_count"):
                if key in body:
                    body[key] = int(body[key])
            headers = {**self.headers, "Idempotency-Key": str(data.get("_idempotency_key") or uuid.uuid4())}
            return self._data(self.request(self.base + "/servers", headers=headers, json_body=body,
                                           method="POST", proxy_url=self.proxy_url))
        if not server_id:
            raise ServerProviderError("Server ID is required")
        base = f"{self.base}/servers/{server_id}"
        if action == "server.rename":
            return self._data(self.request(base, headers=self.headers, json_body={"name": data.get("name")},
                                           method="PATCH", proxy_url=self.proxy_url))
        if action == "server.delete":
            return self._data(self.request(base, headers=self.headers, method="DELETE", proxy_url=self.proxy_url))
        verb = {"server.start": "start", "server.stop": "stop", "server.reboot": "reboot"}.get(action)
        if not verb:
            raise ServerProviderError(f"Unsupported Netlen action: {action}")
        return self._data(self.request(f"{base}/actions/{verb}", headers=self.headers,
                                       json_body={}, method="POST", proxy_url=self.proxy_url))


class GcoreHostingAdapter:
    """Gcore Hosting's ISPsystem/BILLmanager interface (not Gcore Cloud)."""

    def __init__(self, config: dict[str, Any], credentials: dict[str, Any],
                 request: Callable[..., Any] = _json_request, *, proxy_url: str = ""):
        self.endpoint = str(config.get("manager_url") or "https://hosting.gcore.com/billmgr").rstrip("/")
        self.username = str(config.get("username") or "")
        self.password = str(credentials.get("password") or "")
        self.proxy_url, self.request = proxy_url, request

    def _authenticate(self) -> str:
        payload = self.request(self.endpoint, form={"out": "json", "func": "auth",
                               "username": self.username, "password": self.password},
                               proxy_url=self.proxy_url)
        if isinstance(payload, dict) and payload.get("error"):
            error = payload.get("error")
            raise ServerProviderError(str(error.get("msg") if isinstance(error, dict) else error))

        def session(value: Any) -> str:
            if isinstance(value, dict):
                for key in ("auth", "session", "session_id"):
                    if value.get(key):
                        return str(value[key])
                for nested in value.values():
                    found = session(nested)
                    if found:
                        return found
            return ""

        token = session(payload)
        if not token:
            raise ServerProviderError("Gcore Hosting did not return a BILLmanager session")
        return token

    def _call(self, session: str, func: str, **values: Any) -> Any:
        payload = self.request(self.endpoint, form={"out": "json", "func": func,
                               "auth": session, **values},
                               proxy_url=self.proxy_url)
        if isinstance(payload, dict) and payload.get("error"):
            error = payload.get("error")
            raise ServerProviderError(str(error.get("msg") if isinstance(error, dict) else error))
        return payload

    @staticmethod
    def _rows(payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, list):
            return [dict(item) for item in payload if isinstance(item, dict)]
        if not isinstance(payload, dict):
            return []
        for key in ("elem", "items", "data", "list", "vds", "dedic"):
            value = payload.get(key)
            if isinstance(value, list):
                return [dict(item) for item in value if isinstance(item, dict)]
            if isinstance(value, dict):
                nested = GcoreHostingAdapter._rows(value)
                if nested:
                    return nested
        for value in payload.values():
            if isinstance(value, dict):
                nested = GcoreHostingAdapter._rows(value)
                if nested:
                    return nested
        return []

    def inventory(self) -> dict[str, Any]:
        session = self._authenticate()
        servers, errors = [], []
        for func, kind in (("vds", "VPS"), ("dedic", "Dedicated")):
            try:
                rows = self._rows(self._call(session, func))
            except ServerProviderError as exc:
                errors.append({"function": func, "error": str(exc)[:500]})
                continue
            for item in rows:
                servers.append({
                    "id": str(item.get("id") or item.get("elid") or ""),
                    "name": item.get("name") or item.get("domain") or item.get("ip") or kind,
                    "status": str(item.get("status") or item.get("state") or "unknown").lower(),
                    "project_id": "hosting", "type": item.get("pricelist") or item.get("tarif") or kind,
                    "location": item.get("datacenter") or item.get("location") or "",
                    "country": item.get("country") or "",
                    "addresses": _addresses(item.get("ip") or item.get("ips") or item.get("ip_addr") or []),
                    "metadata": {"manager": "BILLmanager", "service": kind},
                })
        return {"projects": [{"id": "hosting", "name": "Gcore Hosting", "status": "active"}],
                "servers": servers, "partial_errors": errors}

    @staticmethod
    def catalog() -> dict[str, Any]:
        return {"categories": [{"id": "servers", "label": "Servers", "icon": "server",
                                "source": "inventory", "actions": []}],
                "metrics": {"supported": False,
                            "reason": "Gcore Hosting metrics depend on enabled ISPsystem modules"}}


class HostkeyAdapter:
    base = "https://invapi.hostkey.com"

    def __init__(self, token: str, request: Callable[..., Any] = _json_request, *, proxy_url: str = ""):
        self.api_key, self.proxy_url, self.request = token, proxy_url, request

    _status_groups = {
        "active": {"active", "rent", "rented"},
        "running": {"on", "online", "power_on", "powered_on", "running"},
        "stopped": {"off", "power_off", "powered_off", "hard_off", "shutoff", "stopped"},
        "suspended": {"blocked", "disabled", "locked", "suspend", "suspended"},
        "provisioning": {"deploying", "install", "installing", "ordered", "pending", "provisioning", "rebooting"},
        "error": {"error", "failed", "failure"},
        "terminated": {"cancelled", "canceled", "deleted", "expired", "terminated"},
    }

    @classmethod
    def _status(cls, value: Any) -> tuple[str, str]:
        raw = str(value if value not in (None, "") else "unknown").strip()
        # HOSTKEY has returned numeric/internal codes in some list responses.
        # They are not stable lifecycle states and must not leak into the UI.
        key = re.sub(r"[^a-z0-9]+", "_", raw.lower()).strip("_")
        for normalized, values in cls._status_groups.items():
            if key in values:
                return normalized, raw
        return "unknown", raw

    @staticmethod
    def _number(value: Any) -> float | int | None:
        if isinstance(value, bool) or value in (None, ""):
            return None
        if isinstance(value, (int, float)):
            return value
        match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*", str(value))
        return float(match.group(1)) if match else None

    @classmethod
    def _cpu_count(cls, value: Any) -> float | int | None:
        if isinstance(value, dict):
            for key in ("vcpus", "cpu_count", "core_count", "cores", "count", "quantity"):
                found = cls._cpu_count(value.get(key))
                if found is not None:
                    return found
            return None
        if isinstance(value, (list, tuple)):
            found = [cls._cpu_count(item) for item in value]
            values = [item for item in found if item is not None]
            return sum(values) if values else None
        direct = cls._number(value)
        if direct is not None:
            return int(direct) if float(direct).is_integer() else direct
        text = str(value or "").strip().lower()
        multiplied = re.fullmatch(r"(\d+)\s*[x×]\s*(\d+)\s*(?:v?cores?|v?cpus?)", text)
        if multiplied:
            return int(multiplied.group(1)) * int(multiplied.group(2))
        count = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(?:v?cores?|v?cpus?)", text)
        if count:
            number = float(count.group(1))
            return int(number) if number.is_integer() else number
        return None

    @classmethod
    def _storage_gb(cls, value: Any, *, unlabelled_mb: bool = False) -> float | int | None:
        if isinstance(value, dict):
            aliases = (("memory_gb", "ram_gb", "disk_gb", "hdd_gb", "size_gb") if not unlabelled_mb else
                       ("memory_mb", "ram_mb", "size_mb", "memory", "ram", "size"))
            for key in aliases:
                if key in value:
                    found = cls._storage_gb(value.get(key), unlabelled_mb=unlabelled_mb)
                    if found is not None:
                        return found
            for key in ("value", "capacity", "size", "total"):
                if key in value:
                    found = cls._storage_gb(value.get(key), unlabelled_mb=unlabelled_mb)
                    if found is not None:
                        return found
            return None
        if isinstance(value, (list, tuple)):
            found = [cls._storage_gb(item, unlabelled_mb=unlabelled_mb) for item in value]
            values = [item for item in found if item is not None]
            total = sum(values) if values else None
            return int(total) if total is not None and float(total).is_integer() else total
        number = cls._number(value)
        if number is not None:
            result = float(number) / 1024 if unlabelled_mb else float(number)
            return int(result) if result.is_integer() else result
        match = re.fullmatch(
            r"\s*(\d+(?:\.\d+)?)\s*(ki?b|mi?b|gi?b|ti?b|kb|mb|gb|tb)"
            r"(?:\s+(?:nvme|ssd|hdd|disk).*)?\s*",
            str(value), re.I,
        )
        if not match:
            return None
        number, unit = float(match.group(1)), match.group(2).lower()
        if unit in {"kib", "kb"}:
            result = number / (1024 * 1024)
        elif unit in {"mib", "mb"}:
            result = number / 1024
        elif unit in {"tib", "tb"}:
            result = number * 1024
        else:
            result = number
        return int(result) if result.is_integer() else round(result, 3)

    @staticmethod
    def _hwconfig_values(value: Any) -> dict[str, str]:
        """Extract only explicitly-unit-labelled values from HOSTKEY hwconfig."""
        text = str(value or "")
        parts = [part.strip() for part in text.split("/") if part.strip()]
        result: dict[str, str] = {}
        for part in parts:
            lowered = part.lower()
            if "core" in lowered or "cpu" in lowered:
                result.setdefault("cpu", part)
            elif re.search(r"\b(?:ram|memory)\b", lowered):
                result.setdefault("memory", part)
            elif any(label in lowered for label in ("nvme", "ssd", "hdd", "disk")):
                result.setdefault("disk", part)
            elif "memory" not in result and re.fullmatch(
                    r"\d+(?:\.\d+)?\s*(?:ki?b|mi?b|gi?b|ti?b|kb|mb|gb|tb)", lowered):
                # HOSTKEY's compact form is CPU/RAM/disk, so the first bare
                # capacity is memory and subsequent capacities are storage.
                result["memory"] = part
            elif re.fullmatch(r"\d+(?:\.\d+)?\s*(?:ki?b|mi?b|gi?b|ti?b|kb|mb|gb|tb).*", lowered):
                result.setdefault("disk", part)
        return result

    @classmethod
    def _normalized_server(cls, payload: dict[str, Any], server_id: Any = None) -> dict[str, Any]:
        server = payload.get("server_data") if isinstance(payload.get("server_data"), dict) else payload
        hardware = payload.get("hardware") or server.get("hardware") or {}
        location = payload.get("location") or server.get("location") or ""
        location_name = (location.get("dc_location") or location.get("dc_name") or location.get("name") or ""
                         if isinstance(location, dict) else str(location))
        raw_status = server.get("status")
        status, raw_status = cls._status(raw_status)

        hwconfig = server.get("hwconfig") or (hardware.get("config") if isinstance(hardware, dict) else "")
        compact = cls._hwconfig_values(hwconfig)

        cpu_source = (server.get("cpu") if server.get("cpu") not in (None, "") else
                      server.get("cpu_count") if server.get("cpu_count") not in (None, "") else
                      server.get("cores") if server.get("cores") not in (None, "") else
                      hardware.get("cpu_count") if isinstance(hardware, dict) and hardware.get("cpu_count") not in (None, "") else
                      hardware.get("cpu_cores") if isinstance(hardware, dict) and hardware.get("cpu_cores") not in (None, "") else
                      hardware.get("cpu") if isinstance(hardware, dict) and hardware.get("cpu") not in (None, "") else
                      compact.get("cpu") or (hardware if not isinstance(hardware, dict) else None))
        memory_source, memory_is_mb = None, False
        for source, is_mb in (
            (server.get("memory_gb"), False), (server.get("ram_gb"), False),
            (server.get("memory_mb"), True), (server.get("ram_mb"), True),
            (server.get("ram"), False),
            (hardware.get("memory_gb") if isinstance(hardware, dict) else None, False),
            (hardware.get("ram_gb") if isinstance(hardware, dict) else None, False),
            (hardware.get("memory_mb") if isinstance(hardware, dict) else None, True),
            (hardware.get("ram_mb") if isinstance(hardware, dict) else None, True),
            (compact.get("memory"), False),
        ):
            if source not in (None, ""):
                memory_source, memory_is_mb = source, is_mb
                break
        if memory_source in (None, "") and isinstance(hardware, dict) and hardware.get("ram") not in (None, ""):
            memory_source = hardware.get("ram")
            # Production detail responses use small values as GiB while the
            # published legacy schema uses values such as 8192 MiB. Prefer an
            # explicit hwconfig unit above; only use this compatibility split
            # for otherwise unlabelled numeric values.
            raw_memory = cls._number(memory_source)
            memory_is_mb = bool(raw_memory is not None and raw_memory >= 1024)
        disk_source = next((source for source in (
            server.get("disk_gb"), server.get("disk"),
            hardware.get("disk_gb") if isinstance(hardware, dict) else None,
            hardware.get("hdd") if isinstance(hardware, dict) else None,
            hardware.get("disk") if isinstance(hardware, dict) else None,
            hardware.get("disks") if isinstance(hardware, dict) else None,
            compact.get("disk"),
        ) if source not in (None, "")), None)
        metadata = {key: value for key, value in {
            "raw_status": raw_status,
            "hardware_config": hwconfig,
            "owner": server.get("owner"), "serial": server.get("serialNumber"),
            "os": server.get("os") or payload.get("OS"), "rack": server.get("rack"),
        }.items() if value not in (None, "")}
        return {
            "id": str(server.get("id") or server_id or ""),
            "name": server.get("name_server") or server.get("hostname") or server.get("name") or
                    f"Server {server_id}",
            "status": status,
            "project_ids": [str(value) for value in server.get("project_ids") or []],
            "location": location_name,
            "country": str(location_name).upper() if len(str(location_name)) == 2 else "",
            "type": server.get("type") or "",
            "cpu": cls._cpu_count(cpu_source),
            "memory_gb": cls._storage_gb(memory_source, unlabelled_mb=memory_is_mb),
            "disk_gb": cls._storage_gb(disk_source),
            "addresses": _addresses(payload.get("IP") or server.get("ip") or server.get("IP") or []),
            "metadata": metadata,
        }

    @staticmethod
    def _auth_result(payload: Any) -> dict[str, Any]:
        """Support both HOSTKEY's current wrapped login and its legacy flat response."""
        if not isinstance(payload, dict):
            return {}
        result = payload.get("result")
        return result if isinstance(result, dict) else payload

    def _server_details(self, session: str, server_id: Any) -> dict[str, Any]:
        payload = self.request(
            self.base + "/eq.php",
            form={"action": "show", "token": session, "id": server_id},
            proxy_url=self.proxy_url,
        )
        return self._normalized_server(payload, server_id)

    def _session(self) -> str:
        login = self.request(self.base + "/auth.php",
                             form={"action": "login", "key": self.api_key, "ttl": 300},
                             proxy_url=self.proxy_url)
        auth = self._auth_result(login)
        session = auth.get("token")
        if not session:
            raise ServerProviderError(auth.get("message") or login.get("message") or
                                      "HOSTKEY did not return a session token")
        return str(session)

    def inventory(self) -> dict[str, Any]:
        session = self._session()
        project_payload = self.request(self.base + "/projects.php", form={"action": "list", "token": session},
                                       proxy_url=self.proxy_url)
        projects = project_payload.get("data") or []
        inventory = self.request(self.base + "/eq.php", form={"action": "list", "token": session},
                                 proxy_url=self.proxy_url)
        listed = inventory.get("servers") or []
        fallbacks: dict[str, dict[str, Any]] = {
            str(item.get("id")): item for item in listed
            if isinstance(item, dict) and item.get("id") not in (None, "")
        }
        server_ids = list(dict.fromkeys(
            item.get("id") if isinstance(item, dict) else item
            for item in listed
            if (item.get("id") if isinstance(item, dict) else item) not in (None, "")
        ))

        def load(value: Any) -> dict[str, Any]:
            try:
                return self._server_details(session, value)
            except ServerProviderError:
                fallback = fallbacks.get(str(value))
                if fallback is None:
                    raise
                return self._normalized_server(fallback, value)

        servers: list[dict[str, Any]] = []
        if server_ids:
            with ThreadPoolExecutor(max_workers=min(8, len(server_ids))) as pool:
                servers.extend(pool.map(load, server_ids))
        servers.extend(
            self._normalized_server(item)
            for item in listed
            if isinstance(item, dict) and item.get("id") in (None, "")
        )
        return {
            "projects": [{"id": str(item.get("id") or ""), "name": item.get("name") or str(item.get("id")),
                          "status": "active"} for item in projects],
            "servers": servers,
        }

    @staticmethod
    def catalog() -> dict[str, Any]:
        return {"categories": [
            {"id": "projects", "label": "Projects", "icon": "box", "source": "inventory"},
            {"id": "servers", "label": "Servers", "icon": "server", "source": "inventory",
             "actions": [
                 {"id": "server.rename", "label": "Rename", "scope": "resource", "fields": [
                     {"key": "name", "label": "New name", "type": "text", "required": True}]},
                 {"id": "server.poweron", "label": "Power on", "scope": "resource"},
                 {"id": "server.poweroff", "label": "Power off", "scope": "resource", "tone": "warning"},
                 {"id": "server.reboot", "label": "Reboot", "scope": "resource", "tone": "warning"},
                 {"id": "server.reset", "label": "Hard power off", "scope": "resource", "tone": "danger"},
             ]},
            {"id": "locations", "label": "Locations", "icon": "globe"},
            {"id": "presets", "label": "Server plans", "icon": "cpu"},
            {"id": "operating_systems", "label": "Operating systems", "icon": "box"},
        ], "metrics": {"supported": False, "reason": "HOSTKEY inventory API does not expose time-series metrics"}}

    def resources(self, category: str) -> list[dict[str, Any]]:
        endpoint, key = {
            "locations": ("locations.php", "locations"),
            "presets": ("presets.php", "presets"),
            "operating_systems": ("os.php", "os_list"),
        }.get(category, (None, None))
        if not endpoint:
            raise ServerProviderError(f"Unsupported HOSTKEY resource category: {category}")
        payload = self.request(
            self.base + "/" + endpoint,
            form={"action": "list", "token": self._session()},
            proxy_url=self.proxy_url,
        )
        if not isinstance(payload, dict):
            raise ServerProviderError("HOSTKEY returned an invalid catalog response")
        if payload.get("code") not in (None, 0, "0"):
            raise ServerProviderError(str(payload.get("message") or "HOSTKEY catalog request failed"))
        values = payload.get(key)
        if not isinstance(values, list):
            raise ServerProviderError(f"HOSTKEY did not return {category}")
        return [dict(value) for value in values if isinstance(value, dict)]

    def action(self, action: str, data: dict[str, Any]) -> dict[str, Any]:
        server_id = str(data.get("resource_id") or data.get("server_id") or "").strip()
        if not server_id:
            raise ServerProviderError("Server ID is required")
        upstream = {"server.poweron": "on", "server.poweroff": "off", "server.reboot": "reboot",
                    "server.reset": "hard_off", "server.rename": "rename_server"}.get(action)
        if not upstream:
            raise ServerProviderError(f"Unsupported HOSTKEY action: {action}")
        form: dict[str, Any] = {"action": upstream, "token": self._session(), "id": server_id}
        if action == "server.rename":
            name = str(data.get("name") or "").strip()
            if not name:
                raise ServerProviderError("New server name is required")
            form["server_name"] = name
        return self.request(self.base + "/eq.php", form=form, proxy_url=self.proxy_url)


class ServerProviderRegistry:
    kinds = {"hetzner", "gcore", "gcore_hosting", "hostkey", "netlen", "openstack"}
    OPENSTACK_FLAVOR_TTL_SECONDS = 600
    OPENSTACK_FLAVOR_RETRY_SECONDS = 60
    PROVISIONING_CACHE_TTL_SECONDS = 60
    PROVISIONING_REFRESH_LEASE_SECONDS = 30
    PROVISIONING_FAILURE_COOLDOWN_SECONDS = 5
    METRICS_TTL_SECONDS = 600
    METRICS_RETRY_SECONDS = 90
    METRICS_CACHE_KEY = "metrics.summary"
    IDEMPOTENT_ACTIONS = {"server.create", "ssh_key.import"}
    IDEMPOTENCY_WAIT_SECONDS = 15
    IP_HOLD_SETTING = "ip_recovery.previous_ip_hold_hours"
    DEFAULT_IP_HOLD_HOURS = 6
    MAX_IP_HOLD_HOURS = 168

    def __init__(self, store: Store, adapters: dict[str, type] | None = None,
                 contracts: ServerContractRegistry | None = None):
        self.store = store
        self.adapters = adapters or {"hetzner": HetznerCloudAdapter, "gcore": GcoreCloudAdapter,
                                     "gcore_hosting": GcoreHostingAdapter, "hostkey": HostkeyAdapter,
                                     "netlen": NetlenAdapter, "openstack": OpenStackAdapter}
        self.contracts = contracts or ServerContractRegistry()
        with store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS server_providers (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
                    api_token TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '',
                    proxy_url TEXT NOT NULL DEFAULT '',
                    config_json TEXT NOT NULL DEFAULT '{}', credentials_json TEXT NOT NULL DEFAULT '{}',
                    credential_digest TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                    ip_hold_hours INTEGER NOT NULL DEFAULT 6,
                    inventory_json TEXT NOT NULL DEFAULT '{}',
                    last_test_status TEXT, last_test_error TEXT, last_test_at TEXT,
                    last_synced_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS server_provider_resource_cache (
                    provider_id TEXT NOT NULL, resource_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}', fetched_at TEXT,
                    expires_at TEXT, last_attempt_at TEXT, last_error TEXT,
                    refreshing_until TEXT,
                    PRIMARY KEY(provider_id,resource_type)
                );
                CREATE TABLE IF NOT EXISTS server_provider_mutations (
                    provider_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(provider_id,action,idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS server_ip_holds (
                    id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    server_id TEXT,
                    address TEXT NOT NULL,
                    ip_kind TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    strategy TEXT NOT NULL DEFAULT '',
                    held_until TEXT NOT NULL,
                    released_at TEXT,
                    operation_id TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(provider_id,address,held_until)
                );
                CREATE INDEX IF NOT EXISTS server_ip_holds_active
                    ON server_ip_holds(provider_id,address,held_until);
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(server_providers)")}
            if "proxy_url" not in columns:
                db.execute("ALTER TABLE server_providers ADD COLUMN proxy_url TEXT NOT NULL DEFAULT ''")
            if "config_json" not in columns:
                db.execute("ALTER TABLE server_providers ADD COLUMN config_json TEXT NOT NULL DEFAULT '{}'")
            if "credentials_json" not in columns:
                db.execute("ALTER TABLE server_providers ADD COLUMN credentials_json TEXT NOT NULL DEFAULT '{}'")
            if "ip_hold_hours" not in columns:
                # The old setting was controller-wide.  Preserve its value for
                # accounts that already exist, then let every account own the
                # setting independently from this point onward.
                legacy_value = self.store.controller_setting(
                    self.IP_HOLD_SETTING, self.DEFAULT_IP_HOLD_HOURS,
                )
                try:
                    legacy_hours = max(0, min(self.MAX_IP_HOLD_HOURS, int(legacy_value)))
                except (TypeError, ValueError):
                    legacy_hours = self.DEFAULT_IP_HOLD_HOURS
                db.execute(
                    f"ALTER TABLE server_providers ADD COLUMN ip_hold_hours INTEGER NOT NULL DEFAULT {legacy_hours}",
                )
            db.execute(
                "UPDATE server_providers SET ip_hold_hours=? "
                "WHERE ip_hold_hours IS NULL OR ip_hold_hours<0 OR ip_hold_hours>?",
                (self.DEFAULT_IP_HOLD_HOURS, self.MAX_IP_HOLD_HOURS),
            )
            cache_columns = {
                row["name"] for row in db.execute("PRAGMA table_info(server_provider_resource_cache)")
            }
            if "refreshing_until" not in cache_columns:
                db.execute("ALTER TABLE server_provider_resource_cache ADD COLUMN refreshing_until TEXT")
            ensure_public_ids(db, "server_providers", "id")

    @classmethod
    def _normalize_ip_hold_hours(cls, value: Any, default: int | None = None) -> int:
        if value is None and default is not None:
            return default
        try:
            normalized = int(value)
        except (TypeError, ValueError):
            if default is not None:
                return default
            raise ValueError("IP hold hours must be an integer")
        if normalized < 0 or normalized > cls.MAX_IP_HOLD_HOURS:
            raise ValueError(
                f"IP hold hours must be between 0 and {cls.MAX_IP_HOLD_HOURS}"
            )
        return normalized

    def ip_hold_policy(self, provider_id: str | None = None) -> dict[str, Any]:
        policy: dict[str, Any] = {
            "hours": self.DEFAULT_IP_HOLD_HOURS,
            "label": "Hold previous IPs",
            "maximum_hours": self.MAX_IP_HOLD_HOURS,
            "scope": "server_provider_account",
        }
        if not provider_id:
            return policy
        row = self._row(provider_id)
        policy.update({
            "provider_id": str(row["id"]),
            "provider_name": str(row["name"]),
            "hours": self._normalize_ip_hold_hours(
                row["ip_hold_hours"], self.DEFAULT_IP_HOLD_HOURS,
            ),
        })
        return policy

    def save_ip_hold_policy(self, provider_id: str, hours: Any) -> dict[str, Any]:
        value = self._normalize_ip_hold_hours(hours)
        self._row(provider_id)
        with self.store.connect() as db:
            db.execute(
                "UPDATE server_providers SET ip_hold_hours=?,updated_at=? WHERE id=?",
                (value, utc_now(), provider_id),
            )
        return self.ip_hold_policy(provider_id)

    def ip_holds(self, provider_id: str | None = None, *, active_only: bool = True) -> list[dict[str, Any]]:
        where = []
        params: list[Any] = []
        if provider_id:
            where.append("provider_id=?")
            params.append(str(provider_id))
        if active_only:
            where.append("released_at IS NULL AND held_until>?" )
            params.append(utc_now())
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self.store.connect() as db:
            rows = db.execute("SELECT * FROM server_ip_holds" + clause + " ORDER BY held_until", params).fetchall()
        return [dict(row) for row in rows]

    def hold_ip(self, provider_id: str, address: str, *, server_id: str | None = None,
                ip_kind: str = "floating_ipv4", hours: int | None = None,
                reason: str = "", strategy: str = "", operation_id: str | None = None) -> dict[str, Any]:
        address = str(address or "").strip()
        if not address:
            raise ValueError("IP address is required")
        hold_hours = self.ip_hold_policy(provider_id)["hours"] if hours is None else self._normalize_ip_hold_hours(hours)
        now = datetime.now(timezone.utc)
        held_until = (now + timedelta(hours=hold_hours)).isoformat()
        row = {
            "id": uuid.uuid4().hex, "provider_id": str(provider_id),
            "server_id": str(server_id or "") or None, "address": address,
            "ip_kind": str(ip_kind or "floating_ipv4"), "reason": str(reason or ""),
            "strategy": str(strategy or ""), "held_until": held_until,
            "operation_id": str(operation_id or "") or None,
            "created_at": now.isoformat(),
        }
        with self.store.connect() as db:
            db.execute("""INSERT INTO server_ip_holds
                (id,provider_id,server_id,address,ip_kind,reason,strategy,held_until,operation_id,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)""", tuple(row[key] for key in (
                    "id", "provider_id", "server_id", "address", "ip_kind", "reason",
                    "strategy", "held_until", "operation_id", "created_at")))
        return row

    def _held_ip_addresses(self, provider_id: str) -> set[str]:
        return {str(row["address"]) for row in self.ip_holds(provider_id)}

    @staticmethod
    def _resource_ip(item: dict[str, Any]) -> str:
        return str(item.get("ip") or item.get("address") or item.get("network") or "").strip()

    @staticmethod
    def _resource_assignee(item: dict[str, Any]) -> str:
        value = item.get("assignee_id") or item.get("server_id") or item.get("assignee")
        if isinstance(value, dict):
            value = value.get("id")
        return str(value or item.get("server") or "").strip()

    def find_and_assign_floating_ip(self, provider_id: str, data: dict[str, Any]) -> dict[str, Any]:
        """Select a reusable unique floating address or allocate one, then assign it.

        This deliberately does not claim that a provider-created IP is clean from
        a customer network's perspective.  Cleanliness is established later by
        the authoritative probers; this operation only prevents duplicate,
        recently-held, or explicitly avoided addresses from being selected.
        """
        row = self._row(provider_id)
        if str(row["type"]) != "hetzner":
            raise ServerProviderError("Floating-IP recovery is currently implemented for Hetzner Cloud")
        server_id = str(data.get("server_id") or data.get("resource_id") or "").strip()
        if not server_id:
            raise ServerProviderError("Server ID is required")
        adapter = self._adapter_for_row(row)
        preferred = [str(value).strip() for value in (data.get("preferred_locations") or []) if str(value).strip()]
        if not preferred and data.get("home_location"):
            preferred = [str(data["home_location"]).strip()]
        if not preferred:
            raise ServerProviderError("At least one preferred home location is required")
        avoid = {str(value).strip() for value in (data.get("avoid_addresses") or []) if str(value).strip()}
        avoid.update(self._held_ip_addresses(provider_id))
        avoid_prefixes = tuple(str(value).strip() for value in (data.get("avoid_prefixes") or []) if str(value).strip())
        inventory = self._json_dict(row["inventory_json"])
        for server in inventory.get("servers") or []:
            if isinstance(server, dict):
                avoid.update(_addresses(server.get("addresses") or []))
        resources = adapter.resources("floating_ips")
        def available(item: dict[str, Any]) -> bool:
            address = self._resource_ip(item)
            if not address or address in avoid or any(address.startswith(prefix) for prefix in avoid_prefixes):
                return False
            assigned = self._resource_assignee(item)
            return not assigned
        candidates = [item for item in resources if isinstance(item, dict) and available(item)]
        candidates.sort(key=lambda item: (
            preferred.index(str(item.get("home_location") or item.get("location") or ""))
            if str(item.get("home_location") or item.get("location") or "") in preferred else len(preferred),
            self._resource_ip(item),
        ))
        selected = candidates[0] if candidates else None
        strategy = str(data.get("strategy") or "preferred_location_then_allocate")
        created = False
        if selected is None:
            selected = adapter.action("floating_ip.create", {
                "home_location": preferred[0],
                "description": data.get("description") or f"o3-recovery:{server_id}",
                "labels": {"o3-recovery": "true"},
            })
            if isinstance(selected, dict):
                selected = selected.get("floating_ip") or selected
            created = True
        address = self._resource_ip(selected if isinstance(selected, dict) else {})
        floating_id = str((selected if isinstance(selected, dict) else {}).get("id") or "").strip()
        if not address or not floating_id:
            raise ServerProviderError("Hetzner did not return a usable floating IP")
        assigned = False
        if bool(data.get("assign", True)):
            adapter.action("floating_ip.assign", {"server_id": server_id, "floating_ip_id": floating_id})
            assigned = True
        return {
            "status": "assigned" if assigned else "selected", "address": address,
            "floating_ip_id": floating_id, "server_id": server_id,
            "home_location": selected.get("home_location") or selected.get("location") or preferred[0],
            "created": created, "strategy": strategy, "held_excluded": sorted(self._held_ip_addresses(provider_id)),
            "cleanliness": "unverified",
            "verification_required": True,
            "verification_note": "Provider uniqueness is not customer-network cleanliness; authoritative probers must verify this address.",
            "netplan": self.netplan_instruction([address], interface=str(data.get("interface") or "eth0")),
        }

    @staticmethod
    def netplan_instruction(addresses: list[str], *, interface: str = "eth0") -> dict[str, Any]:
        values = [str(value).strip() for value in addresses if str(value).strip()]
        quoted = ", ".join(f"{value}/32" for value in values)
        command = (
            "install -d -m 0755 /etc/netplan && "
            "cat > /etc/netplan/60-o3-floating-ips.yaml <<'YAML'\n"
            "network:\n  version: 2\n  ethernets:\n"
            f"    {interface}:\n      addresses: [{quoted}]\n"
            "YAML\nnetplan apply"
        )
        return {"path": "/etc/netplan/60-o3-floating-ips.yaml", "interface": interface,
                "addresses": values, "command": command, "requires_operator_apply": True}

    def rotate_native_ip(self, provider_id: str, data: dict[str, Any], *, operation_id: str | None = None) -> dict[str, Any]:
        """Perform a guarded Hetzner primary-IP replacement.

        ``dry_run`` is the default. A real replacement always powers the server
        down first, records the old address in the hold table, changes the
        provider attachment, and powers it back on in a finally block.
        """
        row = self._row(provider_id)
        if str(row["type"]) != "hetzner":
            raise ServerProviderError("Native IP rotation is currently implemented for Hetzner Cloud")
        server_id = str(data.get("server_id") or data.get("resource_id") or "").strip()
        if not server_id:
            raise ServerProviderError("Server ID is required")
        kind = str(data.get("ip_kind") or "primary_ipv4").strip()
        release_mode = str(data.get("release_mode") or "hold").strip().lower()
        if release_mode not in {"hold", "delete"}:
            raise ServerProviderError("release_mode must be hold or delete")
        inventory = self._json_dict(row["inventory_json"])
        server = next((item for item in inventory.get("servers") or []
                       if str(item.get("id") or item.get("provider_id") or "") == server_id), None)
        server = server or {"id": server_id, "addresses": []}
        old_address = str((data.get("old_address") or next(iter(_addresses(server.get("addresses") or [])), ""))).strip()
        if not old_address:
            raise ServerProviderError("The current address could not be identified; provide old_address explicitly")
        preferred = [str(value).strip() for value in (data.get("preferred_locations") or []) if str(value).strip()]
        location = str(data.get("home_location") or (server.get("location") or "")).strip()
        if not preferred and location:
            preferred = [location]
        if kind != "primary_ipv4":
            raise ServerProviderError("Native rotation currently supports primary_ipv4; use floating-IP recovery for floating addresses")
        resources = self._adapter_for_row(row).resources("primary_ips")
        current = next((item for item in resources if self._resource_ip(item) == old_address), {})
        old_id = str(current.get("id") or "").strip()
        if not old_id:
            raise ServerProviderError("The current primary IP ID was not found in the provider inventory")
        if not preferred:
            raise ServerProviderError("A home location is required for a new primary IP")
        preview = {
            "status": "dry-run", "provider_id": provider_id, "server_id": server_id,
            "ip_kind": kind, "old_address": old_address, "old_ip_id": old_id,
            "home_location": preferred[0], "release_mode": release_mode,
            "hold_policy": self.ip_hold_policy(provider_id), "steps": [
                "poweroff", "hold old address", "unassign/delete old primary IP",
                "create and assign new primary IP", "poweron", "verify agent and customer path",
            ],
        }
        if not bool(data.get("confirm")) or bool(data.get("dry_run", True)):
            return preview
        adapter = self._adapter_for_row(row)
        held = self.hold_ip(provider_id, old_address, server_id=server_id,
                            ip_kind=kind, hours=data.get("hold_hours"),
                            reason=data.get("reason") or "native IP rotation", strategy="native_rotation",
                            operation_id=operation_id)
        powered_off = False
        execution_log: list[dict[str, Any]] = []
        preview["execution_log"] = execution_log
        try:
            execution_log.append({"step": "poweroff", "state": "started"})
            adapter.action("server.poweroff", {"server_id": server_id})
            powered_off = True
            execution_log[-1]["state"] = "completed"
            execution_log.append({"step": "hold-old-address", "state": "completed", "address": old_address})
            execution_log.append({"step": "unassign-old-primary", "state": "started", "ip_id": old_id})
            adapter.action("primary_ip.unassign", {"server_id": server_id, "primary_ip_id": old_id})
            execution_log[-1]["state"] = "completed"
            if release_mode == "delete":
                execution_log.append({"step": "delete-old-primary", "state": "started", "ip_id": old_id})
                adapter.action("primary_ip.delete", {"server_id": server_id, "primary_ip_id": old_id})
                execution_log[-1]["state"] = "completed"
            execution_log.append({"step": "create-new-primary", "state": "started", "home_location": preferred[0]})
            created = adapter.action("primary_ip.create", {
                "server_id": server_id, "home_location": preferred[0], "type": "ipv4",
                "auto_delete": False, "description": data.get("description") or "o3-native-rotation",
            })
            created_ip = created.get("primary_ip") if isinstance(created, dict) else None
            created_ip = created_ip if isinstance(created_ip, dict) else (created if isinstance(created, dict) else {})
            new_address = self._resource_ip(created_ip)
            if not new_address or not created_ip.get("id"):
                raise ServerProviderError("Hetzner did not return a usable new primary IP")
            execution_log[-1].update({"state": "completed", "address": new_address, "ip_id": created_ip.get("id")})
            result = {**preview, "status": "completed", "new_address": new_address,
                      "new_ip_id": created_ip.get("id"), "held": held}
            return result
        except Exception as exc:
            execution_log.append({"step": "rollback-old-primary", "state": "started"})
            if release_mode == "hold":
                try:
                    adapter.action("primary_ip.assign", {"server_id": server_id, "primary_ip_id": old_id})
                    execution_log[-1]["state"] = "completed"
                except Exception as rollback_error:
                    execution_log[-1].update({"state": "failed", "error": str(rollback_error)[:500]})
            else:
                execution_log[-1]["state"] = "skipped"
            raise exc
        finally:
            if powered_off:
                execution_log.append({"step": "poweron", "state": "started"})
                adapter.action("server.poweron", {"server_id": server_id})
                execution_log[-1]["state"] = "completed"

    @staticmethod
    def identity(kind: str, token: str, project_id: str, config: dict[str, Any] | None = None,
                 credentials: dict[str, Any] | None = None) -> str:
        # Preserve the legacy digest byte-for-byte for existing provider kinds,
        # otherwise a deployment would briefly permit duplicate saved accounts.
        identity = ([kind, token, project_id] if kind not in {"openstack", "gcore_hosting"} else
                    [kind, token, project_id, config or {}, credentials or {}])
        return hashlib.sha256(json.dumps(
            identity, sort_keys=kind in {"openstack", "gcore_hosting"},
        ).encode()).hexdigest()

    @staticmethod
    def _json_dict(value: Any) -> dict[str, Any]:
        if isinstance(value, dict):
            return dict(value)
        try:
            parsed = json.loads(value or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except (TypeError, json.JSONDecodeError):
            return {}

    @classmethod
    def _openstack_values(cls, data: dict[str, Any], old_config: dict[str, Any] | None = None,
                          old_credentials: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        old_config, old_credentials = old_config or {}, old_credentials or {}
        auth_type = str(data.get("auth_type", old_config.get("auth_type") or "application_credential")).strip()
        allowlist = data.get("region_allowlist", data.get("regions", old_config.get("region_allowlist") or []))
        if isinstance(allowlist, str):
            allowlist = [value.strip() for value in allowlist.split(",") if value.strip()]
        config = {
            "auth_url": str(data.get("auth_url", old_config.get("auth_url") or "")).strip(),
            "auth_type": auth_type,
            "interface": str(data.get("interface", old_config.get("interface") or "public")).strip(),
            "region_allowlist": list(dict.fromkeys(str(value).strip() for value in allowlist if str(value).strip())),
            "application_credential_id": str(data.get(
                "application_credential_id", old_config.get("application_credential_id") or "")).strip(),
            "username": str(data.get("username", old_config.get("username") or "")).strip(),
            "user_domain": str(data.get("user_domain", old_config.get("user_domain") or "Default")).strip(),
            "project_id": str(data.get("openstack_project_id", data.get(
                "project_id", old_config.get("project_id") or ""))).strip(),
            "project_name": str(data.get("project_name", data.get(
                "project", old_config.get("project_name") or ""))).strip(),
            "project_domain": str(data.get("project_domain", old_config.get("project_domain") or "Default")).strip(),
        }
        if not config["project_id"] and _looks_like_uuid(config["project_name"]):
            config["project_id"], config["project_name"] = config["project_name"], ""
        credentials = dict(old_credentials)
        if data.get("application_credential_secret"):
            credentials["application_credential_secret"] = str(data["application_credential_secret"])
        if data.get("password"):
            credentials["password"] = str(data["password"])
        if auth_type == "application_credential":
            credentials.pop("password", None)
        elif auth_type == "password":
            credentials.pop("application_credential_secret", None)
        if not config["auth_url"].startswith(("https://", "http://")):
            raise ValueError("OpenStack Keystone URL must use HTTP or HTTPS")
        if config["interface"] not in {"public", "internal", "admin"}:
            raise ValueError("OpenStack endpoint interface must be public, internal, or admin")
        if auth_type == "application_credential":
            if not config["application_credential_id"] or not credentials.get("application_credential_secret"):
                raise ValueError("OpenStack application credential ID and secret are required")
        elif auth_type == "password":
            if not config["username"] or not credentials.get("password"):
                raise ValueError("OpenStack username and password are required")
            if not config["project_id"] and not config["project_name"]:
                raise ValueError("OpenStack project ID or project name is required")
        else:
            raise ValueError("OpenStack auth type must be application_credential or password")
        return config, credentials

    @staticmethod
    def _gcore_hosting_values(data: dict[str, Any], old_config: dict[str, Any] | None = None,
                              old_credentials: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        old_config, old_credentials = old_config or {}, old_credentials or {}
        endpoint = str(data.get("manager_url", old_config.get("manager_url") or
                               "https://hosting.gcore.com/billmgr")).strip().rstrip("/")
        username = str(data.get("username", old_config.get("username") or "")).strip()
        credentials = dict(old_credentials)
        if data.get("password"):
            credentials["password"] = str(data["password"])
        if not endpoint.startswith(("https://", "http://")):
            raise ValueError("Gcore Hosting manager URL must use HTTP or HTTPS")
        if not username or not credentials.get("password"):
            raise ValueError("Gcore Hosting username and password are required")
        return {"manager_url": endpoint, "username": username}, credentials

    def _row(self, provider_id: str) -> Any:
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM server_providers WHERE id=?", (provider_id,)).fetchone()
        if not row:
            raise ValueError("Compute account not found")
        return row

    @staticmethod
    def _public(row: Any) -> dict[str, Any]:
        value = dict(row)
        value.pop("api_token", None)
        value.pop("credential_digest", None)
        value.pop("credentials_json", None)
        raw_proxy = value.pop("proxy_url", "")
        config = ServerProviderRegistry._json_dict(value.pop("config_json", "{}"))
        try:
            inventory = json.loads(value.pop("inventory_json") or "{}")
        except json.JSONDecodeError:
            inventory = {}
        value["enabled"] = bool(value.get("enabled"))
        value["token_configured"] = True
        if value.get("type") in {"openstack", "gcore_hosting"}:
            value.update(config)
            value["credential_kind"] = (config.get("auth_type") if value.get("type") == "openstack"
                                        else "password")
        value["proxy_configured"] = bool(raw_proxy)
        value["proxy_hint"] = proxy_hint(raw_proxy)
        value["inventory"] = inventory
        value["project_count"] = len(inventory.get("projects") or [])
        value["server_count"] = len(inventory.get("servers") or [])
        return value

    def list(self) -> list[dict[str, Any]]:
        with self.store.connect() as db:
            rows = db.execute("SELECT * FROM server_providers ORDER BY name,id").fetchall()
        return [self._public(row) for row in rows]

    def create(self, data: dict[str, Any]) -> dict[str, Any]:
        kind = str(data.get("type") or "").strip().lower()
        name = str(data.get("name") or "").strip()
        token = str(data.get("api_token") or "").strip()
        project_id = str(data.get("project_id") or "").strip()
        configured_proxy = proxy_value(data)
        if kind not in self.kinds:
            raise ValueError("Unknown server provider type")
        if not name or (kind not in {"openstack", "gcore_hosting"} and not token):
            raise ValueError("Connection name and API credential are required")
        config: dict[str, Any] = {}
        credentials: dict[str, Any] = {}
        if kind == "openstack":
            config, credentials = self._openstack_values(data)
            project_id = ""
        elif kind == "gcore_hosting":
            config, credentials = self._gcore_hosting_values(data)
            project_id = ""
        elif kind != "gcore" and project_id:
            raise ValueError("Project ID is only supported for Gcore")
        hold_hours = self._normalize_ip_hold_hours(
            data.get("ip_hold_hours"), self.DEFAULT_IP_HOLD_HOURS,
        )
        if max(map(len, (name, token, project_id))) > 4096:
            raise ValueError("Provider field is too long")
        now, provider_id = utc_now(), uuid.uuid4().hex
        digest = self.identity(kind, token, project_id, config, credentials)
        try:
            with self.store.connect() as db:
                db.execute("""INSERT INTO server_providers
                    (id,short_id,name,type,api_token,project_id,proxy_url,config_json,credentials_json,
                    credential_digest,ip_hold_hours,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", (provider_id, allocate_public_id(db, "server_providers"), name, kind, token, project_id,
                    configured_proxy, json.dumps(config, separators=(",", ":")),
                    json.dumps(credentials, separators=(",", ":")), digest, hold_hours, now, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise ValueError("These provider credentials are already configured") from exc
            raise
        return self._public(self._row(provider_id))

    def update(self, provider_id: str, data: dict[str, Any]) -> dict[str, Any]:
        old = self._row(provider_id)
        if data.get("type") and str(data["type"]).lower() != old["type"]:
            raise ValueError("Create a separate connection for a different provider type")
        name = str(data.get("name", old["name"])).strip()
        token = str(data.get("api_token") or "").strip() or old["api_token"]
        project_id = str(data.get("project_id", old["project_id"]) or "").strip()
        enabled = 1 if data.get("enabled", bool(old["enabled"])) is not False else 0
        hold_hours = self._normalize_ip_hold_hours(
            data.get("ip_hold_hours"), self._normalize_ip_hold_hours(
                old["ip_hold_hours"], self.DEFAULT_IP_HOLD_HOURS,
            ),
        )
        configured_proxy = proxy_value(data, old["proxy_url"])
        config = self._json_dict(old["config_json"])
        credentials = self._json_dict(old["credentials_json"])
        if old["type"] == "openstack":
            config, credentials = self._openstack_values(data, config, credentials)
            project_id = ""
        elif old["type"] == "gcore_hosting":
            config, credentials = self._gcore_hosting_values(data, config, credentials)
            project_id = ""
        if not name or (old["type"] not in {"gcore", "openstack", "gcore_hosting"} and project_id):
            raise ValueError("Invalid server provider fields")
        digest = self.identity(old["type"], token, project_id, config, credentials)
        with self.store.connect() as db:
            duplicate = db.execute("SELECT 1 FROM server_providers WHERE credential_digest=? AND id<>?", (digest, provider_id)).fetchone()
            if duplicate:
                raise ValueError("These provider credentials are already configured")
            db.execute("""UPDATE server_providers SET name=?,api_token=?,project_id=?,proxy_url=?,enabled=?,
                ip_hold_hours=?,config_json=?,credentials_json=?,credential_digest=?,updated_at=? WHERE id=?""",
                (name, token, project_id, configured_proxy, enabled, hold_hours,
                 json.dumps(config, separators=(",", ":")), json.dumps(credentials, separators=(",", ":")),
                 digest, utc_now(), provider_id))
            if old["type"] == "openstack" and (
                digest != old["credential_digest"] or configured_proxy != str(old["proxy_url"] or "")
            ):
                # Preserve the last good catalog for stale reads while making
                # the new credentials/configuration immediately due for the
                # background worker.
                db.execute("""UPDATE server_provider_resource_cache
                    SET expires_at=NULL,last_attempt_at=NULL
                    WHERE provider_id=? AND resource_type='openstack.flavors'""", (provider_id,))
            if digest != old["credential_digest"] or configured_proxy != str(old["proxy_url"] or ""):
                # Provisioning catalogs describe current availability. Keep
                # their payload for audit/debugging but force the next user
                # request to obtain a fresh value with the new connection.
                db.execute("""UPDATE server_provider_resource_cache
                    SET expires_at=NULL,last_attempt_at=NULL
                    WHERE provider_id=? AND resource_type LIKE 'provisioning.%'""", (provider_id,))
        return self._public(self._row(provider_id))

    def delete(self, provider_id: str) -> None:
        self._row(provider_id)
        with self.store.connect() as db:
            db.execute("DELETE FROM server_provider_mutations WHERE provider_id=?", (provider_id,))
            db.execute("DELETE FROM server_provider_resource_cache WHERE provider_id=?", (provider_id,))
            db.execute("DELETE FROM server_providers WHERE id=?", (provider_id,))

    def token(self, provider_id: str) -> str:
        return str(self._row(provider_id)["api_token"])

    def secrets(self, provider_id: str) -> dict[str, Any]:
        row = self._row(provider_id)
        result: dict[str, Any] = {"api_token": str(row["api_token"]), "proxy_url": str(row["proxy_url"] or "")}
        if row["type"] in {"openstack", "gcore_hosting"}:
            result.update(self._json_dict(row["config_json"]))
            result.update(self._json_dict(row["credentials_json"]))
        return result

    def _adapter(self, *, kind: str, token: str = "", project_id: str = "", proxy_url: str = "",
                 config: dict[str, Any] | None = None, credentials: dict[str, Any] | None = None) -> Any:
        adapter_type = self.adapters[kind]
        if kind in {"openstack", "gcore_hosting"}:
            return adapter_type(config or {}, credentials or {}, proxy_url=proxy_url)
        if kind == "gcore":
            return adapter_type(token, project_id, proxy_url=proxy_url) if proxy_url else adapter_type(token, project_id)
        return adapter_type(token, proxy_url=proxy_url) if proxy_url else adapter_type(token)

    def _adapter_for_row(self, row: Any) -> Any:
        return self._adapter(kind=str(row["type"]), token=str(row["api_token"]),
                             project_id=str(row["project_id"]), proxy_url=str(row["proxy_url"] or ""),
                             config=self._json_dict(row["config_json"]),
                             credentials=self._json_dict(row["credentials_json"]))

    @staticmethod
    def _parse_time(value: Any) -> datetime | None:
        try:
            parsed = datetime.fromisoformat(str(value))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return None

    def _resource_cache(self, provider_id: str, resource_type: str) -> dict[str, Any]:
        with self.store.connect() as db:
            row = db.execute(
                "SELECT * FROM server_provider_resource_cache WHERE provider_id=? AND resource_type=?",
                (provider_id, resource_type),
            ).fetchone()
        if not row:
            return {"payload": {}, "fetched_at": None, "expires_at": None,
                    "last_attempt_at": None, "last_error": None,
                    "refreshing_until": None, "stale": True}
        value = dict(row)
        value["payload"] = self._json_dict(value.pop("payload_json", "{}"))
        expires = self._parse_time(value.get("expires_at"))
        value["stale"] = expires is None or expires <= datetime.now(timezone.utc)
        return value

    @staticmethod
    def _cache_value(cached: dict[str, Any]) -> Any:
        payload = cached.get("payload")
        return payload.get("value") if isinstance(payload, dict) and "value" in payload else None

    @staticmethod
    def _metric_points(series: Any) -> list[tuple[float, float]]:
        values = (series.get("values") or series.get("points") or series.get("data") or []) \
            if isinstance(series, dict) else series
        points: list[tuple[float, float]] = []
        for index, point in enumerate(values if isinstance(values, list) else []):
            if isinstance(point, (list, tuple)) and len(point) >= 2:
                stamp, value = point[0], point[1]
            elif isinstance(point, dict):
                stamp = point.get("timestamp", point.get("time", point.get("x", index)))
                value = point.get("value", point.get("y"))
            else:
                stamp, value = index, point
            try:
                points.append((float(stamp), float(value)))
            except (TypeError, ValueError):
                continue
        return points

    @classmethod
    def _normalize_hetzner_metric(cls, row: dict[str, Any], sampled_at: str) -> dict[str, Any]:
        raw_series = row.get("series") if isinstance(row.get("series"), dict) else {}
        normalized_series: dict[str, dict[str, Any]] = {}
        directions: dict[str, dict[float, float]] = {"rx": {}, "tx": {}}
        for name, raw in raw_series.items():
            points = cls._metric_points(raw)
            if not points:
                continue
            key = str(name).lower()
            fmt = "bytes" if "network" in key and "bandwidth" in key else "text"
            normalized_series[str(name)] = {
                "points": [{"timestamp": stamp, "value": value} for stamp, value in points],
                "format": fmt,
            }
            if "network" not in key or "pps" in key or "packet" in key:
                continue
            direction = ("rx" if key.endswith((".in", "_in")) or ".in." in key or "receive" in key
                         else "tx" if key.endswith((".out", "_out")) or ".out." in key or "transmit" in key
                         else None)
            if direction:
                for stamp, value in points:
                    directions[direction][stamp] = directions[direction].get(stamp, 0.0) + max(0.0, value)

        def summary(direction: str) -> tuple[float | None, float | None]:
            values = sorted(directions[direction].items())
            if not values:
                return None, None
            total = 0.0
            for index in range(1, len(values)):
                elapsed = max(0.0, values[index][0] - values[index - 1][0])
                total += values[index - 1][1] * elapsed
            return values[-1][1], total

        rx_rate, rx_total = summary("rx")
        tx_rate, tx_total = summary("tx")
        return {
            "rx_bytes_per_second": rx_rate, "tx_bytes_per_second": tx_rate,
            "rx_bytes_total": rx_total, "tx_bytes_total": tx_total,
            "period_started_at": row.get("period_started_at"),
            "period_ended_at": row.get("period_ended_at"),
            "sampled_at": sampled_at, "source": "hetzner", "stale": False,
            "series": normalized_series,
        }

    def _cached_provider_metrics(self, provider_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        cached = self._resource_cache(provider_id, self.METRICS_CACHE_KEY)
        payload = cached.get("payload") if isinstance(cached.get("payload"), dict) else {}
        values = payload.get("servers") if isinstance(payload.get("servers"), dict) else {}
        stale = bool(cached.get("stale") or cached.get("last_error"))
        result: dict[str, Any] = {}
        for server_id, metric in values.items():
            if isinstance(metric, dict):
                result[str(server_id)] = {**metric, "stale": stale or bool(metric.get("stale"))}
        return result, cached

    @staticmethod
    def _canonical_ip(value: Any) -> str:
        try:
            return ipaddress.ip_address(str(value or "").strip()).compressed
        except ValueError:
            return ""

    def _agent_states_by_address(self) -> dict[str, dict[str, Any]]:
        """Return latest O3 zone state keyed only by unambiguous public IPs."""
        try:
            with self.store.connect() as db:
                rows = db.execute(
                    """SELECT z.zone_id AS o3_zone_id,z.node_alias,z.name,z.role,
                              z.address,z.observed_ipv4,z.enabled,z.lifecycle_state,
                              z.identity_state,z.agent_version,z.last_heartbeat_at,
                              t.*
                       FROM o3_zones z
                       LEFT JOIN zone_telemetry_samples t ON t.zone_id=z.zone_id
                         AND t.collected_at_ms=(
                           SELECT max(latest.collected_at_ms)
                           FROM zone_telemetry_samples latest
                           WHERE latest.zone_id=z.zone_id)
                       WHERE z.enabled=1
                         AND COALESCE(z.lifecycle_state,'active')!='retired'"""
                ).fetchall()
        except Exception:
            return {}
        candidates: dict[str, list[dict[str, Any]]] = {}
        now_ms = int(time.time() * 1000)
        for source in rows:
            row = dict(source)
            sampled_ms = int(row.get("sampled_at_ms") or row.get("collected_at_ms") or 0)
            stale = not sampled_ms or now_ms - sampled_ms > 90_000
            metric = {
                "rx_bytes_per_second": row.get("rx_bytes_per_second"),
                "tx_bytes_per_second": row.get("tx_bytes_per_second"),
                "rx_bytes_total": row.get("rx_bytes_total"), "tx_bytes_total": row.get("tx_bytes_total"),
                "period_started_at": None, "period_ended_at": None,
                "sampled_at": datetime.fromtimestamp(sampled_ms / 1000, timezone.utc).isoformat() if sampled_ms else None,
                "source": "o3-agent", "stale": stale,
                "series": {},
            }
            zone = {
                "zone_id": str(row.get("o3_zone_id") or ""),
                "name": row.get("name") or row.get("node_alias") or row.get("o3_zone_id"),
                "alias": row.get("node_alias"),
                "role": row.get("role"),
                "public_address": row.get("observed_ipv4") or row.get("address"),
                "status": "connected" if row.get("online") else "disconnected",
                "telemetry_state": "stale" if stale else "fresh",
                "lifecycle_state": row.get("lifecycle_state") or "active",
                "identity_state": row.get("identity_state"),
                "agent_version": row.get("agent_version"),
                "last_heartbeat_at": row.get("last_heartbeat_at"),
                "last_sample_at": metric["sampled_at"],
                "cpu_percent": row.get("cpu_percent"),
                "memory_used_bytes": row.get("memory_used_bytes"),
                "memory_total_bytes": row.get("memory_total_bytes"),
                "disk_used_bytes": row.get("disk_used_bytes"),
                "disk_total_bytes": row.get("disk_total_bytes"),
                "uptime_seconds": row.get("uptime_seconds"),
                "rx_bytes_per_second": row.get("rx_bytes_per_second"),
                "tx_bytes_per_second": row.get("tx_bytes_per_second"),
            }
            state = {"metric": metric, "zone": zone}
            addresses = {
                self._canonical_ip(row.get("address")),
                self._canonical_ip(row.get("observed_ipv4")),
            } - {""}
            for address in addresses:
                candidates.setdefault(address, []).append(state)
        return {address: values[0] for address, values in candidates.items() if len(values) == 1}

    def _agent_metrics_by_address(self) -> dict[str, dict[str, Any]]:
        return {
            address: state["metric"]
            for address, state in self._agent_states_by_address().items()
        }

    def _enrich_server_metrics(self, provider_id: str, servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cached, _ = self._cached_provider_metrics(provider_id)
        agent_states = self._agent_states_by_address()
        address_counts: dict[str, int] = {}
        for item in servers:
            for value in {self._canonical_ip(address) for address in item.get("addresses") or []} - {""}:
                address_counts[value] = address_counts.get(value, 0) + 1
        enriched: list[dict[str, Any]] = []
        for original in servers:
            server = dict(original)
            addresses = {self._canonical_ip(value) for value in server.get("addresses") or []} - {""}
            matches = [agent_states[address] for address in addresses
                       if address_counts.get(address) == 1 and address in agent_states]
            unique_states = {
                str(value["zone"].get("zone_id") or ""): value for value in matches
            }
            state = next(iter(unique_states.values())) if len(unique_states) == 1 else None
            metric = (state["metric"] if state else
                      cached.get(str(server.get("id") or "")))
            metric = metric or {
                "rx_bytes_per_second": None, "tx_bytes_per_second": None,
                "rx_bytes_total": None, "tx_bytes_total": None,
                "period_started_at": None, "period_ended_at": None, "sampled_at": None,
                "source": None, "stale": False, "series": {},
            }
            # The server ledger is intentionally compact. Detailed series are
            # served from the retained cache only when a row is expanded.
            server["network_metrics"] = {key: value for key, value in metric.items() if key != "series"}
            if state:
                server["o3_node"] = state["zone"]
            enriched.append(server)
        return enriched

    def server_metrics(self, provider_id: str, server_id: str) -> dict[str, Any]:
        """Return retained details for one server without contacting its provider."""
        row = self._row(provider_id)
        inventory = self._json_dict(row["inventory_json"])
        server = next((value for value in inventory.get("servers") or []
                       if str(value.get("id") or "") == str(server_id)), None)
        if server is None:
            raise ValueError("Server not found")
        enriched = self._enrich_server_metrics(provider_id, [server])[0]
        summary = enriched.get("network_metrics") or {}
        cached, cache = self._cached_provider_metrics(provider_id)
        metric = cached.get(str(server_id)) or dict(summary)
        if metric.get("source") != "o3-agent" and summary.get("source") == "o3-agent":
            metric = dict(summary)
        metric.setdefault("series", {})
        return {
            "server_id": str(server_id),
            "metrics": metric,
            "cache": {"mode": "retained", **{key: cache.get(key) for key in (
                "fetched_at", "expires_at", "last_attempt_at", "last_error", "stale",
            )}},
        }

    def _claim_resource_refresh(self, provider_id: str, resource_type: str,
                                *, only_if_stale: bool = False) -> bool:
        now = datetime.now(timezone.utc)
        now_text = now.isoformat()
        lease = (now + timedelta(seconds=self.PROVISIONING_REFRESH_LEASE_SECONDS)).isoformat()
        with self.store.connect() as db:
            db.execute("""INSERT INTO server_provider_resource_cache
                (provider_id,resource_type,payload_json) VALUES (?,?,?)
                ON CONFLICT(provider_id,resource_type) DO NOTHING""",
                (provider_id, resource_type, "{}"))
            cursor = db.execute("""UPDATE server_provider_resource_cache
                SET refreshing_until=?,last_attempt_at=?
                WHERE provider_id=? AND resource_type=?
                  AND (refreshing_until IS NULL OR refreshing_until<=?)
                  AND (?=0 OR expires_at IS NULL OR expires_at<=?)""",
                (lease, now_text, provider_id, resource_type, now_text, int(only_if_stale), now_text))
            return cursor.rowcount == 1

    def _demand_cached(self, provider_id: str, resource_type: str,
                       loader: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
        """Return a <=60s provisioning value, coalescing refreshes in PostgreSQL.

        Failed refreshes never overwrite the previous payload. They are still
        raised to provisioning callers because stale availability is unsafe
        for a new order.
        """
        cached = self._resource_cache(provider_id, resource_type)
        expires = self._parse_time(cached.get("expires_at"))
        value = self._cache_value(cached)
        if expires is not None and expires > datetime.now(timezone.utc) and value is not None:
            return value, cached

        deadline = time.monotonic() + self.PROVISIONING_REFRESH_LEASE_SECONDS + 2
        baseline = cached.get("fetched_at")
        while True:
            current = self._resource_cache(provider_id, resource_type)
            current_expires = self._parse_time(current.get("expires_at"))
            current_value = self._cache_value(current)
            if (current.get("fetched_at") != baseline and current_expires is not None
                    and current_expires > datetime.now(timezone.utc) and current_value is not None):
                return current_value, current
            attempted = self._parse_time(current.get("last_attempt_at"))
            if (current.get("last_error") and attempted is not None
                    and (datetime.now(timezone.utc) - attempted).total_seconds()
                    < self.PROVISIONING_FAILURE_COOLDOWN_SECONDS):
                raise ServerProviderError(str(current["last_error"]))
            if self._claim_resource_refresh(provider_id, resource_type, only_if_stale=True):
                break
            if time.monotonic() >= deadline:
                raise ServerProviderError("Provider catalog refresh is still in progress")
            time.sleep(0.1)

        attempted_at = utc_now()
        try:
            loaded = loader()
            if not isinstance(loaded, (dict, list)):
                raise ServerProviderError("Provider returned an invalid catalog response")
            fetched_at = utc_now()
            expires_at = (datetime.now(timezone.utc) + timedelta(
                seconds=self.PROVISIONING_CACHE_TTL_SECONDS
            )).isoformat()
            serialized = json.dumps({"value": loaded}, separators=(",", ":"))
            with self.store.connect() as db:
                db.execute("""UPDATE server_provider_resource_cache SET
                    payload_json=?,fetched_at=?,expires_at=?,last_attempt_at=?,
                    last_error=NULL,refreshing_until=NULL
                    WHERE provider_id=? AND resource_type=?""",
                    (serialized, fetched_at, expires_at, attempted_at,
                     provider_id, resource_type))
            return loaded, self._resource_cache(provider_id, resource_type)
        except Exception as exc:
            message = str(exc)[:2000]
            with self.store.connect() as db:
                db.execute("""UPDATE server_provider_resource_cache SET
                    last_attempt_at=?,last_error=?,refreshing_until=NULL
                    WHERE provider_id=? AND resource_type=?""",
                    (attempted_at, message, provider_id, resource_type))
            if isinstance(exc, ServerProviderError):
                raise
            raise ServerProviderError(message) from exc

    @staticmethod
    def _flavor_regions(payload: Any) -> dict[str, list[dict[str, Any]]]:
        regions = payload.get("regions") if isinstance(payload, dict) else None
        if not isinstance(regions, dict):
            return {}
        return {
            str(region): [dict(item) for item in values if isinstance(item, dict)]
            for region, values in regions.items() if isinstance(values, list)
        }

    def _openstack_flavor_regions(self, provider_id: str) -> dict[str, list[dict[str, Any]]]:
        return self._flavor_regions(
            self._resource_cache(provider_id, "openstack.flavors")["payload"]
        )

    def _inventory(self, row: Any) -> dict[str, Any]:
        adapter = self._adapter_for_row(row)
        if isinstance(adapter, OpenStackAdapter):
            result = adapter.inventory(flavor_cache=self._openstack_flavor_regions(str(row["id"])))
        else:
            result = adapter.inventory()
        if not isinstance(result, dict) or not isinstance(result.get("projects", []), list) or not isinstance(result.get("servers", []), list):
            raise ServerProviderError("Provider returned an invalid inventory response")
        return result

    def test_config(self, data: dict[str, Any]) -> dict[str, Any]:
        provider_id = str(data.get("provider_id") or "").strip()
        old = self._row(provider_id) if provider_id else None
        kind = str(data.get("type") or (old["type"] if old else "")).strip().lower()
        if kind not in self.kinds:
            raise ValueError("Unknown server provider type")
        token = str(data.get("api_token") or (old["api_token"] if old else "")).strip()
        project_id = str(data.get("project_id", old["project_id"] if old else "") or "").strip()
        proxy_url = proxy_value(data, old["proxy_url"] if old else "")
        config = self._json_dict(old["config_json"]) if old else {}
        credentials = self._json_dict(old["credentials_json"]) if old else {}
        if kind == "openstack":
            config, credentials = self._openstack_values(data, config, credentials)
        elif kind == "gcore_hosting":
            config, credentials = self._gcore_hosting_values(data, config, credentials)
        elif not token:
            raise ValueError("Provider credential is required")
        adapter = self._adapter(kind=kind, token=token, project_id=project_id, proxy_url=proxy_url,
                                config=config, credentials=credentials)
        # Unsaved OpenStack credentials intentionally do not trigger flavor
        # discovery. Hardware enrichment starts after the background cache
        # worker sees the persisted provider.
        inventory = adapter.inventory(flavor_cache={}) if isinstance(adapter, OpenStackAdapter) else adapter.inventory()
        catalog = adapter.catalog() if hasattr(adapter, "catalog") else {"categories": []}
        return {"status": "ok", "summary": {
            "regions": len(inventory.get("regions") or []), "projects": len(inventory.get("projects") or []),
            "servers": len(inventory.get("servers") or []),
        }, "inventory": inventory, "catalog": catalog}

    def catalog(self, provider_id: str, *, provisioning: bool = False) -> dict[str, Any]:
        row = self._row(provider_id)
        adapter = self._adapter_for_row(row)
        key = "provisioning.catalog"
        cached = self._resource_cache(provider_id, key)
        retained = self._cache_value(cached)
        if provisioning or retained is None:
            result, cached = self._demand_cached(
                provider_id, key,
                lambda: adapter.catalog() if hasattr(adapter, "catalog") else {"categories": []},
            )
        else:
            # Ordinary browsing always prefers the last-known-good contract,
            # even after its provisioning freshness window has elapsed.
            result = retained
        if not isinstance(result, dict):
            raise ServerProviderError("Provider returned an invalid catalog response")
        result = json.loads(json.dumps(result))
        categories = result.setdefault("categories", [])
        inventory = self._json_dict(row["inventory_json"])
        counts = {"projects": len(inventory.get("projects") or []),
                  "servers": len(inventory.get("servers") or []),
                  "regions": len(inventory.get("regions") or [])}
        for category in result.get("categories") or []:
            if category.get("id") in counts:
                category["count"] = counts[category["id"]]
        try:
            contract = self.contracts.get(str(row["type"]))
        except (ServerContractError, OSError) as exc:
            raise ServerProviderError(f"Invalid {row['type']} server UI contract: {exc}") from exc
        declared_actions = {str(action.get("id") or ""): action for action in contract.get("actions") or []}
        servers = next((category for category in categories if category.get("id") == "servers"), None)
        if servers is None:
            servers = {"id": "servers", "label": "Servers", "icon": "server",
                       "source": "inventory", "actions": []}
            categories.append(servers)
        provider_actions = {str(action.get("id") or ""): action
                            for category in categories for action in category.get("actions") or []}
        declared_categories = {str(category.get("id") or "") for category in categories}
        for action_id, declared in declared_actions.items():
            missing_sources = sorted({
                reference["source"]
                for field in contract_fields(declared)
                for reference in ([field.get("option_source")] + list(field.get("actions") or []))
                if (reference and reference.get("source") not in declared_categories
                    and not reference.get("optional"))
            })
            for field in contract_fields(declared):
                reference = field.get("option_source") or {}
                if (reference.get("optional") and reference.get("source")
                        and reference["source"] not in declared_categories):
                    field["available"] = False
                    field["unavailable_reason"] = (
                        f"{reference['source']} is not available from this provider account"
                    )
            if missing_sources and declared.get("enabled", True):
                declared["enabled"] = False
                declared["disabled_reason"] = (
                    "This provider does not expose required resources: " + ", ".join(missing_sources)
                )
            target = provider_actions.get(action_id)
            if target is None:
                target = {"id": action_id, "scope": "collection",
                          "tone": "primary" if action_id == "server.create" else "default"}
                if action_id == "server.create":
                    servers.setdefault("actions", []).insert(0, target)
                else:
                    result.setdefault("actions", []).append(target)
            target.update({key: value for key, value in declared.items() if key != "fields"})
            target["contract_version"] = contract["version"]
            if provisioning and target.get("enabled", True):
                self._hydrate_contract_action(provider_id, row, adapter, inventory, target)
        result["provisioning"] = {
            "contract_version": contract["version"], "provider": contract["provider"],
            "actions": list(declared_actions),
        }
        public = self._public(row)
        public["capabilities"] = {"metrics": bool((result.get("metrics") or {}).get("supported"))}
        return {**result, "provider": public, "cache": {
            key: cached.get(key) for key in (
                "fetched_at", "expires_at", "last_attempt_at", "last_error", "stale",
            )
        }}

    @staticmethod
    def _walk_contract_nodes(node: dict[str, Any]):
        yield node
        for child in node.get("children") or []:
            yield from ServerProviderRegistry._walk_contract_nodes(child)

    def _hydrate_contract_action(self, provider_id: str, row: Any, adapter: Any,
                                 inventory: dict[str, Any], action: dict[str, Any]) -> None:
        sources = {
            field["option_source"]["source"]
            for field in contract_fields(action)
            if field.get("option_source") and field.get("available", True)
        }
        optional_sources = {
            source for source in sources
            if all(
                bool((field.get("option_source") or {}).get("optional"))
                for field in contract_fields(action)
                if (field.get("option_source") or {}).get("source") == source
            )
        }
        loaded: dict[str, list[dict[str, Any]]] = {}
        def load(source: str) -> tuple[str, list[dict[str, Any]]]:
            if source in {"servers", "projects"}:
                values = inventory.get(source) or []
            else:
                if not hasattr(adapter, "resources"):
                    raise ServerProviderError(f"{row['type']} cannot load provisioning options for {source}")
                values, _ = self._demand_cached(
                    provider_id, f"provisioning.resource.{source}",
                    lambda source=source: adapter.resources(source),
                )
            if not isinstance(values, list):
                raise ServerProviderError(f"Provider returned invalid {source} provisioning options")
            return source, [dict(value) for value in values if isinstance(value, dict)]

        ordered_sources = sorted(sources)
        if ordered_sources:
            with ThreadPoolExecutor(max_workers=min(6, len(ordered_sources))) as pool:
                futures = [(source, pool.submit(load, source)) for source in ordered_sources]
                for source, future in futures:
                    try:
                        loaded_source, values = future.result()
                        loaded[loaded_source] = values
                    except Exception as exc:
                        if source not in optional_sources:
                            raise
                        for field in contract_fields(action):
                            if (field.get("option_source") or {}).get("source") == source:
                                field["available"] = False
                                field["unavailable_reason"] = str(exc)[:500]
        if row["type"] == "openstack" and loaded.get("flavors"):
            self._retain_openstack_flavors(provider_id, loaded["flavors"])
        for field in contract_fields(action):
            reference = field.get("option_source")
            if not reference or not field.get("available", True):
                continue
            options = []
            for item in loaded.get(reference["source"], []):
                value = value_at(item, reference.get("value") or "id")
                if value in (None, ""):
                    continue
                option = {"value": str(value), "label": option_label(reference.get("label") or "{name}", item)}
                group_path = reference.get("group")
                if group_path and value_at(item, group_path) not in (None, ""):
                    option["group"] = str(value_at(item, group_path))
                options.append(option)
            field["options"] = options

    @staticmethod
    def _bool_value(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)) and value in {0, 1}:
            return bool(value)
        if isinstance(value, str) and value.strip().lower() in {"true", "1", "yes", "on"}:
            return True
        if isinstance(value, str) and value.strip().lower() in {"false", "0", "no", "off", ""}:
            return False
        raise ValueError("must be a boolean")

    @classmethod
    def _condition_matches(cls, condition: dict[str, Any] | None, data: dict[str, Any],
                           fields: dict[str, dict[str, Any]]) -> bool:
        if not condition:
            return True
        value = data.get(condition.get("field"))
        if (fields.get(str(condition.get("field"))) or {}).get("type") == "toggle":
            try:
                value = cls._bool_value(value)
            except ValueError:
                return False
        if "equals" in condition:
            return value == condition["equals"]
        return value in set(condition.get("in") or [])

    @staticmethod
    def _validation_error(field: dict[str, Any], message: str) -> ServerProviderValidationError:
        return ServerProviderValidationError(message, {str(field["key"]): message})

    def _validate_contract_action(self, action: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
        if not action.get("enabled", True):
            raise ServerProviderError(action.get("disabled_reason") or "This provider action is disabled")
        fields = contract_fields(action)
        field_map = {field["key"]: field for field in fields}
        allowed = {field["key"] for field in fields}
        extras = set(data) - allowed - {"provider_id", "resource_id", "server_id"}
        if extras:
            raise ServerProviderValidationError(
                f"Unknown field(s): {', '.join(sorted(extras))}",
                {str(key): "This field is not accepted by the provider contract" for key in extras},
            )
        cleaned: dict[str, Any] = {}
        for field in fields:
            key, kind = field["key"], field.get("type") or "text"
            if not field.get("available", True):
                continue
            visible = self._condition_matches(field.get("visible_when"), data, field_map)
            if not visible:
                continue
            value = data.get(key)
            required = bool(field.get("required")) or self._condition_matches(
                field.get("required_when"), data, field_map
            ) and bool(field.get("required_when"))
            empty = value in (None, "", [])
            if required and empty:
                raise self._validation_error(field, f"{field['label']} is required")
            if empty:
                continue
            values = value if kind == "multiselect" else [value]
            if kind == "multiselect" and not isinstance(value, list):
                raise self._validation_error(field, f"{field['label']} must be a list")
            if kind == "toggle":
                try:
                    value = self._bool_value(value)
                    values = [value]
                except ValueError as exc:
                    raise self._validation_error(field, f"{field['label']} must be a boolean") from exc
            if field.get("pattern"):
                for selected in values:
                    if re.fullmatch(field["pattern"], str(selected)) is None:
                        raise self._validation_error(field, f"{field['label']} has an invalid format")
            if kind == "number":
                try:
                    number = float(value)
                except (TypeError, ValueError) as exc:
                    raise self._validation_error(field, f"{field['label']} must be numeric") from exc
                if field.get("min") is not None and number < field["min"]:
                    raise self._validation_error(field, f"{field['label']} is below the minimum")
                if field.get("max") is not None and number > field["max"]:
                    raise self._validation_error(field, f"{field['label']} is above the maximum")
            options = field.get("options")
            if options is not None:
                dependency = (field.get("option_source") or {}).get("depends_on")
                valid = {str(option["value"]) for option in options
                         if not dependency or not option.get("group")
                         or str(option.get("group")) == str(data.get(dependency))}
                if any(str(selected) not in valid for selected in values):
                    raise self._validation_error(field, f"{field['label']} contains an unavailable selection")
            cleaned[key] = value
        return cleaned

    def resources(self, provider_id: str, category: str) -> dict[str, Any]:
        row = self._row(provider_id)
        inventory = self._json_dict(row["inventory_json"])
        if category in {"servers", "projects", "regions"}:
            values = inventory.get(category) or []
            if category == "servers":
                values = self._enrich_server_metrics(provider_id, values)
            if category == "regions":
                values = [{"id": value, "name": value, "status": "available"} if not isinstance(value, dict) else value
                          for value in values]
        else:
            if category == "metrics":
                metrics, cached = self._cached_provider_metrics(provider_id)
                servers = {str(server.get("id") or ""): server for server in inventory.get("servers") or []}
                values = [{"id": server_id, "name": servers.get(server_id, {}).get("name") or server_id,
                           "status": servers.get(server_id, {}).get("status") or "unknown",
                           **metric, "series": metric.get("series") or {}}
                          for server_id, metric in metrics.items()]
                return {"category": category, "resources": values, "count": len(values),
                        "cache": {"mode": "retained", **{key: cached.get(key) for key in (
                            "fetched_at", "expires_at", "last_attempt_at", "last_error", "stale",
                        )}}}
            adapter = self._adapter_for_row(row)
            if not hasattr(adapter, "resources"):
                raise ServerProviderError(f"{row['type']} does not support {category} discovery")
            cache_key = f"provisioning.resource.{category}"
            values, cached = self._demand_cached(
                provider_id, cache_key, lambda: adapter.resources(category),
            )
            if row["type"] == "openstack" and category == "flavors" and values:
                self._retain_openstack_flavors(provider_id, values)
            return {
                "category": category, "resources": values, "count": len(values),
                "cache": {key: cached.get(key) for key in (
                    "fetched_at", "expires_at", "last_attempt_at", "last_error", "stale",
                )},
            }
        return {"category": category, "resources": values, "count": len(values),
                "cache": {"mode": "retained"}}

    def refresh_due_metrics(self, *, force: bool = False) -> dict[str, Any]:
        """Refresh supported provider telemetry without touching server inventory."""
        now = datetime.now(timezone.utc)
        with self.store.connect() as db:
            rows = db.execute(
                "SELECT * FROM server_providers WHERE type='hetzner' AND enabled=1 ORDER BY id"
            ).fetchall()
        refreshed: list[str] = []
        skipped: list[str] = []
        failures: list[dict[str, str]] = []
        for row in rows:
            provider_id = str(row["id"])
            cached = self._resource_cache(provider_id, self.METRICS_CACHE_KEY)
            expires = self._parse_time(cached.get("expires_at"))
            attempted = self._parse_time(cached.get("last_attempt_at"))
            retry_due = attempted is None or (now - attempted).total_seconds() >= self.METRICS_RETRY_SECONDS
            if not force and expires is not None and expires > now:
                skipped.append(provider_id)
                continue
            if not force and not retry_due:
                skipped.append(provider_id)
                continue
            if not self._claim_resource_refresh(provider_id, self.METRICS_CACHE_KEY):
                skipped.append(provider_id)
                continue
            attempted_at = utc_now()
            previous = cached.get("payload") if isinstance(cached.get("payload"), dict) else {}
            previous_servers = previous.get("servers") if isinstance(previous.get("servers"), dict) else {}
            try:
                adapter = self._adapter_for_row(row)
                if not isinstance(adapter, HetznerCloudAdapter):
                    skipped.append(provider_id)
                    continue
                inventory = self._json_dict(row["inventory_json"])
                servers = [server for server in inventory.get("servers") or [] if isinstance(server, dict)]
                sampled_at = utc_now()
                collected = adapter.metrics(servers)
                merged = dict(previous_servers)
                item_failures = []
                for item in collected:
                    server_id = str(item.get("id") or "")
                    if not server_id:
                        continue
                    if item.get("_error"):
                        item_failures.append(f"{server_id}: {item['_error']}")
                        continue
                    merged[server_id] = self._normalize_hetzner_metric(item, sampled_at)
                if servers and not any(str(item.get("id") or "") in merged for item in collected if not item.get("_error")):
                    raise ServerProviderError("Hetzner returned no usable metric series")
                fetched_at = utc_now()
                expires_at = (datetime.now(timezone.utc) + timedelta(
                    seconds=self.METRICS_TTL_SECONDS
                )).isoformat()
                error = "; ".join(item_failures)[:2000] or None
                payload = json.dumps({"servers": merged}, separators=(",", ":"))
                with self.store.connect() as db:
                    db.execute("""UPDATE server_provider_resource_cache SET
                        payload_json=?,fetched_at=?,expires_at=?,last_attempt_at=?,last_error=?,refreshing_until=NULL
                        WHERE provider_id=? AND resource_type=?""", (
                        payload, fetched_at, expires_at, attempted_at, error,
                        provider_id, self.METRICS_CACHE_KEY,
                    ))
                refreshed.append(provider_id)
                if error:
                    failures.append({"provider_id": provider_id, "error": error})
            except Exception as exc:
                message = str(exc)[:2000]
                with self.store.connect() as db:
                    db.execute("""UPDATE server_provider_resource_cache SET
                        last_attempt_at=?,last_error=?,refreshing_until=NULL
                        WHERE provider_id=? AND resource_type=?""", (
                        attempted_at, message, provider_id, self.METRICS_CACHE_KEY,
                    ))
                failures.append({"provider_id": provider_id, "error": message})
        return {"refreshed": refreshed, "skipped": skipped, "failures": failures}

    def _retain_openstack_flavors(self, provider_id: str, values: list[dict[str, Any]]) -> None:
        """Promote a fresh provisioning catalog into last-known hardware data."""
        grouped: dict[str, list[dict[str, Any]]] = {}
        for value in values:
            if not isinstance(value, dict):
                continue
            region = str(value.get("region") or "default")
            grouped.setdefault(region, []).append({key: item for key, item in value.items() if key != "region"})
        if not grouped:
            return
        cached = self._resource_cache(provider_id, "openstack.flavors")
        merged = {**self._flavor_regions(cached["payload"]), **grouped}
        fetched_at = utc_now()
        expires_at = (datetime.now(timezone.utc) + timedelta(
            seconds=self.OPENSTACK_FLAVOR_TTL_SECONDS
        )).isoformat()
        with self.store.connect() as db:
            db.execute("""INSERT INTO server_provider_resource_cache
                (provider_id,resource_type,payload_json,fetched_at,expires_at,last_attempt_at,last_error)
                VALUES (?,?,?,?,?,?,NULL)
                ON CONFLICT(provider_id,resource_type) DO UPDATE SET
                payload_json=excluded.payload_json,fetched_at=excluded.fetched_at,
                expires_at=excluded.expires_at,last_attempt_at=excluded.last_attempt_at,
                last_error=NULL""", (
                    provider_id, "openstack.flavors",
                    json.dumps({"regions": merged}, separators=(",", ":")),
                    fetched_at, expires_at, fetched_at,
                ))

    def refresh_due_openstack_flavors(self, *, force: bool = False) -> dict[str, Any]:
        """Refresh due catalogs without ever removing the last good payload."""
        now = datetime.now(timezone.utc)
        with self.store.connect() as db:
            rows = db.execute(
                "SELECT * FROM server_providers WHERE type='openstack' AND enabled=1 ORDER BY id"
            ).fetchall()
        refreshed, skipped, failures = [], [], []
        for row in rows:
            provider_id = str(row["id"])
            cached = self._resource_cache(provider_id, "openstack.flavors")
            expires = self._parse_time(cached.get("expires_at"))
            attempted = self._parse_time(cached.get("last_attempt_at"))
            retry_due = attempted is None or (now - attempted).total_seconds() >= self.OPENSTACK_FLAVOR_RETRY_SECONDS
            if not force and expires is not None and expires > now:
                skipped.append(provider_id)
                continue
            if not force and not retry_due:
                skipped.append(provider_id)
                continue
            try:
                adapter = self._adapter_for_row(row)
                if not isinstance(adapter, OpenStackAdapter):
                    skipped.append(provider_id)
                    continue
                discovered = adapter.refresh_flavors()
                existing = self._flavor_regions(cached["payload"])
                incoming = {
                    region: values for region, values in (discovered.get("regions") or {}).items()
                    if isinstance(values, list) and values
                }
                merged = {**existing, **incoming}
                if not merged:
                    raise ServerProviderError("OpenStack returned no flavor data")
                fetched_at = utc_now()
                expires_at = (datetime.now(timezone.utc) + timedelta(
                    seconds=self.OPENSTACK_FLAVOR_TTL_SECONDS
                )).isoformat()
                partial = discovered.get("partial_errors") or []
                error = json.dumps(partial, separators=(",", ":"))[:2000] if partial else None
                payload = json.dumps({"regions": merged}, separators=(",", ":"))
                with self.store.connect() as db:
                    db.execute("""INSERT INTO server_provider_resource_cache
                        (provider_id,resource_type,payload_json,fetched_at,expires_at,last_attempt_at,last_error)
                        VALUES (?,?,?,?,?,?,?)
                        ON CONFLICT(provider_id,resource_type) DO UPDATE SET
                        payload_json=excluded.payload_json,fetched_at=excluded.fetched_at,
                        expires_at=excluded.expires_at,last_attempt_at=excluded.last_attempt_at,
                        last_error=excluded.last_error""",
                        (provider_id, "openstack.flavors", payload, fetched_at, expires_at,
                         fetched_at, error))
                # Rebuild the persisted server ledger with the fresh catalog.
                # This remains background work and never blocks an API read.
                self.sync(provider_id)
                refreshed.append(provider_id)
            except Exception as exc:
                message = str(exc)[:2000]
                with self.store.connect() as db:
                    db.execute("""INSERT INTO server_provider_resource_cache
                        (provider_id,resource_type,payload_json,last_attempt_at,last_error)
                        VALUES (?,?,?,?,?)
                        ON CONFLICT(provider_id,resource_type) DO UPDATE SET
                        last_attempt_at=excluded.last_attempt_at,last_error=excluded.last_error""",
                        (provider_id, "openstack.flavors",
                         json.dumps(cached.get("payload") or {}, separators=(",", ":")),
                         utc_now(), message))
                failures.append({"provider_id": provider_id, "error": message})
        return {"refreshed": refreshed, "skipped": skipped, "failures": failures}

    @staticmethod
    def _mutation_payload_sha256(data: dict[str, Any]) -> str:
        return hashlib.sha256(json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()).hexdigest()

    def _claim_mutation(self, provider_id: str, action: str, idempotency_key: str,
                        payload_sha256: str) -> dict[str, Any] | None:
        now = utc_now()
        with self.store.connect() as db:
            cursor = db.execute("""INSERT INTO server_provider_mutations
                (provider_id,action,idempotency_key,payload_sha256,status,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?) ON CONFLICT(provider_id,action,idempotency_key) DO NOTHING""",
                (provider_id, action, idempotency_key, payload_sha256, "running", now, now))
            if cursor.rowcount == 1:
                return None
            row = db.execute("""SELECT * FROM server_provider_mutations
                WHERE provider_id=? AND action=? AND idempotency_key=?""",
                (provider_id, action, idempotency_key)).fetchone()
        if row is None:
            raise ServerProviderConflictError("The mutation claim could not be confirmed")
        return dict(row)

    def _mutation_replay(self, provider_id: str, action: str, idempotency_key: str,
                         payload_sha256: str, existing: dict[str, Any]) -> dict[str, Any]:
        if str(existing.get("payload_sha256") or "") != payload_sha256:
            raise ServerProviderConflictError(
                "This idempotency key was already used with a different payload"
            )
        deadline = time.monotonic() + self.IDEMPOTENCY_WAIT_SECONDS
        row = existing
        while str(row.get("status") or "") == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
            with self.store.connect() as db:
                current = db.execute("""SELECT * FROM server_provider_mutations
                    WHERE provider_id=? AND action=? AND idempotency_key=?""",
                    (provider_id, action, idempotency_key)).fetchone()
            if current is not None:
                row = dict(current)
        if str(row.get("status") or "") == "completed":
            try:
                result = json.loads(str(row.get("result_json") or "{}"))
            except json.JSONDecodeError:
                result = {}
            if not isinstance(result, dict):
                result = {"status": "accepted", "action": action, "result": result}
            result["replayed"] = True
            return result
        if str(row.get("status") or "") == "failed":
            raise ServerProviderConflictError(
                str(row.get("error") or "The previous mutation attempt failed; use a new request")
            )
        return {
            "status": "accepted", "action": action, "pending": True,
            "replayed": True, "refresh_pending": action == "server.create",
        }

    def _finish_mutation(self, provider_id: str, action: str, idempotency_key: str,
                         status: str, *, result: dict[str, Any] | None = None,
                         error: str | None = None) -> None:
        with self.store.connect() as db:
            db.execute("""UPDATE server_provider_mutations
                SET status=?,result_json=?,error=?,updated_at=?
                WHERE provider_id=? AND action=? AND idempotency_key=?""",
                (status, json.dumps(result or {}, separators=(",", ":")), error, utc_now(),
                 provider_id, action, idempotency_key))

    def _invalidate_action_sources(self, provider_id: str, provider_type: str,
                                   action: str) -> None:
        contract = self.contracts.get(provider_type)
        invalidated_sources = {
            str(link["source"])
            for declared_action in contract.get("actions") or []
            for field in contract_fields(declared_action)
            for link in field.get("actions") or []
            if link.get("action") == action and link.get("source")
        }
        if invalidated_sources:
            with self.store.connect() as db:
                db.executemany("""UPDATE server_provider_resource_cache
                    SET expires_at=NULL,last_error=NULL,refreshing_until=NULL
                    WHERE provider_id=? AND resource_type=?""", [
                    (provider_id, f"provisioning.resource.{source}")
                    for source in sorted(invalidated_sources)
                ])

    def _record_provisional_server(self, provider_id: str, provider_type: str,
                                   payload: dict[str, Any], result: Any,
                                   payload_sha256: str) -> dict[str, Any]:
        upstream = result.get("server") if isinstance(result, dict) else None
        if not isinstance(upstream, dict):
            upstream = result if isinstance(result, dict) else {}
        upstream_id = str(upstream.get("id") or upstream.get("uuid") or "").strip()
        provisional_id = upstream_id or f"provisioning-{payload_sha256[:12]}"
        if provider_type == "openstack" and upstream_id and payload.get("region"):
            provisional_id = f"{payload['region']}:project:{upstream_id}"
        provisional = {
            "id": provisional_id,
            "provider_id": upstream_id or provisional_id,
            "name": upstream.get("name") or payload.get("name") or provisional_id,
            "status": str(upstream.get("status") or "provisioning").lower(),
            "region": payload.get("region") or upstream.get("region") or "",
            "location": payload.get("location") or upstream.get("location") or "",
            "type": payload.get("server_type") or payload.get("flavorRef") or "",
            "addresses": [],
            "provisioning": True,
            "refreshing": True,
            "created_at": upstream.get("created") or utc_now(),
        }
        row = self._row(provider_id)
        inventory = self._json_dict(row["inventory_json"])
        servers = [dict(item) for item in inventory.get("servers") or [] if isinstance(item, dict)]
        identities = {str(provisional["id"]), str(provisional["provider_id"])}
        if not any(identities & {str(item.get("id") or ""), str(item.get("provider_id") or "")}
                   for item in servers):
            servers.insert(0, provisional)
            inventory["servers"] = servers
            with self.store.connect() as db:
                db.execute("""UPDATE server_providers SET inventory_json=?,updated_at=? WHERE id=?""",
                           (json.dumps(inventory, separators=(",", ":")), utc_now(), provider_id))
        return provisional

    def action(self, provider_id: str, action: str, data: dict[str, Any], *,
               idempotency_key: str | None = None) -> dict[str, Any]:
        row = self._row(provider_id)
        adapter = self._adapter_for_row(row)
        # Creation depends on current availability, so validate it against the
        # demand-fresh contract. Existing-resource actions can safely use the
        # retained provider contract.
        contract_ids = {item.get("id") for item in self.contracts.get(str(row["type"])).get("actions") or []}
        catalog = self.catalog(provider_id, provisioning=action in contract_ids)
        all_actions = [item for category in catalog.get("categories") or []
                       for item in category.get("actions") or []] + list(catalog.get("actions") or [])
        allowed = {item.get("id") for item in all_actions}
        if action not in allowed or not hasattr(adapter, "action"):
            raise ServerProviderError(f"Action {action} is not supported by this provider")
        declared = next((item for item in all_actions if item.get("id") == action), None)
        payload = self._validate_contract_action(declared, data) if action in contract_ids else data
        payload_sha256 = self._mutation_payload_sha256(payload)
        protected = action in self.IDEMPOTENT_ACTIONS and bool(idempotency_key)
        if protected:
            existing = self._claim_mutation(
                provider_id, action, str(idempotency_key), payload_sha256,
            )
            if existing is not None:
                return self._mutation_replay(
                    provider_id, action, str(idempotency_key), payload_sha256, existing,
                )
        try:
            call_payload = dict(payload)
            if protected:
                call_payload["_idempotency_key"] = str(idempotency_key)
            result = adapter.action(action, call_payload)
        except Exception as exc:
            if protected:
                try:
                    self._finish_mutation(
                        provider_id, action, str(idempotency_key), "failed", error=str(exc)[:2000],
                    )
                except Exception:
                    pass
            raise

        response: dict[str, Any] = {"status": "accepted", "action": action, "result": result}
        warnings: list[str] = []
        try:
            self._invalidate_action_sources(provider_id, str(row["type"]), action)
        except Exception as exc:
            warnings.append(f"Catalog refresh could not be scheduled: {str(exc)[:500]}")
        if action == "server.create":
            response["refresh_pending"] = True
            try:
                response["provisional_server"] = self._record_provisional_server(
                    provider_id, str(row["type"]), payload, result, payload_sha256,
                )
            except Exception as exc:
                warnings.append(f"Server inventory refresh is pending: {str(exc)[:500]}")
        if warnings:
            response["refresh_warning"] = " ".join(warnings)
        if protected:
            try:
                self._finish_mutation(
                    provider_id, action, str(idempotency_key), "completed", result=response,
                )
            except Exception as exc:
                response["refresh_warning"] = " ".join(filter(None, [
                    response.get("refresh_warning"),
                    f"Replay state could not be finalized: {str(exc)[:500]}",
                ]))
        return response

    def test(self, provider_id: str) -> dict[str, Any]:
        row, now = self._row(provider_id), utc_now()
        try:
            inventory = self._inventory(row)
        except Exception as exc:
            message = str(exc)[:1000]
            with self.store.connect() as db:
                db.execute("UPDATE server_providers SET last_test_status='failed',last_test_error=?,last_test_at=? WHERE id=?",
                           (message, now, provider_id))
            if isinstance(exc, ServerProviderError):
                raise
            raise ServerProviderError(message) from exc
        with self.store.connect() as db:
            db.execute("UPDATE server_providers SET last_test_status='ok',last_test_error=NULL,last_test_at=? WHERE id=?",
                       (now, provider_id))
        return {"provider": self._public(self._row(provider_id)), "inventory": inventory}

    def sync(self, provider_id: str) -> dict[str, Any]:
        row, now = self._row(provider_id), utc_now()
        try:
            inventory = self._inventory(row)
        except Exception as exc:
            message = str(exc)[:1000]
            with self.store.connect() as db:
                db.execute("UPDATE server_providers SET last_test_status='failed',last_test_error=?,last_test_at=? WHERE id=?",
                           (message, now, provider_id))
            if isinstance(exc, ServerProviderError):
                raise
            raise ServerProviderError(message) from exc
        serialized = json.dumps(inventory, separators=(",", ":"))
        with self.store.connect() as db:
            db.execute("""UPDATE server_providers SET inventory_json=?,last_test_status='ok',last_test_error=NULL,
                last_test_at=?,last_synced_at=?,updated_at=? WHERE id=?""",
                (serialized, now, now, now, provider_id))
        return self._public(self._row(provider_id))
