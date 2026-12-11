from __future__ import annotations

import json
import base64
import hashlib
import http.client
import http.cookiejar
import ipaddress
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .config import PanelConfig
from .egress import compact_core
from .proxy import build_proxy_opener


class PanelError(RuntimeError):
    pass


PANEL_USER_AGENT = "O3-Controller/1.0"


def xui_host_is_routable(value: Any) -> bool:
    """Return whether a 3x-ui custom host represents a customer endpoint."""
    raw = str(value or "").strip()
    if not raw:
        return False
    parsed = urllib.parse.urlsplit("//" + raw)
    hostname = str(parsed.hostname or "").rstrip(".").lower()
    if (
        not hostname
        or hostname == "localhost"
        or hostname == "always.update.please"
        or hostname.endswith(".always.update.please")
    ):
        return False
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return True
    return not (
        address.is_loopback or address.is_unspecified or address.is_link_local
    )


def _inventory_fingerprint(value: Any) -> str:
    """Hash an inventory projection without retaining another payload copy."""
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(encoded).hexdigest()


def panel_client(config: PanelConfig) -> "PanelClient | XUIClient":
    if config.panel_type == "xui":
        return XUIClient(config)
    return PanelClient(config)


def marzban_host_id(inbound_tag: str, index: int) -> str:
    encoded = base64.urlsafe_b64encode(inbound_tag.encode()).decode().rstrip("=")
    return f"marzban:{encoded}:{index}"


def parse_marzban_host_id(host_id: str) -> tuple[str, int] | None:
    if not host_id.startswith("marzban:"):
        return None
    try:
        _, encoded, raw_index = host_id.split(":", 2)
        encoded += "=" * (-len(encoded) % 4)
        return base64.urlsafe_b64decode(encoded).decode(), int(raw_index)
    except (ValueError, UnicodeDecodeError):
        raise PanelError(f"invalid Marzban host ID: {host_id}")


def parse_xui_inbound_target(target_id: str) -> int | None:
    prefix = "xui-inbound:"
    if not str(target_id).startswith(prefix):
        return None
    value = str(target_id)[len(prefix):]
    if not value.isdigit():
        raise PanelError(f"invalid 3x-ui inbound target: {target_id}")
    return int(value)


def flatten_marzban_hosts(value: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for inbound_tag, hosts in value.items():
        if not isinstance(hosts, list):
            continue
        for index, host in enumerate(hosts):
            if not isinstance(host, dict):
                continue
            result.append({
                **host,
                "id": marzban_host_id(str(inbound_tag), index),
                "inbound_tag": str(inbound_tag),
                "_host_backend": "marzban",
            })
    return result


@dataclass
class PanelClient:
    config: PanelConfig
    token: str | None = None
    _opener: Any = field(init=False, repr=False)
    _context: ssl.SSLContext = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._context = ssl.create_default_context()
        if not self.config.verify_tls:
            self._context.check_hostname = False
            self._context.verify_mode = ssl.CERT_NONE
        self._opener = build_proxy_opener(self.config.proxy_url, context=self._context)

    def _request(self, path: str, method: str = "GET", body: bytes | None = None, *, max_bytes: int | None = None) -> Any:
        headers = {"Accept": "application/json", "User-Agent": PANEL_USER_AGENT}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"{self.config.base_url}{path}", headers=headers, method=method, data=body
        )
        try:
            with self._opener.open(
                request, timeout=self.config.timeout_seconds
            ) as response:
                raw = response.read(max_bytes+1) if max_bytes else response.read()
                if max_bytes and len(raw)>max_bytes:
                    raise PanelError('core inventory response exceeds safe size limit')
                return json.loads(raw) if raw else {}
        except Exception as exc:
            raise PanelError(f"{self.config.id}: {method} {path}: {exc}") from exc

    def authenticate(self) -> None:
        if self.config.api_token:
            self.token = self.config.api_token
            return
        if not self.config.username or not self.config.password:
            raise PanelError(f"{self.config.id}: API token or username/password is required")
        form = urllib.parse.urlencode(
            {"username": self.config.username, "password": self.config.password}
        ).encode()
        request = urllib.request.Request(
            f"{self.config.base_url}/api/admin/token",
            data=form,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": PANEL_USER_AGENT,
            },
            method="POST",
        )
        try:
            with self._opener.open(
                request, timeout=self.config.timeout_seconds
            ) as response:
                payload = json.loads(response.read())
            self.token = payload["access_token"]
        except Exception as exc:
            raise PanelError(f"{self.config.id}: authentication failed: {exc}") from exc

    def get(self, path: str) -> Any:
        if not self.token:
            self.authenticate()
        return self._request(path)

    def request_json(self, path: str, method: str = "GET",
                     value: Any = None) -> Any:
        if not self.token:
            self.authenticate()
        body = None if value is None else json.dumps(value, separators=(",", ":")).encode()
        return self._request(path, method=method, body=body)

    def delete(self, path: str) -> Any:
        if not self.token:
            self.authenticate()
        return self._request(path, method="DELETE")

    def put_json(self, path: str, value: Any,
                 timeout_seconds: int | float | None = None) -> Any:
        body = json.dumps(value, separators=(",", ":")).encode()
        headers = {
            "Accept": "application/json", "Content-Type": "application/json",
            "User-Agent": PANEL_USER_AGENT,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"{self.config.base_url}{path}", headers=headers, method="PUT", data=body
        )
        try:
            with self._opener.open(
                request, timeout=timeout_seconds or self.config.timeout_seconds,
            ) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except Exception as exc:
            raise PanelError(f"{self.config.id}: PUT {path}: {exc}") from exc

    def host(self, host_id: str) -> dict[str, Any]:
        if not self.token:
            self.authenticate()
        marzban = parse_marzban_host_id(host_id)
        if marzban:
            inbound_tag, index = marzban
            hosts = self.get("/api/hosts")
            try:
                value = hosts[inbound_tag][index]
            except (KeyError, IndexError, TypeError) as exc:
                raise PanelError(f"{self.config.id}: Marzban host {host_id} no longer exists") from exc
            if not isinstance(value, dict):
                raise PanelError(f"{self.config.id}: Marzban host {host_id} returned an invalid payload")
            return {**value, "id": host_id, "inbound_tag": inbound_tag, "_host_backend": "marzban"}
        value = self.get(f"/api/host/{urllib.parse.quote(host_id, safe='')}")
        if not isinstance(value, dict):
            raise PanelError(f"{self.config.id}: host {host_id} returned an invalid payload")
        return value

    def update_host(self, host_id: str, value: dict[str, Any]) -> dict[str, Any]:
        if not self.token:
            self.authenticate()
        marzban = parse_marzban_host_id(host_id)
        if marzban:
            inbound_tag, index = marzban
            hosts = self.get("/api/hosts")
            try:
                current = hosts[inbound_tag][index]
            except (KeyError, IndexError, TypeError) as exc:
                raise PanelError(f"{self.config.id}: Marzban host {host_id} no longer exists") from exc
            if not isinstance(current, dict):
                raise PanelError(f"{self.config.id}: Marzban host {host_id} returned an invalid payload")
            payload = dict(value)
            for field in ("id", "inbound_tag", "_host_backend"):
                payload.pop(field, None)
            if current.get("remark") != payload.get("remark"):
                raise PanelError(
                    f"{self.config.id}: Marzban host order changed; run an inventory scan before updating"
                )
            hosts[inbound_tag][index] = payload
            result = self.put_json("/api/hosts", hosts)
            return result if isinstance(result, dict) else {}
        payload = dict(value)
        payload.pop("id", None)
        result = self.put_json(f"/api/host/{urllib.parse.quote(host_id, safe='')}", payload)
        return result if isinstance(result, dict) else {}

    def bulk_update_hosts(self, values: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Apply one panel-local host transaction and return rollback values.

        Marzban and PasarGuard both expose their complete host collection as
        one writable resource. Build and validate the full replacement in
        memory, then issue exactly one PUT.
        """
        if not values:
            return {}
        if not self.token:
            self.authenticate()
        parsed = {host_id: parse_marzban_host_id(host_id) for host_id in values}
        if any(value is not None for value in parsed.values()):
            if not all(value is not None for value in parsed.values()):
                raise PanelError(f"{self.config.id}: mixed Marzban/PasarGuard host batch")
            hosts = self.get("/api/hosts")
            if not isinstance(hosts, dict):
                raise PanelError(f"{self.config.id}: Marzban returned an invalid host map")
            prior: dict[str, dict[str, Any]] = {}
            updated = json.loads(json.dumps(hosts))
            for host_id, value in values.items():
                inbound_tag, index = parsed[host_id]  # type: ignore[misc]
                try:
                    current = updated[inbound_tag][index]
                except (KeyError, IndexError, TypeError) as exc:
                    raise PanelError(
                        f"{self.config.id}: Marzban host {host_id} no longer exists"
                    ) from exc
                payload = dict(value)
                for field in ("id", "inbound_tag", "_host_backend"):
                    payload.pop(field, None)
                if current.get("remark") != payload.get("remark"):
                    raise PanelError(
                        f"{self.config.id}: Marzban host order changed; run an inventory scan before updating"
                    )
                prior[host_id] = {
                    **current, "id": host_id, "inbound_tag": inbound_tag,
                    "_host_backend": "marzban",
                }
                updated[inbound_tag][index] = payload
            self.put_json("/api/hosts", updated, timeout_seconds=max(120, self.config.timeout_seconds))
            return prior

        document = self.get("/api/hosts")
        if not isinstance(document, list):
            raise PanelError(f"{self.config.id}: PasarGuard returned an invalid host list")
        wanted = {str(host_id): value for host_id, value in values.items()}
        prior: dict[str, dict[str, Any]] = {}
        updated: list[dict[str, Any]] = []
        for current in document:
            if not isinstance(current, dict):
                raise PanelError(f"{self.config.id}: PasarGuard returned an invalid host")
            host_id = str(current.get("id"))
            if host_id not in wanted:
                updated.append(current)
                continue
            prior[host_id] = current
            payload = {
                key: value for key, value in wanted[host_id].items()
                if not str(key).startswith("_")
            }
            updated.append(payload)
        missing = sorted(set(wanted) - set(prior))
        if missing:
            raise PanelError(f"{self.config.id}: PasarGuard hosts no longer exist: {', '.join(missing)}")
        if updated != document:
            self.put_json("/api/hosts", updated, timeout_seconds=max(120, self.config.timeout_seconds))
        return prior

    def reconcile_hosts(self, changes: dict[str, dict[str, Any]]) -> tuple[
        dict[str, dict[str, Any]], dict[str, dict[str, Any]]
    ]:
        """Read and mutate all selected hosts with the fewest panel calls.

        ``changes`` contains only controller-owned fields (currently address
        and port). For Marzban this is exactly one GET and, when necessary,
        one PUT for the complete host document.
        """
        if not changes:
            return {}, {}
        if not self.token:
            self.authenticate()
        parsed = {host_id: parse_marzban_host_id(host_id) for host_id in changes}
        if any(value is not None for value in parsed.values()):
            if not all(value is not None for value in parsed.values()):
                raise PanelError(f"{self.config.id}: mixed Marzban/PasarGuard host batch")
            hosts = self.get("/api/hosts")
            if not isinstance(hosts, dict):
                raise PanelError(f"{self.config.id}: Marzban returned an invalid host map")
            document = json.loads(json.dumps(hosts))
            prior: dict[str, dict[str, Any]] = {}
            desired: dict[str, dict[str, Any]] = {}
            changed = False
            for host_id, patch in changes.items():
                inbound_tag, index = parsed[host_id]  # type: ignore[misc]
                try:
                    current = document[inbound_tag][index]
                except (KeyError, IndexError, TypeError) as exc:
                    raise PanelError(
                        f"{self.config.id}: Marzban host {host_id} no longer exists"
                    ) from exc
                if not isinstance(current, dict):
                    raise PanelError(f"{self.config.id}: invalid Marzban host {host_id}")
                before = {
                    **current, "id": host_id, "inbound_tag": inbound_tag,
                    "_host_backend": "marzban",
                }
                after = {**before, **patch}
                payload = dict(after)
                for field in ("id", "inbound_tag", "_host_backend"):
                    payload.pop(field, None)
                prior[host_id] = before
                desired[host_id] = after
                if payload != current:
                    changed = True
                    document[inbound_tag][index] = payload
            if changed:
                self.put_json(
                    "/api/hosts", document,
                    timeout_seconds=max(120, self.config.timeout_seconds),
                )
            return prior, desired

        document = self.get("/api/hosts")
        if not isinstance(document, list):
            raise PanelError(f"{self.config.id}: PasarGuard returned an invalid host list")
        wanted = {str(host_id): dict(patch) for host_id, patch in changes.items()}
        prior: dict[str, dict[str, Any]] = {}
        desired: dict[str, dict[str, Any]] = {}
        replacement: list[dict[str, Any]] = []
        for current in document:
            if not isinstance(current, dict):
                raise PanelError(f"{self.config.id}: PasarGuard returned an invalid host")
            host_id = str(current.get("id"))
            if host_id not in wanted:
                replacement.append(current)
                continue
            patch = wanted[host_id]
            for field in ("address", "sni", "host"):
                if (isinstance(current.get(field), list)
                        and patch.get(field) is not None
                        and not isinstance(patch.get(field), list)):
                    patch[field] = [
                        item.strip() for item in str(patch[field]).split(",") if item.strip()
                    ]
            before = dict(current)
            after = {**before, **patch}
            prior[host_id] = before
            desired[host_id] = after
            replacement.append(after)
        missing = sorted(set(wanted) - set(prior))
        if missing:
            raise PanelError(f"{self.config.id}: PasarGuard hosts no longer exist: {', '.join(missing)}")
        if replacement != document:
            self.put_json(
                "/api/hosts", replacement,
                timeout_seconds=max(120, self.config.timeout_seconds),
            )
        return prior, desired

    def read_hosts(self, host_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Read selected hosts, sharing one Marzban host-map request."""
        if not host_ids:
            return {}
        if not self.token:
            self.authenticate()
        parsed = {host_id: parse_marzban_host_id(host_id) for host_id in host_ids}
        if all(value is not None for value in parsed.values()):
            document = self.get("/api/hosts")
            result = {}
            for host_id, value in parsed.items():
                inbound_tag, index = value  # type: ignore[misc]
                try:
                    current = document[inbound_tag][index]
                except (KeyError, IndexError, TypeError) as exc:
                    raise PanelError(
                        f"{self.config.id}: Marzban host {host_id} no longer exists"
                    ) from exc
                result[host_id] = {
                    **current, "id": host_id, "inbound_tag": inbound_tag,
                    "_host_backend": "marzban",
                }
            return result
        # PasarGuard exposes the complete lightweight host list. Indexing one
        # response avoids two reads per host during verification/reconcile.
        try:
            document = self.get("/api/hosts")
            if isinstance(document, list):
                indexed = {
                    str(item.get("id")): item for item in document
                    if isinstance(item, dict) and item.get("id") is not None
                }
                if all(str(host_id) in indexed for host_id in host_ids):
                    return {str(host_id): indexed[str(host_id)] for host_id in host_ids}
        except PanelError:
            pass
        return {host_id: self.host(host_id) for host_id in host_ids}

    def update_version_host(self, host_id: str, remark: str) -> dict[str, Any]:
        """Change only the subscription label used as the panel revision."""
        if not self.token:
            self.authenticate()
        marzban = parse_marzban_host_id(host_id)
        if marzban:
            inbound_tag, index = marzban
            hosts = self.get("/api/hosts")
            try:
                current = hosts[inbound_tag][index]
            except (KeyError, IndexError, TypeError) as exc:
                raise PanelError(f"{self.config.id}: Marzban host {host_id} no longer exists") from exc
            if not isinstance(current, dict):
                raise PanelError(f"{self.config.id}: Marzban host {host_id} returned an invalid payload")
            hosts[inbound_tag][index] = {**current, "remark": remark}
            result = self.put_json("/api/hosts", hosts)
            return result if isinstance(result, dict) else {}
        current = self.host(host_id)
        return self.update_host(host_id, {**current, "remark": remark})

    def probe(self) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.config.base_url}/",
            headers={"Accept": "text/html,application/json", "User-Agent": PANEL_USER_AGENT},
        )
        context = ssl.create_default_context()
        if not self.config.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with build_proxy_opener(self.config.proxy_url, context=context).open(
                request, timeout=self.config.timeout_seconds
            ) as response:
                return {"reachable": True, "http_status": response.status, "final_url": response.geturl()}
        except urllib.error.HTTPError as exc:
            return {"reachable": True, "http_status": exc.code, "final_url": exc.geturl()}
        except Exception as exc:
            return {"reachable": False, "error": str(exc)}

    def fingerprint(self) -> str:
        """Read only routing/subscription resources used for change detection.

        PasarGuard's O3 projection deliberately excludes clients and secrets.
        Marzban uses its host map plus live listener topology. This is smaller
        than a complete panel scan and does not write an inventory generation.
        """
        self.authenticate()
        nodes = self.get("/api/nodes")
        hosts = self.get("/api/hosts")
        is_pasarguard = isinstance(nodes, dict) and isinstance(nodes.get("nodes"), list)
        if is_pasarguard:
            node_rows = [row for row in nodes.get("nodes", []) if isinstance(row, dict)]
            if self.config.managed_core_ids is not None:
                core_ids = sorted(set(self.config.managed_core_ids))
            else:
                core_ids = sorted({
                    str(row["core_config_id"]) for row in node_rows
                    if row.get("core_config_id") is not None
                    and not str(row.get("name") or "").startswith("O3 ")
                })
            from .pasarguard_inventory import core_projection
            cores = {"cores": core_projection(self, core_ids, fingerprint=True)}
            projection = {
                "hosts": hosts,
                "nodes": [
                    {key: row.get(key) for key in
                     ("id", "name", "address", "port", "core_config_id", "status")}
                    for row in node_rows if str(row.get("core_config_id")) in core_ids
                ],
                "cores": cores,
            }
            return _inventory_fingerprint(projection)
        try:
            cores = self.get("/api/cores")
        except PanelError as exc:
            if "HTTP Error 404" not in str(exc):
                raise
            cores = self.get("/api/core/config")
        if isinstance(cores, list):
            cores = [compact_core(row) for row in cores if isinstance(row, dict)]
        elif isinstance(cores, dict) and "inbounds" in cores:
            cores = compact_core({"id": "live", "config": cores})
        return _inventory_fingerprint({"hosts": hosts, "nodes": nodes, "cores": cores})

    def scan(self) -> dict[str, Any]:
        result: dict[str, Any] = {"panel": {}, "nodes": [], "cores": [], "hosts": [], "errors": []}
        if not self.config.api_token and not (self.config.username and self.config.password):
            result["panel_probe"] = self.probe()
            result["errors"].append("authentication not configured; inventory probe only")
            return result
        self.authenticate()
        endpoints = {
            "panel": "/api/admin",
            "settings": "/api/settings/general",
            "nodes": "/api/nodes",
            "hosts": "/api/hosts",
        }
        for key, endpoint in endpoints.items():
            try:
                result[key] = self.get(endpoint)
            except PanelError as exc:
                # Marzyar exposes its live Xray configuration at /api/core/config
                # and does not implement the Marzban settings/cores endpoints.
                if endpoint in {"/api/settings/general", "/api/cores"} and "HTTP Error 404" in str(exc):
                    continue
                result["errors"].append(str(exc))

        if isinstance(result.get("hosts"), dict):
            result["hosts"] = flatten_marzban_hosts(result["hosts"])

        # PasarGuard returns a paginated object from /api/nodes while
        # Marzban/Marzyar return a plain list. Normalize it here so the store
        # sees every panel node and retain the response-shape signal for core
        # filtering below.
        raw_nodes = result.get("nodes")
        is_pasarguard = isinstance(raw_nodes, dict) and isinstance(raw_nodes.get("nodes"), list)
        if is_pasarguard:
            result["nodes"] = raw_nodes["nodes"]
        result["adapter"] = "pasarguard" if is_pasarguard else "marzban"

        # PasarGuard's regular core endpoints serialize complete Xray configs,
        # including clients. Prefer the extension; stock panels use bounded
        # native responses projected immediately at the adapter boundary.
        # The simple endpoint remains the source of core names.
        if is_pasarguard:
            try:
                simple = self.get("/api/cores/simple?all=true")
                result["cores"] = simple.get("cores", []) if isinstance(simple, dict) else []
            except PanelError as exc:
                result["errors"].append(str(exc))
        else:
            try:
                result["cores"] = self.get("/api/cores")
            except PanelError as exc:
                # Marzyar exposes its live Xray configuration at
                # /api/core/config and does not implement /api/cores.
                if "HTTP Error 404" not in str(exc):
                    result["errors"].append(str(exc))

        if not is_pasarguard and not result.get("cores"):
            try:
                live_config = self.get("/api/core/config")
                if isinstance(live_config, dict) and "inbounds" in live_config:
                    result["cores"] = [{"name": "live core", "config": live_config}]
            except PanelError as exc:
                if "HTTP Error 404" not in str(exc):
                    result["errors"].append(str(exc))

        cores = result.get("cores") or []
        if isinstance(cores, dict):
            cores = cores.get("cores", [])
        if is_pasarguard:
            if self.config.managed_core_ids is not None:
                # An explicit scope is authoritative. In particular, a fully
                # migrated panel may have only O3-managed nodes left; deriving
                # usage exclusively from legacy nodes would make its managed
                # core disappear from inventory after cleanup.
                used_core_ids = set(self.config.managed_core_ids)
            else:
                used_core_ids = {
                    str(node["core_config_id"])
                    for node in result["nodes"]
                    if isinstance(node, dict)
                    and node.get("core_config_id") is not None
                    and not str(node.get("name") or "").startswith("O3 ")
                }
            result["nodes"] = [
                node for node in result["nodes"]
                if isinstance(node, dict)
                and str(node.get("core_config_id")) in used_core_ids
            ]
            cores = [
                core for core in cores
                if isinstance(core, dict) and str(core.get("id")) in used_core_ids
            ]
        detailed_cores = []
        if is_pasarguard:
            names = {
                str(core.get("id")): core
                for core in cores if isinstance(core, dict) and core.get("id") is not None
            }
            query = urllib.parse.urlencode(
                [("ids", str(core_id)) for core_id in sorted(used_core_ids)]
            )
            if query:
                try:
                    from .pasarguard_inventory import core_projection
                    projected = core_projection(self, used_core_ids)
                    for core in projected:
                        if not isinstance(core, dict):
                            continue
                        metadata = names.get(str(core.get("id")), {})
                        detailed_cores.append(compact_core({**metadata, **core}))
                except PanelError as exc:
                    # A failed or oversized native response degrades inventory;
                    # never publish a guessed empty topology.
                    result["errors"].append(str(exc))
        else:
            # Marzban and Marzyar may return complete Xray configurations.
            # Project them while still inside the client boundary so callers
            # can never persist or inspect clients, keys, or credentials.
            detailed_cores = [compact_core(core) for core in cores if isinstance(core, dict)]
        result["cores"] = detailed_cores
        # Core scope controls O3 workloads and routing, not panel inventory.
        # PasarGuard also uses ordinary host rows for subscription metadata,
        # version labels and custom entries that intentionally have no active
        # inbound in the selected core.  Keep those rows visible; the routing
        # planner already excludes a host unless its inbound exists in the
        # effective O3 core/inbound inventory.
        return result


class XUIClient:
    """Adapter for a 3x-ui panel using its session/CSRF API."""

    # Native template reads require three additional authenticated requests.
    # The template only changes when the operator changes worker-relevant
    # runtime/Xray settings, so sharing a short-lived result avoids turning an
    # ordinary inventory/fingerprint cycle into needless master-panel load.
    _native_template_cache: dict[str, tuple[float, dict[str, Any]]] = {}
    _native_template_lock = threading.Lock()
    _native_template_ttl_seconds = 600.0

    def __init__(self, config: PanelConfig):
        self.config = config
        self.authenticated = False
        self.csrf_token = ""
        jar = http.cookiejar.CookieJar()
        context = ssl.create_default_context()
        if not config.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = build_proxy_opener(config.proxy_url, context=context, cookie_jar=jar)

    def _url(self, path: str) -> str:
        return self.config.base_url.rstrip("/") + "/" + path.lstrip("/")

    def _request(self, path: str, method: str = "GET", value: Any = None,
                 accept: str = "application/json", *, retryable: bool | None = None) -> Any:
        body = None if value is None else json.dumps(value, separators=(",", ":")).encode()
        headers = {"Accept": accept, "User-Agent": PANEL_USER_AGENT}
        if self.config.api_token:
            headers["Authorization"] = "Bearer " + self.config.api_token
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.csrf_token and method not in {"GET", "HEAD"}:
            headers["X-CSRF-Token"] = self.csrf_token
        may_retry = method in {"GET", "HEAD"} if retryable is None else retryable
        attempts = 3 if may_retry else 1
        for attempt in range(attempts):
            request = urllib.request.Request(
                self._url(path), data=body, headers=headers, method=method,
            )
            try:
                with self.opener.open(request, timeout=self.config.timeout_seconds) as response:
                    raw = response.read()
                    if "application/json" in (response.headers.get("Content-Type") or ""):
                        return json.loads(raw)
                    return raw.decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                raise PanelError(f"{self.config.id}: {method} {path}: {exc}") from exc
            except (http.client.IncompleteRead, http.client.RemoteDisconnected,
                    ConnectionResetError, TimeoutError, urllib.error.URLError) as exc:
                if attempt + 1 < attempts:
                    time.sleep(0.15 * (2 ** attempt))
                    continue
                raise PanelError(f"{self.config.id}: {method} {path}: {exc}") from exc
            except Exception as exc:
                raise PanelError(f"{self.config.id}: {method} {path}: {exc}") from exc
        raise AssertionError("unreachable")

    @staticmethod
    def _unwrap(value: Any, operation: str) -> Any:
        if not isinstance(value, dict) or not value.get("success"):
            detail = value.get("msg") if isinstance(value, dict) else "invalid response"
            raise PanelError(f"3x-ui {operation} failed: {detail}")
        return value.get("obj")

    def authenticate(self) -> None:
        if self.authenticated:
            return
        if self.config.api_token:
            self.authenticated = True
            return
        if not self.config.username or not self.config.password:
            raise PanelError(f"{self.config.id}: username/password is required")
        html = self._request("/", accept="text/html")
        match = re.search(r'name=["\']csrf-token["\']\s+content=["\']([^"\']+)', html)
        if not match:
            raise PanelError(f"{self.config.id}: 3x-ui login page has no CSRF token")
        self.csrf_token = match.group(1)
        value = self._request(
            "/login", "POST",
            {"username": self.config.username, "password": self.config.password},
        )
        self._unwrap(value, "login")
        self.authenticated = True

    def get(self, path: str) -> Any:
        if not self.authenticated:
            self.authenticate()
        return self._unwrap(self._request(path), f"GET {path}")

    def _post(self, path: str, value: dict[str, Any]) -> Any:
        if not self.authenticated:
            self.authenticate()
        return self._unwrap(self._request(path, "POST", value), f"POST {path}")

    def _post_read(self, path: str, value: dict[str, Any]) -> Any:
        """Retry a POST endpoint only when its contract is strictly read-only."""
        if not self.authenticated:
            self.authenticate()
        return self._unwrap(
            self._request(path, "POST", value, retryable=True), f"POST {path}"
        )

    def native_node_template(self) -> dict[str, Any]:
        """Return only settings that a native worker must mirror.

        Panel identity, credentials, certificates, bot integrations and
        subscription settings deliberately remain unique to each worker.
        Inbounds and clients are synchronized by 3x-ui's native node API.
        """
        cache_key = "\x1f".join((self.config.id, self.config.base_url, self.config.proxy_url or ""))
        now = time.monotonic()
        with self._native_template_lock:
            cached = self._native_template_cache.get(cache_key)
            if cached and now - cached[0] < self._native_template_ttl_seconds:
                return dict(cached[1])
        self.authenticate()
        settings = self._post_read("/panel/api/setting/all", {}) or {}
        xray = self._post_read("/panel/api/xray/", {}) or {}
        html = self._request("/", accept="text/html")
        version_match = re.search(r'X_UI_CUR_VER=["\']([^"\']+)', str(html))
        if isinstance(xray, str):
            xray = self._json_object(xray)
        allowed = (
            "timeLocation", "restartXrayOnClientDisable", "trafficDiff",
            "outboundDownThreshold", "warpUpdateInterval",
        )
        runtime = {key: settings[key] for key in allowed if key in settings}
        result = {
            "runtime_settings": runtime,
            "xray_template": xray.get("xraySetting", {}) if isinstance(xray, dict) else {},
            "xray_outbound_test_url": xray.get("outboundTestUrl") if isinstance(xray, dict) else None,
            "source_setting_keys": sorted(str(key) for key in settings),
            "panel_version": version_match.group(1).strip() if version_match else "",
        }
        with self._native_template_lock:
            self._native_template_cache[cache_key] = (time.monotonic(), dict(result))
        return result

    @staticmethod
    def _json_object(value: Any) -> dict[str, Any]:
        if isinstance(value, dict):
            return value
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                return {}
        return {}

    @staticmethod
    def _address(value: str) -> str:
        parsed = urllib.parse.urlsplit("//" + value)
        return parsed.hostname or value

    @staticmethod
    def _address_with_port(value: str, port: int) -> str:
        """Replace an explicit 3x-ui host port without changing its address."""
        parsed = urllib.parse.urlsplit("//" + value)
        hostname = parsed.hostname
        if not hostname:
            return value
        rendered = f"[{hostname}]" if ":" in hostname else hostname
        return f"{rendered}:{int(port)}"

    def _inventory(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        inbounds = self.get("/panel/api/inbounds/list") or []
        groups = self.get("/panel/api/hosts/list") or []
        return [row for row in inbounds if isinstance(row, dict)], [row for row in groups if isinstance(row, dict)]

    @staticmethod
    def _xui_clients(row: dict[str, Any]) -> list[dict[str, Any]]:
        settings = XUIClient._json_object(row.get("settings"))
        clients = settings.get("clients") or []
        return [dict(client) for client in clients if isinstance(client, dict)]

    @staticmethod
    def _xui_source_tag(row: dict[str, Any]) -> str:
        """Return the panel-local tag represented by a node-owned copy."""
        tag = str(row.get("tag") or "")
        return re.sub(r"^n\d+-", "", tag, count=1)

    @staticmethod
    def _xui_client_state(
        clients: list[dict[str, Any]], protocol: str = "",
    ) -> tuple[str, ...]:
        # Membership order is not semantically relevant and some 3x-ui builds
        # normalize omitted values and timestamps after a write. Compare only
        # the client contract that affects authentication, limits and runtime;
        # database bookkeeping must not make every scan rewrite every worker.
        string_fields = (
            "email", "subId", "group", "comment", "trafficReset", "adTag",
        )
        integer_fields = (
            "keepAlive", "limitIp", "totalGB", "expiryTime", "tgId", "reset",
            "resetDay", "resetWeekday", "resetMax", "trafficResetDay",
        )

        def runtime_projection(client: dict[str, Any]) -> dict[str, Any]:
            projected: dict[str, Any] = {
                field: str(client.get(field) or "") for field in string_fields
            }
            protocol_fields = {
                "vless": ("id", "flow"),
                "vmess": ("id", "security"),
                "trojan": ("password",),
                "shadowsocks": ("password", "method"),
                "hysteria2": ("auth",),
                "tuic": ("id", "password"),
                "wireguard": (
                    "privateKey", "publicKey", "preSharedKey", "forwardedPorts",
                ),
            }.get(str(protocol or "").lower(), (
                "id", "security", "password", "flow", "auth", "privateKey",
                "publicKey", "preSharedKey", "forwardedPorts", "secret",
            ))
            projected.update({
                field: str(client.get(field) or "") for field in protocol_fields
            })
            projected.update({
                field: int(client.get(field) or 0) for field in integer_fields
            })
            projected["enable"] = bool(client.get("enable", True))
            projected["allowedIPs"] = tuple(client.get("allowedIPs") or ())
            projected["allowedIPsByInbound"] = client.get("allowedIPsByInbound") or {}
            projected["reverse"] = client.get("reverse") or {}
            return projected

        return tuple(sorted(
            json.dumps(runtime_projection(client), sort_keys=True,
                       separators=(",", ":"), ensure_ascii=False)
            for client in clients
        ))

    @staticmethod
    def _xui_client_key(client: dict[str, Any]) -> str:
        """Return the stable identity used by 3x-ui's client APIs."""
        for field in ("email", "id", "password", "auth"):
            value = str(client.get(field) or "").strip()
            if value:
                return f"{field}:{value}"
        return ""

    def repair_native_inbound_clients(
        self, inbounds: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Repair client membership drift in native 3x-ui worker inbounds.

        3x-ui normally fans client mutations out immediately.  O3 also checks
        the resulting state during every inventory scan so a missed callback,
        an offline worker, or an operator-side edit cannot leave an O3 worker
        with stale users.  Only node-owned copies that already exist are
        touched; this path never adopts or deletes user-owned inbounds.
        """
        if self.config.xui_node_mode not in {"native-canary", "native"}:
            return {"checked": 0, "updated": 0, "errors": []}

        local = [row for row in inbounds if row.get("nodeId") in (None, 0)]
        by_tag = {
            str(row.get("tag") or ""): row for row in local
            if str(row.get("tag") or "")
        }
        by_identity: dict[tuple[int, str], list[dict[str, Any]]] = {}
        for row in local:
            identity = (int(row.get("port") or 0), str(row.get("protocol") or ""))
            by_identity.setdefault(identity, []).append(row)

        checked = 0
        updated = 0
        errors: list[str] = []
        # The bulk client endpoints accept many inbound IDs.  Native nodes
        # normally have the same drift after a source-side client mutation, so
        # collapse identical deltas before contacting the panel.  The previous
        # per-worker loop could turn ten source inbounds across ten workers
        # into roughly 200 serial HTTP requests and block inventory/routing for
        # minutes.
        mutation_groups: dict[
            tuple[tuple[str, ...], tuple[str, ...]], list[int]
        ] = {}
        for worker in inbounds:
            if int(worker.get("nodeId") or 0) <= 0 or not worker.get("excludeFromSub", False):
                continue
            source = by_tag.get(self._xui_source_tag(worker))
            if source is None:
                identity = (
                    int(worker.get("port") or 0), str(worker.get("protocol") or ""),
                )
                candidates = by_identity.get(identity) or []
                source = candidates[0] if len(candidates) == 1 else None
            if source is None:
                continue
            checked += 1
            source_clients = self._xui_clients(source)
            worker_clients = self._xui_clients(worker)
            protocol = str(source.get("protocol") or worker.get("protocol") or "")
            if self._xui_client_state(source_clients, protocol) == self._xui_client_state(
                worker_clients, protocol
            ):
                continue
            inbound_id = worker.get("id")
            if inbound_id is None:
                errors.append("node-owned inbound without an id")
                continue
            desired = {
                key: client for client in source_clients
                if (key := self._xui_client_key(client))
            }
            actual = {
                key: client for client in worker_clients
                if (key := self._xui_client_key(client))
            }
            changed = {
                key for key in desired.keys() & actual.keys()
                if self._xui_client_state([desired[key]], protocol)
                != self._xui_client_state([actual[key]], protocol)
            }
            detach = sorted(
                str(actual[key].get("email") or "").strip()
                for key in ((actual.keys() - desired.keys()) | changed)
                if str(actual[key].get("email") or "").strip()
            )
            attach = sorted(
                str(desired[key].get("email") or "").strip()
                for key in ((desired.keys() - actual.keys()) | changed)
                if str(desired[key].get("email") or "").strip()
            )
            if not detach and not attach:
                errors.append(
                    f"inbound {inbound_id}: client drift has no actionable email identity"
                )
                continue
            mutation_groups.setdefault(
                (tuple(detach), tuple(attach)), []
            ).append(int(inbound_id))

        for (detach_values, attach_values), inbound_ids in mutation_groups.items():
            detach = list(detach_values)
            attach = list(attach_values)
            try:
                # 3x-ui treats node-owned inbound settings as a runtime
                # projection: the generic inbound update endpoint acknowledges
                # client changes but deliberately does not persist them.  Its
                # client API is the authoritative mutation path and fans each
                # bulk operation out to the native worker.
                if detach:
                    self._post("/panel/api/clients/bulkDetach", {
                        "emails": detach, "inboundIds": inbound_ids,
                    })
                if attach:
                    self._post("/panel/api/clients/bulkAttach", {
                        "emails": attach, "inboundIds": inbound_ids,
                    })
                updated += len(inbound_ids)
            except Exception as exc:
                rendered = ",".join(str(value) for value in inbound_ids)
                errors.append(f"inbounds {rendered}: {exc}")
        return {"checked": checked, "updated": updated, "errors": errors}

    def audit_native_inbound_clients(self) -> dict[str, Any]:
        """Run the mutating native-client drift repair outside inventory reads."""
        self.authenticate()
        inbounds, _groups = self._inventory()
        return self.repair_native_inbound_clients(inbounds)

    def _destination_for_group(self, group: dict[str, Any],
                               inbounds: list[dict[str, Any]]) -> dict[str, Any] | None:
        enabled = [row for row in inbounds if row.get("enable", True)]
        by_id = {int(row["id"]): row for row in enabled if row.get("id") is not None}
        attached = [
            by_id[int(value)] for value in group.get("inboundIds") or []
            if str(value).isdigit() and int(value) in by_id
        ]
        if len(attached) == 1:
            return attached[0]
        by_port = [
            row for row in enabled
            if int(row.get("port") or 0) == int(group.get("port") or 0)
        ]
        if len(by_port) == 1:
            return by_port[0]
        security = str(group.get("security") or "").lower()
        if security and security != "same":
            by_security = []
            for row in enabled:
                stream = self._json_object(row.get("streamSettings"))
                if str(stream.get("security") or "none").lower() == security:
                    by_security.append(row)
            if len(by_security) == 1:
                return by_security[0]
        return None

    def scan(self) -> dict[str, Any]:
        result: dict[str, Any] = {"panel": {}, "nodes": [], "cores": [], "hosts": [], "errors": []}
        try:
            self.authenticate()
            inbounds, groups = self._inventory()
            # Inventory is a read model. Native-client repair can fan writes
            # out to every worker and must run in its own maintenance job; a
            # slow node must never make a panel scan destructive or unhealthy.
            # Native 3x-ui worker copies are runtime replicas of a panel-local
            # inbound, not additional customer-facing inbounds.  Keeping them
            # in the routing inventory allocates a stable O3 inbound number for
            # every (source inbound, worker node) pair and eventually exhausts
            # the panel's 00-99 namespace.  They must remain in ``inbounds``
            # above so client drift can still be repaired, but must not enter
            # the customer topology below.  A user-owned node inbound remains
            # visible unless it is explicitly marked as excluded from subs.
            enabled = [
                row for row in inbounds
                if row.get("enable", True)
                and not (
                    int(row.get("nodeId") or 0) > 0
                    and bool(row.get("excludeFromSub", False))
                )
            ]
            normalized = []
            for row in enabled:
                stream = self._json_object(row.get("streamSettings"))
                settings = self._json_object(row.get("settings"))
                tag = str(row.get("tag") or f"xui-{row.get('id')}")
                item = {
                    **row,
                    "tag": tag,
                    "listen": row.get("listen") or "0.0.0.0",
                    "streamSettings": stream,
                    "settings": settings,
                    "_xui_inbound_id": row.get("id"),
                }
                normalized.append(item)
            result["panel"] = {
                "type": "xui", "external_target": self.config.external_target,
                "external_slot": self.config.external_slot,
                "xui_node_mode": self.config.xui_node_mode,
                "inbounds": len(normalized), "host_groups": len(groups),
                "native_client_sync": {"status": "deferred"},
            }
            if self.config.xui_node_mode in {"native-canary", "native"}:
                node_template = self.native_node_template()
                encoded = json.dumps(
                    node_template.get("xray_template") or {}, sort_keys=True,
                    separators=(",", ":"), ensure_ascii=False,
                ).encode()
                result["panel"]["native_node"] = {
                    "runtime_settings": node_template["runtime_settings"],
                    "source_setting_keys": node_template["source_setting_keys"],
                    "xray_template_sha256": hashlib.sha256(encoded).hexdigest(),
                    "panel_version": node_template["panel_version"],
                }
            result["cores"] = [{"id": "xui", "name": "3x-ui", "config": {"inbounds": normalized}}]
            for group in groups:
                destination = self._destination_for_group(group, normalized)
                routable = (
                    destination is not None
                    and not bool(group.get("isDisabled", False))
                    and any(xui_host_is_routable(value) for value in group.get("hosts") or [])
                )
                addresses = [
                    self._address(str(address)) for address in group.get("hosts") or []
                    if str(address).strip()
                ]
                host_id = str(group.get("groupId") or group.get("id") or "")
                attached_ids = [
                    int(value) for value in group.get("inboundIds") or []
                    if str(value).isdigit()
                ]
                attached_tags = [
                    str(row.get("tag") or f"xui-{row.get('id')}")
                    for row in normalized if row.get("id") in attached_ids
                ]
                result["hosts"].append({
                    "id": host_id,
                    # A 3x-ui host group is its own user-facing resource. Do
                    # not substitute an inbound remark when its custom label
                    # is blank; that made the UI look like an inbound list.
                    "remark": group.get("remark") or f"Custom host {host_id}",
                    "address": addresses,
                    "port": group.get("port"),
                    # This nullable field is routing metadata only. Every
                    # custom host remains in inventory even when it maps to
                    # several inbounds or cannot be matched uniquely.
                    "inbound_tag": destination.get("tag") if destination else None,
                    "is_disabled": bool(group.get("isDisabled", False)),
                    "_xui_inbound_ids": attached_ids,
                    "_xui_inbound_tags": attached_tags,
                    "_xui_routable": routable,
                    "_host_backend": "xui",
                    "_xui_group": group,
                })
        except PanelError as exc:
            result["errors"].append(str(exc))
        return result

    def fingerprint(self) -> str:
        self.authenticate()
        inbounds, groups = self._inventory()
        compact = compact_core({"id": "xui", "config": {"inbounds": inbounds}})
        # 3x-ui normally fans client mutations out to native workers itself.
        # Keep the lightweight poll useful as a repair trigger when that push
        # is missed: hash only the normalized client contract on authoritative
        # (panel-local) inbounds.  The fingerprint persists no client payload,
        # credentials, or worker-copy churn in controller inventory.
        clients = []
        for row in inbounds:
            if int(row.get("nodeId") or 0) > 0:
                continue
            protocol = str(row.get("protocol") or "")
            state = self._xui_client_state(self._xui_clients(row), protocol)
            clients.append({
                "id": row.get("id"),
                "tag": str(row.get("tag") or ""),
                "protocol": protocol,
                "digest": _inventory_fingerprint(state),
            })
        clients.sort(key=lambda item: (
            str(item.get("id") or ""), str(item.get("tag") or ""),
        ))
        return _inventory_fingerprint({
            "core": compact, "hosts": groups, "source_clients": clients,
        })

    def host(self, host_id: str) -> dict[str, Any]:
        inbounds, groups = self._inventory()
        return self._host_from_inventory(host_id, inbounds, groups)

    def _host_from_inventory(self, host_id: str, inbounds: list[dict[str, Any]],
                             groups: list[dict[str, Any]]) -> dict[str, Any]:
        inbound_id = parse_xui_inbound_target(host_id)
        if inbound_id is not None:
            inbound = next(
                (row for row in inbounds if int(row.get("id") or -1) == inbound_id),
                None,
            )
            if inbound is None:
                raise PanelError(f"{self.config.id}: 3x-ui inbound {inbound_id} no longer exists")
            return {
                "id": host_id,
                "remark": inbound.get("remark") or "",
                "_host_backend": "xui-inbound",
                "_xui_inbound_id": inbound_id,
            }
        group = next(
            (row for row in groups
             if str(row.get("groupId") or row.get("id") or "") == str(host_id)),
            None,
        )
        if not isinstance(group, dict):
            raise PanelError(f"{self.config.id}: 3x-ui host {host_id} returned an invalid payload")
        destination = self._destination_for_group(group, inbounds)
        routable = (
            destination is not None
            and not bool(group.get("isDisabled", False))
            and any(xui_host_is_routable(value) for value in group.get("hosts") or [])
        )
        host_id = str(group.get("groupId") or host_id)
        attached_ids = [
            int(value) for value in group.get("inboundIds") or []
            if str(value).isdigit()
        ]
        attached_tags = [
            str(row.get("tag") or f"xui-{row.get('id')}")
            for row in inbounds if row.get("id") in attached_ids
        ]
        return {
            "id": host_id,
            "remark": group.get("remark") or f"Custom host {host_id}",
            "address": [self._address(str(value)) for value in group.get("hosts") or []],
            "port": group.get("port"),
            "inbound_tag": (
                str(destination.get("tag") or f"xui-{destination.get('id')}")
                if destination else None
            ),
            "is_disabled": bool(group.get("isDisabled", False)),
            "_xui_inbound_ids": attached_ids,
            "_xui_inbound_tags": attached_tags,
            "_xui_routable": routable,
            "_host_backend": "xui", "_xui_group": group,
        }

    def update_host(self, host_id: str, value: dict[str, Any]) -> dict[str, Any]:
        current = self.host(host_id)
        group = dict(current["_xui_group"])
        port = int(value["port"])
        group["port"] = port
        # Recent 3x-ui versions persist the effective port in both the group
        # field and each host string. Leaving `hosts` unchanged makes the API
        # normalize the group back to the old port on read.
        addresses = value.get("address")
        if addresses is None:
            addresses = group.get("hosts") or []
        elif not isinstance(addresses, list):
            addresses = [part.strip() for part in str(addresses or "").split(",") if part.strip()]
        group["hosts"] = [
            self._address_with_port(str(address), port) for address in addresses
        ]
        # Preserve all other 3x-ui-specific subscription fields.
        self._post(f"/panel/api/hosts/update/{urllib.parse.quote(host_id, safe='')}", group)
        return self.host(host_id)

    def bulk_update_hosts(self, values: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Serialize 3x-ui host writes while avoiding duplicate verification reads."""
        prior: dict[str, dict[str, Any]] = {}
        applied: list[str] = []
        current_hosts = self.read_hosts(list(values))
        try:
            for host_id, value in values.items():
                current = current_hosts[host_id]
                prior[host_id] = current
                group = dict(current["_xui_group"])
                port = int(value["port"])
                group["port"] = port
                addresses = value.get("address")
                if addresses is None:
                    addresses = group.get("hosts") or []
                elif not isinstance(addresses, list):
                    addresses = [
                        part.strip() for part in str(addresses or "").split(",")
                        if part.strip()
                    ]
                group["hosts"] = [
                    self._address_with_port(str(address), port) for address in addresses
                ]
                self._post(
                    f"/panel/api/hosts/update/{urllib.parse.quote(host_id, safe='')}",
                    group,
                )
                applied.append(host_id)
        except Exception:
            for host_id in reversed(applied):
                try:
                    group = dict(prior[host_id]["_xui_group"])
                    self._post(
                        f"/panel/api/hosts/update/{urllib.parse.quote(host_id, safe='')}",
                        group,
                    )
                except Exception:
                    pass
            raise
        return prior

    def reconcile_hosts(self, changes: dict[str, dict[str, Any]]) -> tuple[
        dict[str, dict[str, Any]], dict[str, dict[str, Any]]
    ]:
        """Read each 3x-ui group once, then serialize its panel-local writes."""
        prior: dict[str, dict[str, Any]] = {}
        desired: dict[str, dict[str, Any]] = {}
        applied: list[str] = []
        current_hosts = self.read_hosts(list(changes))
        try:
            for host_id, patch in changes.items():
                current = current_hosts[host_id]
                updated = {**current, **patch}
                prior[host_id] = current
                desired[host_id] = updated
                if (int(current.get("port") or 0) == int(updated.get("port") or 0)
                        and {
                            self._address(str(value))
                            for value in current.get("address") or []
                        } == {
                            self._address(str(value))
                            for value in updated.get("address") or []
                        }):
                    continue
                group = dict(current["_xui_group"])
                port = int(updated["port"])
                group["port"] = port
                addresses = updated.get("address") or []
                if not isinstance(addresses, list):
                    addresses = [
                        part.strip() for part in str(addresses).split(",") if part.strip()
                    ]
                group["hosts"] = [
                    self._address_with_port(str(address), port) for address in addresses
                ]
                self._post(
                    f"/panel/api/hosts/update/{urllib.parse.quote(host_id, safe='')}", group
                )
                applied.append(host_id)
        except Exception:
            for host_id in reversed(applied):
                try:
                    self._post(
                        f"/panel/api/hosts/update/{urllib.parse.quote(host_id, safe='')}",
                        dict(prior[host_id]["_xui_group"]),
                    )
                except Exception:
                    pass
            raise
        return prior, desired

    def read_hosts(self, host_ids: list[str]) -> dict[str, dict[str, Any]]:
        if not host_ids:
            return {}
        inbounds, groups = self._inventory()
        return {
            host_id: self._host_from_inventory(host_id, inbounds, groups)
            for host_id in host_ids
        }

    def update_version_host(self, host_id: str, remark: str) -> dict[str, Any]:
        inbound_id = parse_xui_inbound_target(host_id)
        if inbound_id is not None:
            inbounds, _ = self._inventory()
            inbound = next(
                (row for row in inbounds if int(row.get("id") or -1) == inbound_id),
                None,
            )
            if inbound is None:
                raise PanelError(f"{self.config.id}: 3x-ui inbound {inbound_id} no longer exists")
            payload = dict(inbound)
            payload["remark"] = remark
            self._post(f"/panel/api/inbounds/update/{inbound_id}", payload)
            return {"id": host_id, "remark": remark, "_xui_inbound_id": inbound_id}
        group = self.get(f"/panel/api/hosts/get/{urllib.parse.quote(host_id, safe='')}")
        if not isinstance(group, dict):
            raise PanelError(f"{self.config.id}: 3x-ui host {host_id} returned an invalid payload")
        group = dict(group)
        group["remark"] = remark
        self._post(f"/panel/api/hosts/update/{urllib.parse.quote(host_id, safe='')}", group)
        return group
