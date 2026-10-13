"""Cloud server provider connections and normalized read-only inventory."""
from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from .proxy import build_proxy_opener, proxy_hint, proxy_value
from .store import Store, utc_now


class ServerProviderError(RuntimeError):
    pass


def _json_request(url: str, *, headers: dict[str, str] | None = None,
                  form: dict[str, Any] | None = None, timeout: int = 20,
                  proxy_url: str | None = None) -> Any:
    body = urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None
    request = urllib.request.Request(
        url, data=body, headers={"Accept": "application/json", "User-Agent": "o3-controller/1", **(headers or {})},
        method="POST" if form is not None else "GET",
    )
    try:
        with build_proxy_opener(proxy_url).open(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8"))
            message = payload.get("error", {}).get("message") or payload.get("message")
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
        normalized = []
        for item in servers:
            public_net = item.get("public_net") or {}
            addresses = _addresses([public_net.get("ipv4") or {}, public_net.get("ipv6") or {}])
            normalized.append({
                "id": str(item.get("id") or ""), "name": item.get("name") or str(item.get("id") or "Server"),
                "status": item.get("status") or "unknown", "project_id": "project",
                "location": (item.get("datacenter") or {}).get("location", {}).get("name")
                            or (item.get("datacenter") or {}).get("name") or "",
                "type": (item.get("server_type") or {}).get("name") or "",
                "cpu": (item.get("server_type") or {}).get("cores"),
                "memory_gb": (item.get("server_type") or {}).get("memory"),
                "disk_gb": (item.get("server_type") or {}).get("disk"),
                "addresses": addresses,
            })
        return {"projects": [{"id": "project", "name": "Token project", "status": "active"}], "servers": normalized}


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


class HostkeyAdapter:
    base = "https://invapi.hostkey.com"

    def __init__(self, token: str, request: Callable[..., Any] = _json_request, *, proxy_url: str = ""):
        self.api_key, self.proxy_url, self.request = token, proxy_url, request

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
        server = payload.get("server_data") or {}
        location = payload.get("location") or {}
        return {
            "id": str(server.get("id") or server_id or ""),
            "name": server.get("name_server") or server.get("hostname") or f"Server {server_id}",
            "status": server.get("status") or "unknown",
            "project_ids": [str(value) for value in server.get("project_ids") or []],
            "location": location.get("dc_location") if isinstance(location, dict) else str(location),
            "type": server.get("type") or "",
            "addresses": _addresses(payload.get("IP") or server.get("ip") or []),
        }

    def inventory(self) -> dict[str, Any]:
        login = self.request(self.base + "/auth.php", form={"action": "login", "key": self.api_key, "ttl": 300},
                             proxy_url=self.proxy_url)
        auth = self._auth_result(login)
        session = auth.get("token")
        if not session:
            raise ServerProviderError(auth.get("message") or login.get("message") or
                                      "HOSTKEY did not return a session token")
        project_payload = self.request(self.base + "/projects.php", form={"action": "list", "token": session},
                                       proxy_url=self.proxy_url)
        projects = project_payload.get("data") or []
        inventory = self.request(self.base + "/eq.php", form={"action": "list", "token": session},
                                 proxy_url=self.proxy_url)
        listed = inventory.get("servers") or []
        expanded = [item for item in listed if isinstance(item, dict)]
        server_ids = list(dict.fromkeys(
            item for item in listed if not isinstance(item, dict) and str(item)
        ))
        if server_ids:
            with ThreadPoolExecutor(max_workers=min(8, len(server_ids))) as pool:
                expanded.extend(pool.map(lambda value: self._server_details(session, value), server_ids))
        servers: list[dict[str, Any]] = []
        for item in expanded:
            if "addresses" in item:
                servers.append(item)
                continue
            location = item.get("location") or ""
            if isinstance(location, dict):
                location = location.get("dc_location") or location.get("name") or ""
            servers.append({
                "id": str(item.get("id") or ""),
                "name": item.get("name_server") or item.get("hostname") or str(item.get("id") or "Server"),
                "status": item.get("status") or "unknown",
                "project_ids": [str(value) for value in item.get("project_ids") or []],
                "location": location, "type": item.get("type") or "",
                "addresses": _addresses(item.get("ip") or item.get("IP") or []),
            })
        return {
            "projects": [{"id": str(item.get("id") or ""), "name": item.get("name") or str(item.get("id")),
                          "status": "active"} for item in projects],
            "servers": servers,
        }


class ServerProviderRegistry:
    kinds = {"hetzner", "gcore", "hostkey"}

    def __init__(self, store: Store, adapters: dict[str, type] | None = None):
        self.store = store
        self.adapters = adapters or {"hetzner": HetznerCloudAdapter, "gcore": GcoreCloudAdapter, "hostkey": HostkeyAdapter}
        with store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS server_providers (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
                    api_token TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '',
                    proxy_url TEXT NOT NULL DEFAULT '',
                    credential_digest TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                    inventory_json TEXT NOT NULL DEFAULT '{}',
                    last_test_status TEXT, last_test_error TEXT, last_test_at TEXT,
                    last_synced_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(server_providers)")}
            if "proxy_url" not in columns:
                db.execute("ALTER TABLE server_providers ADD COLUMN proxy_url TEXT NOT NULL DEFAULT ''")

    @staticmethod
    def identity(kind: str, token: str, project_id: str) -> str:
        return hashlib.sha256(json.dumps([kind, token, project_id]).encode()).hexdigest()

    def _row(self, provider_id: str) -> Any:
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM server_providers WHERE id=?", (provider_id,)).fetchone()
        if not row:
            raise ValueError("Server provider not found")
        return row

    @staticmethod
    def _public(row: Any) -> dict[str, Any]:
        value = dict(row)
        value.pop("api_token", None)
        value.pop("credential_digest", None)
        raw_proxy = value.pop("proxy_url", "")
        try:
            inventory = json.loads(value.pop("inventory_json") or "{}")
        except json.JSONDecodeError:
            inventory = {}
        value["enabled"] = bool(value.get("enabled"))
        value["token_configured"] = True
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
            raise ValueError("Provider type must be hetzner, gcore, or hostkey")
        if not name or not token:
            raise ValueError("Connection name and API credential are required")
        if kind != "gcore" and project_id:
            raise ValueError("Project ID is only supported for Gcore")
        if max(map(len, (name, token, project_id))) > 4096:
            raise ValueError("Provider field is too long")
        now, provider_id = utc_now(), uuid.uuid4().hex
        digest = self.identity(kind, token, project_id)
        try:
            with self.store.connect() as db:
                db.execute("""INSERT INTO server_providers
                    (id,name,type,api_token,project_id,proxy_url,credential_digest,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?)""", (provider_id, name, kind, token, project_id,
                    configured_proxy, digest, now, now))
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
        configured_proxy = proxy_value(data, old["proxy_url"])
        if not name or (old["type"] != "gcore" and project_id):
            raise ValueError("Invalid server provider fields")
        digest = self.identity(old["type"], token, project_id)
        with self.store.connect() as db:
            duplicate = db.execute("SELECT 1 FROM server_providers WHERE credential_digest=? AND id<>?", (digest, provider_id)).fetchone()
            if duplicate:
                raise ValueError("These provider credentials are already configured")
            db.execute("""UPDATE server_providers SET name=?,api_token=?,project_id=?,proxy_url=?,enabled=?,
                credential_digest=?,updated_at=? WHERE id=?""",
                (name, token, project_id, configured_proxy, enabled, digest, utc_now(), provider_id))
        return self._public(self._row(provider_id))

    def delete(self, provider_id: str) -> None:
        self._row(provider_id)
        with self.store.connect() as db:
            db.execute("DELETE FROM server_providers WHERE id=?", (provider_id,))

    def token(self, provider_id: str) -> str:
        return str(self._row(provider_id)["api_token"])

    def secrets(self, provider_id: str) -> dict[str, str]:
        row = self._row(provider_id)
        return {"api_token": str(row["api_token"]), "proxy_url": str(row["proxy_url"] or "")}

    def _inventory(self, row: Any) -> dict[str, Any]:
        adapter_type = self.adapters[str(row["type"])]
        if row["type"] == "gcore":
            adapter = (adapter_type(row["api_token"], row["project_id"], proxy_url=row["proxy_url"])
                       if row["proxy_url"] else adapter_type(row["api_token"], row["project_id"]))
        else:
            adapter = (adapter_type(row["api_token"], proxy_url=row["proxy_url"])
                       if row["proxy_url"] else adapter_type(row["api_token"]))
        result = adapter.inventory()
        if not isinstance(result, dict) or not isinstance(result.get("projects", []), list) or not isinstance(result.get("servers", []), list):
            raise ServerProviderError("Provider returned an invalid inventory response")
        return result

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
