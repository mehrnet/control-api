from __future__ import annotations

import json
import hashlib
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from typing import Any, Callable

from .store import Store
from .proxy import build_proxy_opener


def normalize_name(value: str) -> str:
    return value.strip().rstrip(".").encode("idna").decode("ascii").lower()


def is_o3_target(value: str) -> bool:
    return bool(re.fullmatch(
        r"(?:route\d+|n-[a-z0-9]{4})\.o3\.w4r\.app", normalize_name(value)
    ))


def additive_alias_digest(panel_id: str, host_id: str, inbound_number: int,
                          index: int, source_name: str) -> str:
    """Return the stable hash used by new additive aliases.

    The visible label starts with four characters and grows only when the
    shorter prefix is already occupied. Keeping the complete digest here lets
    the resolver make that choice without changing the identity inputs.
    """
    identity = (
        f"{panel_id}\0{host_id}\0{int(inbound_number)}\0{int(index)}\0"
        f"{normalize_name(source_name)}"
    )
    return hashlib.sha256(identity.encode()).hexdigest()


class CloudflareError(RuntimeError):
    pass


class CloudflareRecordNotFound(CloudflareError):
    pass


class CloudflareClient:
    base_url = "https://api.cloudflare.com/client/v4"

    def __init__(self, account_id: str, token: str, timeout: float = 15,
                 proxy_url: str | None = None):
        self.account_id = account_id
        self.token = token
        self.timeout = timeout
        self.proxy_url = proxy_url or ""
        self.opener = build_proxy_opener(self.proxy_url)

    def _get(self, path: str, params: dict[str, Any], *,
             per_page: int = 50) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        page = 1
        while True:
            query = urllib.parse.urlencode({**params, "page": page, "per_page": per_page})
            request = urllib.request.Request(
                f"{self.base_url}{path}?{query}",
                headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"},
            )
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    payload = json.load(response)
            except (OSError, urllib.error.HTTPError, json.JSONDecodeError) as exc:
                raise CloudflareError(f"Cloudflare request failed: {exc}") from exc
            if not payload.get("success"):
                messages = "; ".join(
                    str(item.get("message") or item) for item in payload.get("errors") or []
                )
                raise CloudflareError(messages or "Cloudflare rejected the request")
            batch = payload.get("result") or []
            if not isinstance(batch, list):
                raise CloudflareError("Cloudflare returned an unexpected response")
            results.extend(batch)
            info = payload.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return results
            page += 1

    def list_zones(self) -> list[dict[str, Any]]:
        return self._get("/zones", {"account.id": self.account_id, "status": "active"})

    def records(self, zone_id: str, name: str) -> list[dict[str, Any]]:
        return self._get(f"/zones/{zone_id}/dns_records", {"name": name, "match": "all"})

    def list_records(self, zone_id: str) -> list[dict[str, Any]]:
        # Cloudflare permits up to five million records per page. O3 uses one
        # zone snapshot during reconciliation instead of one request per host.
        return self._get(f"/zones/{zone_id}/dns_records", {}, per_page=5_000_000)

    def batch_records(self, zone_id: str, *,
                      deletes: list[dict[str, Any]] | None = None,
                      patches: list[dict[str, Any]] | None = None,
                      puts: list[dict[str, Any]] | None = None,
                      posts: list[dict[str, Any]] | None = None) -> dict[str, list[dict[str, Any]]]:
        """Apply one atomic Cloudflare database transaction for a DNS zone."""
        value = {
            "deletes": deletes or [], "patches": patches or [],
            "puts": puts or [], "posts": posts or [],
        }
        request = urllib.request.Request(
            f"{self.base_url}/zones/{zone_id}/dns_records/batch",
            data=json.dumps(value, separators=(",", ":")).encode(), method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json", "Content-Type": "application/json",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except (OSError, urllib.error.HTTPError, json.JSONDecodeError) as exc:
            raise CloudflareError(f"Cloudflare batch failed: {exc}") from exc
        result = payload.get("result")
        if not payload.get("success") or not isinstance(result, dict):
            messages = "; ".join(
                str(item.get("message") or item) for item in payload.get("errors") or []
            )
            raise CloudflareError(messages or "Cloudflare rejected the DNS batch")
        normalized: dict[str, list[dict[str, Any]]] = {}
        for kind in ("deletes", "patches", "puts", "posts"):
            rows = result.get(kind) or []
            if not isinstance(rows, list):
                raise CloudflareError(f"Cloudflare returned invalid {kind} batch results")
            normalized[kind] = rows
        return normalized

    def update_record(self, zone_id: str, record_id: str, value: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(value, separators=(",", ":")).encode()
        request = urllib.request.Request(
            f"{self.base_url}/zones/{zone_id}/dns_records/{record_id}",
            data=body,
            method="PATCH",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise CloudflareRecordNotFound(f"Cloudflare DNS record {record_id} no longer exists") from exc
            raise CloudflareError(f"Cloudflare update failed: {exc}") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise CloudflareError(f"Cloudflare update failed: {exc}") from exc
        if not payload.get("success") or not isinstance(payload.get("result"), dict):
            messages = "; ".join(
                str(item.get("message") or item) for item in payload.get("errors") or []
            )
            raise CloudflareError(messages or "Cloudflare rejected the DNS update")
        return payload["result"]

    def create_record(self, zone_id: str, value: dict[str, Any]) -> dict[str, Any]:
        return self._write_record(zone_id, value, "POST")

    def delete_record(self, zone_id: str, record_id: str) -> None:
        request = urllib.request.Request(
            f"{self.base_url}/zones/{zone_id}/dns_records/{record_id}",
            method="DELETE",
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return
            raise CloudflareError(f"Cloudflare delete failed: {exc}") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise CloudflareError(f"Cloudflare delete failed: {exc}") from exc
        if not payload.get("success"):
            raise CloudflareError("Cloudflare rejected the DNS delete")

    def _write_record(self, zone_id: str, value: dict[str, Any], method: str) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.base_url}/zones/{zone_id}/dns_records",
            data=json.dumps(value, separators=(",", ":")).encode(),
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except (OSError, urllib.error.HTTPError, json.JSONDecodeError) as exc:
            raise CloudflareError(f"Cloudflare create failed: {exc}") from exc
        if not payload.get("success") or not isinstance(payload.get("result"), dict):
            messages = "; ".join(
                str(item.get("message") or item) for item in payload.get("errors") or []
            )
            raise CloudflareError(messages or "Cloudflare rejected the DNS create")
        return payload["result"]

    def update_or_create_record(self, zone_id: str, record_id: str | None,
                                value: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Update by id, recovering safely when the id became stale.

        Returns the resulting record and whether a new record was created.
        """
        if record_id:
            try:
                return self.update_record(zone_id, record_id, value), False
            except CloudflareRecordNotFound:
                pass
        matches = [
            row for row in self.records(zone_id, normalize_name(str(value["name"])))
            if normalize_name(str(row.get("name") or "")) == normalize_name(str(value["name"]))
        ]
        if len(matches) > 1:
            raise CloudflareError(
                f"{value['name']} has {len(matches)} records; recovery is ambiguous"
            )
        if matches:
            return self.update_record(zone_id, str(matches[0]["id"]), value), False
        return self.create_record(zone_id, value), True


class CloudflareResolver:
    """Resolve the record O3 may change without altering a public CNAME."""

    def __init__(self, client: CloudflareClient):
        self.client = client
        self.zones = sorted(
            (
                {**zone, "name": normalize_name(str(zone["name"]))}
                for zone in client.list_zones()
            ),
            key=lambda zone: len(zone["name"]),
            reverse=True,
        )
        self._record_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._loaded_zones: set[str] = set()

    def preload_zones(self, names: list[str] | set[str]) -> None:
        """Load every affected zone once and index records locally by name."""
        requested = {normalize_name(str(name)) for name in names if str(name).strip()}
        zones = {str(zone["id"]): zone for name in requested
                 if (zone := self._zone(name)) is not None}
        for zone_id in sorted(zones):
            if zone_id in self._loaded_zones:
                continue
            by_name: dict[str, list[dict[str, Any]]] = {}
            for record in self.client.list_records(zone_id):
                name = normalize_name(str(record.get("name") or ""))
                if name:
                    by_name.setdefault(name, []).append(record)
            for name, records in by_name.items():
                self._record_cache[(zone_id, name)] = records
            self._loaded_zones.add(zone_id)
        for name in requested:
            zone = self._zone(name)
            if zone and str(zone["id"]) in self._loaded_zones:
                self._record_cache.setdefault((str(zone["id"]), name), [])

    def _zone(self, name: str) -> dict[str, Any] | None:
        return next(
            (zone for zone in self.zones if name == zone["name"] or name.endswith("." + zone["name"])),
            None,
        )

    def _records(self, name: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        zone = self._zone(name)
        if not zone:
            return None, []
        key = (str(zone["id"]), name)
        if key not in self._record_cache:
            if str(zone["id"]) in self._loaded_zones:
                # A complete zone snapshot proves the name is absent. This is
                # especially important while probing progressively longer
                # short aliases: no candidate should cause another API call.
                self._record_cache[key] = []
            else:
                records = self.client.records(str(zone["id"]), name)
                self._record_cache[key] = [
                    record for record in records
                    if normalize_name(str(record.get("name") or "")) == name
                ]
        return zone, self._record_cache[key]

    def resolve_additive(self, source_name: str, label: str,
                         desired_target: str) -> dict[str, Any]:
        """Resolve a new O3-owned alias without touching the source record."""
        source_name = normalize_name(source_name)
        desired_target = normalize_name(desired_target)
        source_zone = self._zone(source_name)
        if not source_zone:
            return self._blocked(
                source_name, desired_target,
                "source hostname is outside this Cloudflare account",
            )
        alias_name = normalize_name(f"{label}.{source_zone['name']}")
        _, records = self._records(alias_name)
        if len(records) > 1:
            return self._blocked(
                alias_name, desired_target,
                f"generated alias has {len(records)} records; automatic replacement is ambiguous",
                source_name=source_name,
            )
        if records:
            record = records[0]
            record_type = str(record.get("type") or "").upper()
            content = normalize_name(str(record.get("content") or ""))
            if record_type != "CNAME" or not is_o3_target(content):
                return self._blocked(
                    alias_name, desired_target,
                    "generated alias already exists and is not owned by O3",
                    source_name=source_name,
                )
            status = "unchanged" if content == desired_target else "ready"
            return {
                "source_name": source_name, "public_name": alias_name,
                "resolution": "additive_existing", "status": status,
                "reason": None, "current_target": content,
                "desired_target": desired_target, "managed_name": alias_name,
                "managed_zone_id": str(source_zone["id"]),
                "managed_record_id": str(record["id"]),
                "managed_record_type": "CNAME", "proxied": False,
                "ttl": record.get("ttl"), "additive_alias": True,
                "_record": record,
            }
        return {
            "source_name": source_name, "public_name": alias_name,
            "resolution": "additive_create", "status": "ready",
            "reason": None, "current_target": None,
            "desired_target": desired_target, "managed_name": alias_name,
            "managed_zone_id": str(source_zone["id"]),
            "managed_record_id": None, "managed_record_type": None,
            "proxied": False, "ttl": 1, "additive_alias": True,
            "create_record": True, "_record": None,
        }

    def resolve_short_additive(self, source_name: str, digest: str,
                               desired_target: str,
                               reserved_names: set[str] | None = None,
                               minimum_length: int = 4) -> dict[str, Any]:
        """Choose the shortest unoccupied hash prefix for a new alias."""
        source_name = normalize_name(source_name)
        desired_target = normalize_name(desired_target)
        reserved_names = reserved_names if reserved_names is not None else set()
        source_zone = self._zone(source_name)
        if not source_zone:
            return self.resolve_additive(
                source_name, digest[:minimum_length], desired_target
            )
        for length in range(minimum_length, len(digest) + 1):
            label = digest[:length]
            alias_name = normalize_name(f"{label}.{source_zone['name']}")
            if alias_name in reserved_names:
                continue
            _, records = self._records(alias_name)
            if records:
                continue
            result = self.resolve_additive(source_name, label, desired_target)
            if result.get("status") != "blocked":
                reserved_names.add(alias_name)
            return result
        return self._blocked(
            source_name, desired_target,
            "all hash prefixes for the generated alias are occupied",
            source_name=source_name,
        )

    @staticmethod
    def _blocked(public_name: str, desired: str, reason: str, **extra: Any) -> dict[str, Any]:
        return {
            "public_name": public_name,
            "desired_target": desired,
            "status": "blocked",
            "reason": reason,
            **extra,
        }

    def resolve(self, public_name: str, desired_target: str,
                detach_public: bool = False) -> dict[str, Any]:
        public_name = normalize_name(public_name)
        desired_target = normalize_name(desired_target)
        public_zone, public_records = self._records(public_name)
        if not public_zone:
            return self._blocked(public_name, desired_target, "public hostname is outside this Cloudflare account")
        if not public_records:
            return {
                "public_name": public_name,
                "resolution": "direct_create",
                "status": "ready",
                "reason": None,
                "current_target": None,
                "desired_target": desired_target,
                "managed_name": public_name,
                "managed_zone_id": str(public_zone["id"]),
                "managed_record_id": None,
                "managed_record_type": None,
                "proxied": False,
                "ttl": 1,
                "create_record": True,
                "_record": None,
            }
        if len(public_records) != 1:
            return self._blocked(
                public_name, desired_target,
                f"public hostname has {len(public_records)} records; automatic replacement is ambiguous",
            )
        public_record = public_records[0]
        record_type = str(public_record.get("type") or "").upper()
        current_target = normalize_name(str(public_record.get("content") or ""))
        if record_type != "CNAME":
            if record_type not in {"A", "AAAA"}:
                return self._blocked(
                    public_name, desired_target, f"unsupported public record type {record_type or 'unknown'}"
                )
            return {
                "public_name": public_name,
                "resolution": "direct",
                "status": "ready",
                "reason": None,
                "current_target": current_target,
                "desired_target": desired_target,
                "managed_name": public_name,
                "managed_zone_id": str(public_zone["id"]),
                "managed_record_id": str(public_record["id"]),
                "managed_record_type": record_type,
                "proxied": bool(public_record.get("proxied")),
                "ttl": public_record.get("ttl"),
                "_record": public_record,
            }
        public_metadata = {
            "public_zone_id": str(public_zone["id"]),
            "public_record_id": str(public_record["id"]),
            "public_record_type": record_type,
            "public_proxied": bool(public_record.get("proxied")),
            "public_ttl": public_record.get("ttl"),
        }
        if current_target != desired_target and is_o3_target(current_target):
            detach_public = True
        if detach_public and current_target != desired_target:
            return {
                "public_name": public_name,
                "resolution": "o3_retarget" if is_o3_target(current_target) else "public_cname_detach",
                "status": "ready",
                "reason": "public CNAME detached for O3 relay diversity",
                "current_target": current_target,
                "desired_target": desired_target,
                "managed_name": public_name,
                "managed_zone_id": str(public_zone["id"]),
                "managed_record_id": str(public_record["id"]),
                "managed_record_type": "CNAME",
                "proxied": bool(public_record.get("proxied")),
                "ttl": public_record.get("ttl"),
                "detached": True,
                **public_metadata,
                "_record": public_record,
            }
        if current_target == desired_target:
            return {
                "public_name": public_name,
                "resolution": "already_o3",
                "status": "unchanged",
                "reason": None,
                "current_target": current_target,
                "desired_target": desired_target,
                "managed_name": None,
                "managed_zone_id": None,
                "managed_record_id": None,
                "managed_record_type": None,
                **public_metadata,
            }
        target_zone, target_records = self._records(current_target)
        if not target_zone:
            return self._blocked(
                public_name, desired_target,
                "CNAME target is outside this Cloudflare account; public CNAME will not be touched",
                current_target=current_target,
            )
        if not target_records:
            return {
                "public_name": public_name,
                "resolution": "behind_cname_create",
                "status": "ready",
                "reason": None,
                "current_target": current_target,
                "desired_target": desired_target,
                "managed_name": current_target,
                "managed_zone_id": str(target_zone["id"]),
                "managed_record_id": None,
                "managed_record_type": None,
                "proxied": False,
                "ttl": 1,
                "create_record": True,
                **public_metadata,
                "_record": None,
            }
        if len(target_records) != 1:
            return self._blocked(
                public_name, desired_target,
                f"CNAME target has {len(target_records)} records; automatic replacement is ambiguous",
                current_target=current_target,
            )
        target_record = target_records[0]
        target_type = str(target_record.get("type") or "").upper()
        if target_type not in {"A", "AAAA", "CNAME"}:
            return self._blocked(
                public_name, desired_target, f"CNAME target uses unsupported record type {target_type}",
                current_target=current_target,
            )
        return {
            "public_name": public_name,
            "resolution": "behind_cname",
            "status": "ready",
            "reason": None,
            "current_target": current_target,
            "desired_target": desired_target,
            "managed_name": current_target,
            "managed_zone_id": str(target_zone["id"]),
            "managed_record_id": str(target_record["id"]),
            "managed_record_type": target_type,
            "proxied": bool(target_record.get("proxied")),
            "ttl": target_record.get("ttl"),
            **public_metadata,
            "_record": target_record,
        }


def mark_conflicts(items: list[dict[str, Any]]) -> None:
    by_record: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in items:
        if item.get("status") != "ready" or not item.get("managed_zone_id"):
            continue
        identity = item.get("managed_record_id") or f"name:{normalize_name(item.get('managed_name') or '')}"
        key = (str(item["managed_zone_id"]), str(identity))
        by_record.setdefault(key, []).append(item)
    for group in by_record.values():
        targets = {item["desired_target"] for item in group}
        if len(targets) > 1:
            public_targets: dict[str, set[str]] = {}
            for item in group:
                public_targets.setdefault(normalize_name(item.get("public_name") or ""), set()).add(
                    item["desired_target"]
                )
            detachable = (
                all(len(values) == 1 for values in public_targets.values())
                and all(item.get("public_record_type") == "CNAME"
                        and item.get("public_zone_id") and item.get("public_record_id")
                        for item in group)
            )
            for item in group:
                if not detachable:
                    item["status"] = "blocked"
                    item["reason"] = "shared DNS record received conflicting O3 route targets"
                    continue
                item.update({
                    "resolution": "public_cname_detach",
                    "status": "ready",
                    "reason": "public CNAME will be detached for O3 relay diversity",
                    "managed_name": normalize_name(item["public_name"]),
                    "managed_zone_id": str(item["public_zone_id"]),
                    "managed_record_id": str(item["public_record_id"]),
                    "managed_record_type": "CNAME",
                    "proxied": bool(item.get("public_proxied", False)),
                    "ttl": item.get("public_ttl"),
                    "detached": True,
                })


class DNSPreviewService:
    def __init__(self, store: Store, client_factory: Callable[..., CloudflareClient] = CloudflareClient):
        self.store = store
        self.client_factory = client_factory

    def preview(self, plan_id: int | None = None, *,
                assignments: list[dict[str, Any]] | None = None,
                include_private: bool = False) -> dict[str, Any]:
        routing = self.store.routing_overview(plan_id)
        if not routing.get("plan"):
            raise ValueError("no routing plan exists")
        resolvers: dict[tuple[str, str, str], CloudflareResolver] = {}
        reserved_names: dict[tuple[str, str, str], set[str]] = {}
        items: list[dict[str, Any]] = []
        selected = list(assignments if assignments is not None else routing.get("assignments") or [])
        preload_names: dict[tuple[str, str, str], set[str]] = {}
        assignment_keys: dict[tuple[str, str], tuple[str, str, str]] = {}
        for assignment in selected:
            panel_id = str(assignment["panel_id"])
            config = self.store.panel_dns_connection(panel_id)
            if not config or config.get("dns_provider") != "cloudflare" or not config.get("dns_api_token"):
                continue
            key = (str(config["dns_account_id"]), str(config["dns_api_token"]),
                   str(config.get("proxy_url") or ""))
            if key not in resolvers:
                client = (self.client_factory(key[0], key[1], proxy_url=key[2])
                          if key[2] else self.client_factory(key[0], key[1]))
                resolvers[key] = CloudflareResolver(client)
                reserved_names[key] = set()
            assignment_keys[(panel_id, str(assignment["host_id"]))] = key
            names = preload_names.setdefault(key, set())
            names.update(normalize_name(str(value)) for value in assignment.get("addresses") or [])
            current = self.store.managed_host(panel_id, str(assignment["host_id"]))
            names.update(
                normalize_name(str(snapshot.get("public_name") or ""))
                for snapshot in (current or {}).get("dns_snapshots", [])
                if snapshot.get("public_name")
            )
        for key, names in preload_names.items():
            resolvers[key].preload_zones(names)

        for assignment in selected:
            panel_id = str(assignment["panel_id"])
            config = self.store.panel_dns_connection(panel_id)
            addresses = assignment.get("addresses") or []
            if not config or config.get("dns_provider") != "cloudflare" or not config.get("dns_api_token"):
                for address in addresses:
                    items.append({
                        "panel_id": panel_id, "host_id": assignment["host_id"],
                        "public_name": normalize_name(address), "desired_target": assignment["route_host"],
                        "status": "blocked", "reason": "panel has no Cloudflare DNS credentials",
                    })
                continue
            key = assignment_keys[(panel_id, str(assignment["host_id"]))]
            try:
                resolver = resolvers[key]
                current = self.store.managed_host(panel_id, str(assignment["host_id"]))
                existing = [
                    snapshot for snapshot in (current or {}).get("dns_snapshots", [])
                    if snapshot.get("additive_alias") and snapshot.get("public_name")
                ]
                preserve_existing = len(existing) == len(addresses) and bool(existing)
                for index, address in enumerate(addresses):
                    if preserve_existing:
                        snapshot = existing[index]
                        public_name = normalize_name(str(snapshot["public_name"]))
                        label = public_name.split(".", 1)[0]
                        source_name = snapshot.get("source_name") or address
                        result = resolver.resolve_additive(
                            source_name, label, assignment["route_host"]
                        )
                        reserved_names[key].add(public_name)
                    else:
                        digest = additive_alias_digest(
                            panel_id, str(assignment["host_id"]),
                            int(assignment["inbound_number"]), index, address,
                        )
                        result = resolver.resolve_short_additive(
                            address, digest, assignment["route_host"], reserved_names[key]
                        )
                    if not include_private:
                        result = {key: value for key, value in result.items() if not key.startswith("_")}
                    items.append({
                        "panel_id": panel_id, "host_id": assignment["host_id"],
                        "remark": assignment.get("remark"), **result,
                    })
            except CloudflareError as exc:
                for address in addresses:
                    items.append({
                        "panel_id": panel_id, "host_id": assignment["host_id"],
                        "remark": assignment.get("remark"), "public_name": normalize_name(address),
                        "desired_target": assignment["route_host"], "status": "blocked",
                        "reason": str(exc),
                    })
        # Additive aliases are unique per panel host/inbound, so no existing
        # source hostname or shared target record needs conflict coalescing.
        counts = Counter(item["status"] for item in items)
        return {
            "plan_id": routing["plan"]["id"],
            "summary": {"total": len(items), **dict(counts)},
            "records": items,
        }
