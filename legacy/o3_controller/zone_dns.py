from __future__ import annotations

import ipaddress
import socket
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from .dns import CloudflareClient, CloudflareError, normalize_name
from .store import Store


class ZoneDNSError(RuntimeError):
    pass


def _record_value(record: dict[str, Any]) -> dict[str, Any]:
    value = {
        "type": str(record["type"]).upper(),
        "name": normalize_name(str(record["name"])),
        "content": str(record["content"]),
        "ttl": record.get("ttl", 1),
        "proxied": bool(record.get("proxied", False)),
    }
    if record.get("comment") is not None:
        value["comment"] = record["comment"]
    return value


class ZoneDNSManager:
    def __init__(self, store: Store,
                 client_factory: Callable[..., CloudflareClient] = CloudflareClient):
        self.store = store
        self.client_factory = client_factory
        self._cloudflare_zones: list[dict[str, Any]] | None = None

    def ensure_credentials(self, source_panel_id: str = "netping") -> dict[str, Any]:
        config = self.store.o3_dns_connection()
        return config or self.store.copy_o3_dns_connection(source_panel_id)

    @staticmethod
    def _target_ip(zone: dict[str, Any]) -> str:
        candidates = [
            str(zone.get("advertised_ipv4") or "").strip(),
            urllib.parse.urlsplit(str(zone.get("api_url") or "")).hostname,
            str(zone.get("address") or "").strip(),
        ]
        for candidate in candidates:
            if not candidate:
                continue
            try:
                address = ipaddress.ip_address(candidate)
                if address.version == 4:
                    return str(address)
            except ValueError:
                continue
        for candidate in candidates:
            if not candidate:
                continue
            try:
                return socket.gethostbyname(candidate)
            except OSError:
                continue
        raise ZoneDNSError("zone address or API URL must contain a resolvable IPv4 address")

    @staticmethod
    def desired_records(zone: dict[str, Any]) -> list[dict[str, Any]]:
        target = ZoneDNSManager._target_ip(zone)
        alias = str(zone.get("node_alias") or "").strip().lower()
        if len(alias) != 4 or not alias.isalnum():
            raise ZoneDNSError("zone has no valid stable node alias")
        return [{"type": "A", "name": f"n-{alias}.o3.w4r.app",
                 "content": target, "ttl": 1, "proxied": False}]

    @staticmethod
    def zone_hostname(zone: dict[str, Any]) -> str:
        alias = str(zone.get("node_alias") or "").strip().lower()
        if len(alias) != 4 or not alias.isalnum():
            raise ZoneDNSError("zone has no valid stable node alias")
        return f"n-{alias}.o3.w4r.app"

    @staticmethod
    def _cloudflare_zone(zones: list[dict[str, Any]], fqdn: str) -> dict[str, Any]:
        name = normalize_name(fqdn)
        matches = [
            zone for zone in zones
            if name == normalize_name(str(zone["name"]))
            or name.endswith("." + normalize_name(str(zone["name"])))
        ]
        if not matches:
            raise ZoneDNSError(f"{fqdn} is outside the configured Cloudflare account")
        return max(matches, key=lambda zone: len(str(zone["name"])))

    def _client(self) -> CloudflareClient:
        config = self.ensure_credentials()
        if config.get("provider") != "cloudflare" or not config.get("api_token"):
            raise ZoneDNSError("O3 Cloudflare credentials are unavailable")
        proxy_url = str(config.get("proxy_url") or "")
        if proxy_url:
            return self.client_factory(
                str(config["account_id"]), str(config["api_token"]), proxy_url=proxy_url
            )
        return self.client_factory(str(config["account_id"]), str(config["api_token"]))

    def _zones(self, client: CloudflareClient) -> list[dict[str, Any]]:
        # Zone membership changes very rarely, while node CRUD can touch several
        # records in one request. Keep discovery out of the record hot path.
        if self._cloudflare_zones is None:
            self._cloudflare_zones = self._call(client.list_zones)
        return self._cloudflare_zones

    @staticmethod
    def _call(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        last: Exception | None = None
        for attempt in range(3):
            try:
                return method(*args, **kwargs)
            except CloudflareError as exc:
                last = exc
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
        raise last or ZoneDNSError("Cloudflare request failed")

    def _actual(self, client: CloudflareClient, zone_id: str, fqdn: str,
                record_id: str | None = None,
                strict_id: bool = False) -> dict[str, Any] | None:
        records = [
            row for row in self._call(client.records, zone_id, fqdn)
            if normalize_name(str(row.get("name") or "")) == normalize_name(fqdn)
        ]
        if record_id:
            match = next((row for row in records if str(row.get("id")) == str(record_id)), None)
            if match:
                return match
            if strict_id:
                return None
        if len(records) > 1:
            raise ZoneDNSError(f"{fqdn} has multiple Cloudflare records")
        return records[0] if records else None

    def _sync_records(self, owner: str, desired: list[dict[str, Any]]) -> list[dict[str, Any]]:
        client = self._client()
        cloudflare_zones = self._zones(client)
        old_tracking = self.store.zone_dns_records(owner)
        tracked = {(normalize_name(row["fqdn"]), row["record_type"], row["content"]): row
                   for row in old_tracking}
        changes: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        result: list[dict[str, Any]] = []
        try:
            desired_names = set()
            for value in desired:
                value = _record_value(value)
                fqdn = normalize_name(value["name"])
                desired_names.add(fqdn)
                cf_zone = self._cloudflare_zone(cloudflare_zones, fqdn)
                prior_tracking = tracked.get((fqdn, value["type"], value["content"]))
                matches = self._call(client.records, str(cf_zone["id"]), fqdn)
                actual = next((row for row in matches
                               if row.get("type") == value["type"]
                               and row.get("content") == value["content"]), None)
                if actual is None and prior_tracking:
                    actual = next((row for row in matches
                                   if str(row["id"]) == str(prior_tracking["record_id"])), None)
                # Retain the established record ID for single-address moves.
                if actual is None and len(matches) == 1 and sum(
                    normalize_name(item["name"]) == fqdn for item in desired
                ) == 1:
                    actual = matches[0]
                if any(row.get("type") == "CNAME" for row in matches) and value["type"] != "CNAME":
                    raise ZoneDNSError(f"{fqdn} has a conflicting CNAME")
                if actual is not None and _record_value(actual) == value:
                    updated, created = actual, False
                else:
                    if actual is None:
                        updated = self._call(client.create_record, str(cf_zone["id"]), value)
                        created = True
                    else:
                        updated, created = self._call(
                            client.update_or_create_record,
                            str(cf_zone["id"]), str(actual["id"]), value
                        )
                    changes.append({
                        "zone_id": str(cf_zone["id"]), "record_id": str(updated["id"]),
                        "before": _record_value(actual) if actual else None,
                        "created": bool(created or actual is None),
                    })
                result.append({
                    "fqdn": fqdn, "cloudflare_zone_id": str(cf_zone["id"]),
                    "record_id": str(updated["id"]), "record_type": value["type"],
                    "content": value["content"],
                })

            retained_ids = {row["record_id"] for row in result}
            for row in old_tracking:
                fqdn = normalize_name(row["fqdn"])
                if row["record_id"] in retained_ids:
                    continue
                actual = self._actual(
                    client, str(row["cloudflare_zone_id"]), fqdn, str(row["record_id"]),
                    strict_id=True,
                )
                if actual:
                    self._call(
                        client.delete_record, str(row["cloudflare_zone_id"]), str(actual["id"])
                    )
                    deleted.append({
                        "zone_id": str(row["cloudflare_zone_id"]),
                        "before": _record_value(actual), "tracking": row,
                    })
            self.store.replace_zone_dns_records(owner, result)
            return result
        except Exception as exc:
            repaired = [dict(row) for row in old_tracking]
            for item in reversed(deleted):
                try:
                    restored = self._call(client.create_record, item["zone_id"], item["before"])
                    for row in repaired:
                        if str(row["record_id"]) == str(item["tracking"]["record_id"]):
                            row["record_id"] = str(restored["id"])
                except Exception:
                    pass
            for item in reversed(changes):
                try:
                    if item["created"] and item["before"] is None:
                        self._call(client.delete_record, item["zone_id"], item["record_id"])
                    elif item["before"] is not None:
                        self._call(
                            client.update_or_create_record,
                            item["zone_id"], item["record_id"], item["before"]
                        )
                except Exception:
                    pass
            try:
                self.store.replace_zone_dns_records(owner, repaired)
            except Exception:
                pass
            if isinstance(exc, ZoneDNSError):
                raise
            raise ZoneDNSError(str(exc)) from exc

    def _desired_for_zone(self, zone: dict[str, Any]) -> list[dict[str, Any]]:
        primary = self._target_ip(zone)
        configured = self.store.controller_setting("server_inbound_ipv4_addresses", {})
        values = configured.get(str(zone["zone_id"]), [primary])
        if not isinstance(values, list) or not values or len(values) > 16:
            raise ZoneDNSError("inbound IPv4 addresses must be a nonempty array of at most 16 IPs")
        try:
            addresses = list(dict.fromkeys(str(ipaddress.IPv4Address(value)) for value in values))
        except (ValueError, TypeError) as exc:
            raise ZoneDNSError("invalid inbound IPv4 address") from exc
        if primary not in addresses:
            raise ZoneDNSError("inbound IPv4 array must retain the primary advertised address")
        names = {self.zone_hostname(zone)}
        names.update(normalize_name(row["fqdn"])
                     for row in self.store.zone_dns_records(str(zone["zone_id"])))
        return [{"type": "A", "name": name, "content": address, "ttl": 1, "proxied": False}
                for name in sorted(names) for address in addresses]

    def sync(self, zone: dict[str, Any]) -> list[dict[str, Any]]:
        return self._sync_records(str(zone["zone_id"]), self._desired_for_zone(zone))

    def sync_route(self, route_number: int) -> list[dict[str, Any]]:
        number = int(route_number)
        binding = self.store.route_binding(number)
        if not binding:
            raise ZoneDNSError(f"route{number} has no target binding")
        target = self.store.zone_connection(str(binding["target_zone"]))
        if not target:
            raise ZoneDNSError(f"route{number} target zone is unavailable")
        return self._sync_records(f"route:{number}", [{
            "type": "CNAME", "name": f"route{number}.o3.w4r.app",
            "content": self.zone_hostname(target), "ttl": 1, "proxied": False,
        }])

    def sync_many(self, zones: list[dict[str, Any]],
                  route_numbers: list[int], *, workers: int = 8) -> dict[str, Any]:
        """Reconcile all infrastructure aliases with one snapshot/batch per zone."""
        # Multiple A records require identity by record ID/content, not name.
        # Keep the established batch path for ordinary single-address owners.
        pooled_records: list[dict[str, Any]] = []
        pooled_failures: list[dict[str, str]] = []
        ordinary = []
        for zone in zones:
            desired = self._desired_for_zone(zone)
            tracked = self.store.zone_dns_records(str(zone["zone_id"]))
            if len({row["name"] for row in desired}) < len(desired) or len(
                {row["fqdn"] for row in tracked}
            ) < len(tracked):
                try:
                    pooled_records.extend(self.sync(zone))
                except Exception as exc:
                    pooled_failures.append({"scope": str(zone["zone_id"]), "error": str(exc)})
            else:
                ordinary.append(zone)
        zones = ordinary
        if not zones and not route_numbers:
            return {"records": pooled_records, "failures": pooled_failures}
        client = self._client()
        cloudflare_zones = self._zones(client)

        # Tests and third-party providers may not yet implement Cloudflare's
        # batch interface. Preserve the proven per-owner path for those only.
        if not hasattr(client, "list_records") or not hasattr(client, "batch_records"):
            tasks: list[tuple[str, Any]] = [
                (str(zone["zone_id"]), zone) for zone in zones
            ] + [(f"route{int(number)}", int(number)) for number in route_numbers]
            records: list[dict[str, Any]] = []
            failures: list[dict[str, str]] = []
            def apply(kind: str, value: Any) -> list[dict[str, Any]]:
                return self.sync_route(value) if kind.startswith("route") else self.sync(value)
            with ThreadPoolExecutor(max_workers=min(max(1, workers), len(tasks) or 1)) as executor:
                futures = {executor.submit(apply, scope, value): scope for scope, value in tasks}
                for future in as_completed(futures):
                    try:
                        records.extend(future.result())
                    except Exception as exc:
                        failures.append({"scope": futures[future], "error": str(exc)})
            return {"records": pooled_records + records, "failures": pooled_failures + failures}

        desired_by_owner: dict[str, list[dict[str, Any]]] = {}
        for zone in zones:
            owner = str(zone["zone_id"])
            desired = self.desired_records(zone)
            target = self._target_ip(zone)
            stable = normalize_name(desired[0]["name"])
            for row in self.store.zone_dns_records(owner):
                fqdn = normalize_name(str(row["fqdn"]))
                if fqdn != stable:
                    desired.append({"type": "A", "name": fqdn, "content": target,
                                    "ttl": 1, "proxied": False})
            desired_by_owner[owner] = [_record_value(row) for row in desired]
        for number in route_numbers:
            binding = self.store.route_binding(int(number))
            target = self.store.zone_connection(str(binding["target_zone"])) if binding else None
            owner = f"route:{int(number)}"
            if target is None:
                return {"records": [], "failures": [{
                    "scope": owner, "error": f"route{int(number)} target is unavailable",
                }]}
            desired_by_owner[owner] = [_record_value({
                "type": "CNAME", "name": f"route{int(number)}.o3.w4r.app",
                "content": self.zone_hostname(target), "ttl": 1, "proxied": False,
            })]

        zone_ids = {
            str(self._cloudflare_zone(cloudflare_zones, value["name"])["id"])
            for desired in desired_by_owner.values() for value in desired
        }
        snapshots: dict[str, list[dict[str, Any]]] = {}
        with ThreadPoolExecutor(max_workers=min(max(1, workers), len(zone_ids) or 1)) as executor:
            futures = {executor.submit(self._call, client.list_records, zone_id): zone_id
                       for zone_id in zone_ids}
            for future in as_completed(futures):
                snapshots[futures[future]] = future.result()
        indexed = {
            zone_id: {
                normalize_name(str(record.get("name") or "")): record
                for record in records
            }
            for zone_id, records in snapshots.items()
        }

        operations: dict[str, dict[str, list[dict[str, Any]]]] = {
            zone_id: {"deletes": [], "patches": [], "posts": []} for zone_id in zone_ids
        }
        staged: dict[str, list[dict[str, Any]]] = {owner: [] for owner in desired_by_owner}
        operation_refs: dict[tuple[str, str, int], tuple[str, int]] = {}
        owners_by_zone: dict[str, set[str]] = {zone_id: set() for zone_id in zone_ids}
        claimed: dict[tuple[str, str], str] = {}

        for owner, desired in desired_by_owner.items():
            desired_names = {normalize_name(row["name"]) for row in desired}
            tracking = self.store.zone_dns_records(owner)
            tracked = {normalize_name(str(row["fqdn"])): row for row in tracking}
            for value in desired:
                fqdn = normalize_name(value["name"])
                cf_zone = self._cloudflare_zone(cloudflare_zones, fqdn)
                zone_id = str(cf_zone["id"])
                owners_by_zone[zone_id].add(owner)
                key = (zone_id, fqdn)
                previous_owner = claimed.setdefault(key, owner)
                if previous_owner != owner:
                    raise ZoneDNSError(f"{fqdn} is claimed by both {previous_owner} and {owner}")
                actual = indexed[zone_id].get(fqdn)
                if actual is not None and _record_value(actual) == value:
                    staged[owner].append({
                        "fqdn": fqdn, "cloudflare_zone_id": zone_id,
                        "record_id": str(actual["id"]), "record_type": value["type"],
                        "content": value["content"],
                    })
                    continue
                kind = "patches" if actual is not None else "posts"
                payload = ({"id": str(actual["id"]), **value} if actual else value)
                index = len(operations[zone_id][kind])
                operations[zone_id][kind].append(payload)
                operation_refs[(zone_id, kind, index)] = (owner, len(staged[owner]))
                staged[owner].append({
                    "fqdn": fqdn, "cloudflare_zone_id": zone_id, "record_id": "",
                    "record_type": value["type"], "content": value["content"],
                })
            for fqdn, row in tracked.items():
                if fqdn in desired_names:
                    continue
                zone_id = str(row["cloudflare_zone_id"])
                actual = indexed.get(zone_id, {}).get(fqdn)
                if actual and str(actual.get("id")) == str(row["record_id"]):
                    operations.setdefault(zone_id, {"deletes": [], "patches": [], "posts": []})
                    operations[zone_id]["deletes"].append({"id": str(actual["id"])})
                    owners_by_zone.setdefault(zone_id, set()).add(owner)

        records: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []
        failed_owners: set[str] = set()
        with ThreadPoolExecutor(max_workers=min(max(1, workers), len(operations) or 1)) as executor:
            futures = {
                executor.submit(
                    self._call, client.batch_records, zone_id,
                    deletes=value["deletes"], patches=value["patches"], posts=value["posts"],
                ): zone_id
                for zone_id, value in operations.items()
                if any(value.values())
            }
            for future in as_completed(futures):
                zone_id = futures[future]
                try:
                    result = future.result()
                    for kind in ("patches", "posts"):
                        for index, row in enumerate(result.get(kind) or []):
                            reference = operation_refs.get((zone_id, kind, index))
                            if reference and row.get("id"):
                                owner, offset = reference
                                staged[owner][offset]["record_id"] = str(row["id"])
                except Exception as exc:
                    for owner in owners_by_zone.get(zone_id, set()):
                        failed_owners.add(owner)
                        failures.append({"scope": owner, "error": str(exc)})
        for owner, rows in staged.items():
            if owner in failed_owners or any(not row["record_id"] for row in rows):
                if owner not in failed_owners:
                    failures.append({"scope": owner, "error": "Cloudflare batch omitted a record result"})
                continue
            self.store.replace_zone_dns_records(owner, rows)
            records.extend(rows)
        return {"records": pooled_records + records, "failures": pooled_failures + failures}

    def delete(self, zone_id: str) -> int:
        records = self.store.zone_dns_records(zone_id)
        if not records:
            return 0
        client = self._client()
        removed: list[dict[str, Any]] = []
        try:
            for row in records:
                actual = self._actual(
                    client, str(row["cloudflare_zone_id"]), str(row["fqdn"]),
                    str(row["record_id"]), strict_id=True,
                )
                if not actual:
                    continue
                self._call(
                    client.delete_record, str(row["cloudflare_zone_id"]), str(actual["id"])
                )
                removed.append({"zone_id": str(row["cloudflare_zone_id"]),
                                "before": _record_value(actual), "tracking": row})
            self.store.delete_zone_dns_records(zone_id)
            return len(removed)
        except Exception as exc:
            repaired = [dict(row) for row in records]
            for item in reversed(removed):
                try:
                    restored = self._call(client.create_record, item["zone_id"], item["before"])
                    for row in repaired:
                        if str(row["record_id"]) == str(item["tracking"]["record_id"]):
                            row["record_id"] = str(restored["id"])
                except Exception:
                    pass
            self.store.replace_zone_dns_records(zone_id, repaired)
            raise ZoneDNSError(str(exc)) from exc
