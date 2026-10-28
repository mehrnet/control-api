from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from typing import Any, Callable

from .client import PanelClient, panel_client
from .dns import (
    CloudflareClient, CloudflareResolver, DNSPreviewService,
    additive_alias_digest, normalize_name,
)
from .store import Store


class HostManagementError(RuntimeError):
    pass


SUBSCRIPTION_FIELDS = {
    "address", "port", "sni", "host", "path", "security", "alpn", "fingerprint",
    "allowinsecure", "allow_insecure", "mux_enable", "fragment_setting",
    "noise_setting", "random_user_agent", "use_sni_as_host", "is_disabled",
    "isDisabled", "inbound_tag",
}


def rendered_subscription_fingerprint(payload: dict[str, Any]) -> str:
    """Hash only fields that can alter the client configuration.

    Panel APIs return backend-specific metadata alongside host fields.  That
    metadata and O3's DNS target must never create a subscription revision.
    """
    rendered = {
        key: payload.get(key) for key in sorted(SUBSCRIPTION_FIELDS)
        if key in payload
    }
    addresses = rendered.get("address")
    if isinstance(addresses, str):
        addresses = [value.strip() for value in addresses.split(",") if value.strip()]
    if isinstance(addresses, list):
        rendered["address"] = sorted(
            normalize_name(str(value)) for value in addresses if str(value).strip()
        )
    if "port" in rendered:
        try:
            rendered["port"] = int(rendered["port"])
        except (TypeError, ValueError):
            pass
    encoded = json.dumps(
        rendered, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def writable_record(record: dict[str, Any], *, content: str | None = None,
                    record_type: str | None = None) -> dict[str, Any]:
    value = {
        "type": record_type or record["type"],
        "name": record["name"],
        "content": content if content is not None else record["content"],
        "ttl": record.get("ttl", 1),
    }
    if "proxied" in record:
        value["proxied"] = bool(record["proxied"])
    if record.get("comment") is not None:
        value["comment"] = record["comment"]
    return value


def desired_record(resolved: dict[str, Any], content: str) -> dict[str, Any]:
    record = resolved.get("_record")
    if record:
        return writable_record(record, content=content, record_type="CNAME")
    return {
        "type": "CNAME",
        "name": resolved["managed_name"],
        "content": content,
        "ttl": resolved.get("ttl") or 1,
        "proxied": bool(resolved.get("proxied", False)),
    }


def dns_identity(row: dict[str, Any]) -> tuple[str, str] | None:
    zone_id = row.get("managed_zone_id")
    if not zone_id:
        return None
    identity = row.get("managed_record_id")
    if not identity and row.get("managed_name"):
        identity = f"name:{normalize_name(str(row['managed_name']))}"
    return (str(zone_id), str(identity)) if identity else None


class ManagedHostService:
    def __init__(self, store: Store,
                 cloudflare_factory: Callable[..., CloudflareClient] = CloudflareClient,
                 panel_factory: Callable[..., PanelClient] = panel_client,
                 prepare_routes: Callable[[list[dict[str, Any]]], Any] | None = None):
        self.store = store
        self.cloudflare_factory = cloudflare_factory
        self.panel_factory = panel_factory
        self.prepare_routes = prepare_routes

    def _schedule_version(self, panel_id: str, reason: str) -> None:
        scheduler = getattr(self.store, "schedule_version_bump", None)
        if scheduler is not None:
            scheduler(panel_id, reason)

    @staticmethod
    def _address_value(original: Any, aliases: list[str]) -> Any:
        if isinstance(original, list):
            return aliases
        return ",".join(aliases)

    @staticmethod
    def _address_names(value: Any) -> set[str]:
        values = value if isinstance(value, list) else str(value or "").split(",")
        return {
            normalize_name(str(item)) for item in values
            if normalize_name(str(item))
        }

    def _shared_source_assignments(self, panel_id: str,
                                   host_id: str) -> list[dict[str, Any]]:
        """Return the transitive same-panel cluster sharing source hostnames.

        Every member still receives an independent additive alias, port and
        diversity assignment. The cluster only defines operator intent: one
        toggle manages every panel host that previously exposed the same DNS
        name.
        """
        assignments = [
            row for row in (self.store.routing_overview().get("assignments") or [])
            if str(row["panel_id"]) == str(panel_id)
        ]
        target = next(
            (row for row in assignments if str(row["host_id"]) == str(host_id)), None
        )
        if not target:
            return []
        names = self._address_names(target.get("addresses"))
        members: list[dict[str, Any]] = []
        pending = list(assignments)
        changed = True
        while changed:
            changed = False
            remaining = []
            for row in pending:
                row_names = self._address_names(row.get("addresses"))
                if row is target or names.intersection(row_names):
                    members.append(row)
                    before = len(names)
                    names.update(row_names)
                    changed = changed or len(names) != before or row is target
                else:
                    remaining.append(row)
            pending = remaining
        return sorted(members, key=lambda row: str(row["host_id"]))

    def set_managed(self, panel_id: str, host_id: str, managed: bool) -> dict[str, Any]:
        return self.enable(panel_id, host_id) if managed else self.disable(panel_id, host_id)

    def migrate_legacy_aliases(self) -> dict[str, Any]:
        """Move managed panel hosts to short aliases without deleting old DNS."""
        assignments = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in (self.store.routing_overview().get("assignments") or [])
        }
        candidates = []
        for current in self.store.managed_hosts():
            snapshots = current.get("dns_snapshots") or []
            if any(
                snapshot.get("additive_alias")
                and normalize_name(str(snapshot.get("public_name") or "")).split(".", 1)[0].startswith("o3-")
                for snapshot in snapshots
            ):
                candidates.append(current)

        clients: dict[tuple[str, str, str], CloudflareClient] = {}
        resolvers: dict[tuple[str, str, str], CloudflareResolver] = {}
        panels: dict[str, PanelClient] = {}
        reserved: dict[tuple[str, str, str], set[str]] = {}
        migrated = 0
        preserved = 0
        failures: list[dict[str, str]] = []

        for current in candidates:
            panel_id, host_id = str(current["panel_id"]), str(current["host_id"])
            key = (panel_id, host_id)
            assignment = assignments.get(key)
            created_records: list[tuple[CloudflareClient, str, str]] = []
            host_aliases_created = 0
            panel_changed = False
            try:
                if not assignment:
                    raise HostManagementError("host is absent from the current routing plan")
                config = self.store.panel_dns_connection(panel_id)
                panel_config = self.store.panel_config(panel_id)
                if not config or not config.get("dns_api_token") or not panel_config:
                    raise HostManagementError("panel or Cloudflare credentials are unavailable")
                account_key = (str(config["dns_account_id"]), str(config["dns_api_token"]),
                               str(config.get("proxy_url") or ""))
                if account_key not in clients:
                    clients[account_key] = (
                        self.cloudflare_factory(account_key[0], account_key[1], proxy_url=account_key[2])
                        if account_key[2] else self.cloudflare_factory(account_key[0], account_key[1])
                    )
                    resolvers[account_key] = CloudflareResolver(clients[account_key])
                    reserved[account_key] = set()
                if panel_id not in panels:
                    panels[panel_id] = self.panel_factory(panel_config)
                client, resolver = clients[account_key], resolvers[account_key]

                new_snapshots: list[dict[str, Any]] = []
                aliases: list[str] = []
                for index, snapshot in enumerate(current["dns_snapshots"]):
                    public_name = normalize_name(str(snapshot.get("public_name") or ""))
                    source_name = normalize_name(str(snapshot.get("source_name") or ""))
                    if not source_name:
                        raise HostManagementError("managed DNS snapshot has no source hostname")
                    if not public_name.split(".", 1)[0].startswith("o3-"):
                        aliases.append(public_name)
                        new_snapshots.append(snapshot)
                        reserved[account_key].add(public_name)
                        continue
                    digest = additive_alias_digest(
                        panel_id, host_id, int(assignment["inbound_number"]), index, source_name
                    )
                    resolved = resolver.resolve_short_additive(
                        source_name, digest, assignment["route_host"], reserved[account_key]
                    )
                    if resolved.get("status") == "blocked":
                        raise HostManagementError(str(resolved.get("reason")))
                    updated = client.create_record(
                        str(resolved["managed_zone_id"]),
                        desired_record(resolved, assignment["route_host"]),
                    )
                    created_records.append(
                        (client, str(resolved["managed_zone_id"]), str(updated["id"]))
                    )
                    new_snapshot = {
                        name: value for name, value in resolved.items() if not name.startswith("_")
                    }
                    new_snapshot.update({
                        "managed_record_id": str(updated["id"]),
                        "managed_record_type": str(updated.get("type") or "CNAME"),
                        "created_record": True,
                        "original_record": None,
                    })
                    aliases.append(str(resolved["public_name"]))
                    new_snapshots.append(new_snapshot)
                    host_aliases_created += 1

                updated_payload = dict(current["managed_payload"])
                updated_payload["address"] = self._address_value(
                    current["original_payload"].get("address"), aliases
                )
                panels[panel_id].update_host(host_id, updated_payload)
                panel_changed = True
                self.store.save_managed_host(
                    panel_id, host_id, int(current["plan_id"]),
                    current["original_payload"], updated_payload, new_snapshots,
                )
                self._schedule_version(
                    panel_id, "managed host alias/hostname changed"
                )
                migrated += 1
                preserved += host_aliases_created
            except Exception as exc:
                if panel_changed:
                    try:
                        panels[panel_id].update_host(host_id, current["managed_payload"])
                    except Exception:
                        pass
                for client, zone_id, record_id in reversed(created_records):
                    try:
                        client.delete_record(zone_id, record_id)
                    except Exception:
                        pass
                failures.append({"panel_id": panel_id, "host_id": host_id, "error": str(exc)})

        return {
            "status": "ok" if not failures else "partial",
            "candidates": len(candidates), "migrated_hosts": migrated,
            "new_aliases": preserved, "preserved_legacy_aliases": preserved,
            "failures": failures,
        }

    def rotate_additive_aliases(self, panel_id: str, *, host_ids: set[str] | None = None,
                                retain_previous: bool = True) -> dict[str, Any]:
        """Give managed hosts fresh additive DNS names without deleting the old ones.

        A hostname rotation is deliberately additive: the new CNAME is created
        first, the panel is moved to it, and the previous O3-owned alias is
        retained in Cloudflare for rollback and propagation safety.  It is not
        a routing change, so the existing endpoint lease and port remain
        untouched.
        """
        assignments = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in (self.store.routing_overview().get("assignments") or [])
        }
        selected = {str(host_id) for host_id in host_ids} if host_ids is not None else None
        candidates = [
            row for row in self.store.managed_hosts()
            if str(row.get("panel_id")) == str(panel_id)
            and (selected is None or str(row.get("host_id")) in selected)
            and any(snapshot.get("additive_alias") for snapshot in row.get("dns_snapshots") or [])
        ]
        missing = sorted(selected.difference(str(row.get("host_id")) for row in candidates)) if selected else []
        if missing:
            raise HostManagementError(
                "selected hosts are not currently managed with additive aliases: " + ", ".join(missing[:20])
            )
        config = self.store.panel_dns_connection(panel_id)
        panel_config = self.store.panel_config(panel_id)
        if not config or not config.get("dns_api_token") or not panel_config:
            raise HostManagementError("panel or Cloudflare credentials are unavailable")
        account_id = str(config["dns_account_id"])
        token = str(config["dns_api_token"])
        proxy_url = str(config.get("proxy_url") or "")
        client = (self.cloudflare_factory(account_id, token, proxy_url=proxy_url)
                  if proxy_url else self.cloudflare_factory(account_id, token))
        resolver = CloudflareResolver(client)
        panel = self.panel_factory(panel_config)
        reserved: set[str] = set()
        for current in candidates:
            for snapshot in current.get("dns_snapshots") or []:
                name = normalize_name(str(snapshot.get("public_name") or ""))
                if name:
                    reserved.add(name)

        rotated = 0
        created_aliases = 0
        removed_previous_aliases = 0
        failures: list[dict[str, str]] = []
        cleanup_failures: list[dict[str, str]] = []
        for current in candidates:
            host_id = str(current["host_id"])
            assignment = assignments.get((str(panel_id), host_id))
            created_records: list[tuple[str, str]] = []
            previous_records: list[tuple[str, str]] = []
            panel_changed = False
            try:
                if not assignment:
                    raise HostManagementError("host is absent from the current routing plan")
                aliases: list[str] = []
                snapshots: list[dict[str, Any]] = []
                for index, snapshot in enumerate(current.get("dns_snapshots") or []):
                    source_name = normalize_name(str(snapshot.get("source_name") or ""))
                    if not snapshot.get("additive_alias"):
                        aliases.append(normalize_name(str(snapshot.get("public_name") or "")))
                        snapshots.append(snapshot)
                        continue
                    if snapshot.get("managed_zone_id") and snapshot.get("managed_record_id"):
                        previous_records.append((
                            str(snapshot["managed_zone_id"]), str(snapshot["managed_record_id"]),
                        ))
                    if not source_name:
                        raise HostManagementError("managed DNS snapshot has no source hostname")
                    # Entropy is intentionally per rotation.  The old name is
                    # reserved above, so this always produces a fresh alias.
                    identity = "\0".join((str(panel_id), host_id, str(index), source_name,
                                           str(snapshot.get("public_name") or ""), secrets.token_hex(16)))
                    digest = hashlib.sha256(identity.encode()).hexdigest()
                    resolved = resolver.resolve_short_additive(
                        source_name, digest, str(assignment["route_host"]), reserved,
                    )
                    if resolved.get("status") == "blocked":
                        raise HostManagementError(str(resolved.get("reason") or "DNS alias is blocked"))
                    record = client.create_record(
                        str(resolved["managed_zone_id"]),
                        desired_record(resolved, str(assignment["route_host"])),
                    )
                    created_records.append((str(resolved["managed_zone_id"]), str(record["id"])))
                    new_snapshot = {
                        key: value for key, value in resolved.items() if not key.startswith("_")
                    }
                    new_snapshot.update({
                        "managed_record_id": str(record["id"]),
                        "managed_record_type": str(record.get("type") or "CNAME"),
                        "created_record": True,
                        "original_record": None,
                    })
                    aliases.append(str(resolved["public_name"]))
                    snapshots.append(new_snapshot)
                    created_aliases += 1
                updated_payload = dict(current["managed_payload"])
                updated_payload["address"] = self._address_value(
                    current["original_payload"].get("address"), aliases
                )
                panel.update_host(host_id, updated_payload)
                panel_changed = True
                self.store.save_managed_host(
                    str(panel_id), host_id, int(current["plan_id"]),
                    current["original_payload"], updated_payload, snapshots,
                )
                if not retain_previous:
                    for zone_id, record_id in previous_records:
                        try:
                            client.delete_record(zone_id, record_id)
                            removed_previous_aliases += 1
                        except Exception as exc:
                            # The new endpoint is already live. Preserve it
                            # and make cleanup explicitly visible instead of
                            # rolling the panel back into a partial mutation.
                            cleanup_failures.append({
                                "panel_id": str(panel_id), "host_id": host_id,
                                "record_id": record_id, "error": str(exc),
                            })
                self._schedule_version(str(panel_id), "managed host DNS alias rotated")
                rotated += 1
            except Exception as exc:
                if panel_changed:
                    try:
                        panel.update_host(host_id, current["managed_payload"])
                    except Exception:
                        pass
                for zone_id, record_id in reversed(created_records):
                    try:
                        client.delete_record(zone_id, record_id)
                    except Exception:
                        pass
                failures.append({"panel_id": str(panel_id), "host_id": host_id, "error": str(exc)})
        return {
            "status": "ok" if not failures and not cleanup_failures else "partial",
            "panel_id": str(panel_id), "candidates": len(candidates),
            "rotated_hosts": rotated, "new_aliases": created_aliases,
            "retained_previous_aliases": created_aliases if retain_previous else 0,
            "removed_previous_aliases": removed_previous_aliases,
            "failures": failures, "cleanup_failures": cleanup_failures,
        }

    def reconcile_diversity(self, *, verify_live: bool = False,
                            panel_ids: set[str] | None = None,
                            plan_id: int | None = None,
                            operator_override_id: str | None = None) -> dict[str, Any]:
        """Reconcile only changed hosts using staged, bounded transactions."""
        started = time.perf_counter()
        timings: dict[str, float] = {}

        def elapsed(since: float) -> float:
            return round((time.perf_counter() - since) * 1000, 2)

        def payload_addresses(payload: dict[str, Any]) -> list[str]:
            value = payload.get("address")
            values = value if isinstance(value, list) else str(value or "").split(",")
            return [normalize_name(str(item)) for item in values if str(item).strip()]

        active_routing = self.store.routing_overview()
        routing = self.store.routing_overview(plan_id) if plan_id is not None else active_routing
        plan = routing.get("plan")
        if not plan:
            raise HostManagementError("no routing plan exists")
        assignments = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in routing.get("assignments") or []
            if panel_ids is None or str(row["panel_id"]) in panel_ids
        }
        managed = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in self.store.managed_hosts()
            if panel_ids is None or str(row["panel_id"]) in panel_ids
        }
        active_assignments = {
            (str(row["panel_id"]), str(row["host_id"])): row
            for row in active_routing.get("assignments") or []
            if panel_ids is None or str(row["panel_id"]) in panel_ids
        }

        def backend_shape(row: dict[str, Any] | None) -> tuple[Any, ...] | None:
            if row is None:
                return None
            return (
                row.get("relay_zone"), row.get("route_host"), row.get("physical_zone"),
                row.get("destination_type"), row.get("destination_address"),
                row.get("destination_port"), row.get("destination_slot"),
                row.get("path_mode"), row.get("public_port"),
            )

        route_changes = [
            assignments[key] for key in sorted(assignments)
            if backend_shape(active_assignments.get(key)) != backend_shape(assignments.get(key))
        ]
        previous_plan_id = (
            int(active_routing["plan"]["id"]) if active_routing.get("plan") else None
        )
        active_override = (
            self.store.active_operator_route_override()
            if hasattr(self.store, "active_operator_route_override") else None
        )
        if (plan_id is not None and previous_plan_id != int(plan["id"])
                and active_override
                and str(active_override.get("id")) != str(operator_override_id or "")):
            raise HostManagementError(
                "candidate promotion is owned by active operator override "
                f"{active_override['id']}"
            )

        def reject_candidate(exc: Exception) -> None:
            if plan_id is None or int(plan["id"]) == previous_plan_id:
                return
            if hasattr(self.store, "fail_route_plan"):
                self.store.fail_route_plan(int(plan["id"]), str(exc))
            if (previous_plan_id is not None and self.prepare_routes
                    and hasattr(self.store, "route_plan_is_healthy")
                    and self.store.route_plan_is_healthy(previous_plan_id)):
                rollback_assignments = [
                    active_assignments[key] for key in sorted(active_assignments)
                    if key in assignments
                    and backend_shape(active_assignments.get(key))
                    != backend_shape(assignments.get(key))
                ]
                if rollback_assignments:
                    self.prepare_routes(rollback_assignments)

        route_started = time.perf_counter()
        try:
            if route_changes and self.prepare_routes:
                route_details = self.prepare_routes(route_changes)
                if isinstance(route_details, dict):
                    timings.update({str(key): float(value) for key, value in route_details.items()})
        except Exception as exc:
            reject_candidate(exc)
            raise HostManagementError(f"candidate route staging failed: {exc}") from exc
        timings["route_staging"] = elapsed(route_started)

        # The local snapshot is authoritative enough to identify candidates.
        # Cloudflare is contacted only for those candidates, not the full plan.
        local_started = time.perf_counter()
        candidates: set[tuple[str, str]] = set()
        skipped: list[dict[str, Any]] = []
        for key, current in managed.items():
            assignment = assignments.get(key)
            if not assignment:
                continue
            snapshots = current["dns_snapshots"]
            aliases = [str(row.get("public_name") or "") for row in snapshots]
            if (
                int(current["managed_payload"].get("port") or 0)
                != int(assignment["public_port"])
                or payload_addresses(current["managed_payload"])
                != [normalize_name(value) for value in aliases if value]
                or not snapshots
                or any(not snapshot.get("additive_alias") for snapshot in snapshots)
                or any(normalize_name(snapshot.get("desired_target") or "")
                       != normalize_name(assignment["route_host"])
                       for snapshot in snapshots)
            ):
                candidates.add(key)
        timings["local_selection"] = elapsed(local_started)
        if not candidates and not verify_live:
            promoted_from = None
            if (plan_id is not None and previous_plan_id != int(plan["id"])
                    and hasattr(self.store, "promote_route_plan")):
                promoted_from = self.store.promote_route_plan(int(plan["id"]))
            timings["total"] = elapsed(started)
            return {"status": "backend-reconciled" if route_changes else "unchanged",
                    "plan_id": int(plan["id"]), "promoted_from": promoted_from,
                    "hosts": 0, "dns_records": 0, "additive_aliases": 0,
                    "restored_records": 0, "skipped": [], "timings_ms": timings}

        discovery_started = time.perf_counter()
        selected = [assignments[key] for key in sorted(candidates)]
        preview = DNSPreviewService(self.store, self.cloudflare_factory).preview(
            int(plan["id"]), assignments=selected, include_private=True,
        ) if selected else {"records": []}
        preview_by_host: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for row in preview["records"]:
            preview_by_host[(str(row["panel_id"]), str(row["host_id"]))].append(row)

        # Optional drift verification is performed only after the local fast
        # path. It can add stale panel hosts to the scoped DNS discovery set on
        # the next run without penalizing routine reconciles.
        if verify_live:
            verification_started = time.perf_counter()
            by_panel: dict[str, list[tuple[str, str]]] = defaultdict(list)
            for key in managed:
                if key not in candidates and key in assignments:
                    by_panel[key[0]].append(key)

            def read_panel_hosts(panel_id: str, keys: list[tuple[str, str]]):
                config = self.store.panel_config(panel_id)
                if not config:
                    raise HostManagementError("panel is unavailable")
                panel = self.panel_factory(config)
                host_ids = [key[1] for key in keys]
                if hasattr(panel, "read_hosts"):
                    return panel.read_hosts(host_ids)
                return {host_id: panel.host(host_id) for host_id in host_ids}

            with ThreadPoolExecutor(max_workers=min(6, len(by_panel) or 1)) as executor:
                futures = {
                    executor.submit(read_panel_hosts, panel_id, keys): (panel_id, keys)
                    for panel_id, keys in by_panel.items()
                }
                for future in as_completed(futures):
                    panel_id, keys = futures[future]
                    try:
                        live_values = future.result()
                        for key in keys:
                            live = live_values.get(key[1])
                            if live is None:
                                raise HostManagementError(f"host {key[1]} was not returned")
                            snapshots = managed[key]["dns_snapshots"]
                            aliases = [
                                str(row.get("public_name") or "") for row in snapshots
                            ]
                            if (
                                int(live.get("port") or 0)
                                != int(assignments[key]["public_port"])
                                or payload_addresses(live)
                                != [normalize_name(value) for value in aliases if value]
                            ):
                                candidates.add(key)
                    except Exception as exc:
                        for key in keys:
                            skipped.append({
                                "panel_id": panel_id, "host_id": key[1],
                                "reason": f"live host verification failed: {exc}",
                            })
            timings["live_verification"] = elapsed(verification_started)
            extra = [assignments[key] for key in sorted(candidates)
                     if key not in preview_by_host]
            if extra:
                extra_preview = DNSPreviewService(
                    self.store, self.cloudflare_factory
                ).preview(int(plan["id"]), assignments=extra, include_private=True)
                for row in extra_preview["records"]:
                    preview_by_host[(str(row["panel_id"]), str(row["host_id"]))].append(row)

        affected: set[tuple[str, str]] = set()
        for key in candidates:
            blocked = [row for row in preview_by_host.get(key, [])
                       if row.get("status") == "blocked"]
            if blocked or not preview_by_host.get(key):
                skipped.append({
                    "panel_id": key[0], "host_id": key[1],
                    "reason": "; ".join(sorted({
                        str(row.get("reason") or "DNS preview blocked") for row in blocked
                    })) or "DNS preview returned no writable record",
                })
            else:
                affected.add(key)
        timings["dns_discovery"] = elapsed(discovery_started)
        if not affected:
            if plan_id is not None and previous_plan_id != int(plan["id"]):
                reject_candidate(HostManagementError(
                    "candidate plan has no writable managed DNS records"
                ))
            timings["total"] = elapsed(started)
            return {"status": "partial" if skipped else "unchanged",
                    "plan_id": int(plan["id"]), "hosts": 0, "dns_records": 0,
                    "additive_aliases": 0, "restored_records": 0,
                    "skipped": skipped, "timings_ms": timings}

        # A manual drift repair against the active plan still needs to ensure
        # its routes exist before DNS is repaired. Candidate plans were already
        # staged above and must not be applied twice.
        if not route_changes and plan_id is None and self.prepare_routes:
            route_started = time.perf_counter()
            route_details = self.prepare_routes(
                [assignments[key] for key in sorted(affected)]
            )
            if isinstance(route_details, dict):
                timings.update({str(key): float(value) for key, value in route_details.items()})
            timings["route_staging"] = elapsed(route_started)

        clients: dict[tuple[str, str, str], CloudflareClient] = {}
        new_snapshots: dict[tuple[str, str], list[dict[str, Any]]] = {}
        operations: dict[tuple[str, str, str], dict[str, Any]] = {}
        restore_count = 0
        for key in sorted(affected):
            panel_id, _ = key
            config = self.store.panel_dns_connection(panel_id)
            if not config or not config.get("dns_api_token"):
                raise HostManagementError(f"{panel_id}: Cloudflare credentials are unavailable")
            account_key = (str(config["dns_account_id"]), str(config["dns_api_token"]),
                           str(config.get("proxy_url") or ""))
            if account_key not in clients:
                clients[account_key] = (
                    self.cloudflare_factory(account_key[0], account_key[1], proxy_url=account_key[2])
                    if account_key[2] else self.cloudflare_factory(account_key[0], account_key[1])
                )
            client = clients[account_key]
            snapshots = []
            for resolved in preview_by_host[key]:
                identity = dns_identity(resolved)
                if not identity:
                    raise HostManagementError("DNS resolution did not identify a writable record")
                operation_key = (account_key[0], identity[0], identity[1])
                snapshot = {name: value for name, value in resolved.items()
                            if not name.startswith("_")}
                snapshot.update({"original_record": None, "created_record": True})
                snapshots.append(snapshot)
                operation = operations.setdefault(operation_key, {
                    "client": client, "zone_id": identity[0],
                    "record_id": None if identity[1].startswith("name:") else identity[1],
                    "desired": desired_record(resolved, assignments[key]["route_host"]),
                    "before": writable_record(resolved["_record"])
                    if resolved.get("_record") else None,
                    "snapshots": [], "kind": "alias",
                })
                operation["snapshots"].append(snapshot)
            new_snapshots[key] = snapshots
            for snapshot in managed[key]["dns_snapshots"]:
                if snapshot.get("additive_alias") or not snapshot.get("original_record"):
                    continue
                identity = dns_identity(snapshot)
                if not identity:
                    continue
                operation_key = (account_key[0], identity[0], identity[1])
                if operation_key in operations:
                    continue
                operations[operation_key] = {
                    "client": client, "zone_id": identity[0], "record_id": identity[1],
                    "desired": snapshot["original_record"],
                    "before": writable_record(
                        snapshot["original_record"], content=snapshot["desired_target"],
                        record_type="CNAME",
                    ), "snapshots": [], "kind": "restore",
                }
                restore_count += 1

        dns_changes: list[tuple[dict[str, Any], str, bool]] = []
        panel_changes: list[tuple[Any, dict[str, dict[str, Any]]]] = []
        updated_payloads: dict[tuple[str, str], dict[str, Any]] = {
            key: dict(managed[key]["managed_payload"]) for key in affected
        }
        saved_hosts: list[tuple[str, str]] = []

        def apply_dns_group(group: list[dict[str, Any]]) -> list[tuple[dict[str, Any], str, bool]]:
            client = group[0]["client"]
            if not hasattr(client, "batch_records"):
                result = []
                for operation in group:
                    updated, created = client.update_or_create_record(
                        operation["zone_id"], operation["record_id"], operation["desired"]
                    )
                    result.append((operation, str(updated["id"]), bool(created)))
                return result
            patches = [{"id": operation["record_id"], **operation["desired"]}
                       for operation in group if operation["record_id"]]
            posts = [operation["desired"] for operation in group if not operation["record_id"]]
            response = client.batch_records(group[0]["zone_id"], patches=patches, posts=posts)
            patch_rows = iter(response["patches"])
            post_rows = iter(response["posts"])
            result = []
            for operation in group:
                row = next(patch_rows) if operation["record_id"] else next(post_rows)
                result.append((operation, str(row["id"]), not bool(operation["record_id"])))
            return result

        def rollback_dns() -> None:
            for operation, resulting_id, created in reversed(dns_changes):
                try:
                    if created and operation["before"] is None:
                        operation["client"].delete_record(operation["zone_id"], resulting_id)
                    elif operation["before"] is not None:
                        operation["client"].update_or_create_record(
                            operation["zone_id"], resulting_id or operation["record_id"],
                            operation["before"],
                        )
                except Exception:
                    pass

        try:
            dns_started = time.perf_counter()
            grouped: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
            for operation in operations.values():
                grouped[(id(operation["client"]), operation["zone_id"])].append(operation)
            dns_errors: list[Exception] = []
            with ThreadPoolExecutor(max_workers=min(4, len(grouped) or 1)) as executor:
                futures = [executor.submit(apply_dns_group, group) for group in grouped.values()]
                for future in as_completed(futures):
                    try:
                        dns_changes.extend(future.result())
                    except Exception as exc:
                        dns_errors.append(exc)
            if dns_errors:
                raise dns_errors[0]
            for operation, resulting_id, _ in dns_changes:
                for snapshot in operation["snapshots"]:
                    snapshot["managed_record_id"] = resulting_id
                    snapshot["managed_record_type"] = "CNAME"
            timings["dns_writes"] = elapsed(dns_started)

            panel_started = time.perf_counter()
            by_panel: dict[str, list[tuple[str, str]]] = defaultdict(list)
            for key in sorted(affected):
                aliases = [str(row["public_name"]) for row in preview_by_host[key]]
                expected = {
                    **managed[key]["managed_payload"],
                    "port": int(assignments[key]["public_port"]),
                    "address": self._address_value(
                        managed[key]["original_payload"].get("address"), aliases
                    ),
                }
                updated_payloads[key] = expected
                if (rendered_subscription_fingerprint(managed[key]["managed_payload"])
                        != rendered_subscription_fingerprint(expected)):
                    by_panel[key[0]].append(key)

            def update_panel(panel_id: str, keys: list[tuple[str, str]]):
                config = self.store.panel_config(panel_id)
                if not config:
                    raise HostManagementError(f"{panel_id}: panel is unavailable")
                panel = self.panel_factory(
                    replace(config, timeout_seconds=max(120, config.timeout_seconds))
                )
                changes: dict[str, dict[str, Any]] = {}
                for key in keys:
                    aliases = [str(row["public_name"]) for row in preview_by_host[key]]
                    changes[key[1]] = {
                        "port": int(assignments[key]["public_port"]),
                        "address": self._address_value(
                            managed[key]["original_payload"].get("address"), aliases
                        ),
                    }
                if hasattr(panel, "reconcile_hosts"):
                    prior, desired = panel.reconcile_hosts(changes)
                else:
                    prior = {}
                    desired = {}
                    applied: list[str] = []
                    try:
                        for host_id, patch in changes.items():
                            live = panel.host(host_id)
                            updated = {**live, **patch}
                            prior[host_id] = live
                            desired[host_id] = updated
                            if (int(live.get("port") or 0) != int(updated["port"])
                                    or self._address_names(live.get("address"))
                                    != self._address_names(updated.get("address"))):
                                panel.update_host(host_id, updated)
                                applied.append(host_id)
                    except Exception:
                        for host_id in reversed(applied):
                            try:
                                panel.update_host(host_id, prior[host_id])
                            except Exception:
                                pass
                        raise
                return panel_id, panel, prior, desired

            panel_results: dict[str, tuple[Any, dict[str, dict[str, Any]],
                                           dict[str, dict[str, Any]]]] = {}
            subscription_changed_panels: set[str] = set()
            panel_errors: list[Exception] = []
            with ThreadPoolExecutor(max_workers=min(4, len(by_panel) or 1)) as executor:
                futures = {
                    executor.submit(update_panel, panel_id, keys): panel_id
                    for panel_id, keys in by_panel.items()
                }
                for future in as_completed(futures):
                    try:
                        panel_id, panel, prior, desired = future.result()
                        panel_results[panel_id] = (panel, prior, desired)
                        if prior:
                            panel_changes.append((panel, prior))
                        for host_id, value in desired.items():
                            updated_payloads[(panel_id, str(host_id))] = value
                            before = prior.get(str(host_id))
                            if (before is not None
                                    and rendered_subscription_fingerprint(before)
                                    != rendered_subscription_fingerprint(value)):
                                subscription_changed_panels.add(panel_id)
                    except Exception as exc:
                        panel_errors.append(exc)
            if panel_errors:
                raise panel_errors[0]
            timings["panel_writes"] = elapsed(panel_started)

            verification_started = time.perf_counter()
            verification_errors: list[str] = []

            def verify_panel(panel_id: str, panel: Any,
                             desired: dict[str, dict[str, Any]]) -> list[str]:
                if hasattr(panel, "read_hosts"):
                    live_values = panel.read_hosts(list(desired))
                else:
                    live_values = {host_id: panel.host(host_id) for host_id in desired}
                failures = []
                for host_id, expected in desired.items():
                    live = live_values[host_id]
                    if (int(live.get("port") or 0) != int(expected.get("port") or 0)
                            or self._address_names(live.get("address"))
                            != self._address_names(expected.get("address"))):
                        failures.append(f"{panel_id}/{host_id}")
                return failures

            with ThreadPoolExecutor(max_workers=min(4, len(panel_results) or 1)) as executor:
                futures = [
                    executor.submit(verify_panel, panel_id, panel, desired)
                    for panel_id, (panel, _, desired) in panel_results.items()
                ]
                for future in as_completed(futures):
                    try:
                        verification_errors.extend(future.result())
                    except Exception as exc:
                        panel_errors.append(exc)
            if panel_errors:
                raise panel_errors[0]
            if verification_errors:
                raise HostManagementError(
                    "panel verification failed for " + ", ".join(verification_errors)
                )
            timings["verification"] = elapsed(verification_started)

            persistence_started = time.perf_counter()
            for key in sorted(affected):
                current = managed[key]
                self.store.save_managed_host(
                    key[0], key[1], int(plan["id"]), current["original_payload"],
                    updated_payloads[key], new_snapshots[key],
                )
                saved_hosts.append(key)
            for panel_id in sorted(subscription_changed_panels):
                self._schedule_version(
                    panel_id, "rendered subscription endpoint changed"
                )
            promoted_from = None
            if (plan_id is not None and previous_plan_id != int(plan["id"])
                    and hasattr(self.store, "promote_route_plan")):
                promoted_from = self.store.promote_route_plan(int(plan["id"]))
            timings["persistence"] = elapsed(persistence_started)
        except Exception as exc:
            rollback_started = time.perf_counter()
            for panel, prior in reversed(panel_changes):
                try:
                    if hasattr(panel, "bulk_update_hosts"):
                        panel.bulk_update_hosts(prior)
                    else:
                        for host_id, value in prior.items():
                            panel.update_host(host_id, value)
                except Exception:
                    pass
            rollback_dns()
            for key in reversed(saved_hosts):
                prior = managed[key]
                try:
                    self.store.save_managed_host(
                        key[0], key[1], int(prior["plan_id"]),
                        prior["original_payload"], prior["managed_payload"],
                        prior["dns_snapshots"],
                    )
                except Exception:
                    pass
            try:
                reject_candidate(exc)
            except Exception:
                pass
            timings["rollback"] = elapsed(rollback_started)
            if isinstance(exc, HostManagementError):
                raise
            raise HostManagementError(str(exc)) from exc

        timings["total"] = elapsed(started)
        return {
            "status": "partial" if skipped else "reconciled", "plan_id": int(plan["id"]),
            "promoted_from": promoted_from,
            "subscription_changed_panels": sorted(subscription_changed_panels),
            "hosts": len(affected), "dns_records": len(operations),
            "dns_batches": len({(id(row["client"]), row["zone_id"])
                                for row in operations.values()}),
            "additive_aliases": sum(1 for row in operations.values() if row["kind"] == "alias"),
            "restored_records": restore_count, "skipped": skipped,
            "timings_ms": timings,
        }

    def enable(self, panel_id: str, host_id: str) -> dict[str, Any]:
        assignments = self._shared_source_assignments(panel_id, host_id)
        if not assignments:
            raise HostManagementError("host is not present in the latest routing plan")
        if self.prepare_routes:
            self.prepare_routes(assignments)
        routing = self.store.routing_overview()
        plan = routing.get("plan")
        if not plan:
            raise HostManagementError("no routing plan exists")
        preview = DNSPreviewService(
            self.store, self.cloudflare_factory
        ).preview(int(plan["id"]))
        already_managed = {
            (str(row["panel_id"]), str(row["host_id"]))
            for row in self.store.managed_hosts()
            if row.get("status") == "managed"
        }
        enabled: list[tuple[str, str]] = []
        try:
            for assignment in assignments:
                key = (str(assignment["panel_id"]), str(assignment["host_id"]))
                self._enable_one(key[0], key[1], preview)
                if key not in already_managed:
                    enabled.append(key)
        except Exception:
            for member_panel, member_host in reversed(enabled):
                try:
                    self._disable_one(member_panel, member_host)
                except Exception:
                    pass
            raise
        result = self._public(self.store.managed_host(panel_id, host_id))
        result["cluster_size"] = len(assignments)
        result["cluster_hosts"] = [
            {"panel_id": str(row["panel_id"]), "host_id": str(row["host_id"])}
            for row in assignments
        ]
        return result

    def _enable_one(self, panel_id: str, host_id: str,
                    preview: dict[str, Any] | None = None) -> dict[str, Any]:
        existing = self.store.managed_host(panel_id, host_id)
        if existing and existing["status"] == "managed":
            return self._public(existing)
        assignment = self.store.route_assignment(panel_id, host_id)
        if not assignment:
            raise HostManagementError("host is not present in the latest routing plan")
        routing = self.store.routing_overview()
        plan = routing.get("plan")
        if not plan:
            raise HostManagementError("no routing plan exists")
        plan_id = int(plan["id"])
        preview = preview or DNSPreviewService(self.store, self.cloudflare_factory).preview(plan_id)
        preview_rows = [
            row for row in preview["records"]
            if row["panel_id"] == panel_id and str(row["host_id"]) == str(host_id)
        ]
        if not preview_rows:
            raise HostManagementError("host has no DNS names in the routing plan")
        blocked = [row for row in preview_rows if row["status"] == "blocked"]
        if blocked:
            raise HostManagementError("; ".join(sorted({row["reason"] for row in blocked})))

        dns_config = self.store.panel_dns_connection(panel_id)
        panel_config = self.store.panel_config(panel_id)
        if not dns_config or not dns_config.get("dns_api_token"):
            raise HostManagementError("panel has no Cloudflare DNS credentials")
        if not panel_config:
            raise HostManagementError("panel is not registered")
        proxy_url = str(dns_config.get("proxy_url") or "")
        cloudflare = (
            self.cloudflare_factory(dns_config["dns_account_id"], dns_config["dns_api_token"], proxy_url=proxy_url)
            if proxy_url else self.cloudflare_factory(dns_config["dns_account_id"], dns_config["dns_api_token"])
        )
        resolver = CloudflareResolver(cloudflare)
        panel = self.panel_factory(panel_config)
        original_host = panel.host(str(host_id))
        managed_host = dict(original_host)
        managed_host["port"] = int(assignment["public_port"])
        aliases = [str(row["public_name"]) for row in preview_rows]
        managed_host["address"] = self._address_value(original_host.get("address"), aliases)
        snapshots: list[dict[str, Any]] = []
        changed_records: list[dict[str, Any]] = []
        panel_changed = False
        seen: set[tuple[str, str]] = set()

        try:
            for preview_row in preview_rows:
                label = normalize_name(preview_row["public_name"]).split(".", 1)[0]
                resolved = resolver.resolve_additive(
                    preview_row.get("source_name") or preview_row["public_name"],
                    label, assignment["route_host"],
                )
                if resolved["status"] == "blocked":
                    raise HostManagementError(resolved["reason"])
                key = dns_identity(resolved)
                if key is None:
                    raise HostManagementError("DNS resolution did not identify a writable record")
                if key in seen:
                    continue
                seen.add(key)
                current_record = resolved.get("_record")
                snapshot = {
                    key: value for key, value in resolved.items() if not key.startswith("_")
                }
                snapshot["original_record"] = None
                updated, created = cloudflare.update_or_create_record(
                    resolved["managed_zone_id"], resolved.get("managed_record_id"),
                    desired_record(resolved, assignment["route_host"]),
                )
                snapshot["managed_record_id"] = str(updated["id"])
                snapshot["managed_record_type"] = str(updated.get("type") or "CNAME")
                snapshot["created_record"] = True
                changed_records.append(snapshot)
                snapshots.append(snapshot)

            panel.update_host(str(host_id), managed_host)
            panel_changed = True
            self.store.save_managed_host(
                panel_id, str(host_id), plan_id, original_host, managed_host, snapshots
            )
            self._schedule_version(
                panel_id, "managed host address or port changed"
            )
        except Exception as exc:
            if panel_changed:
                try:
                    panel.update_host(str(host_id), original_host)
                except Exception:
                    pass
            for snapshot in reversed(changed_records):
                try:
                    if snapshot.get("created_record") and not snapshot.get("original_record"):
                        cloudflare.delete_record(
                            snapshot["managed_zone_id"], snapshot["managed_record_id"]
                        )
                    else:
                        cloudflare.update_or_create_record(
                            snapshot["managed_zone_id"], snapshot["managed_record_id"],
                            snapshot["original_record"],
                        )
                except Exception:
                    pass
            if isinstance(exc, HostManagementError):
                raise
            raise HostManagementError(str(exc)) from exc
        return self._public(self.store.managed_host(panel_id, host_id))

    def disable(self, panel_id: str, host_id: str) -> dict[str, Any]:
        managed = self.store.managed_host(panel_id, host_id)
        if not managed:
            return {"panel_id": panel_id, "host_id": str(host_id), "managed": False,
                    "cluster_size": 0, "cluster_hosts": []}
        keys = {
            (str(snapshot.get("managed_zone_id")), str(snapshot.get("managed_record_id")))
            for snapshot in managed["dns_snapshots"]
            if snapshot.get("managed_zone_id") and snapshot.get("managed_record_id")
        }
        members: set[tuple[str, str]] = {(panel_id, str(host_id))}
        source_names = self._address_names(managed["original_payload"].get("address"))
        changed = True
        all_managed = self.store.managed_hosts()
        while changed:
            changed = False
            for item in all_managed:
                item_keys = {
                    (str(snapshot.get("managed_zone_id")), str(snapshot.get("managed_record_id")))
                    for snapshot in item["dns_snapshots"]
                    if snapshot.get("managed_zone_id") and snapshot.get("managed_record_id")
                }
                item_names = self._address_names(item["original_payload"].get("address"))
                same_source = (
                    str(item["panel_id"]) == str(panel_id)
                    and bool(source_names.intersection(item_names))
                )
                if keys.intersection(item_keys) or same_source:
                    member = (str(item["panel_id"]), str(item["host_id"]))
                    if member not in members:
                        members.add(member)
                        changed = True
                    before = len(keys)
                    keys.update(item_keys)
                    changed = changed or len(keys) != before
                    before = len(source_names)
                    source_names.update(item_names)
                    changed = changed or len(source_names) != before
        for member_panel, member_host in sorted(members):
            self._disable_one(member_panel, member_host)
        return {
            "panel_id": panel_id, "host_id": str(host_id), "managed": False,
            "cluster_size": len(members),
            "cluster_hosts": [
                {"panel_id": member_panel, "host_id": member_host}
                for member_panel, member_host in sorted(members)
            ],
        }

    def _disable_one(self, panel_id: str, host_id: str) -> dict[str, Any]:
        managed = self.store.managed_host(panel_id, host_id)
        if not managed:
            return {"panel_id": panel_id, "host_id": str(host_id), "managed": False}
        dns_config = self.store.panel_dns_connection(panel_id)
        panel_config = self.store.panel_config(panel_id)
        if not dns_config or not dns_config.get("dns_api_token") or not panel_config:
            raise HostManagementError("panel or Cloudflare credentials are unavailable")
        proxy_url = str(dns_config.get("proxy_url") or "")
        cloudflare = (
            self.cloudflare_factory(dns_config["dns_account_id"], dns_config["dns_api_token"], proxy_url=proxy_url)
            if proxy_url else self.cloudflare_factory(dns_config["dns_account_id"], dns_config["dns_api_token"])
        )
        panel = self.panel_factory(panel_config)
        restored_records: list[dict[str, Any]] = []
        try:
            for snapshot in managed["dns_snapshots"]:
                zone_id = snapshot.get("managed_zone_id")
                record_id = snapshot.get("managed_record_id")
                if not zone_id or not record_id:
                    continue
                owners = self.store.dns_record_owners(
                    zone_id, record_id, exclude=(panel_id, str(host_id))
                )
                if owners:
                    continue
                if snapshot.get("created_record") and not snapshot.get("original_record"):
                    cloudflare.delete_record(zone_id, record_id)
                else:
                    cloudflare.update_or_create_record(
                        zone_id, record_id, snapshot["original_record"]
                    )
                restored_records.append(snapshot)
            panel.update_host(str(host_id), managed["original_payload"])
            self.store.delete_managed_host(panel_id, str(host_id))
            self._schedule_version(
                panel_id, "managed host restored to original address and port"
            )
        except Exception as exc:
            for snapshot in restored_records:
                try:
                    original = snapshot["original_record"]
                    base = original or {
                        "name": snapshot["managed_name"], "type": "CNAME",
                        "content": snapshot["desired_target"], "ttl": 1, "proxied": False,
                    }
                    cloudflare.update_or_create_record(
                        snapshot["managed_zone_id"], snapshot.get("managed_record_id"),
                        writable_record(base, content=snapshot["desired_target"], record_type="CNAME"),
                    )
                except Exception:
                    pass
            raise HostManagementError(str(exc)) from exc
        return {"panel_id": panel_id, "host_id": str(host_id), "managed": False}

    def _snapshot_for_public(self, public_name: str) -> dict[str, Any] | None:
        public_name = normalize_name(public_name)
        for managed in self.store.managed_hosts():
            for snapshot in managed["dns_snapshots"]:
                if normalize_name(snapshot.get("public_name") or "") == public_name:
                    return {**snapshot, "shared": True}
        return None

    @staticmethod
    def _public(value: dict[str, Any] | None) -> dict[str, Any]:
        if not value:
            return {"managed": False}
        return {
            "panel_id": value["panel_id"], "host_id": str(value["host_id"]),
            "managed": value["status"] == "managed", "status": value["status"],
            "plan_id": value["plan_id"],
            "original_address": value["original_payload"].get("address"),
            "original_port": value["original_payload"].get("port"),
            "managed_address": value["managed_payload"].get("address"),
            "managed_port": value["managed_payload"].get("port"),
        }
