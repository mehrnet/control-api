from __future__ import annotations

import copy
import datetime as dt
import json
import os
from pathlib import Path
from typing import Any

from .client import PanelClient, PanelError, XUIClient, panel_client
from .store import Store


class RealityMutationError(RuntimeError):
    pass


def normalize_reality_name(value: str) -> str:
    name = str(value or "").strip().lower().rstrip(".")
    if not name or ":" in name or "." not in name:
        raise ValueError("Reality name must be a hostname without a port")
    return name


def update_reality_stream(stream: dict[str, Any], destination: str,
                          server_name: str) -> dict[str, Any]:
    result = copy.deepcopy(stream or {})
    if str(result.get("security") or "").lower() != "reality":
        raise ValueError("inbound is not Reality")
    reality = result.setdefault("realitySettings", {})
    field = "target" if "target" in reality else "dest"
    reality[field] = normalize_reality_name(destination) + ":443"
    reality["serverNames"] = [normalize_reality_name(server_name)]
    return result


def update_reality_host(host: dict[str, Any], server_name: str,
                        *, list_sni: bool) -> dict[str, Any]:
    result = copy.deepcopy(host)
    name = normalize_reality_name(server_name)
    result["sni"] = [name] if list_sni else name
    result["fingerprint"] = result.get("fingerprint") or "chrome"
    return result


class RealityMutationService:
    """Mutate a Reality inbound and every subscription host as one operation.

    The panel core and host APIs are separate, so rollback data is persisted
    before either write and the final state is verified at both boundaries.
    """

    def __init__(self, store: Store, backup_root: Path | None = None):
        self.store = store
        configured = os.getenv("O3_ADHOC_BACKUP_ROOT")
        self.backup_root = backup_root or (
            Path(configured) / "reality-mutations" if configured
            else store.path.parent / "core-backups" / "reality-mutations"
        )

    def _enabled(self, panel_id: str) -> dict[str, set[str]]:
        with self.store.connect() as db:
            rows = db.execute(
                """SELECT i.core_id,i.tag
                     FROM inbound_registry i
                     JOIN panel_registry p ON p.panel_id=i.panel_id
                      AND p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
                     LEFT JOIN o3_core_settings c
                       ON c.panel_id=i.panel_id AND c.core_id=i.core_id
                     LEFT JOIN o3_inbound_settings s
                       ON s.panel_id=i.panel_id AND s.core_id=i.core_id AND s.tag=i.tag
                    WHERE i.panel_id=? AND coalesce(c.enabled,1)=1
                      AND coalesce(s.enabled,1)=1
                    ORDER BY i.core_id,i.inbound_number""",
                (panel_id,),
            ).fetchall()
        result: dict[str, set[str]] = {}
        for row in rows:
            result.setdefault(str(row["core_id"]), set()).add(str(row["tag"]))
        return result

    def _backup(self, panel_id: str, value: dict[str, Any]) -> Path:
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        folder = self.backup_root / stamp
        folder.mkdir(parents=True, exist_ok=False, mode=0o700)
        path = folder / f"{panel_id}.json"
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2))
        path.chmod(0o600)
        return path

    @staticmethod
    def _pasarguard(config: Any) -> bool:
        # An explicit managed-core list is authoritative for PasarGuard. N9NE
        # predates that registry field and remains the one legacy exception.
        return config.managed_core_ids is not None or config.id == "n9ne"

    @staticmethod
    def _core_body(payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        body = {
            key: payload.get(key)
            for key in ("name", "type", "exclude_inbound_tags", "fallbacks_inbound_tags")
        }
        body["config"] = config
        return body

    @staticmethod
    def _core_has_identity(core: dict[str, Any], tags: set[str],
                           destination: str, server_name: str) -> bool:
        found = set()
        for inbound in core.get("inbounds") or []:
            tag = str(inbound.get("tag") or "")
            if tag not in tags:
                continue
            reality = (inbound.get("streamSettings") or {}).get("realitySettings") or {}
            if ((reality.get("target") or reality.get("dest")) != destination + ":443"
                    or reality.get("serverNames") != [server_name]):
                return False
            found.add(tag)
        return found == tags

    def apply(self, panel_id: str, *, destination: str, server_name: str,
              tags: set[str] | None = None, dry_run: bool = False) -> dict[str, Any]:
        destination = normalize_reality_name(destination)
        server_name = normalize_reality_name(server_name)
        config = self.store.panel_config(panel_id)
        if config is None:
            raise KeyError(panel_id)
        enabled = self._enabled(panel_id)
        if tags is not None:
            enabled = {
                core: current & {str(tag) for tag in tags}
                for core, current in enabled.items()
                if current & {str(tag) for tag in tags}
            }
        if not enabled:
            raise RealityMutationError("panel has no matching enabled O3 inbounds")
        client = panel_client(config)
        client.authenticate()
        if isinstance(client, XUIClient):
            return self._apply_xui(client, panel_id, enabled, destination, server_name, dry_run)
        return self._apply_native(
            client, panel_id, enabled, destination, server_name,
            self._pasarguard(config), dry_run,
        )

    def _apply_native(self, client: PanelClient, panel_id: str,
                      enabled: dict[str, set[str]], destination: str,
                      server_name: str, pasarguard: bool,
                      dry_run: bool) -> dict[str, Any]:
        originals: dict[str, Any] = {"kind": "pasarguard" if pasarguard else "marzban", "cores": {}}
        changed: dict[str, set[str]] = {}
        updated_cores: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        for core_id, selected in enabled.items():
            payload = client.get(f"/api/core/{core_id}") if pasarguard else client.get("/api/core/config")
            core = copy.deepcopy(payload["config"] if pasarguard else payload)
            original_core = copy.deepcopy(core)
            originals["cores"][core_id] = payload
            tags = set()
            for inbound in core.get("inbounds") or []:
                tag = str(inbound.get("tag") or "")
                stream = inbound.get("streamSettings") or {}
                if tag not in selected or str(stream.get("security") or "").lower() != "reality":
                    continue
                inbound["streamSettings"] = update_reality_stream(stream, destination, server_name)
                tags.add(tag)
            if tags:
                changed[core_id] = tags
                if core != original_core:
                    updated_cores[core_id] = (payload, core)
            if not pasarguard:
                break
        if not changed:
            raise RealityMutationError("matching enabled inbounds are not Reality")

        hosts = client.get("/api/hosts")
        originals["hosts"] = hosts
        updated_hosts = copy.deepcopy(hosts)
        changed_tags = set().union(*changed.values())
        host_count = 0
        if pasarguard:
            if not isinstance(updated_hosts, list):
                raise RealityMutationError("PasarGuard returned an invalid host list")
            for index, host in enumerate(updated_hosts):
                if not isinstance(host, dict) or str(host.get("inbound_tag") or "") not in changed_tags:
                    continue
                updated_hosts[index] = update_reality_host(host, server_name, list_sni=True)
                host_count += 1
        else:
            if not isinstance(updated_hosts, dict):
                raise RealityMutationError("Marzban returned an invalid host map")
            for tag in changed_tags:
                for index, host in enumerate(updated_hosts.get(tag) or []):
                    if not isinstance(host, dict):
                        continue
                    updated_hosts[tag][index] = update_reality_host(host, server_name, list_sni=False)
                    host_count += 1
        if not host_count:
            raise RealityMutationError("Reality inbounds have no subscription hosts to synchronize")
        if dry_run:
            return {"panel_id": panel_id, "mode": "dry-run", "cores": sorted(changed),
                    "tags": sorted(changed_tags), "hosts": host_count,
                    "destination": destination, "server_name": server_name}

        backup = self._backup(panel_id, originals)
        # Host metadata is made ready first; the core write immediately follows
        # and is the operation that activates the new Reality identity.
        client.put_json("/api/hosts", updated_hosts, timeout_seconds=60)
        try:
            for core_id, (payload, core) in updated_cores.items():
                if pasarguard:
                    try:
                        client.put_json(
                            f"/api/core/{core_id}?restart_nodes=true",
                            self._core_body(payload, core), timeout_seconds=300,
                        )
                    except PanelError:
                        # PasarGuard waits for every node restart before
                        # replying. A stale node can make that response time
                        # out even though the database/core commit succeeded.
                        live = client.get(f"/api/core/{core_id}")["config"]
                        if not self._core_has_identity(
                            live, changed[core_id], destination, server_name
                        ):
                            raise
                else:
                    client.put_json("/api/core/config", core, timeout_seconds=60)
        except Exception:
            # Restore subscription output if activation failed. The durable
            # backup still contains both original sides for manual recovery.
            try:
                client.put_json("/api/hosts", hosts, timeout_seconds=60)
            except Exception:
                pass
            raise
        self._verify_native(client, changed, destination, server_name, pasarguard)
        return {"panel_id": panel_id, "mode": "apply", "cores": sorted(changed),
                "tags": sorted(changed_tags), "hosts": host_count,
                "destination": destination, "server_name": server_name,
                "backup": str(backup)}

    def _verify_native(self, client: PanelClient, changed: dict[str, set[str]],
                       destination: str, server_name: str, pasarguard: bool) -> None:
        for core_id, tags in changed.items():
            payload = client.get(f"/api/core/{core_id}") if pasarguard else client.get("/api/core/config")
            core = payload["config"] if pasarguard else payload
            if not self._core_has_identity(core, tags, destination, server_name):
                raise RealityMutationError(f"{core_id}: not every Reality inbound was verified")
            if not pasarguard:
                break
        hosts = client.get("/api/hosts")
        changed_tags = set().union(*changed.values())
        if pasarguard:
            relevant = [h for h in hosts if isinstance(h, dict) and str(h.get("inbound_tag")) in changed_tags]
            if not relevant or any(h.get("sni") != [server_name] for h in relevant):
                raise RealityMutationError("PasarGuard subscription-host verification failed")
        else:
            relevant = [h for tag in changed_tags for h in hosts.get(tag, []) if isinstance(h, dict)]
            if not relevant or any(h.get("sni") != server_name for h in relevant):
                raise RealityMutationError("Marzban subscription-host verification failed")

    def _apply_xui(self, client: XUIClient, panel_id: str,
                   enabled: dict[str, set[str]], destination: str,
                   server_name: str, dry_run: bool) -> dict[str, Any]:
        inbounds, groups = client._inventory()
        selected = set().union(*enabled.values())
        updated_inbounds = []
        target_ids = set()
        for inbound in inbounds:
            tag = str(inbound.get("tag") or f"xui-{inbound.get('id')}")
            stream = client._json_object(inbound.get("streamSettings"))
            if tag not in selected or str(stream.get("security") or "").lower() != "reality":
                continue
            updated = copy.deepcopy(inbound)
            updated["streamSettings"] = json.dumps(
                update_reality_stream(stream, destination, server_name),
                separators=(",", ":"),
            )
            updated_inbounds.append(updated)
            target_ids.add(int(inbound["id"]))
        if not updated_inbounds:
            raise RealityMutationError("matching enabled inbounds are not Reality")
        updated_groups = []
        for group in groups:
            attached = {int(v) for v in group.get("inboundIds") or [] if str(v).isdigit()}
            if not (attached & target_ids):
                continue
            if attached - target_ids:
                raise RealityMutationError(
                    f"3x-ui host {group.get('groupId')} mixes changed and unchanged inbounds"
                )
            updated_groups.append(update_reality_host(group, server_name, list_sni=False))
        if not updated_groups:
            raise RealityMutationError("Reality inbounds have no subscription hosts to synchronize")
        if dry_run:
            return {"panel_id": panel_id, "mode": "dry-run",
                    "tags": sorted(str(i.get("tag")) for i in updated_inbounds),
                    "hosts": len(updated_groups), "destination": destination,
                    "server_name": server_name}
        backup = self._backup(panel_id, {"kind": "xui", "inbounds": inbounds, "hosts": groups})
        for group in updated_groups:
            client._post(f"/panel/api/hosts/update/{group['groupId']}", group)
        try:
            for inbound in updated_inbounds:
                client._post(f"/panel/api/inbounds/update/{inbound['id']}", inbound)
        except Exception:
            for group in groups:
                if int(group.get("id") or -1) in target_ids or set(group.get("inboundIds") or []) & target_ids:
                    try:
                        client._post(f"/panel/api/hosts/update/{group['groupId']}", group)
                    except Exception:
                        pass
            raise
        live_inbounds, live_groups = client._inventory()
        for inbound in live_inbounds:
            if int(inbound.get("id") or -1) not in target_ids:
                continue
            reality = client._json_object(inbound.get("streamSettings")).get("realitySettings") or {}
            if (reality.get("target") or reality.get("dest")) != destination + ":443" or reality.get("serverNames") != [server_name]:
                raise RealityMutationError(f"3x-ui inbound {inbound.get('id')} verification failed")
        relevant = [g for g in live_groups if set(g.get("inboundIds") or []) & target_ids]
        if not relevant or any(g.get("sni") != server_name for g in relevant):
            raise RealityMutationError("3x-ui subscription-host verification failed")
        return {"panel_id": panel_id, "mode": "apply",
                "tags": sorted(str(i.get("tag")) for i in updated_inbounds),
                "hosts": len(updated_groups), "destination": destination,
                "server_name": server_name, "backup": str(backup)}
