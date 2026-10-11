#!/usr/bin/env python3
"""Roll out CNAME-backed Reality decoys to active O3-managed inbounds."""
from __future__ import annotations

import argparse, copy, datetime as dt, json
from pathlib import Path

from o3_controller.client import XUIClient, panel_client, parse_marzban_host_id
from o3_controller.dns import CloudflareClient, CloudflareResolver, normalize_name
from o3_controller.store import Store
from scripts.optimize_o3_cores import request_json

UPSTREAM = "play.google.com"


def obj(value):
    return json.loads(value) if isinstance(value, str) else copy.deepcopy(value or {})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--panel", action="append")
    args = ap.parse_args()
    store = Store(Path("/app/data/o3.sqlite3"))
    overview = store.routing_overview()
    managed = {(r["panel_id"], str(r["host_id"])) for r in store.managed_hosts()}
    selected = [r for r in overview["assignments"]
                if (r["panel_id"], str(r["host_id"])) in managed]
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = Path("/app/data/core-backups/reality-decoys") / stamp
    report = []

    for cfg in store.panel_configs():
        if args.panel and cfg.id not in args.panel:
            continue
        rows = [r for r in selected if r["panel_id"] == cfg.id]
        if not rows:
            continue
        conn = store.panel_dns_connection(cfg.id)
        if not conn or not conn.get("dns_api_token"):
            raise RuntimeError(f"{cfg.id}: DNS credentials unavailable")
        cf = CloudflareClient(conn["dns_account_id"], conn["dns_api_token"])
        resolver = CloudflareResolver(cf)
        decoys = {}
        for row in rows:
            names = row.get("addresses") or []
            if not names:
                continue
            zone = resolver._zone(normalize_name(names[0]))
            if not zone:
                raise RuntimeError(f"{cfg.id}/{row['host_id']}: DNS zone unavailable")
            decoys[(str(row["core_id"]), str(row["inbound_tag"]))] = (
                f"www3.{zone['name']}", str(zone["id"])
            )
        client = panel_client(cfg); client.authenticate()
        panel_backup = {"dns": [], "cores": {}, "hosts": None}
        changed = []

        # Only keys that are still Reality in the live panel are changed.
        if isinstance(client, XUIClient):
            inbounds, groups = client._inventory(); panel_backup["hosts"] = groups
            panel_backup["cores"]["xui"] = inbounds
            ids = {}
            for inbound in inbounds:
                key = ("xui", str(inbound.get("tag") or f"xui-{inbound['id']}"))
                stream = obj(inbound.get("streamSettings"))
                if key not in decoys or stream.get("security") != "reality":
                    continue
                reality = stream.setdefault("realitySettings", {})
                field = "target" if "target" in reality else "dest"
                reality[field] = decoys[key][0] + ":443"
                # The CNAME target is only the upstream address. Keep the
                # client-visible SNI equal to the identity accepted by Xray.
                reality["serverNames"] = [decoys[key][0]]
                updated = copy.deepcopy(inbound); updated["streamSettings"] = stream
                if args.apply and updated != inbound:
                    client._post(f"/panel/api/inbounds/update/{inbound['id']}", updated)
                ids[int(inbound["id"])] = key; changed.append(key)
            for group in groups:
                keys = {ids[int(v)] for v in group.get("inboundIds") or [] if int(v) in ids}
                if not keys:
                    continue
                names = {decoys[key][0] for key in keys}
                if len(names) != 1:
                    raise RuntimeError(
                        f"{cfg.id}/{group.get('groupId')}: shared host has conflicting Reality identities"
                    )
                updated = copy.deepcopy(group); updated["sni"] = names.pop()
                updated["fingerprint"] = updated.get("fingerprint") or "chrome"
                if args.apply: client._post(f"/panel/api/hosts/update/{group['groupId']}", updated)
        else:
            with store.connect() as db:
                reg = db.execute("SELECT managed_core_ids FROM panel_registry WHERE panel_id=?", (cfg.id,)).fetchone()
            pg = bool(reg and reg["managed_core_ids"] is not None) or cfg.id == "n9ne"
            all_hosts = None if pg else client.get("/api/hosts")
            panel_backup["hosts"] = all_hosts
            for core_id in sorted({k[0] for k in decoys}):
                payload = client.get(f"/api/core/{core_id}") if pg else client.get("/api/core/config")
                core = copy.deepcopy(payload["config"] if pg else payload)
                original_core = copy.deepcopy(core)
                panel_backup["cores"][core_id] = payload
                for inbound in core.get("inbounds", []):
                    key = (core_id, str(inbound.get("tag") or ""))
                    stream = inbound.get("streamSettings") or {}
                    if key not in decoys or stream.get("security") != "reality":
                        continue
                    reality = stream.setdefault("realitySettings", {})
                    field = "target" if "target" in reality else "dest"
                    reality[field] = decoys[key][0] + ":443"
                    reality["serverNames"] = [decoys[key][0]]
                    changed.append(key)
                if args.apply and core != original_core:
                    if pg:
                        body = {k: payload.get(k) for k in ("name", "type", "exclude_inbound_tags", "fallbacks_inbound_tags")}
                        body["config"] = core
                        request_json(client, f"/api/core/{core_id}?restart_nodes=true", "PUT", body)
                    else:
                        request_json(client, "/api/core/config", "PUT", core)
            for row in rows:
                key = (str(row["core_id"]), str(row["inbound_tag"]))
                if key not in changed:
                    continue
                if pg:
                    live = client.host(str(row["host_id"])); updated = copy.deepcopy(live)
                    updated["sni"] = [decoys[key][0]]; updated["fingerprint"] = updated.get("fingerprint") or "chrome"
                    if args.apply: client.update_host(str(row["host_id"]), updated)
                else:
                    tag, index = parse_marzban_host_id(str(row["host_id"])); all_hosts[tag][index]["sni"] = decoys[key][0]
                    all_hosts[tag][index]["fingerprint"] = all_hosts[tag][index].get("fingerprint") or "chrome"
            if args.apply and not pg and changed:
                client.put_json("/api/hosts", all_hosts)

        # Create DNS only for decoys actually referenced by a changed Reality inbound.
        for name, zone_id in sorted({decoys[k] for k in changed}):
            matches = cf.records(zone_id, name)
            if len(matches) > 1 or (matches and matches[0].get("type") != "CNAME"):
                raise RuntimeError(f"{name}: existing DNS record is ambiguous or not CNAME")
            panel_backup["dns"].append(matches[0] if matches else {"name": name, "missing": True})
            value = {"type": "CNAME", "name": name, "content": UPSTREAM, "ttl": 1, "proxied": False}
            if args.apply:
                if matches: cf.update_record(zone_id, str(matches[0]["id"]), value)
                else: cf.create_record(zone_id, value)
        if args.apply and changed:
            backup.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = backup / f"{cfg.id}.json"; path.write_text(json.dumps(panel_backup, ensure_ascii=False, indent=2)); path.chmod(0o600)
        if changed:
            report.append({"panel": cfg.id, "inbounds": len(set(changed)), "decoys": sorted({decoys[k][0] for k in changed})})
    print(json.dumps({"mode": "apply" if args.apply else "dry-run", "backup": str(backup), "panels": report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__": raise SystemExit(main())
