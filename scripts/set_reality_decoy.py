#!/usr/bin/env python3
"""Set a CNAME-backed Reality destination without breaking TLS camouflage."""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
from pathlib import Path

from o3_controller.client import panel_client
from o3_controller.store import Store
from scripts.optimize_o3_cores import request_json


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--panel", required=True)
    parser.add_argument("--host-suffix", required=True)
    parser.add_argument("--destination", required=True,
                        help="CNAME-backed destination, without :443")
    parser.add_argument("--server-name", required=True,
                        help="Real upstream TLS name presented by the CNAME target")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    store = Store(Path("/app/data/o3.sqlite3"))
    config = store.panel_config(args.panel)
    if not config or config.panel_type == "xui":
        raise SystemExit("this helper currently requires a Marzban-compatible panel")
    client = panel_client(config)
    client.authenticate()
    core = client.get("/api/core/config")
    hosts = client.get("/api/hosts")
    suffix = args.host_suffix.lower().rstrip(".")

    selected_tags = {
        str(tag) for tag, rows in hosts.items()
        if any(str(row.get("address") or "").lower().rstrip(".").endswith(suffix)
               for row in (rows or []))
    }
    updated_core = copy.deepcopy(core)
    changed_tags: list[str] = []
    for inbound in updated_core.get("inbounds", []):
        tag = str(inbound.get("tag") or "")
        stream = inbound.get("streamSettings") or {}
        if tag not in selected_tags or str(stream.get("security")).lower() != "reality":
            continue
        reality = stream.setdefault("realitySettings", {})
        reality["dest"] = args.destination.rstrip(".") + ":443"
        reality["serverNames"] = [args.server_name.rstrip(".")]
        changed_tags.append(tag)

    updated_hosts = copy.deepcopy(hosts)
    for tag in changed_tags:
        for host in updated_hosts.get(tag, []):
            if str(host.get("address") or "").lower().rstrip(".").endswith(suffix):
                host["sni"] = args.server_name.rstrip(".")
                host["security"] = "inbound_default"
                host["fingerprint"] = host.get("fingerprint") or "chrome"

    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = Path("/app/data/core-backups/reality-decoy") / stamp
    if args.apply and changed_tags:
        backup.mkdir(parents=True, exist_ok=False, mode=0o700)
        for name, value in (("core.json", core), ("hosts.json", hosts)):
            path = backup / name
            path.write_text(json.dumps(value, ensure_ascii=False, indent=2))
            path.chmod(0o600)
        request_json(client, "/api/core/config", "PUT", updated_core)
        client.put_json("/api/hosts", updated_hosts)

        live_core = client.get("/api/core/config")
        live_hosts = client.get("/api/hosts")
        for inbound in live_core.get("inbounds", []):
            if inbound.get("tag") not in changed_tags:
                continue
            reality = inbound["streamSettings"]["realitySettings"]
            assert reality["dest"] == args.destination.rstrip(".") + ":443"
            assert reality["serverNames"] == [args.server_name.rstrip(".")]
        for tag in changed_tags:
            for host in live_hosts.get(tag, []):
                if str(host.get("address") or "").lower().rstrip(".").endswith(suffix):
                    assert host.get("sni") == args.server_name.rstrip(".")

    print(json.dumps({
        "panel": args.panel, "mode": "apply" if args.apply else "dry-run",
        "tags": changed_tags, "destination": args.destination,
        "server_name": args.server_name, "backup": str(backup),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
