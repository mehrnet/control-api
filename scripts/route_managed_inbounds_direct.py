#!/usr/bin/env python3
"""Route every effectively enabled O3 inbound through the core's freedom outbound."""
from __future__ import annotations

import argparse, copy, datetime as dt, json
from pathlib import Path

from o3_controller.client import panel_client
from o3_controller.store import Store
from scripts.optimize_o3_cores import request_json


def direct_rules(core: dict, tags: set[str]) -> tuple[dict, list[dict]]:
    updated = copy.deepcopy(core)
    outbounds = {str(o.get("tag")): str(o.get("protocol")).lower()
                 for o in updated.get("outbounds", [])}
    direct = next((tag for tag, protocol in outbounds.items() if protocol == "freedom"), None)
    if not direct:
        raise RuntimeError("core has no freedom outbound")
    changes = []
    rules = []
    for rule in (updated.setdefault("routing", {}).get("rules") or []):
        inbound = [str(v) for v in rule.get("inboundTag") or []]
        managed = [v for v in inbound if v in tags]
        old_tag = str(rule.get("outboundTag") or "")
        if not managed or outbounds.get(old_tag) != "socks":
            rules.append(rule); continue
        unmanaged = [v for v in inbound if v not in tags]
        replacement = copy.deepcopy(rule)
        replacement["inboundTag"] = managed
        replacement["outboundTag"] = direct
        rules.append(replacement)
        if unmanaged:
            original = copy.deepcopy(rule); original["inboundTag"] = unmanaged; rules.append(original)
        changes.append({"inbounds": managed, "from": old_tag, "to": direct})
    updated["routing"]["rules"] = rules
    return updated, changes


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--apply", action="store_true"); ap.add_argument("--panel", action="append")
    args = ap.parse_args(); store = Store(Path("/app/data/o3.sqlite3"))
    # Host DNS management and inbound/container management are independent.
    # Selecting tags from managed hosts misses enabled inbounds which currently
    # have no managed host (or share one host with another inbound).
    with store.connect() as db:
        managed_inbounds = [dict(row) for row in db.execute(
            """SELECT i.panel_id,i.core_id,i.tag
                 FROM inbound_registry i
                 JOIN panel_registry p ON p.panel_id=i.panel_id
                  AND p.enabled=1 AND p.deleted=0 AND p.o3_enabled=1
                 LEFT JOIN o3_core_settings c
                   ON c.panel_id=i.panel_id AND c.core_id=i.core_id
                 LEFT JOIN o3_inbound_settings s
                   ON s.panel_id=i.panel_id AND s.core_id=i.core_id AND s.tag=i.tag
                WHERE coalesce(c.enabled,1)=1 AND coalesce(s.enabled,1)=1
                ORDER BY i.panel_id,i.core_id,i.inbound_number"""
        ).fetchall()]
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = Path("/app/data/core-backups/freedom-routing") / stamp
    report = []
    for cfg in store.panel_configs():
        if args.panel and cfg.id not in args.panel: continue
        rows = [r for r in managed_inbounds if r["panel_id"] == cfg.id]
        if not rows or cfg.panel_type == "xui": continue
        client = panel_client(cfg); client.authenticate()
        pg = cfg.id in ("sanly", "n9ne")
        for core_id in sorted({str(r["core_id"]) for r in rows}):
            tags = {str(r["tag"]) for r in rows if str(r["core_id"]) == core_id}
            payload = client.get(f"/api/core/{core_id}") if pg else client.get("/api/core/config")
            core = payload["config"] if pg else payload
            updated, changes = direct_rules(core, tags)
            if not changes: continue
            if args.apply:
                backup.mkdir(parents=True, exist_ok=True, mode=0o700)
                path = backup / f"{cfg.id}-{core_id}.json"; path.write_text(json.dumps(payload, ensure_ascii=False, indent=2)); path.chmod(0o600)
                if pg:
                    body = {k: payload.get(k) for k in ("name", "type", "exclude_inbound_tags", "fallbacks_inbound_tags")}; body["config"] = updated
                    request_json(client, f"/api/core/{core_id}?restart_nodes=true", "PUT", body)
                else: request_json(client, "/api/core/config", "PUT", updated)
            report.append({"panel": cfg.id, "core": core_id, "rules": changes})
    print(json.dumps({"mode": "apply" if args.apply else "dry-run", "backup": str(backup), "changes": report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__": raise SystemExit(main())
