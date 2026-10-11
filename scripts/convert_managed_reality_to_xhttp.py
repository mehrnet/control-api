#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from o3_controller.client import (
    PanelClient,
    XUIClient,
    panel_client,
    parse_marzban_host_id,
)
from o3_controller.store import Store
from scripts.optimize_o3_cores import request_json


def path_for(panel_id: str, core_id: str, tag: str) -> str:
    digest = hashlib.sha256(f"{panel_id}\0{core_id}\0{tag}".encode()).hexdigest()[:16]
    return f"/o3/{digest}"


def fingerprint_for(*identity: str) -> str:
    choices = ("chrome", "firefox", "ios")
    digest = hashlib.sha256("\0".join(identity).encode()).digest()
    return choices[digest[0] % len(choices)]


def inline_certificates(db: sqlite3.Connection, panel_id: str) -> list[dict[str, Any]]:
    rows = db.execute(
        """SELECT domain,fullchain_path,privkey_path FROM managed_certificates
           WHERE panel_id=? AND managed=1 AND status='active'
           ORDER BY domain""",
        (panel_id,),
    ).fetchall()
    certificates = []
    for row in rows:
        cert_path, key_path = Path(row["fullchain_path"]), Path(row["privkey_path"])
        if not cert_path.is_file() or not key_path.is_file():
            raise RuntimeError(f"{panel_id}/{row['domain']}: certificate artifact is missing")
        certificates.append({
            "certificate": cert_path.read_text().strip().splitlines(),
            "key": key_path.read_text().strip().splitlines(),
        })
    if not certificates:
        raise RuntimeError(f"{panel_id}: no active managed certificate")
    return certificates


def convert_inbound(inbound: dict[str, Any], certificates: list[dict[str, Any]],
                    path: str) -> dict[str, Any]:
    result = copy.deepcopy(inbound)
    stream = result.setdefault("streamSettings", {})
    sockopt = stream.get("sockopt")
    stream.clear()
    stream.update({
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
            "alpn": ["h2", "http/1.1"],
            "certificates": copy.deepcopy(certificates),
        },
        "xhttpSettings": {
            "path": path,
            "mode": "stream-one",
            # 3x-ui's subscription serializer reads this native field, while
            # current Xray builds also accept the nested extra form below.
            "xPaddingBytes": "100-1000",
            "extra": {"xPaddingBytes": "100-1000"},
        },
    })
    if isinstance(sockopt, dict):
        stream["sockopt"] = sockopt
    return result


def hostname(value: Any) -> str:
    if isinstance(value, list):
        value = next((item for item in value if str(item).strip()), "")
    return str(value or "").strip().split(":", 1)[0]


def update_managed_host(value: dict[str, Any], path: str, *, list_fields: bool,
                        fingerprint: str) -> dict[str, Any]:
    result = copy.deepcopy(value)
    address = hostname(result.get("address"))
    if not address:
        raise RuntimeError("managed host has no usable hostname")
    result["security"] = "tls"
    result["sni"] = [address] if list_fields else address
    result["host"] = [address] if list_fields else address
    result["path"] = path
    result["alpn"] = ["h2", "http/1.1"] if list_fields else "h2,http/1.1"
    result["fingerprint"] = fingerprint
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="/app/data/o3.sqlite3")
    parser.add_argument("--backup-root", default="/app/data/core-backups/xhttp-migration")
    parser.add_argument("--panel", action="append", default=[])
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    store = Store(Path(args.db))
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = Path(args.backup_root) / stamp
    db = sqlite3.connect(args.db)
    db.row_factory = sqlite3.Row
    plan_id = db.execute("SELECT max(id) FROM route_plans").fetchone()[0]
    if plan_id is None:
        raise RuntimeError("no route plan exists")
    selected = set(args.panel)
    report: list[dict[str, Any]] = []

    for config in store.panel_configs():
        if selected and config.id not in selected:
            continue
        registry = db.execute(
            """SELECT o3_enabled,managed_core_ids FROM panel_registry
               WHERE panel_id=? AND enabled=1 AND deleted=0""",
            (config.id,),
        ).fetchone()
        if not registry or not registry["o3_enabled"]:
            continue
        assignments = list(db.execute(
            """SELECT DISTINCT host_id,core_id,inbound_tag FROM route_assignments
               WHERE plan_id=? AND panel_id=? ORDER BY core_id,inbound_tag,host_id""",
            (plan_id, config.id),
        ))
        if not assignments:
            continue
        managed_host_ids = {
            str(row[0]) for row in db.execute(
                "SELECT host_id FROM managed_hosts WHERE panel_id=? AND status='managed'",
                (config.id,),
            )
        }
        assignments = [row for row in assignments if str(row["host_id"]) in managed_host_ids]
        latest_scan = db.execute(
            "SELECT max(scan_id) FROM inbounds WHERE panel_id=?", (config.id,)
        ).fetchone()[0]
        eligible_tags = {
            (str(row["core_id"]), str(row["tag"]))
            for row in db.execute(
                """SELECT core_id,tag FROM inbounds
                   WHERE panel_id=? AND scan_id=? AND (
                     lower(security)='reality' OR
                     (lower(security)='tls' AND lower(network)='xhttp')
                   )""",
                (config.id, latest_scan),
            )
        }
        assignments = [
            row for row in assignments
            if (str(row["core_id"]), str(row["inbound_tag"])) in eligible_tags
        ]
        if not assignments:
            continue
        tags = {(str(row["core_id"]), str(row["inbound_tag"])) for row in assignments}
        certificates = inline_certificates(db, config.id)
        client = panel_client(config)
        client.authenticate()
        panel_report = {"panel": config.id, "inbounds": [], "hosts": 0, "applied": False}

        if isinstance(client, XUIClient):
            inbounds, groups = client._inventory()
            converted_by_id: dict[int, str] = {}
            changed_rows = []
            for inbound in inbounds:
                core_id = "xui"
                tag = str(inbound.get("tag") or f"xui-{inbound.get('id')}")
                stream = client._json_object(inbound.get("streamSettings"))
                if (core_id, tag) not in tags or not (
                    str(stream.get("security")).lower() == "reality"
                    or (str(stream.get("security")).lower() == "tls"
                        and str(stream.get("network")).lower() == "xhttp")
                ):
                    continue
                path = str((stream.get("xhttpSettings") or {}).get("path") or "")
                path = path or path_for(config.id, core_id, tag)
                updated = copy.deepcopy(inbound)
                updated["streamSettings"] = convert_inbound(
                    {"streamSettings": stream}, certificates, path
                )["streamSettings"]
                if updated != inbound:
                    changed_rows.append((inbound, updated))
                converted_by_id[int(inbound["id"])] = path
                panel_report["inbounds"].append({"core": core_id, "tag": tag, "path": path})
            if not converted_by_id:
                continue
            if args.apply:
                backup_dir.mkdir(parents=True, exist_ok=True)
                (backup_dir / f"{config.id}-xui.json").write_text(json.dumps(
                    {"inbounds": [old for old, _ in changed_rows], "groups": groups},
                    ensure_ascii=False, indent=2,
                ))
                (backup_dir / f"{config.id}-xui.json").chmod(0o600)
                for old, updated in changed_rows:
                    client._post(f"/panel/api/inbounds/update/{old['id']}", updated)
                for group in groups:
                    paths = {
                        converted_by_id[int(inbound_id)]
                        for inbound_id in group.get("inboundIds") or []
                        if str(inbound_id).isdigit() and int(inbound_id) in converted_by_id
                    }
                    if not paths:
                        continue
                    if len(paths) != 1:
                        raise RuntimeError(
                            f"{config.id}/host {group.get('groupId')}: converted inbounds need different paths"
                        )
                    host = hostname(group.get("hosts"))
                    if not host:
                        raise RuntimeError(f"{config.id}/host {group.get('groupId')}: no hostname")
                    updated_group = copy.deepcopy(group)
                    updated_group.update({
                        "security": "tls", "sni": host, "hostHeader": host,
                        "path": next(iter(paths)), "alpn": ["h2", "http/1.1"],
                        "fingerprint": fingerprint_for(
                            config.id, str(group.get("groupId") or "")
                        ),
                        "keepSniBlank": False,
                    })
                    client._post(
                        f"/panel/api/hosts/update/{group['groupId']}", updated_group
                    )
                    panel_report["hosts"] += 1
                live, _ = client._inventory()
                live_by_id = {int(row["id"]): row for row in live}
                for _, updated in changed_rows:
                    stream = client._json_object(live_by_id[int(updated["id"])].get("streamSettings"))
                    if stream.get("network") != "xhttp" or stream.get("security") != "tls":
                        raise RuntimeError(f"{config.id}/inbound {updated['id']}: verification failed")
                panel_report["applied"] = True
        else:
            is_pasarguard = registry["managed_core_ids"] is not None or config.id == "n9ne"
            core_ids = sorted({core_id for core_id, _ in tags})
            marzban_hosts = client.get("/api/hosts") if not is_pasarguard else None
            changed_cores = []
            paths: dict[tuple[str, str], str] = {}
            for core_id in core_ids:
                if is_pasarguard:
                    original_payload = client.get(f"/api/core/{core_id}")
                    original_config = original_payload["config"]
                else:
                    original_payload = original_config = client.get("/api/core/config")
                updated_config = copy.deepcopy(original_config)
                changed = []
                for index, inbound in enumerate(updated_config.get("inbounds") or []):
                    tag = str(inbound.get("tag") or "")
                    stream = inbound.get("streamSettings") or {}
                    if (core_id, tag) not in tags:
                        continue
                    if (str(stream.get("network")).lower() == "xhttp"
                            and str(stream.get("security")).lower() == "tls"):
                        path = str((stream.get("xhttpSettings") or {}).get("path") or "")
                        if not path:
                            raise RuntimeError(f"{config.id}/{core_id}/{tag}: XHTTP path is empty")
                        converted = convert_inbound(inbound, certificates, path)
                        if converted != inbound:
                            updated_config["inbounds"][index] = converted
                            changed.append(tag)
                    elif str(stream.get("security")).lower() == "reality":
                        path = path_for(config.id, core_id, tag)
                        updated_config["inbounds"][index] = convert_inbound(
                            inbound, certificates, path
                        )
                        changed.append(tag)
                    else:
                        continue
                    paths[(core_id, tag)] = path
                    panel_report["inbounds"].append({"core": core_id, "tag": tag, "path": path})
                if changed:
                    changed_cores.append((core_id, original_payload, updated_config))
            if not paths:
                continue
            if args.apply:
                backup_dir.mkdir(parents=True, exist_ok=True)
                for core_id, original_payload, updated_config in changed_cores:
                    backup_path = backup_dir / f"{config.id}-{core_id}.json"
                    backup_path.write_text(json.dumps(original_payload, ensure_ascii=False, indent=2))
                    backup_path.chmod(0o600)
                    if is_pasarguard:
                        payload = {
                            "name": original_payload.get("name"), "config": updated_config,
                            "type": original_payload.get("type"),
                            "exclude_inbound_tags": original_payload.get("exclude_inbound_tags"),
                            "fallbacks_inbound_tags": original_payload.get("fallbacks_inbound_tags"),
                        }
                        request_json(client, f"/api/core/{core_id}?restart_nodes=true", "PUT", payload)
                    else:
                        request_json(client, "/api/core/config", "PUT", updated_config)
                    current = (client.get(f"/api/core/{core_id}")["config"]
                               if is_pasarguard else client.get("/api/core/config"))
                    for tag in [tag for (cid, tag) in paths if cid == core_id]:
                        inbound = next(row for row in current["inbounds"] if str(row.get("tag")) == tag)
                        stream = inbound.get("streamSettings") or {}
                        if stream.get("network") != "xhttp" or stream.get("security") != "tls":
                            raise RuntimeError(f"{config.id}/{core_id}/{tag}: verification failed")

                if is_pasarguard:
                    for row in assignments:
                        key = (str(row["core_id"]), str(row["inbound_tag"]))
                        if key not in paths:
                            continue
                        current = client.host(str(row["host_id"]))
                        client.update_host(
                            str(row["host_id"]),
                            update_managed_host(
                                current, paths[key], list_fields=True,
                                fingerprint=fingerprint_for(
                                    config.id, str(row["core_id"]),
                                    str(row["inbound_tag"]), str(row["host_id"]),
                                ),
                            ),
                        )
                        panel_report["hosts"] += 1
                else:
                    for row in assignments:
                        key = (str(row["core_id"]), str(row["inbound_tag"]))
                        parsed = parse_marzban_host_id(str(row["host_id"]))
                        if key not in paths or parsed is None:
                            continue
                        tag, index = parsed
                        current = marzban_hosts[tag][index]
                        marzban_hosts[tag][index] = update_managed_host(
                            current, paths[key], list_fields=False,
                            fingerprint=fingerprint_for(
                                config.id, str(row["core_id"]),
                                str(row["inbound_tag"]), str(row["host_id"]),
                            ),
                        )
                        panel_report["hosts"] += 1
                    client.put_json("/api/hosts", marzban_hosts)
                panel_report["applied"] = True

        report.append(panel_report)

    print(json.dumps({
        "mode": "apply" if args.apply else "dry-run",
        "backup": str(backup_dir), "panels": report,
        "total_inbounds": sum(len(row["inbounds"]) for row in report),
        "total_hosts": sum(int(row["hosts"]) for row in report),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
