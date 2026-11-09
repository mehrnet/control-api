#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import sqlite3
import ssl
import urllib.request
from pathlib import Path
from typing import Any

from o3_controller.client import PanelClient, panel_client
from o3_controller.config import load_settings


SOCKOPT = {
    "tcpKeepAliveIdle": 90,
    "tcpUserTimeout": 180000,
    "tcpNoDelay": True,
}


def sha(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def optimize(config: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    result = copy.deepcopy(config)
    changes: list[str] = []

    for kind in ("inbounds", "outbounds"):
        for item in result.get(kind, []):
            if not isinstance(item, dict) or item.get("protocol") == "blackhole":
                continue
            stream = item.setdefault("streamSettings", {})
            if not isinstance(stream, dict):
                continue
            sockopt = stream.setdefault("sockopt", {})
            if not isinstance(sockopt, dict):
                continue
            label = str(item.get("tag") or item.get("protocol") or "untagged")
            for key, value in SOCKOPT.items():
                if sockopt.get(key) != value:
                    sockopt[key] = value
                    changes.append(f"{kind}/{label}/sockopt/{key}")

    levels = result.setdefault("policy", {}).setdefault("levels", {})
    if not levels:
        levels["0"] = {}
    for level, policy in levels.items():
        if not isinstance(policy, dict):
            continue
        desired = {"handshake": 30, "connIdle": 3600, "uplinkOnly": 2, "downlinkOnly": 5}
        for key, value in desired.items():
            current = policy.get(key)
            if current is None or (isinstance(current, (int, float)) and current > value):
                policy[key] = value
                changes.append(f"policy/levels/{level}/{key}")

    log = result.setdefault("log", {})
    # O3 tails Docker's bounded json-file output. Keep access records on
    # stdout so future optimization passes cannot silently disable fleet-wide
    # attribution; errors and DNS tracing remain disabled to avoid noisy logs.
    for key, value in {"access": "/proc/1/fd/1", "error": "none", "loglevel": "warning", "dnsLog": False}.items():
        if log.get(key) != value:
            log[key] = value
            changes.append(f"log/{key}")

    validate(result)
    return result, changes


def validate(config: dict[str, Any]) -> None:
    if not isinstance(config.get("inbounds"), list) or not isinstance(config.get("outbounds"), list):
        raise ValueError("core must contain inbound and outbound lists")
    tags: set[str] = set()
    for inbound in config["inbounds"]:
        if not isinstance(inbound, dict):
            raise ValueError("invalid inbound")
        tag = str(inbound.get("tag") or "")
        if not tag or tag in tags:
            raise ValueError(f"missing or duplicate inbound tag: {tag!r}")
        tags.add(tag)
        port = inbound.get("port")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"invalid port for {tag}: {port!r}")


def request_json(client: PanelClient, path: str, method: str, value: Any | None = None) -> Any:
    body = None if value is None else json.dumps(value, separators=(",", ":")).encode()
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if client.token:
        headers["Authorization"] = f"Bearer {client.token}"
    req = urllib.request.Request(client.config.base_url + path, method=method, data=body, headers=headers)
    context = ssl.create_default_context()
    if not client.config.verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    timeout = max(300.0, client.config.timeout_seconds) if "restart_nodes=true" in path else client.config.timeout_seconds
    with urllib.request.urlopen(req, timeout=timeout, context=context) as response:
        raw = response.read()
        return json.loads(raw) if raw else {}


def enabled_registry(database: Path) -> dict[str, dict[str, Any]]:
    db = sqlite3.connect(database)
    db.row_factory = sqlite3.Row
    rows = db.execute(
        "SELECT panel_id,panel_type,managed_core_ids FROM panel_registry "
        "WHERE deleted=0 AND enabled=1 AND o3_enabled=1"
    ).fetchall()
    return {str(row["panel_id"]): dict(row) for row in rows}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--backup-root", default="/app/backups/ad-hoc/core-optimization")
    args = parser.parse_args()

    settings = load_settings()
    registry = enabled_registry(settings.database_path)
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = Path(args.backup_root) / stamp
    report: list[dict[str, Any]] = []

    for config in settings.panels:
        scope = registry.get(config.id)
        if not scope or config.panel_type == "xui":
            continue
        client = panel_client(config)
        if not isinstance(client, PanelClient):
            continue
        client.authenticate()

        raw_ids = scope.get("managed_core_ids")
        if raw_ids:
            core_ids = [str(value) for value in json.loads(raw_ids)]
            kind = "pasarguard"
        elif config.id == "n9ne":
            # N9NE is PasarGuard and its sole production core is core 1.
            core_ids = ["1"]
            kind = "pasarguard"
        else:
            core_ids = ["live"]
            kind = "marzban"

        for core_id in core_ids:
            if kind == "pasarguard":
                original_payload = client.get(f"/api/core/{core_id}")
                original_config = original_payload["config"]
            else:
                original_payload = original_config = client.get("/api/core/config")

            optimized, changes = optimize(original_config)
            entry = {
                "panel": config.id,
                "core": core_id,
                "kind": kind,
                "before": sha(original_config),
                "after": sha(optimized),
                "changes": changes,
                "applied": False,
            }

            if args.apply:
                backup_dir.mkdir(parents=True, exist_ok=True)
                backup_path = backup_dir / f"{config.id}-{core_id}.json"
                backup_path.write_text(json.dumps(original_payload, ensure_ascii=False, indent=2))
                backup_path.chmod(0o600)
                if changes:
                    if kind == "pasarguard":
                        payload = {
                            "name": original_payload.get("name"),
                            "config": optimized,
                            "type": original_payload.get("type"),
                            "exclude_inbound_tags": original_payload.get("exclude_inbound_tags"),
                            "fallbacks_inbound_tags": original_payload.get("fallbacks_inbound_tags"),
                        }
                        request_json(client, f"/api/core/{core_id}?restart_nodes=true", "PUT", payload)
                    else:
                        request_json(client, "/api/core/config", "PUT", optimized)
                    current = (client.get(f"/api/core/{core_id}")["config"]
                               if kind == "pasarguard" else client.get("/api/core/config"))
                    if sha(current) != sha(optimized):
                        raise RuntimeError(f"{config.id}/{core_id}: post-write verification failed")
                    entry["applied"] = True
            report.append(entry)

    print(json.dumps({"mode": "apply" if args.apply else "dry-run", "backup": str(backup_dir),
                      "cores": report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
