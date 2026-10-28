#!/usr/bin/env python3
"""Enable bounded, agent-collected Xray access output on O3-managed cores."""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

# Keep the utility directly executable from both a source checkout and the
# controller image while legacy controller code remains isolated from src/.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
for source_root in (PROJECT_ROOT / "src", PROJECT_ROOT / "legacy"):
    if str(source_root) not in sys.path:
        sys.path.insert(0, str(source_root))

from o3_controller.client import PanelClient, panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store
from optimize_o3_cores import request_json


def digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def with_access_output(config: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    updated = copy.deepcopy(config)
    log = updated.get("log")
    if not isinstance(log, dict):
        log = {}
        updated["log"] = log
    # Marzban-node and PasarGuard-node capture the Xray child's stdout. PID 1
    # still owns Docker's bounded stdout, so writing to its descriptor bypasses
    # that private pipe without patching either upstream node image.
    output = "/proc/1/fd/1"
    changed = log.get("access") != output or log.get("loglevel") != "warning"
    log["access"] = output
    # Some deployed Xray builds use `none` as a global logger kill switch,
    # despite loglevel primarily describing error output. Error output remains
    # explicitly disabled, so warning does not add a second noisy stream.
    log["loglevel"] = "warning"
    return updated, changed


def core_targets(store: Store, selected: set[str]) -> list[tuple[Any, str, str]]:
    targets: list[tuple[Any, str, str]] = []
    with store.connect() as db:
        rows = db.execute(
            """SELECT panel_id,managed_core_ids FROM panel_registry
                 WHERE deleted=0 AND enabled=1 AND o3_enabled=1
                 ORDER BY panel_number"""
        ).fetchall()
    scopes = {str(row["panel_id"]): row["managed_core_ids"] for row in rows}
    for config in store.panel_configs():
        if config.id not in scopes or (selected and config.id not in selected):
            continue
        if config.panel_type == "xui":
            continue
        raw_ids = scopes[config.id]
        if raw_ids:
            for core_id in json.loads(raw_ids):
                targets.append((config, "pasarguard", str(core_id)))
        elif config.id == "n9ne":
            targets.append((config, "pasarguard", "1"))
        else:
            targets.append((config, "marzban", "live"))
    return targets


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--panel", action="append", default=[])
    parser.add_argument("--backup-root", default="/app/backups/ad-hoc/access-logs")
    args = parser.parse_args()

    settings = load_settings()
    store = Store(settings.database_path)
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = Path(args.backup_root) / stamp
    report: list[dict[str, Any]] = []

    for config, kind, core_id in core_targets(store, set(args.panel)):
        entry: dict[str, Any] = {"panel": config.id, "kind": kind, "core": core_id}
        try:
            client = panel_client(config)
            if not isinstance(client, PanelClient):
                raise RuntimeError("panel has no managed core client")
            client.authenticate()
            payload = client.get(f"/api/core/{core_id}") if kind == "pasarguard" else client.get("/api/core/config")
            original = payload["config"] if kind == "pasarguard" else payload
            updated, changed = with_access_output(original)
            entry.update(before=digest(original), after=digest(updated), changed=changed, applied=False)
            if args.apply and changed:
                backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                backup = backup_dir / f"{config.id}-{core_id}.json"
                backup.write_text(json.dumps(payload, ensure_ascii=False, indent=2))
                backup.chmod(0o600)
                if kind == "pasarguard":
                    body = {key: payload.get(key) for key in (
                        "name", "type", "exclude_inbound_tags", "fallbacks_inbound_tags"
                    )}
                    body["config"] = updated
                    request_json(client, f"/api/core/{core_id}?restart_nodes=true", "PUT", body)
                    live = client.get(f"/api/core/{core_id}")["config"]
                else:
                    request_json(client, "/api/core/config", "PUT", updated)
                    live = client.get("/api/core/config")
                if (live.get("log", {}).get("access") != "/proc/1/fd/1"
                        or live.get("log", {}).get("loglevel") != "warning"):
                    raise RuntimeError("post-write verification failed")
                entry["applied"] = True
                entry["backup"] = str(backup)
        except Exception as exc:
            entry["error"] = str(exc)
        report.append(entry)

    print(json.dumps({
        "mode": "apply" if args.apply else "dry-run",
        "backup": str(backup_dir),
        "cores": report,
    }, ensure_ascii=False, indent=2))
    return 1 if any(item.get("error") for item in report) else 0


if __name__ == "__main__":
    raise SystemExit(main())
