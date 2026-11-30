#!/usr/bin/env python3
"""Fetch panel material once for an entire physical reconciliation wave."""
from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.parse
import urllib.request
from typing import Any
from pathlib import Path

SOURCE_ROOT = Path(__file__).resolve().parents[2]
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
from o3_controller.tool_store import open_controller_store


def authenticate(panel: Any) -> str:
    if panel["api_token"]:
        return str(panel["api_token"])
    form = urllib.parse.urlencode(
        {"username": panel["username"], "password": panel["password"]}
    ).encode()
    request = urllib.request.Request(
        str(panel["base_url"]).rstrip("/") + "/api/admin/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(
        request, context=ssl._create_unverified_context(), timeout=15
    ) as response:
        return str(json.load(response)["access_token"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    store, db = open_controller_store(args.db, read_only=True)
    scan = db.execute(
        "SELECT max(id) FROM scans WHERE status IN ('ok','degraded','partial')"
    ).fetchone()[0]
    if not scan:
        raise SystemExit("no successful inventory scan")
    panels = db.execute(
        """SELECT * FROM panel_registry
           WHERE enabled=1 AND deleted=0 AND o3_enabled=1
             AND coalesce(panel_type,'marzban')<>'xui'
           ORDER BY panel_id"""
    ).fetchall()
    manifest: dict[str, object] = {"version": 1, "scan_id": int(scan), "panels": {}}
    entries: dict[str, dict[str, str]] = manifest["panels"]  # type: ignore[assignment]
    for panel in panels:
        panel_id = str(panel["panel_id"])
        node_rows = db.execute(
            "SELECT payload FROM nodes WHERE scan_id=? AND panel_id=?",
            (scan, panel_id),
        ).fetchall()
        is_pasarguard = panel["managed_core_ids"] is not None or any(
            "core_config_id" in json.loads(row[0]) for row in node_rows
        )
        if is_pasarguard:
            entries[panel_id] = {"kind": "pasarguard"}
            continue
        token = authenticate(panel)
        request = urllib.request.Request(
            str(panel["base_url"]).rstrip("/") + "/api/node/settings",
            headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        )
        with urllib.request.urlopen(
            request, context=ssl._create_unverified_context(), timeout=15
        ) as response:
            certificate = str(json.load(response)["certificate"])
        entries[panel_id] = {"kind": "marzban", "client_certificate": certificate}

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_text(json.dumps(manifest, ensure_ascii=False, separators=(",", ":")))
    temporary.chmod(0o600)
    temporary.replace(output)
    output.chmod(0o600)
    print(json.dumps({"scan_id": scan, "panels": len(entries)}))
    db.close()


if __name__ == "__main__":
    main()
