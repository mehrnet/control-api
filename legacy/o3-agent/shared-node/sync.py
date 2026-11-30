"""Publish the VLESS users from a panel's generated node config."""

import argparse
import json
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from state import NAME, clients, normalize


def project(config, mapping, platform, identities):
    inbounds = {entry["tag"]: entry for entry in config["inbounds"]}
    users = {}
    for tag, target in mapping.items():
        inbound = inbounds[tag]
        if inbound["protocol"] != "vless":
            raise ValueError(f"{tag} is not VLESS")
        for client in inbound["settings"]["clients"]:
            email = client["email"]
            if email in identities:
                user_id = identities[email]
            elif platform == "marzyar":
                user_id, _, _ = email.partition(".")
                if not user_id.isdecimal():
                    raise ValueError("Marzyar email does not contain a numeric user ID")
            else:
                user_id = email
            user = users.setdefault(user_id, {"user_id": user_id, "uuid": client["id"], "inbounds": []})
            if user["uuid"].lower() != client["id"].lower():
                raise ValueError(f"conflicting UUIDs for user {user_id}")
            user["inbounds"].append(target)
    return list(users.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=["marzyar", "pasarguard"])
    parser.add_argument("config", type=Path)
    parser.add_argument("--map", help="defaults to matching o3-80 and o3-443 tags", action="append", metavar="PANEL_TAG=O3_TAG")
    parser.add_argument("--identities", type=Path, help="optional JSON object mapping Xray emails to panel user IDs")
    parser.add_argument("--panel", required=True)
    parser.add_argument("--url")
    parser.add_argument("--check", action="store_true", help="validate locally and print counts only")
    parser.add_argument("--revision", required=True, type=int)
    args = parser.parse_args()
    if not args.check and not args.url:
        parser.error("--url is required for publication")
    destination = urlsplit(args.url or "")
    if not args.check and destination.scheme != "https" and (
        destination.scheme != "http" or destination.hostname not in {"127.0.0.1", "::1", "localhost"}
    ):
        parser.error("use HTTPS or a loopback HTTP endpoint")
    if not NAME.fullmatch(args.panel):
        parser.error("invalid panel ID")
    token = os.environ.get("O3_SYNC_TOKEN")
    if not args.check and not token:
        parser.error("set O3_SYNC_TOKEN")
    try:
        mapping = dict(item.split("=", 1) for item in (args.map or ["o3-80=o3-80", "o3-443=o3-443"]))
        identities = json.loads(args.identities.read_text()) if args.identities else {}
        users = project(json.loads(args.config.read_text()), mapping, args.platform, identities)
        payload = {"revision": args.revision, "users": users}
        snapshot = normalize(payload, set(mapping.values()))
        projected = clients({args.panel: snapshot})
        if args.check:
            print(json.dumps({tag: len(entries) for tag, entries in projected.items()}))
            return
    except (KeyError, OSError, ValueError) as exc:
        parser.error(str(exc))
    request = Request(
        args.url.rstrip("/") + f"/v1/panels/{args.panel}/users",
        data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="PUT",
    )
    try:
        with urlopen(request, timeout=90) as response:
            print(response.read().decode())
    except HTTPError as exc:
        parser.exit(1, f"Shared node rejected the snapshot ({exc.code}): {exc.read(1024).decode()}\n")


if __name__ == "__main__":
    main()
