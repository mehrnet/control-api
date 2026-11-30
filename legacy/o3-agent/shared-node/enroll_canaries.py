"""Create or verify dedicated shared-node test users in live Ozone panels."""

import json
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from o3_controller.client import panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store

NOTE = "DE4 shared O3 pilot (synthetic)"
USERNAME = "o3sharedpilot"
PANELS = {
    "pilot-aex": ("aex", "marzyar", None),
    "pilot-fardad": ("fardad", "pasarguard", 1),
    "pilot-kovira-lite": ("kovira-lite", "marzyar", None),
    "pilot-pasarguard": ("n9ne", "pasarguard", 3),
    "pilot-marzyar": ("netping", "marzyar", None),
    "pilot-netping-hybrid": ("netping-hybrid", "marzyar", None),
    "pilot-sanly": ("sanly", "pasarguard", 1),
}


def enroll(client, platform, group, source):
    found = client.get(f"/api/users?username={USERNAME}&limit=2")["users"]
    matches = [user for user in found if user["username"] == USERNAME]
    if matches:
        user, = matches
        if user.get("note") != NOTE:
            raise ValueError("existing username belongs to a different user")
    else:
        expiry = datetime.now(timezone.utc) + timedelta(days=3)
        payload = {
            "username": USERNAME, "status": "active", "note": NOTE,
            "data_limit": 104_857_600, "data_limit_reset_strategy": "no_reset",
        }
        proxy = {"vless": {"id": str(uuid4())}}
        if platform == "marzyar":
            payload.update(proxies=proxy, expire=int(expiry.timestamp()))
            if source == "aex":
                payload["inbounds"] = {"vless": ["o3-encrypted-tcp", "bcdn-direct"]}
        else:
            payload.update(proxy_settings=proxy, group_ids=[group], expire=expiry.isoformat())
        client.request_json("/api/user", method="POST", value=payload)
    user = client.get(f"/api/user/{USERNAME}")
    if user["status"] != "active" or user.get("note") != NOTE:
        raise ValueError("shared canary is inactive or has a different owner")
    if not (user.get("proxies") or user.get("proxy_settings"))["vless"]["id"]:
        raise ValueError("shared canary has no VLESS UUID")


def main():
    settings = load_settings()
    store = Store(settings.database_path, database_url=settings.database_url, initialize_schema=False)
    with store.connect() as db:
        active = {row["panel_id"] for row in db.execute(
            "SELECT panel_id FROM panel_registry WHERE enabled=1 AND deleted=0 AND o3_enabled=1"
            " AND o3_state='enabled'"
        )}
    if active != {source for source, _, _ in PANELS.values()}:
        raise ValueError("the active Ozone fleet changed; verify the canary scope")
    targets = {}
    for target, (source, platform, group) in PANELS.items():
        enroll(panel_client(store.panel_config(source)), platform, group, source)
        targets[target] = {"source": source, "platform": platform, "username": USERNAME}
        print(f"{source}: canary verified", file=sys.stderr, flush=True)
    json.dump(targets, sys.stdout)


if __name__ == "__main__":
    main()
