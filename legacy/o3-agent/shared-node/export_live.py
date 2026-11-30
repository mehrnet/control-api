"""Project enrolled users from authenticated Marzyar and Pasarguard APIs."""

import json
import sys
import uuid
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import quote

from o3_controller.client import PanelError, panel_client
from o3_controller.config import load_settings
from o3_controller.store import Store

CANARY_NOTE = "DE4 shared O3 pilot (synthetic)"


def expired(value):
    if not value:
        return False
    if isinstance(value, (int, float)):
        return value > 0 and value <= datetime.now(timezone.utc).timestamp()
    date = datetime.fromisoformat(value)
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return date <= datetime.now(timezone.utc)


def eligible_listeners(row, platform, enrollment, get_group):
    if platform == "marzyar":
        source_tags = checked_tags((row.get("inbounds") or {}).get("vless") or [])
        if not source_tags:
            source_tags = sorted({
                tag for tags in enrollment["source_tags"].values() for tag in tags
            })
    else:
        source_tags = []
        for group_id in row.get("group_ids") or []:
            group = get_group(group_id)
            if group["id"] != group_id or type(group["is_disabled"]) is not bool:
                raise ValueError("invalid group response")
            if not group["is_disabled"]:
                source_tags.extend(checked_tags(group["inbound_tags"]))
    allowed = set(checked_tags(source_tags))
    return [tag for tag in enrollment["inbounds"]
            if allowed.intersection(checked_tags(enrollment["source_tags"][tag]))]


def checked_tags(tags):
    if not isinstance(tags, list) or any(not isinstance(tag, str) or not tag for tag in tags):
        raise ValueError("invalid inbound tag list")
    return tags


def project_user(row, source, username, platform, config, enrollment=None, get_group=None):
    if row["username"] != username:
        raise ValueError("unexpected panel user")
    if enrollment is None and config.get("bulk_all_users") and platform == "marzyar":
        proxy = (row.get("proxies") or {}).get("vless")
        if proxy:
            identity = (config.get("marzyar_identities") or {}).get(username)
            if (not isinstance(identity, dict) or type(identity.get("db_user_id")) is not int
                    or identity["db_user_id"] <= 0
                    or uuid.UUID(proxy["id"]) != uuid.UUID(identity.get("uuid", ""))):
                raise ValueError("missing or mismatched Marzyar database identity")
            if row.get("id") is not None and row["id"] != identity["db_user_id"]:
                raise ValueError("Marzyar API and database identities disagree")
            row = {**row, "id": identity["db_user_id"]}
        elif row.get("id") is None:
            # Users without VLESS are never eligible and do not require a pin.
            return []
    if enrollment is not None:
        if type(enrollment["db_user_id"]) is not int or enrollment["db_user_id"] <= 0:
            raise ValueError("invalid enrolled database ID")
        if row.get("id") is None and platform != "marzyar":
            raise ValueError("panel omitted the database ID")
        if row.get("id") is not None and row["id"] != enrollment["db_user_id"]:
            return []
    elif not config.get("bulk_all_users") and row.get("note") != CANARY_NOTE:
        return []
    if config.get("bulk_all_users") and (
        type(row.get("id")) is not int or row["id"] <= 0
    ):
        raise ValueError("bulk shared-node enrollment requires a stable panel user ID")
    status = row["status"]
    limit = row.get("data_limit") or 0
    if status != "active" or row.get("is_locked") or expired(row.get("expire")):
        return []
    if limit and row["used_traffic"] >= limit:
        return []
    key = "proxies" if platform == "marzyar" else "proxy_settings"
    proxy = row[key].get("vless")
    if not proxy:
        return []
    user_id = f"api-{source}-{row.get('id') or username}"
    tags = []
    if enrollment is not None:
        if platform == "marzyar" and row.get("id") is None:
            if uuid.UUID(proxy["id"]) != uuid.UUID(enrollment["uuid"]):
                return []
        user_id = f"api-{source}-{enrollment['db_user_id']}"
        tags = eligible_listeners(row, platform, enrollment, get_group)
        if not tags:
            return []
    else:
        mappings = config.get("source_tags") or {}
        if not mappings:
            # Keep the original isolated canary bridge contract working. Its
            # manually scoped inbound list predates fleet source-tag mapping.
            tags = list(config.get("inbounds") or [])
        elif platform == "marzyar":
            selected = checked_tags((row.get("inbounds") or {}).get("vless") or [])
            if not selected:
                selected = sorted({tag for values in mappings.values() for tag in values})
        else:
            selected = []
            for group_id in row.get("group_ids") or []:
                group = get_group(group_id)
                if group.get("id") != group_id or type(group.get("is_disabled")) is not bool:
                    raise ValueError("invalid group response")
                if not group["is_disabled"]:
                    selected.extend(checked_tags(group.get("inbound_tags") or []))
        if mappings:
            selected_set = set(selected)
            tags = [tag for tag in config.get("inbounds") or []
                    if selected_set.intersection(checked_tags(mappings.get(tag) or []))]
        if not tags:
            return []
    return [{
        "user_id": user_id,
        "uuid": str(uuid.UUID(proxy["id"])),
        "inbounds": tags,
    }]


def get_user(client, config, username, enrollment=None, get_group=None):
    try:
        row = client.get("/api/user/" + quote(username, safe=""))
    except PanelError as error:
        cause = error.__cause__
        if isinstance(cause, HTTPError) and cause.code == 404:
            # A genuine panel 404 is JSON. Fail closed on HTML from a proxy.
            detail = json.loads(cause.read(8192))
            if isinstance(detail, dict) and "detail" in detail:
                return []
        raise
    return project_user(
        row, config["source"], username, config["platform"], config,
        enrollment, get_group,
    )


def list_panel_users(client, platform=None):
    filters = "&status=active&sort=username" if platform == "pasarguard" else ""
    page_size = 250
    users = {}
    offset = 0
    expected = None
    while expected is None or offset < expected:
        try:
            page = client.get(f"/api/users?limit={page_size}&offset={offset}{filters}")
        except PanelError as error:
            cause = error.__cause__
            if page_size <= 25 or not isinstance(cause, HTTPError) or not 500 <= cause.code < 600:
                raise
            page_size = max(25, page_size // 2)
            continue
        total, rows = page["total"], page["users"]
        if type(total) is not int or total < 0 or not isinstance(rows, list):
            raise ValueError("invalid user page")
        if expected is None:
            expected = total
        if total != expected or (not rows and offset < expected) or offset + len(rows) > expected:
            raise ValueError("user list changed during pagination")
        for row in rows:
            username = row["username"]
            if username in users:
                raise ValueError("duplicate user across pages")
            users[username] = row
        offset += len(rows)
    return users


def main():
    targets = json.loads(sys.argv[1])
    if len(sys.argv) > 2:
        target = sys.argv[2]
        targets = {target: targets[target]}
    settings = load_settings()
    store = Store(settings.database_path, database_url=settings.database_url, initialize_schema=False)
    def read(target, config):
        try:
            panel = store.panel_config(config["source"])
            # Large panel pages can exceed the controller's interactive API
            # timeout under CPU contention. This job runs asynchronously and
            # must not submit a partial snapshot on a timeout.
            client = panel_client(replace(panel, timeout_seconds=max(60.0, panel.timeout_seconds)))
            users = []
            if not config.get("bulk_all_users"):
                username = config.get("username")
                if not isinstance(username, str) or not username:
                    raise ValueError("panel sync needs a username or bulk_all_users")
                users = get_user(client, config, username)
            groups = {}
            def get_group(group_id):
                if type(group_id) is not int or group_id <= 0:
                    raise ValueError("invalid group ID")
                if group_id not in groups:
                    groups[group_id] = client.get(f"/api/group/{group_id}")
                return groups[group_id]

            listed = list_panel_users(client, config["platform"]) if (
                config.get("bulk_enrollment_reads") or config.get("bulk_all_users")
            ) else None
            if config.get("bulk_all_users"):
                if listed is None:
                    raise ValueError("bulk_all_users requires a complete panel user listing")
                for username, row in listed.items():
                    users.extend(project_user(
                        row, config["source"], username, config["platform"],
                        config, None, get_group,
                    ))
            for username, enrollment in config.get("enrolled_users", {}).items():
                if username == config["username"]:
                    raise ValueError("duplicate canary enrollment")
                tags = enrollment["inbounds"]
                if not tags or not set(tags) <= set(config.get("inbounds") or []):
                    raise ValueError("invalid enrollment listeners")
                if listed is None:
                    users.extend(get_user(client, config, username, enrollment, get_group))
                elif username in listed:
                    users.extend(project_user(
                        listed[username], config["source"], username,
                        config["platform"], config, enrollment, get_group,
                    ))
            return target, users
        except (PanelError, KeyError, ValueError, TypeError) as error:
            # An unavailable source must never be sent as an empty snapshot.
            print(f"{target}: panel read failed ({type(error).__name__})", file=sys.stderr)
            return target, None

    with ThreadPoolExecutor(max_workers=4) as pool:
        requests = [pool.submit(read, target, config) for target, config in targets.items()]
        results = [request.result() for request in requests]
    snapshots = {target: users for target, users in results if users is not None}
    json.dump(snapshots, sys.stdout)
    return 2 if len(snapshots) != len(targets) else 0


if __name__ == "__main__":
    sys.exit(main())
