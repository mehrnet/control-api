import json
import os
import re
import tempfile
import uuid
from pathlib import Path

NAME = re.compile(r"[a-zA-Z0-9_.-]{1,128}")
TAGS = {"o3-80", "o3-443"}
MAX_REVISION = 2**53 - 1


def atomic_json(path, value):
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(value, output, separators=(",", ":"))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def normalize(snapshot, allowed):
    if not isinstance(snapshot, dict) or set(snapshot) != {"revision", "users"}:
        raise ValueError("expected revision and users")
    revision, users = snapshot["revision"], snapshot["users"]
    if type(revision) is not int or not 0 < revision <= MAX_REVISION:
        raise ValueError("revision must be a positive safe integer")
    if not isinstance(users, list):
        raise ValueError("users must be an array")

    normalized = {}
    for user in users:
        if not isinstance(user, dict) or set(user) != {"user_id", "uuid", "inbounds"}:
            raise ValueError("expected user_id, uuid and inbounds for each user")
        user_id, tags = user["user_id"], user["inbounds"]
        if not isinstance(user_id, str) or not NAME.fullmatch(user_id):
            raise ValueError("invalid user_id")
        if user_id in normalized:
            raise ValueError("duplicate user_id")
        if not isinstance(tags, list) or not tags or any(
            not isinstance(tag, str) or tag not in allowed for tag in tags
        ):
            raise ValueError("inbound is outside panel scope")
        try:
            credential = str(uuid.UUID(user["uuid"]))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("invalid UUID") from None
        normalized[user_id] = {"uuid": credential, "inbounds": sorted(set(tags))}
    return {"revision": revision, "users": normalized}


def clients(snapshots):
    by_tag = {}
    ownership = {}
    for panel, snapshot in snapshots.items():
        for user_id, user in snapshot["users"].items():
            identity, credential = f"{panel}:{user_id}", user["uuid"]
            if ownership.setdefault(credential, identity) != identity:
                raise ValueError("UUID belongs to multiple users")
            for tag in user["inbounds"]:
                by_tag.setdefault(tag, {})[identity] = credential
    return by_tag
