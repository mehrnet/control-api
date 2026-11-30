"""Build matching controller and quota enrollment maps without publishing them."""

import argparse
import json
import os
from pathlib import Path

from export_live import project_user


def plan(users, groups, identities, config):
    enrollments, pins = {}, {}
    credentials = set()
    seen = {config["username"]}
    for row in users:
        username = row["username"]
        if username == config["username"]:
            continue
        if username in seen:
            raise ValueError("duplicate panel username")
        seen.add(username)
        if config["platform"] == "marzyar":
            identity = identities.get(username)
            if identity is None:
                if row.get("proxies", {}).get("vless"):
                    raise ValueError("missing Marzyar VLESS identity")
                continue
        else:
            identity = {"db_user_id": row["id"]}
        enrollment = {
            **identity,
            "inbounds": list(config["source_tags"]),
            "source_tags": config["source_tags"],
        }
        projected = project_user(
            row, config["source"], username, config["platform"], enrollment, groups.__getitem__,
        )
        if projected:
            user, = projected
            if user["uuid"] in credentials:
                raise ValueError("duplicate VLESS credential in enrollment")
            credentials.add(user["uuid"])
            if user["user_id"] in pins:
                raise ValueError("duplicate quota identity")
            enrollments[username] = enrollment
            pins[user["user_id"]] = {"username": username, "db_user_id": identity["db_user_id"]}
    return {"controller": enrollments, "quota": pins}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = json.loads(args.input.read_text())
    result = plan(data["users"], {g["id"]: g for g in data.get("groups", [])},
                  data.get("identities", {}), data["config"])
    with open(args.output, "x", opener=private_file) as output:
        json.dump(result, output)
    print(f"Eligible users: {len(result['controller'])}")


def private_file(path, flags):
    return os.open(path, flags, 0o600)


if __name__ == "__main__":
    main()
