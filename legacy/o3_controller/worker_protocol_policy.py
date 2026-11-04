"""Retain explicitly installed worker protocol policy during desired-state rebuilds."""
from __future__ import annotations

import copy
from typing import Any

POLICY = "bittorrent-v2"
REAL_PATH = "/usr/local/lib/o3/xray-real"


def preserve_protocol_policy(containers: list[dict[str, Any]], prior: dict[str, Any]) -> None:
    installed = {
        key: item for item in prior.get("containers", [])
        if item.get("environment", {}).get("O3_PROTOCOL_POLICY") in {POLICY,"bittorrent-v1"}
        for key in {item["image"], item.get("environment", {}).get("O3_PROTOCOL_POLICY_IMAGE_REF",item["image"])}
    }
    if not installed:
        return
    for item in containers:
        if not item["name"].startswith("o3-p"):
            continue
        source = installed.get(item["image"])
        if source is None:
            raise ValueError("Stage and validate the O3 Xray policy assets for the new worker image first")
        mounts = [copy.deepcopy(m) for m in source.get("mounts", [])
                  if m["target"] == REAL_PATH or m["source"].endswith(("/xray-policy-v1","/xray-policy-v2"))]
        if len(mounts) != 2:
            raise ValueError("Incomplete retained worker protocol policy")
        targets = {m["target"] for m in mounts}
        item["mounts"] = [m for m in item.get("mounts", []) if m["target"] not in targets] + mounts
        item["image"] = source["image"]
        item.setdefault("environment", {})["O3_PROTOCOL_POLICY"] = source["environment"]["O3_PROTOCOL_POLICY"]
        if source.get("environment", {}).get("O3_PROTOCOL_POLICY_IMAGE_REF"):
            item["environment"]["O3_PROTOCOL_POLICY_IMAGE_REF"] = source["environment"]["O3_PROTOCOL_POLICY_IMAGE_REF"]
