"""Retain explicitly installed worker protocol policy during desired-state rebuilds."""
from __future__ import annotations

import copy
from typing import Any

POLICY = "bittorrent-v2"
REAL_PATH = "/usr/local/lib/o3/xray-real"


def preserve_protocol_policy(containers: list[dict[str, Any]], prior: dict[str, Any]) -> None:
    by_name = {item["name"]: item for item in prior.get("containers", [])}
    installed = {
        key: item for item in sorted(prior.get("containers", []), key=lambda row: row.get("environment", {}).get("XRAY_O3_SOCKET_AUDIT") != "1")
        if item.get("environment", {}).get("O3_PROTOCOL_POLICY") in {POLICY,"bittorrent-v1"}
        for key in {item["image"], item.get("environment", {}).get("O3_PROTOCOL_POLICY_IMAGE_REF",item["image"])}
    }
    if not installed:
        return
    for item in containers:
        if not item["name"].startswith("o3-p"):
            continue
        previous = by_name.get(item["name"])
        # A partial rolling deployment must not spread to unselected existing
        # workers merely because they use the same image as the canary.
        if previous and not previous.get("environment", {}).get("O3_PROTOCOL_POLICY"):
            continue
        source = previous if previous and previous.get('environment', {}).get('O3_PROTOCOL_POLICY') and item['image'] in {previous['image'], previous.get('environment',{}).get('O3_PROTOCOL_POLICY_IMAGE_REF')} else installed.get(item["image"])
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

        # Audit activation is explicit per worker; rebuilding must neither
        # silently disable it nor spread it to unrelated workers of the image.
        if source is previous and previous.get('environment', {}).get('XRAY_O3_SOCKET_AUDIT') == '1':
            sink_mounts=[copy.deepcopy(m) for m in previous.get('mounts',[]) if m['target']=='/run/o3-socket-audit']
            if len(sink_mounts)>1:
                raise ValueError('duplicate socket audit sink mount')
            if sink_mounts:
                item['mounts']=[m for m in item['mounts'] if m['target']!='/run/o3-socket-audit']+sink_mounts
            for key in ('O3_SOCKET_AUDIT_SINK','XRAY_O3_SOCKET_AUDIT','O3_SOCKET_AUDIT_VERSION','O3_SOCKET_AUDIT_SHA256','O3_SOCKET_AUDIT_ORIGINAL'):
                if key in previous['environment']:
                    item['environment'][key] = previous['environment'][key]
