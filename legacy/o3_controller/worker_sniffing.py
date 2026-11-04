"""One sniffing projection for explicitly owned O3 inbound copies."""
import json


def protected_sniffing(value):
    source = json.loads(value) if isinstance(value, str) and value else dict(value or {})
    if not isinstance(source, dict):
        raise ValueError("sniffing must be an object")
    result = {**source, "enabled": True, "metadataOnly": False,
              "destOverride": source.get("destOverride", ["http", "tls", "quic"])}
    if source.get("enabled") is not True or source.get("metadataOnly") is True:
        result["routeOnly"] = True
    result.pop("domainsExcluded", None)
    return result


def ensure_owned_inbound(session, item, fields):
    old = item.get("sniffing") or {}
    decoded = json.loads(old) if isinstance(old, str) else old
    desired = protected_sniffing(decoded)
    if desired == decoded:
        return False
    payload = {key: item[key] for key in fields if key in item and key != "clientStats"}
    payload.update(id=item["id"], sniffing=json.dumps(desired, separators=(",", ":")))
    if "nodeId" in item:
        payload["nodeId"] = item["nodeId"]
    session.call(f"/panel/api/inbounds/update/{int(item['id'])}", "POST", payload)
    return True
