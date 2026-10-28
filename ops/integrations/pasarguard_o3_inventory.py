"""Minimal, read-only PasarGuard inventory endpoint for O3.

This module projects listener and configured-egress topology. It never copies
or serializes ``settings.clients`` or outbound credentials.
"""

from fastapi import APIRouter, Depends, Query

from app.core.manager import core_manager
from app.routers.authentication import require_permission


router = APIRouter(tags=["O3 Inventory"], prefix="/api/o3/inventory")


def _project_egress(config: dict) -> dict:
    outbounds = []
    for outbound in config.get("outbounds", ()):
        if not isinstance(outbound, dict) or outbound.get("tag") is None:
            continue
        targets = []
        settings = outbound.get("settings")
        for server in settings.get("servers", ()) if isinstance(settings, dict) else ():
            if not isinstance(server, dict):
                continue
            address, port = server.get("address"), server.get("port")
            if isinstance(address, str) and isinstance(port, int) and 0 < port <= 65535:
                targets.append({"address": address.strip().lower().rstrip("."), "port": port,
                                "network": str(server.get("network") or "tcp").lower()})
        outbounds.append({"tag": str(outbound["tag"]),
                          "protocol": str(outbound.get("protocol") or "unknown").lower(),
                          "targets": targets})
    routing = config.get("routing") if isinstance(config.get("routing"), dict) else {}
    safe_keys = {"type", "inboundTag", "outboundTag", "balancerTag"}
    rules = []
    for order, rule in enumerate(routing.get("rules", ())):
        if not isinstance(rule, dict):
            continue
        tags = rule.get("inboundTag") or []
        if isinstance(tags, str):
            tags = [tags]
        rules.append({"order": order, "inbound_tags": [str(tag) for tag in tags],
                      "outbound_tag": str(rule["outboundTag"]) if rule.get("outboundTag") is not None else None,
                      "balancer_tag": str(rule["balancerTag"]) if rule.get("balancerTag") is not None else None,
                      "conditional": any(key not in safe_keys for key in rule)})
    return {"outbounds": outbounds, "rules": rules,
            "default_outbound_tag": outbounds[0]["tag"] if outbounds else None}


def _project_inbound(inbound: object) -> dict | None:
    if not isinstance(inbound, dict) or inbound.get("tag") is None:
        return None
    stream = inbound.get("streamSettings")
    if not isinstance(stream, dict):
        stream = {}
    projected = {
        "tag": inbound.get("tag"),
        "listen": inbound.get("listen"),
        "port": inbound.get("port"),
        "protocol": inbound.get("protocol"),
        "streamSettings": {
            "network": stream.get("network"),
            "security": stream.get("security"),
        },
    }
    settings = inbound.get("settings")
    if (str(inbound.get("protocol") or "").lower() == "shadowsocks"
            and isinstance(settings, dict)):
        network = settings.get("network")
        if isinstance(network, str) and network.strip():
            projected["settings"] = {"network": network.strip().lower()}
    return projected


@router.get("/cores")
async def get_o3_core_inventory(
    ids: list[int] = Query(default_factory=list),
    _=Depends(require_permission("cores", "read")),
):
    requested = set(ids)
    cores = []

    # Avoid CoreManager.get_cores(): it deep-copies complete core configs and
    # therefore copies every client merely to report a handful of listeners.
    async with core_manager._lock:
        for core_id, core in core_manager._cores.items():
            if requested and core_id not in requested:
                continue
            projected = []
            for inbound in core.get("inbounds", ()):
                item = _project_inbound(inbound)
                if item is not None:
                    projected.append(item)
            cores.append({
                "id": core_id,
                "type": str(getattr(core, "type", "xray")),
                "config": {"inbounds": projected},
                "egress": _project_egress(core),
            })

    return {"cores": cores}
