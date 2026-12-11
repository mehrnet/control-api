from __future__ import annotations

from typing import Any


SAFE_RULE_KEYS = {"type", "inboundTag", "outboundTag", "balancerTag"}


def _integer(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 < number <= 65535 else None


def _targets(outbound: dict[str, Any]) -> list[dict[str, Any]]:
    settings = outbound.get("settings")
    if not isinstance(settings, dict):
        return []
    result: list[dict[str, Any]] = []
    for server in settings.get("servers") or []:
        if not isinstance(server, dict):
            continue
        address = server.get("address")
        port = _integer(server.get("port"))
        if not isinstance(address, str) or not address.strip() or port is None:
            continue
        result.append({
            "address": address.strip().lower().rstrip("."),
            "port": port,
            "network": str(server.get("network") or "tcp").lower(),
        })
    return result


def project_egress(config: dict[str, Any]) -> dict[str, Any]:
    """Return the only outbound/routing fields O3 is allowed to retain."""
    outbounds = []
    for outbound in config.get("outbounds") or []:
        if not isinstance(outbound, dict) or outbound.get("tag") is None:
            continue
        outbounds.append({
            "tag": str(outbound["tag"]),
            "protocol": str(outbound.get("protocol") or "unknown").lower(),
            "targets": _targets(outbound),
        })
    rules = []
    routing = config.get("routing") if isinstance(config.get("routing"), dict) else {}
    for order, rule in enumerate(routing.get("rules") or []):
        if not isinstance(rule, dict):
            continue
        inbound_tags = rule.get("inboundTag") or []
        if isinstance(inbound_tags, str):
            inbound_tags = [inbound_tags]
        rules.append({
            "order": order,
            "inbound_tags": [str(tag) for tag in inbound_tags if tag is not None],
            "outbound_tag": str(rule["outboundTag"]) if rule.get("outboundTag") is not None else None,
            "balancer_tag": str(rule["balancerTag"]) if rule.get("balancerTag") is not None else None,
            "conditional": any(key not in SAFE_RULE_KEYS for key in rule),
        })
    return {
        "outbounds": outbounds,
        "rules": rules,
        "default_outbound_tag": outbounds[0]["tag"] if outbounds else None,
    }


def normalize_egress(value: Any) -> dict[str, Any]:
    """Normalize an already-sanitized extension response defensively."""
    if not isinstance(value, dict):
        return {"outbounds": [], "rules": [], "default_outbound_tag": None}
    safe = {"outbounds": [], "rules": [], "default_outbound_tag": None}
    for outbound in value.get("outbounds") or []:
        if not isinstance(outbound, dict) or outbound.get("tag") is None:
            continue
        targets = []
        for target in outbound.get("targets") or []:
            if not isinstance(target, dict):
                continue
            address, port = target.get("address"), _integer(target.get("port"))
            if isinstance(address, str) and address.strip() and port is not None:
                targets.append({"address": address.strip().lower().rstrip("."), "port": port,
                                "network": str(target.get("network") or "tcp").lower()})
        safe["outbounds"].append({"tag": str(outbound["tag"]),
                                  "protocol": str(outbound.get("protocol") or "unknown").lower(),
                                  "targets": targets})
    for index, rule in enumerate(value.get("rules") or []):
        if not isinstance(rule, dict):
            continue
        tags = rule.get("inbound_tags") or []
        safe["rules"].append({"order": int(rule.get("order", index)),
                              "inbound_tags": [str(tag) for tag in tags if tag is not None],
                              "outbound_tag": str(rule["outbound_tag"]) if rule.get("outbound_tag") is not None else None,
                              "balancer_tag": str(rule["balancer_tag"]) if rule.get("balancer_tag") is not None else None,
                              "conditional": bool(rule.get("conditional"))})
    default = value.get("default_outbound_tag")
    safe["default_outbound_tag"] = str(default) if default is not None else None
    return safe


def compact_core(core: dict[str, Any]) -> dict[str, Any]:
    """Immediately discard all client-bearing and secret core fields."""
    config = core.get("config") if isinstance(core.get("config"), dict) else core
    inbounds = []
    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict) or inbound.get("tag") is None:
            continue
        stream = inbound.get("streamSettings") if isinstance(inbound.get("streamSettings"), dict) else {}
        projected = {"tag": inbound.get("tag"), "listen": inbound.get("listen"),
                     "port": inbound.get("port"), "protocol": inbound.get("protocol"),
                     "streamSettings": {"network": stream.get("network"),
                                        "security": stream.get("security")}}
        settings = inbound.get("settings")
        if (str(inbound.get("protocol") or "").lower() == "shadowsocks"
                and isinstance(settings, dict)):
            network = settings.get("network")
            if isinstance(network, str) and network.strip():
                projected["settings"] = {"network": network.strip().lower()}
        inbounds.append(projected)
    egress = normalize_egress(core.get("egress")) if "egress" in core else project_egress(config)
    return {key: core.get(key) for key in ("id", "name", "type") if core.get(key) is not None} | {
        "config": {"inbounds": inbounds}, "egress": egress,
    }


def resolve_bindings(inbound_tags: list[str], egress: dict[str, Any]) -> list[dict[str, Any]]:
    outbounds = {item["tag"]: item for item in egress.get("outbounds") or []}
    rules = sorted(egress.get("rules") or [], key=lambda item: int(item.get("order", 0)))
    default = egress.get("default_outbound_tag")
    result = []
    for inbound_tag in inbound_tags:
        # An empty inbound selector is global in Xray, not irrelevant. Walk
        # applicable rules in their configured order: the first unconditional
        # rule is a catch-all for this inbound, while an earlier conditional
        # rule makes the outcome runtime-dependent and therefore policy-routed.
        matching = [
            rule for rule in rules
            if not (rule.get("inbound_tags") or [])
            or inbound_tag in (rule.get("inbound_tags") or [])
        ]
        candidates = list(dict.fromkeys(
            rule.get("outbound_tag") for rule in matching if rule.get("outbound_tag")
        ))
        reason = ""
        selected = None
        resolution = ""
        outbound_tag = None
        for rule in matching:
            if rule.get("balancer_tag"):
                resolution = "balanced"
                reason = (
                    "an applicable conditional routing rule selects a balancer"
                    if rule.get("conditional")
                    else "an applicable routing rule selects a balancer"
                )
                break
            if rule.get("conditional"):
                resolution = "policy"
                reason = "an earlier applicable routing rule includes runtime selectors"
                break
            if rule.get("outbound_tag"):
                selected = rule
                outbound_tag = rule["outbound_tag"]
                break
        if not resolution:
            outbound_tag = outbound_tag or default
            outbound = outbounds.get(outbound_tag)
            if outbound is None:
                resolution = "unknown"
                reason = "outbound inventory is unavailable" if not outbounds else "referenced outbound is missing"
            elif outbound.get("protocol") == "freedom":
                resolution = "default" if not selected else "deterministic"
            elif outbound.get("protocol") in {"blackhole", "block"}:
                resolution = "blocked"
            elif len(outbound.get("targets") or []) > 1:
                resolution = "multi_target"
            elif len(outbound.get("targets") or []) == 1:
                resolution = "default" if not selected else "deterministic"
            else:
                resolution = "unknown"
                reason = "outbound has no safe target projection"
        result.append({"inbound_tag": inbound_tag, "resolution": resolution,
                       "primary_outbound_tag": outbound_tag,
                       "candidate_outbound_tags": candidates, "reason": reason})
    return result
