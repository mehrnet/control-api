"""Resolve alert identities without retaining panel user inventories."""
from __future__ import annotations

from html import escape
import logging
from urllib.parse import quote

from .client import XUIClient, panel_client

logger = logging.getLogger(__name__)


def resolve_user(store, panel_id: str, log_identity: str) -> dict:
    config = store.panel_config(panel_id)
    if config is None:
        return {"identity_status": "panel_unavailable"}
    client = panel_client(config)
    try:
        if isinstance(client, XUIClient):
            inbounds, _ = client._inventory()
            matches = {str(c.get("email")): c for row in inbounds
                       for c in client._xui_clients(row)
                       if str(c.get("email") or "") == log_identity}
            if len(matches) == 1:
                return {"username": log_identity, "identity_status": "resolved"}
        else:
            if log_identity.isdecimal():
                user = client.request_json("/api/user/by-id/" + quote(log_identity, safe=""))
                if str(user.get("id")) == log_identity and user.get("username"):
                    return {"username": user["username"], "panel_user_id": user["id"],
                            "identity_status": "resolved"}
            else:
                # Marzban's Xray identity may be '<database id>.<username>'.
                prefix, separator, suffix = log_identity.partition(".")
                username = suffix if separator and prefix.isdecimal() else log_identity
                user = client.request_json("/api/user/" + quote(username, safe=""))
                if str(user.get("username")) == username:
                    return {"username": username, "identity_status": "resolved"}
    except Exception:
        logger.warning("Alert user lookup failed for panel %s", panel_id, exc_info=False)
    return {"identity_status": "unresolved"}


def enrich(store, payload: dict) -> dict:
    zone = store.zone_connection(payload["zone_id"]) or {}
    config = store.panel_config(payload["panel_id"])
    identity = resolve_user(store, payload["panel_id"], str(payload["user_key"]))
    result = {**payload, **identity,
              "server_address": zone.get("address") or "unavailable",
              "user_facing_address": zone.get("advertised_ipv4") or "not configured",
              "server_alias": zone.get("node_alias") or payload["zone_id"],
              "panel_name": config.name if config else payload["panel_id"]}
    display = escape(str(result.get("username") or "unresolved"))
    result["message"] = (
        "⚠️ Possible peer-to-peer activity\n"
        f"Panel: {escape(str(result['panel_name']))} ({escape(payload['panel_id'])})\n"
        f"User: {display}\n"
        f"Xray log identity: {escape(str(payload['user_key']))}\n"
        f"Server: {escape(str(result['server_alias']))} · {escape(payload['zone_id'])}\n"
        f"Server address: {escape(str(result['server_address']))}\n"
        f"User-facing address: {escape(str(result['user_facing_address']))}\n"
        f"{payload['events']} authenticated peer-port events in 15 minutes.\n"
        "Pattern-based alert; BitTorrent/content attribution is unproven."
    )
    return result
