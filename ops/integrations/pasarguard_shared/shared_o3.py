"""Add panel-scoped O3 shared listeners to PasarGuard subscription exports."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.models.subscription import (
    SubscriptionInboundData,
    TCPTransportConfig,
    TLSConfig,
    XHTTPTransportConfig,
)


DEFAULT_CONFIG = "/code/app/subscription/o3_shared_public.json"


def _config_path() -> Path:
    return Path(os.environ.get("O3_SHARED_SUBSCRIPTION_CONFIG", DEFAULT_CONFIG))


def cache_manifest_signature() -> tuple[int, int] | None:
    """Include file replacement in PasarGuard's subscription cache identity."""
    try:
        stat = _config_path().stat()
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size


def _load_policy() -> dict | None:
    path = _config_path()
    if not path.is_file():
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or not isinstance(value.get("listeners"), list):
        raise ValueError("invalid O3 shared subscription manifest")
    return value


def _user_allowed(policy: dict, username: str | None) -> bool:
    allowlist = policy.get("user_allowlist")
    if allowlist is None:
        return True
    if (not isinstance(allowlist, list)
            or any(not isinstance(name, str) or not name for name in allowlist)
            or len(allowlist) != len(set(allowlist))):
        raise ValueError("invalid O3 shared subscription username allowlist")
    return bool(username) and username in allowlist


def _user_identity(user) -> tuple[str | None, set[str]]:
    proxy_settings = getattr(user, "proxy_settings", None) or {}
    if hasattr(proxy_settings, "model_dump"):
        proxy_settings = proxy_settings.model_dump()
    elif hasattr(proxy_settings, "dict"):
        proxy_settings = proxy_settings.dict()
    if not isinstance(proxy_settings, dict):
        return None, set()
    vless = proxy_settings.get("vless") or {}
    raw_uuid = vless.get("id") if isinstance(vless, dict) else None
    if not raw_uuid:
        return None, set()
    try:
        user_uuid = str(uuid.UUID(str(raw_uuid)))
    except (ValueError, TypeError, AttributeError):
        return None, set()
    selected = getattr(user, "inbounds", None) or []
    if not isinstance(selected, list) or any(not isinstance(tag, str) or not tag for tag in selected):
        return None, set()
    return user_uuid, set(selected)


def _active(user) -> bool:
    status = getattr(user, "status", None)
    if str(getattr(status, "value", status)) != "active" or getattr(user, "is_locked", False):
        return False
    limit = int(getattr(user, "data_limit", 0) or 0)
    if limit and int(getattr(user, "used_traffic", 0) or 0) >= limit:
        return False
    expire = getattr(user, "expire", None)
    if isinstance(expire, datetime):
        if expire.tzinfo is None:
            expire = expire.replace(tzinfo=timezone.utc)
        return expire.timestamp() > time.time()
    if isinstance(expire, (int, float)) and expire > 0:
        return expire > time.time()
    return True


def _eligible_listeners(policy: dict, source_tags: set[str]) -> list[dict]:
    listeners = []
    seen = set()
    for item in policy["listeners"]:
        if not isinstance(item, dict):
            raise ValueError("invalid O3 shared listener")
        listener_id = item.get("id")
        allowed_sources = item.get("source_tags")
        if (not isinstance(listener_id, str) or not listener_id or listener_id in seen
                or not isinstance(allowed_sources, list) or not allowed_sources
                or any(not isinstance(tag, str) or not tag for tag in allowed_sources)):
            raise ValueError("invalid O3 shared listener scope")
        seen.add(listener_id)
        if source_tags.intersection(allowed_sources):
            listeners.append(item)
    return listeners


def _user_key(tag: str, user_uuid: str) -> str:
    material = b"o3-shared-ss-v1\0" + tag.encode() + b"\0" + uuid.UUID(user_uuid).bytes
    return base64.b64encode(hashlib.sha256(material).digest()).decode("ascii")


def _listener_user_key(listener: dict, user_uuid: str) -> str:
    overrides = listener.get("legacy_user_keys") or {}
    if not isinstance(overrides, dict):
        raise ValueError("invalid shared Shadowsocks legacy key map")
    password = overrides.get(user_uuid)
    if password is not None:
        if not isinstance(password, str) or not password:
            raise ValueError("invalid shared Shadowsocks legacy key")
        return password
    return _user_key(str(listener["tag"]), user_uuid)


def _prefixed_remark(prefix: str, remark: str) -> str:
    return remark if remark.startswith(prefix) else prefix + remark


def _vless_inbound(listener: dict) -> SubscriptionInboundData:
    network = listener.get("network", "xhttp")
    if network == "tcp":
        return SubscriptionInboundData(
            remark=str(listener.get("remark") or listener["id"]),
            inbound_tag=str(listener["tag"]),
            protocol="vless",
            address=str(listener["address"]),
            port=int(listener["port"]),
            network="tcp",
            tls_config=TLSConfig(tls="none"),
            transport_config=TCPTransportConfig(
                path=str(listener["path"]),
                header_type=str(listener.get("header_type") or "http"),
                request={
                    "version": "1.1",
                    "method": "GET",
                    "path": [str(listener["path"])],
                },
            ),
            encryption=str(listener["encryption"]),
        )
    if network != "xhttp":
        raise ValueError("unsupported shared VLESS network")
    extra = listener.get("extra") or {}
    transport = XHTTPTransportConfig(
        path=listener["path"],
        host=listener.get("host", ""),
        mode=listener.get("mode", "auto"),
        sc_max_each_post_bytes=extra.get("scMaxEachPostBytes", "1000000"),
        sc_min_posts_interval_ms=extra.get("scMinPostsIntervalMs", "30"),
        x_padding_bytes=extra.get("xPaddingBytes", "100-1000"),
        no_grpc_header=extra.get("noGRPCHeader", False),
        xmux=extra.get("xmux"),
    )
    alpn = listener.get("alpn") or ""
    return SubscriptionInboundData(
        remark=str(listener.get("remark") or listener["id"]),
        inbound_tag=str(listener["tag"]),
        protocol="vless",
        address=str(listener["address"]),
        port=int(listener["port"]),
        network="xhttp",
        tls_config=TLSConfig(
            tls="reality",
            # StandardLinks treats this field as a scalar. Passing a one-item
            # list silently emitted an empty SNI in VLESS share links.
            sni=str(listener["sni"]),
            fingerprint=str(listener.get("fingerprint") or "chrome"),
            reality_public_key=str(listener["public_key"]),
            reality_short_id=str(listener["short_id"]),
            reality_spx=str(listener.get("spider_x") or ""),
            alpn_list=[part for part in alpn.split(",") if part],
        ),
        transport_config=transport,
        encryption=str(listener.get("encryption") or "none"),
    )


def _shadowsocks_inbound(listener: dict) -> SubscriptionInboundData:
    method = str(listener["method"])
    is_2022 = method.startswith("2022-")
    server_key = str(listener.get("server_key") or "")
    if is_2022 and not server_key:
        raise ValueError("shared Shadowsocks 2022 server key is missing")
    return SubscriptionInboundData(
        remark=str(listener.get("remark") or listener["id"]),
        inbound_tag=str(listener["tag"]),
        protocol="shadowsocks",
        address=str(listener["address"]),
        port=int(listener["port"]),
        network="tcp",
        tls_config=TLSConfig(tls="none"),
        transport_config=TCPTransportConfig(),
        is_2022=is_2022,
        method=method,
        password=server_key,
    )


def _add_listeners(conf, listeners: list[dict], user_uuid: str) -> None:
    for listener in listeners:
        protocol = listener.get("protocol")
        network = listener.get("network", "xhttp")
        default_prefix = "🌐 " if protocol == "vless" and network == "xhttp" else (
            "👻 " if protocol == "shadowsocks" else ""
        )
        prefix = str(listener.get("prefix", default_prefix))
        remark = _prefixed_remark(prefix, str(listener.get("remark") or listener["id"]))
        if protocol == "vless":
            inbound = _vless_inbound(listener)
            _add_vless_listener(conf, listener, remark, inbound, user_uuid)
        elif protocol == "shadowsocks":
            method = str(listener["method"])
            user_password = _listener_user_key(listener, user_uuid)
            inbound = _shadowsocks_inbound(listener)
            conf.add(
                remark,
                str(listener["address"]),
                inbound,
                {"method": method, "password": user_password},
            )
        else:
            raise ValueError("unsupported O3 shared listener protocol")


def _listeners_for_exporter(conf, listeners: list[dict]) -> list[dict]:
    """Do not emit custom VLESS/TCP encryption to formats that cannot encode it."""
    if conf.__class__.__name__ in {"StandardLinks", "XrayConfiguration"}:
        return listeners
    return [
        listener for listener in listeners
        if not (listener.get("protocol") == "vless"
                and listener.get("network", "xhttp") == "tcp")
    ]


def _add_vless_listener(conf, listener: dict, remark: str, inbound, user_uuid: str) -> None:
    """Preserve XHTTP URI fields that this PasarGuard version's model omits."""
    handlers = getattr(conf, "transport_handlers", None)
    network = inbound.network
    current = handlers.get(network) if isinstance(handlers, dict) else None
    concurrent_posts = (listener.get("extra") or {}).get("scMaxConcurrentPosts")
    if not callable(current) or concurrent_posts is None:
        conf.add(remark, str(listener["address"]), inbound, {"id": user_uuid, "flow": ""})
        return

    def preserve_extra(payload, protocol, transport, path):
        current(payload, protocol, transport, path)
        extra = json.loads(payload.get("extra") or "{}")
        extra["scMaxConcurrentPosts"] = concurrent_posts
        payload["extra"] = json.dumps(extra, separators=(",", ":"))

    handlers[network] = preserve_extra
    try:
        conf.add(remark, str(listener["address"]), inbound, {"id": user_uuid, "flow": ""})
    finally:
        handlers[network] = current


def install_shared_render_hook(conf, user) -> None:
    """Append only listeners allowed by this user's effective panel inbounds."""
    if not _active(user):
        return
    user_uuid, source_tags = _user_identity(user)
    if not user_uuid or not source_tags:
        return
    policy = _load_policy()
    if policy is None or not _user_allowed(policy, getattr(user, "username", None)):
        return
    listeners = _eligible_listeners(policy, source_tags)
    if not listeners:
        return

    original_render = conf.render
    state = {"rendered": False}

    def render_with_shared():
        if not state["rendered"]:
            _add_listeners(conf, _listeners_for_exporter(conf, listeners), user_uuid)
            state["rendered"] = True
        return original_render()

    conf.render = render_with_shared
