"""Render user-scoped links for the agent-managed shared O3 listeners."""
from __future__ import annotations

import base64
from contextvars import ContextVar
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode, unquote, urlsplit


DEFAULT_CONFIG = "/code/app/subscription/o3_shared_public.json"
_CURRENT_SUBSCRIPTION: ContextVar[tuple[str, str, set[str]] | None] = ContextVar(
    "o3_shared_subscription", default=None,
)


def load_policy(path: str | None = None) -> dict | None:
    config = Path(path or os.environ.get("O3_SHARED_SUBSCRIPTION_CONFIG", DEFAULT_CONFIG))
    if not config.is_file():
        return None
    policy = json.loads(config.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise ValueError("shared O3 subscription policy must be an object")
    return policy


def _user_allowed(policy: dict, username: str | None) -> bool:
    allowlist = policy.get("user_allowlist")
    if allowlist is None:
        return True
    if (not isinstance(allowlist, list)
            or any(not isinstance(name, str) or not name for name in allowlist)
            or len(allowlist) != len(set(allowlist))):
        raise ValueError("invalid shared O3 subscription username allowlist")
    return bool(username) and username in allowlist


def user_identity(user) -> tuple[str | None, set[str]]:
    proxies = getattr(user, "proxies", {}) or {}
    vless = next((value for key, value in proxies.items()
                  if str(getattr(key, "value", key)).lower() == "vless"), None)
    credential = getattr(vless, "id", None) if vless is not None else None
    if isinstance(vless, dict):
        credential = vless.get("id")
    inbounds = getattr(user, "inbounds", {}) or {}
    selected = set()
    for protocol, tags in inbounds.items():
        if str(getattr(protocol, "value", protocol)).lower() == "vless":
            if isinstance(tags, (list, tuple, set)):
                selected.update(str(tag) for tag in tags if isinstance(tag, str))
    return (str(credential) if credential else None), selected


def _user_key(tag: str, user_uuid: str) -> str:
    try:
        credential = uuid.UUID(user_uuid)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("invalid user UUID for shared O3 Shadowsocks link") from None
    material = b"o3-shared-ss-v1\0" + tag.encode() + b"\0" + credential.bytes
    return base64.b64encode(hashlib.sha256(material).digest()).decode("ascii")


def _listener_user_key(listener: dict, user_uuid: str) -> str:
    # A migrated listener can retain its previous passwords while clients
    # gradually replace the subscriptions issued by the pilot.
    overrides = listener.get("legacy_user_keys") or {}
    if not isinstance(overrides, dict):
        raise ValueError("invalid shared Shadowsocks legacy key map")
    password = overrides.get(user_uuid)
    if password is not None:
        if not isinstance(password, str) or not password:
            raise ValueError("invalid shared Shadowsocks legacy key")
        return password
    return _user_key(str(listener["tag"]), user_uuid)


def _endpoint_host(address: str) -> str:
    if ":" in address and not address.startswith("["):
        return f"[{address}]"
    return address


def _with_prefix(prefix: str, remark: str) -> str:
    return remark if remark.startswith(prefix) else prefix + remark


def eligible_listeners(policy: dict, selected_source_tags: set[str]) -> list[dict]:
    listeners = policy.get("listeners")
    if not isinstance(listeners, list):
        return []
    result = []
    seen = set()
    for listener in listeners:
        if not isinstance(listener, dict):
            raise ValueError("shared O3 subscription listener must be an object")
        listener_id = listener.get("id")
        source_tags = listener.get("source_tags")
        if (not isinstance(listener_id, str) or not listener_id or listener_id in seen
                or not isinstance(source_tags, list) or not source_tags
                or any(not isinstance(tag, str) or not tag for tag in source_tags)):
            raise ValueError("invalid shared O3 subscription listener policy")
        seen.add(listener_id)
        if selected_source_tags.intersection(source_tags):
            result.append(listener)
    return result


def _vless_link(listener: dict, user_uuid: str) -> str:
    network = listener.get("network", "xhttp")
    if network == "tcp":
        params = {
            "encryption": listener["encryption"], "security": "none",
            "type": "tcp", "headerType": listener.get("header_type", "http"),
            "path": listener["path"],
        }
    elif network == "xhttp":
        params = {
            "encryption": "none", "security": "reality", "type": "xhttp",
            "sni": listener["sni"], "fp": listener.get("fingerprint", "chrome"),
            "pbk": listener["public_key"], "sid": listener["short_id"],
            "path": listener["path"], "mode": listener.get("mode", "auto"),
        }
        if listener.get("alpn"):
            params["alpn"] = listener["alpn"]
        if listener.get("host"):
            params["host"] = listener["host"]
        extra = listener.get("extra")
        if extra:
            params["extra"] = json.dumps(extra, separators=(",", ":"), ensure_ascii=False)
    else:
        raise ValueError("unsupported shared VLESS network")
    prefix = listener.get("prefix", "🌐 " if network == "xhttp" else "")
    remark = quote(_with_prefix(str(prefix), str(listener.get("remark") or listener["id"])), safe="")
    return (f"vless://{user_uuid}@{_endpoint_host(listener['address'])}:{int(listener['port'])}?"
            f"{urlencode(params)}#{remark}")


def _shadowsocks_link(listener: dict, user_uuid: str) -> str:
    method = str(listener["method"])
    user_key = _listener_user_key(listener, user_uuid)
    if method.startswith("2022-"):
        server_key = str(listener.get("server_key") or "")
        if not server_key:
            raise ValueError("shared Shadowsocks 2022 server key is missing")
        password = f"{server_key}:{user_key}"
    else:
        password = user_key
    credential = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
    remark = quote(_with_prefix("👻 ", str(listener.get("remark") or listener["id"])), safe="")
    return (f"ss://{credential}@{_endpoint_host(listener['address'])}:"
            f"{int(listener['port'])}#{remark}")


def shared_links(lines, username, user_uuid=None, selected_source_tags=None):
    """Append eligible fleet listeners; retain support for the original canary map."""
    policy = load_policy()
    if policy is None:
        return lines
    if isinstance(policy.get("users"), dict):
        enrollment = policy["users"].get(username)
        if enrollment:
            return render_canary_links(lines, policy, enrollment)
    if not _user_allowed(policy, username):
        return lines
    if not user_uuid or not selected_source_tags:
        return lines
    selected = {tag for tag in selected_source_tags if isinstance(tag, str)}
    result = list(lines)
    for listener in eligible_listeners(policy, selected):
        if listener.get("protocol") == "vless":
            link = _vless_link(listener, user_uuid)
        elif listener.get("protocol") == "shadowsocks":
            link = _shadowsocks_link(listener, user_uuid)
        else:
            raise ValueError("unsupported shared O3 subscription protocol")
        if link not in result:
            result.append(link)
    return result


def shared_json_configs(user_uuid: str | None, selected_source_tags: set[str],
                        username: str | None = None) -> list[dict]:
    """Build V2Ray JSON configs with the same parameters as the share links."""
    policy = load_policy()
    if policy is None or not user_uuid or not _user_allowed(policy, username):
        return []
    listeners = eligible_listeners(policy, selected_source_tags)
    if not listeners:
        return []
    from app.subscription.v2ray import V2rayJsonConfig

    config = V2rayJsonConfig()
    for listener in listeners:
        protocol = listener.get("protocol")
        if protocol == "vless":
            inbound = _shared_vless_inbound(listener)
            settings = {"id": user_uuid, "flow": ""}
        elif protocol == "shadowsocks":
            inbound = {
                "protocol": "shadowsocks", "port": int(listener["port"]),
                "network": "tcp", "tls": "none", "header_type": "none",
                "fragment_setting": "", "noise_setting": "", "path": "",
                "sni": "", "host": "", "fp": "", "pbk": "", "sid": "",
                "spx": "", "alpn": "", "mux_enable": False,
                "random_user_agent": False,
            }
            method = str(listener["method"])
            password = _listener_user_key(listener, user_uuid)
            if method.startswith("2022-"):
                password = f"{listener['server_key']}:{password}"
            settings = {"password": password, "method": method}
        else:
            continue
        before = len(config.config)
        config.add(str(listener.get("remark") or listener["id"]), listener["address"], inbound, settings)
        if listener.get("protocol") == "vless" and listener.get("network") == "tcp":
            _set_v2ray_json_encryption(config, before, listener, user_uuid)
    return config.config


def render_canary_links(lines, policy, enrollment):
    """Compatibility with the old isolated DE4 canary subscription format."""
    for line in lines:
        parsed = urlsplit(line)
        if (parsed.scheme == "vless" and parsed.hostname == policy["address"]
                and parsed.port == policy["legacy_port"] and parsed.username == enrollment["uuid"]):
            break
    else:
        return lines
    result = list(lines)
    for port in enrollment["ports"]:
        params = policy["params"][str(port)]
        label = unquote(parsed.fragment) + (" · TCP" if port == 80 else " · REALITY")
        if port == 443:
            label = "🌐 " + label
        result.append(f"vless://{parsed.username}@{parsed.hostname}:{port}?"
                      + urlencode(params) + "#" + quote(label, safe=""))
    password = enrollment.get("shadowsocks_password")
    if password and 443 in enrollment["ports"]:
        method = policy["shadowsocks_method"]
        credential = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        label = quote("👻 " + unquote(parsed.fragment) + " · Shadowsocks", safe="")
        result.append(f"ss://{credential}@{parsed.hostname}:8118#{label}")
    return result


def _protocol_name(value) -> str:
    return str(getattr(value, "value", value)).lower()


def _subscription_identity(proxies, inbounds) -> tuple[str | None, set[str]]:
    user_uuid = None
    for protocol, credentials in (proxies or {}).items():
        if _protocol_name(protocol) != "vless":
            continue
        value = credentials.get("id") if isinstance(credentials, dict) else getattr(credentials, "id", None)
        try:
            user_uuid = str(uuid.UUID(str(value))) if value else None
        except (ValueError, TypeError, AttributeError):
            user_uuid = None
        break

    source_tags = set()
    for protocol, tags in (inbounds or {}).items():
        if _protocol_name(protocol) != "vless" or not isinstance(tags, (list, tuple, set)):
            continue
        source_tags.update(tag for tag in tags if isinstance(tag, str) and tag)
    return user_uuid, source_tags


def _subscription_is_active(extra_data: dict) -> bool:
    status = _protocol_name(extra_data.get("status", ""))
    if status not in {"active", "on_hold"} or extra_data.get("is_locked", False):
        return False
    data_limit = int(extra_data.get("data_limit") or 0)
    if data_limit > 0 and int(extra_data.get("used_traffic") or 0) >= data_limit:
        return False
    expire = extra_data.get("expire")
    if status != "on_hold" and isinstance(expire, (int, float)) and expire > 0 and expire <= time.time():
        return False
    return True


def _current_user_context(user) -> tuple[str, str, set[str]] | None:
    extra_data = user.model_dump() if hasattr(user, "model_dump") else getattr(user, "__dict__", {})
    if not isinstance(extra_data, dict) or not _subscription_is_active(extra_data):
        return None
    user_uuid, source_tags = _subscription_identity(
        getattr(user, "proxies", None) or extra_data.get("proxies"),
        getattr(user, "inbounds", None) or extra_data.get("inbounds"),
    )
    if not user_uuid or not source_tags:
        return None
    return str(extra_data.get("username") or getattr(user, "username", "")), user_uuid, source_tags


def _shared_vless_inbound(listener: dict) -> dict:
    network = listener.get("network", "xhttp")
    if network == "tcp":
        return {
            "protocol": "vless", "port": int(listener["port"]),
            "network": "tcp", "tls": "none", "header_type": listener.get("header_type", "http"),
            "fragment_setting": "", "noise_setting": "", "path": listener["path"],
            "sni": "", "host": "", "fp": "", "pbk": "", "sid": "", "spx": "",
            "alpn": "", "encryption": listener["encryption"], "mux_enable": False,
            "random_user_agent": False,
        }
    if network != "xhttp":
        raise ValueError("unsupported shared VLESS network")
    extra = listener.get("extra") or {}
    return {
        "protocol": "vless", "port": int(listener["port"]), "network": "xhttp",
        "tls": "reality", "header_type": "none", "fragment_setting": "",
        "noise_setting": "", "path": str(listener["path"]),
        "sni": str(listener["sni"]), "host": str(listener.get("host") or ""),
        "fp": str(listener.get("fingerprint") or "chrome"),
        "pbk": str(listener["public_key"]), "sid": str(listener["short_id"]),
        "spx": str(listener.get("spider_x") or ""), "alpn": listener.get("alpn") or "",
        "ais": False, "mux_enable": False, "random_user_agent": False,
        "scMaxEachPostBytes": extra.get("scMaxEachPostBytes", "1000000"),
        "scMaxConcurrentPosts": extra.get("scMaxConcurrentPosts", 100),
        "scMinPostsIntervalMs": extra.get("scMinPostsIntervalMs", "30"),
        "xPaddingBytes": extra.get("xPaddingBytes", "50-250"),
        "encryption": "none",
        "noGRPCHeader": extra.get("noGRPCHeader", False),
        "xmux": extra.get("xmux") or {}, "mode": str(listener.get("mode") or "auto"),
        "keepAlivePeriod": extra.get("keepAlivePeriod", 0),
    }


def _shared_vless_config(listener: dict, user_uuid: str) -> tuple[str, str, dict, dict]:
    inbound = _shared_vless_inbound(listener)
    network = listener.get("network", "xhttp")
    prefix = listener.get("prefix", "🌐 " if network == "xhttp" else "")
    return (
        _with_prefix(str(prefix), str(listener.get("remark") or listener["id"])),
        str(listener["address"]), inbound, {"id": user_uuid, "flow": ""},
    )


def _set_v2ray_json_encryption(conf, start: int, listener: dict, user_uuid: str) -> None:
    if conf.__class__.__name__ != "V2rayJsonConfig":
        return
    found = False
    for document in conf.config[start:]:
        for outbound in document.get("outbounds", []):
            if outbound.get("protocol") != "vless":
                continue
            settings = outbound.get("settings") or {}
            for server in settings.get("vnext", []):
                if (server.get("address") != listener["address"]
                        or int(server.get("port", 0)) != int(listener["port"])):
                    continue
                for user in server.get("users", []):
                    if user.get("id") == user_uuid:
                        user["encryption"] = listener["encryption"]
                        found = True
    if not found:
        raise ValueError("Marzban JSON exporter did not expose the shared VLESS/TCP outbound")


def _shared_shadowsocks_config(listener: dict, user_uuid: str) -> tuple[str, str, dict, dict]:
    method = str(listener["method"])
    password = _listener_user_key(listener, user_uuid)
    if method.startswith("2022-"):
        server_key = str(listener.get("server_key") or "")
        if not server_key:
            raise ValueError("shared Shadowsocks 2022 server key is missing")
        password = f"{server_key}:{password}"
    inbound = {
        "protocol": "shadowsocks", "port": int(listener["port"]), "network": "tcp",
        "tls": "none", "header_type": "none", "fragment_setting": "",
        "noise_setting": "", "path": "", "sni": "", "host": "", "alpn": "",
        "fp": "", "pbk": "", "sid": "", "spx": "", "ais": False,
        "mux_enable": False, "random_user_agent": False,
    }
    return (
        _with_prefix("👻 ", str(listener.get("remark") or listener["id"])),
        str(listener["address"]), inbound, {"method": method, "password": password},
    )


def _append_shared_to_config(conf, user_uuid: str, source_tags: set[str],
                             username: str | None = None) -> None:
    policy = load_policy()
    if policy is None or not _user_allowed(policy, username):
        return
    for listener in eligible_listeners(policy, source_tags):
        protocol = listener.get("protocol")
        # XHTTP and raw-TCP VLESS settings are not portable to Marzban's
        # Clash/sing-box/Outline renderers. Those formats still receive SS;
        # VLESS shared listeners are emitted by the link and Xray JSON paths.
        if protocol == "vless" and conf.__class__.__name__ != "V2rayJsonConfig":
            continue
        if protocol == "vless":
            values = _shared_vless_config(listener, user_uuid)
        elif protocol == "shadowsocks":
            values = _shared_shadowsocks_config(listener, user_uuid)
        else:
            raise ValueError("unsupported O3 shared subscription protocol")
        before = len(getattr(conf, "config", []))
        conf.add(remark=values[0], address=values[1], inbound=values[2], settings=values[3])
        if protocol == "vless" and listener.get("network") == "tcp":
            _set_v2ray_json_encryption(conf, before, listener, user_uuid)


def install_shared_render_hook(namespace: dict) -> None:
    """Patch Marzban's subscription rendering functions once at module import."""
    if namespace.get("_o3_shared_hook_installed"):
        return
    original_process = namespace.get("process_inbounds_and_tags")
    original_links = namespace.get("generate_v2ray_links")
    original_generate = namespace.get("generate_subscription")
    if not all(callable(item) for item in (original_process, original_links, original_generate)):
        raise RuntimeError("unsupported Marzban subscription exporter")

    def process_with_shared(inbounds, proxies, format_variables, conf, reverse=False):
        if conf.__class__.__name__ == "V2rayShareLink":
            return original_process(inbounds, proxies, format_variables, conf, reverse)
        original_render = conf.render
        rendered = False

        def render_with_shared(*args, **kwargs):
            nonlocal rendered
            context = _CURRENT_SUBSCRIPTION.get()
            if not rendered and context:
                _append_shared_to_config(conf, context[1], context[2], context[0])
                rendered = True
            return original_render(*args, **kwargs)

        conf.render = render_with_shared
        return original_process(inbounds, proxies, format_variables, conf, reverse)

    def links_with_shared(proxies, inbounds, extra_data, reverse):
        lines = original_links(proxies, inbounds, extra_data, reverse)
        if _subscription_is_active(extra_data):
            user_uuid, source_tags = _subscription_identity(proxies, inbounds)
            if user_uuid and source_tags:
                username = str(extra_data.get("username") or "")
                return shared_links(lines, username, user_uuid, source_tags)
        return lines

    def generate_with_shared(*args, **kwargs):
        user = kwargs.get("user") or (args[0] if args else None)
        context = _current_user_context(user) if user is not None else None
        token = _CURRENT_SUBSCRIPTION.set(context)
        try:
            return original_generate(*args, **kwargs)
        finally:
            _CURRENT_SUBSCRIPTION.reset(token)

    namespace["process_inbounds_and_tags"] = process_with_shared
    namespace["generate_v2ray_links"] = links_with_shared
    namespace["generate_subscription"] = generate_with_shared
    namespace["_o3_shared_hook_installed"] = True
