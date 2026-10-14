#!/usr/bin/env python3
from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def decode_subscription(payload: bytes) -> list[str]:
    text = payload.decode("utf-8", "replace").strip().lstrip("\ufeff")
    if "://" not in text:
        try:
            text = _b64decode("".join(text.split())).decode("utf-8", "replace")
        except (ValueError, UnicodeDecodeError):
            pass
    return [line.strip() for line in text.splitlines() if "://" in line]


def _stream_settings(query: dict[str, list[str]]) -> dict[str, Any]:
    first = lambda key, default="": str((query.get(key) or [default])[0])
    network = first("type", "tcp").lower()
    if network == "httpupgrade":
        network = "httpupgrade"
    security = first("security", "none").lower()
    host = first("host")
    path = urllib.parse.unquote(first("path", "/")) or "/"
    settings: dict[str, Any] = {"network": network, "security": security}
    if network == "ws":
        settings["wsSettings"] = {
            "path": path, "headers": ({"Host": host} if host else {}),
        }
    elif network in {"xhttp", "splithttp"}:
        xhttp: dict[str, Any] = {"path": path}
        if host:
            xhttp["host"] = host
        mode = first("mode")
        if mode:
            xhttp["mode"] = mode
        extra = first("extra")
        if extra:
            try:
                xhttp["extra"] = json.loads(urllib.parse.unquote(extra))
            except (TypeError, ValueError):
                pass
        settings["xhttpSettings"] = xhttp
        settings["network"] = "xhttp"
    elif network == "grpc":
        settings["grpcSettings"] = {
            "serviceName": first("serviceName") or path.lstrip("/"),
            "multiMode": first("mode") == "multi",
        }
    elif network == "httpupgrade":
        settings["httpupgradeSettings"] = {
            "path": path, "host": host,
        }
    elif network == "tcp":
        settings["tcpSettings"] = {
            "header": {"type": first("headerType", "none") or "none"},
        }
    sni = first("sni") or first("serverName") or host
    fingerprint = first("fp", "chrome")
    alpn = [part for part in first("alpn").split(",") if part]
    if security == "tls":
        tls: dict[str, Any] = {
            "serverName": sni, "fingerprint": fingerprint,
            "allowInsecure": first("allowInsecure", "0") in {"1", "true"},
        }
        if alpn:
            tls["alpn"] = alpn
        settings["tlsSettings"] = tls
    elif security == "reality":
        settings["realitySettings"] = {
            "serverName": sni, "fingerprint": fingerprint,
            "publicKey": first("pbk"), "shortId": first("sid"),
            "spiderX": urllib.parse.unquote(first("spx", "/")),
        }
    return settings


def endpoint_ignore_reason(host: str | None) -> str | None:
    """Explain why a decoded endpoint must be displayed but never executed."""
    value = str(host or "").strip().rstrip(".").lower()
    if value in {"", "localhost", "localhost.localdomain"}:
        return "local_endpoint"
    if value == "always.update.please":
        return "placeholder_endpoint"
    if value.endswith(".always.update.please"):
        return "placeholder_endpoint"
    try:
        if ipaddress.ip_address(value).is_loopback:
            return "loopback_endpoint"
    except ValueError:
        pass
    return None


def is_monitorable_endpoint(host: str | None) -> bool:
    """Return false for subscription metadata disguised as proxy links."""
    return endpoint_ignore_reason(host) is None


def _ignored_share_link(
    raw: str,
    *,
    protocol: str,
    remark: str,
    config_id: str,
    connection_id: str,
    reason: str,
    parsed: urllib.parse.SplitResult | None = None,
) -> dict[str, Any]:
    """Keep a delivered but non-executable subscription row visible."""
    host = ""
    port = 0
    transport = ""
    security = ""
    if parsed is not None:
        try:
            host = str(parsed.hostname or "")
            port = int(parsed.port or 0)
        except ValueError:
            pass
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        transport = str((query.get("type") or [""])[0]).lower()
        security = str((query.get("security") or [""])[0]).lower()
    return {
        "config_id": config_id,
        "connection_id": connection_id,
        "remark": remark,
        "protocol": protocol,
        "endpoint_host": host,
        "endpoint_port": port,
        "transport": transport,
        "security": security,
        "display_state": "ignored",
        "ignore_reason": reason,
        "status": "ignored",
    }


def parse_share_link(uri: str, *, include_ignored: bool = False) -> dict[str, Any] | None:
    raw = uri.strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        if not include_ignored:
            return None
        protocol = raw.split("://", 1)[0].lower()
        connection_id = hashlib.sha256(raw.split("#", 1)[0].encode()).hexdigest()[:16]
        return _ignored_share_link(
            raw, protocol=protocol, remark="",
            config_id=hashlib.sha256(raw.encode()).hexdigest()[:16],
            connection_id=connection_id, reason="invalid_configuration",
        )
    protocol = parsed.scheme.lower()
    remark = urllib.parse.unquote(parsed.fragment or "")
    # A connection can be rendered more than once with different labels.  The
    # canonical identity is deliberately fragment-free; callers assign a
    # display-row config_id after they know the subscription position.
    connection_id = hashlib.sha256(raw.split("#", 1)[0].encode()).hexdigest()[:16]
    config_id = hashlib.sha256(raw.encode()).hexdigest()[:16]
    if protocol == "vmess":
        try:
            payload = json.loads(_b64decode(raw[len("vmess://"):].split("#", 1)[0]))
            canonical_payload = {key: value for key, value in payload.items() if key != "ps"}
            connection_id = hashlib.sha256(
                ("vmess:" + json.dumps(
                    canonical_payload, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False,
                )).encode()
            ).hexdigest()[:16]
            host, port = str(payload["add"]), int(payload["port"])
            query = {
                "type": [str(payload.get("net") or "tcp")],
                "security": [str(payload.get("tls") or "none")],
                "sni": [str(payload.get("sni") or payload.get("host") or "")],
                "host": [str(payload.get("host") or "")],
                "path": [str(payload.get("path") or "/")],
                "fp": [str(payload.get("fp") or "chrome")],
                "alpn": [str(payload.get("alpn") or "")],
            }
            outbound = {
                "protocol": "vmess",
                "settings": {"vnext": [{"address": host, "port": port, "users": [{
                    "id": str(payload["id"]), "alterId": int(payload.get("aid") or 0),
                    "security": str(payload.get("scy") or "auto"),
                }]}]},
                "streamSettings": _stream_settings(query),
            }
            remark = remark or str(payload.get("ps") or "")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            if not include_ignored:
                return None
            return _ignored_share_link(
                raw, protocol=protocol, remark=remark, config_id=config_id,
                connection_id=connection_id, reason="invalid_configuration",
                parsed=parsed,
            )
    elif protocol in {"vless", "trojan"}:
        try:
            host, port = str(parsed.hostname), int(parsed.port or 443)
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if protocol == "vless":
                user: dict[str, Any] = {
                    "id": urllib.parse.unquote(parsed.username or ""),
                    "encryption": str((query.get("encryption") or ["none"])[0]),
                }
                flow = str((query.get("flow") or [""])[0])
                if flow:
                    user["flow"] = flow
                settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}
            else:
                settings = {"servers": [{
                    "address": host, "port": port,
                    "password": urllib.parse.unquote(parsed.username or ""),
                }]}
            outbound = {
                "protocol": protocol, "settings": settings,
                "streamSettings": _stream_settings(query),
            }
        except (TypeError, ValueError):
            if not include_ignored:
                return None
            return _ignored_share_link(
                raw, protocol=protocol, remark=remark, config_id=config_id,
                connection_id=connection_id, reason="invalid_configuration",
                parsed=parsed,
            )
    elif protocol == "ss":
        value = raw[len("ss://"):].split("#", 1)[0]
        try:
            if "@" not in value:
                value = _b64decode(value).decode()
            credentials, endpoint = value.rsplit("@", 1)
            if ":" not in credentials:
                credentials = _b64decode(credentials).decode()
            method, password = credentials.split(":", 1)
            endpoint_parsed = urllib.parse.urlsplit("//" + endpoint)
            host, port = str(endpoint_parsed.hostname), int(endpoint_parsed.port or 8388)
            outbound = {"protocol": "shadowsocks", "settings": {"servers": [{
                "address": host, "port": port, "method": method,
                "password": urllib.parse.unquote(password),
            }]}}
        except (TypeError, ValueError, UnicodeDecodeError):
            if not include_ignored:
                return None
            return _ignored_share_link(
                raw, protocol=protocol, remark=remark, config_id=config_id,
                connection_id=connection_id, reason="invalid_configuration",
                parsed=parsed,
            )
    else:
        if not include_ignored:
            return None
        return _ignored_share_link(
            raw, protocol=protocol, remark=remark, config_id=config_id,
            connection_id=connection_id, reason="unsupported_protocol",
            parsed=parsed,
        )
    stream = outbound.get("streamSettings") or {}
    transport = str(stream.get("network") or "").lower()
    security = str(stream.get("security") or "").lower()
    ignore_reason = endpoint_ignore_reason(host)
    if ignore_reason:
        if not include_ignored:
            return None
        return {
            "config_id": config_id, "connection_id": connection_id,
            "remark": remark, "protocol": protocol,
            "endpoint_host": host, "endpoint_port": port,
            "transport": transport, "security": security,
            "display_state": "ignored", "ignore_reason": ignore_reason,
            "status": "ignored",
        }
    outbound["tag"] = "out-" + connection_id
    return {
        "config_id": config_id, "connection_id": connection_id,
        "remark": remark, "protocol": protocol,
        "endpoint_host": host, "endpoint_port": port, "outbound": outbound,
        "transport": transport, "security": security,
    }


def _reserve_ports(total: int) -> list[int]:
    sockets = []
    ports = []
    try:
        for _ in range(total):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
            ports.append(int(sock.getsockname()[1]))
    finally:
        for sock in sockets:
            sock.close()
    return ports


def _socks_connect(proxy_port: int, host: str, port: int, timeout: float) -> socket.socket:
    def recv_exact(sock: socket.socket, length: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < length:
            chunk = sock.recv(length - len(chunks))
            if not chunk:
                raise OSError("SOCKS reply ended early")
            chunks.extend(chunk)
        return bytes(chunks)

    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout)
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise OSError("SOCKS authentication negotiation failed")
    encoded = host.encode("idna")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port))
    reply = recv_exact(sock, 4)
    if len(reply) != 4 or reply[1] != 0:
        raise OSError(f"SOCKS connect failed with code {reply[1] if len(reply) > 1 else -1}")
    address_type = reply[3]
    if address_type == 1:
        remaining = 4
    elif address_type == 4:
        remaining = 16
    elif address_type == 3:
        remaining = recv_exact(sock, 1)[0]
    else:
        raise OSError("SOCKS returned an invalid address type")
    recv_exact(sock, remaining + 2)
    return sock


def _https_ttfb(proxy_port: int, url: str, timeout: float = 12.0) -> float:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    started = time.monotonic()
    raw = _socks_connect(proxy_port, host, port, timeout)
    context = ssl.create_default_context()
    with context.wrap_socket(raw, server_hostname=host) as sock:
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        sock.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: O3-Probe/1\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n".encode()
        )
        first = sock.recv(256)
    elapsed = round((time.monotonic() - started) * 1000, 2)
    if not first.startswith(b"HTTP/"):
        raise OSError("target returned a non-HTTP response")
    try:
        status = int(first.split(b" ", 2)[1])
    except (IndexError, ValueError) as exc:
        raise OSError("target returned an invalid HTTP status") from exc
    if not 200 <= status < 400:
        raise OSError(f"target returned HTTP {status}")
    return elapsed


def build_probe_runtime(configs: list[dict[str, Any]], ports: list[int]) -> dict[str, Any]:
    inbounds = []
    outbounds = []
    rules = []
    for index, (row, port) in enumerate(zip(configs, ports)):
        # The same share link can intentionally appear in multiple monitored
        # panels. Runtime tags are process-local and must remain unique even
        # when the stable per-panel config identity is duplicated.
        inbound_tag = f"probe-{index}-{row['config_id']}"
        outbound = copy.deepcopy(row["outbound"])
        outbound["tag"] = f"out-{index}-{row['config_id']}"
        inbounds.append({
            "tag": inbound_tag, "listen": "127.0.0.1", "port": port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
        })
        outbounds.append(outbound)
        rules.append({
            "type": "field", "inboundTag": [inbound_tag],
            "outboundTag": outbound["tag"],
        })
    return {
        "log": {"loglevel": "none"}, "inbounds": inbounds,
        "outbounds": outbounds + [{"tag": "blocked", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def _probe_unique_configs(configs: list[dict[str, Any]], targets: list[str], xray_bin: str,
                          *, workers: int = 32) -> list[dict[str, Any]]:
    configs = configs[:500]
    if not configs:
        return []
    if not os.path.isfile(xray_bin) or not os.access(xray_bin, os.X_OK):
        return [{
            **{key: row[key] for key in ("panel_id", "config_id", "connection_id",
                                         "remark", "protocol", "transport", "security",
                                         "endpoint_host", "endpoint_port",
                                         "subscription_index") if key in row},
            "status": "unavailable", "error": "Xray probe binary is unavailable",
        } for row in configs]
    ports = _reserve_ports(len(configs))
    runtime = build_probe_runtime(configs, ports)
    with tempfile.TemporaryDirectory(prefix="o3-xray-probe-") as temp:
        path = os.path.join(temp, "config.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(runtime, handle, separators=(",", ":"))
        process = subprocess.Popen(
            [xray_bin, "run", "-c", path], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("Xray probe runtime exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", ports[0]), .2):
                        break
                except OSError:
                    time.sleep(.1)

            def test(index: int) -> dict[str, Any]:
                row, port = configs[index], ports[index]
                result = {
                    **{key: row[key] for key in ("panel_id", "config_id", "connection_id",
                                                 "remark", "protocol", "transport", "security",
                                                 "endpoint_host", "endpoint_port",
                                                 "subscription_index") if key in row},
                }
                attempts = []
                ordered_targets = [
                    targets[(index + offset) % len(targets)]
                    for offset in range(len(targets))
                ]
                for target in ordered_targets:
                    try:
                        cold_ttfb = _https_ttfb(port, target)
                        warm_ttfb = _https_ttfb(port, target)
                        result.update({
                            "target_url": target,
                            "cold_ttfb_ms": cold_ttfb,
                            "warm_ttfb_ms": warm_ttfb,
                            "status": "ok",
                        })
                        if attempts:
                            result["target_attempts"] = attempts
                        break
                    except (OSError, ssl.SSLError, TimeoutError) as exc:
                        attempts.append({
                            "target_url": target,
                            "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                        })
                else:
                    result["target_url"] = ordered_targets[-1]
                    result["status"] = "failed"
                    result["error"] = attempts[-1]["error"]
                    result["target_attempts"] = attempts
                return result

            results = []
            with ThreadPoolExecutor(max_workers=min(workers, len(configs))) as pool:
                futures = [pool.submit(test, index) for index in range(len(configs))]
                for future in as_completed(futures):
                    results.append(future.result())
            return sorted(results, key=lambda row: (
                str(row.get("panel_id") or ""),
                int(row.get("subscription_index") or 0),
                str(row.get("config_id") or ""),
            ))
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()


def probe_configs(configs: list[dict[str, Any]], targets: list[str], xray_bin: str,
                  *, workers: int = 32) -> list[dict[str, Any]]:
    """Probe canonical connections once and fan results out to display rows."""
    display_rows = configs[:500]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    probe_rows: list[dict[str, Any]] = []
    for row in display_rows:
        connection_id = str(row.get("connection_id") or row.get("config_id") or "")
        key = (str(row.get("panel_id") or ""), connection_id)
        if key not in groups:
            groups[key] = []
            canonical = {**row, "config_id": connection_id, "connection_id": connection_id}
            probe_rows.append(canonical)
        groups[key].append(row)
    outcomes = _probe_unique_configs(probe_rows, targets, xray_bin, workers=workers)
    by_connection = {
        (str(row.get("panel_id") or ""), str(row.get("connection_id") or row.get("config_id") or "")): row
        for row in outcomes
    }
    results: list[dict[str, Any]] = []
    for row in display_rows:
        connection_id = str(row.get("connection_id") or row.get("config_id") or "")
        outcome = by_connection.get((str(row.get("panel_id") or ""), connection_id), {})
        result = {
            key: value for key, value in outcome.items()
            if key not in {"config_id", "remark", "subscription_index"}
        }
        result.update({
            key: row[key] for key in (
                "panel_id", "config_id", "connection_id", "remark", "protocol",
                "transport", "security", "endpoint_host", "endpoint_port",
                "subscription_index",
            ) if key in row
        })
        results.append(result)
    return sorted(results, key=lambda row: (
        str(row.get("panel_id") or ""),
        int(row.get("subscription_index") or 0),
        str(row.get("config_id") or ""),
    ))
