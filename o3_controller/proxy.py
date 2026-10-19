"""Validated, per-connection HTTP(S) and SOCKS proxy transports."""
from __future__ import annotations

import functools
import http.client
import http.cookiejar
import socket
import ssl
import urllib.parse
import urllib.request
from typing import Any

import socks


SUPPORTED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}


def normalize_proxy_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if len(raw) > 4096:
        raise ValueError("Proxy URL is too long")
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Proxy URL contains an invalid port") from exc
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_PROXY_SCHEMES:
        raise ValueError("Proxy URL must use http, https, socks5, or socks5h")
    if not parsed.hostname:
        raise ValueError("Proxy URL must include a hostname")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("Proxy URL cannot include a path, query, or fragment")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Proxy port must be between 1 and 65535")
    # Preserve the original escaped credentials while canonicalizing the scheme.
    return urllib.parse.urlunsplit((scheme, parsed.netloc, "", "", ""))


def proxy_hint(value: str | None) -> str:
    if not value:
        return "Direct"
    try:
        parsed = urllib.parse.urlsplit(value)
        default = 443 if parsed.scheme == "https" else 1080 if parsed.scheme.startswith("socks") else 80
        return f"{parsed.scheme.upper()} · {parsed.hostname}:{parsed.port or default}"
    except ValueError:
        return "Configured proxy"


def proxy_value(data: dict[str, Any], old: str | None = None) -> str:
    if data.get("clear_proxy") is True:
        return ""
    if "proxy_url" not in data or data.get("proxy_url") in (None, ""):
        return str(old or "")
    return normalize_proxy_url(data.get("proxy_url"))


def _socks_options(proxy_url: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(proxy_url)
    return {
        "proxy_type": socks.SOCKS5,
        "proxy_addr": parsed.hostname,
        "proxy_port": parsed.port or 1080,
        "proxy_username": urllib.parse.unquote(parsed.username) if parsed.username is not None else None,
        "proxy_password": urllib.parse.unquote(parsed.password) if parsed.password is not None else None,
        # Provider APIs commonly publish both A and AAAA records while a
        # provider-scoped proxy may only have IPv4 egress.  Resolving on the
        # controller can therefore hand the SOCKS server an unreachable IPv6
        # address.  Keep both accepted SOCKS spellings compatible, but always
        # let the proxy resolve the destination hostname.
        "proxy_rdns": True,
    }


class _CredentialOnlySocksSocket(socks.socksocket):
    """Offer only username/password when credentials were configured.

    Some residential SOCKS gateways incorrectly hang when a client offers
    both no-auth and username/password. Offering no-auth is also undesirable
    when an operator explicitly configured credentials.
    """
    def _SOCKS5_request(self, conn, cmd, dst):
        proxy_type, _addr, _port, _rdns, username, password = self.proxy
        if proxy_type != socks.SOCKS5 or not (username and password):
            return super()._SOCKS5_request(conn, cmd, dst)
        writer = conn.makefile("wb")
        reader = conn.makefile("rb", 0)
        try:
            writer.write(b"\x05\x01\x02")
            writer.flush()
            chosen = self._readall(reader, 2)
            if chosen != b"\x05\x02":
                raise socks.SOCKS5AuthError(
                    "SOCKS5 proxy rejected username/password authentication"
                )
            writer.write(
                b"\x01" + bytes((len(username),)) + username
                + bytes((len(password),)) + password
            )
            writer.flush()
            if self._readall(reader, 2) != b"\x01\x00":
                raise socks.SOCKS5AuthError("SOCKS5 authentication failed")
            writer.write(b"\x05" + cmd + b"\x00")
            resolved = self._write_SOCKS5_address(dst, writer)
            writer.flush()
            response = self._readall(reader, 3)
            if response[0:1] != b"\x05":
                raise socks.GeneralProxyError("SOCKS5 proxy server sent invalid data")
            status = int(response[1])
            if status != 0:
                error = socks.SOCKS5_ERRORS.get(status, "Unknown error")
                raise socks.SOCKS5Error(f"{status:#04x}: {error}")
            bound = self._read_SOCKS5_address(reader)
            socket.socket.settimeout(self, self._timeout)
            return resolved, bound
        finally:
            reader.close()
            writer.close()


def _create_socks_connection(destination: tuple[str, int], *, timeout: float | None,
                             proxy_url: str):
    options = _socks_options(proxy_url)
    sock = _CredentialOnlySocksSocket()
    sock.set_proxy(
        options["proxy_type"], options["proxy_addr"], options["proxy_port"],
        options["proxy_rdns"], options["proxy_username"], options["proxy_password"],
    )
    sock.settimeout(timeout)
    try:
        sock.connect(destination)
        return sock
    except Exception:
        sock.close()
        raise


class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, *, proxy_url: str, **kwargs: Any):
        self._o3_proxy_url = proxy_url
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        self.sock = _create_socks_connection(
            (self.host, self.port), timeout=self.timeout, proxy_url=self._o3_proxy_url,
        )
        if self._tunnel_host:
            self._tunnel()


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, *, proxy_url: str, **kwargs: Any):
        self._o3_proxy_url = proxy_url
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        self.sock = _create_socks_connection(
            (self.host, self.port), timeout=self.timeout, proxy_url=self._o3_proxy_url,
        )
        if self._tunnel_host:
            self._tunnel()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _SocksHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, proxy_url: str):
        super().__init__()
        self.connection = functools.partial(_SocksHTTPConnection, proxy_url=proxy_url)

    def http_open(self, request: urllib.request.Request):
        return self.do_open(self.connection, request)


class _SocksHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, proxy_url: str, context: ssl.SSLContext):
        super().__init__(context=context)
        self.connection = functools.partial(
            _SocksHTTPSConnection, proxy_url=proxy_url, context=context
        )

    def https_open(self, request: urllib.request.Request):
        return self.do_open(self.connection, request)


def build_proxy_opener(proxy_url: str | None = None, *,
                       context: ssl.SSLContext | None = None,
                       cookie_jar: http.cookiejar.CookieJar | None = None) -> urllib.request.OpenerDirector:
    normalized = normalize_proxy_url(proxy_url)
    context = context or ssl.create_default_context()
    handlers: list[Any] = []
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    if not normalized:
        # Explicitly disable process-level HTTP_PROXY/HTTPS_PROXY variables.
        handlers.extend((urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)))
    elif urllib.parse.urlsplit(normalized).scheme.startswith("socks"):
        handlers.extend((_SocksHTTPHandler(normalized), _SocksHTTPSHandler(normalized, context)))
    else:
        handlers.extend((
            urllib.request.ProxyHandler({"http": normalized, "https": normalized}),
            urllib.request.HTTPSHandler(context=context),
        ))
    return urllib.request.build_opener(*handlers)
