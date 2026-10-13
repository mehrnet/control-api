"""Validated, per-connection HTTP(S) and SOCKS proxy transports."""
from __future__ import annotations

import functools
import http.client
import http.cookiejar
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


class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, *, proxy_url: str, **kwargs: Any):
        self._o3_proxy_url = proxy_url
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        self.sock = socks.create_connection(
            (self.host, self.port), timeout=self.timeout, **_socks_options(self._o3_proxy_url)
        )
        if self._tunnel_host:
            self._tunnel()


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, *, proxy_url: str, **kwargs: Any):
        self._o3_proxy_url = proxy_url
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        self.sock = socks.create_connection(
            (self.host, self.port), timeout=self.timeout, **_socks_options(self._o3_proxy_url)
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
