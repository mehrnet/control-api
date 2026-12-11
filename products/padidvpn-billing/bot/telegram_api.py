"""API endpoint configuration for Telegram bots hosted on the controller."""

from ipaddress import ip_address
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener


CLOUD_API_BASE = "https://api.telegram.org"


def is_loopback(host):
    if not host or "%" in host:
        return False
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def api_base(value):
    value = value.strip().rstrip("/")
    if value == CLOUD_API_BASE:
        return value
    endpoint = urlsplit(value)
    if (endpoint.scheme not in {"http", "https"} or not is_loopback(endpoint.hostname)
            or endpoint.username is not None or not endpoint.port
            or endpoint.path or "?" in value or "#" in value):
        raise ValueError("Expected a Telegram API origin with a loopback address and port")
    return value


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = build_opener(ProxyHandler({}), NoRedirects())
