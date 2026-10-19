import socket
import threading
import urllib.request

import pytest

from o3_controller.proxy import (
    _create_socks_connection,
    _socks_options,
    build_proxy_opener,
    normalize_proxy_url,
    proxy_hint,
    proxy_value,
)


@pytest.mark.parametrize("url", [
    "http://user:pass@example.com:8080",
    "https://example.com",
    "socks5://user:pass@example.com:1080",
    "socks5h://example.com:1080",
])
def test_supported_proxy_urls(url):
    assert normalize_proxy_url(url) == url


@pytest.mark.parametrize("url", [
    "ftp://example.com", "example.com:1080", "socks5://", "http://example.com/path",
    "https://example.com?q=1", "socks5h://example.com:70000",
])
def test_invalid_proxy_urls_are_rejected(url):
    with pytest.raises(ValueError):
        normalize_proxy_url(url)


def test_blank_update_preserves_and_explicit_clear_removes_proxy():
    old = "socks5h://user:secret@example.com:1080"
    assert proxy_value({}, old) == old
    assert proxy_value({"proxy_url": ""}, old) == old
    assert proxy_value({"clear_proxy": True}, old) == ""
    assert proxy_hint(old) == "SOCKS5H · example.com:1080"
    assert "secret" not in proxy_hint(old)


def test_direct_opener_disables_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    ambient = urllib.request.build_opener()
    assert any(isinstance(item, urllib.request.ProxyHandler) for item in ambient.handlers)
    opener = build_proxy_opener()
    # An empty ProxyHandler suppresses urllib's default environment-aware
    # handler and is itself omitted because it has no protocol methods.
    assert not any(isinstance(item, urllib.request.ProxyHandler) for item in opener.handlers)


def test_socks_opener_does_not_expose_credentials_in_handler_repr():
    opener = build_proxy_opener("socks5h://user:secret@example.com:1080")
    assert "secret" not in repr(opener.handlers)


@pytest.mark.parametrize("scheme", ["socks5", "socks5h"])
def test_socks_provider_connections_always_use_remote_dns(scheme):
    assert _socks_options(f"{scheme}://proxy.example:1080")["proxy_rdns"] is True


def test_authenticated_socks_offers_only_password_authentication():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    greeting = []

    def serve():
        connection, _ = listener.accept()
        with connection:
            greeting.append(connection.recv(3))
            connection.sendall(b"\x05\x02")
            auth = connection.recv(512)
            assert auth.startswith(b"\x01\x04user\x06secret")
            connection.sendall(b"\x01\x00")
            request = connection.recv(512)
            assert request.startswith(b"\x05\x01\x00\x03")
            connection.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

    worker = threading.Thread(target=serve)
    worker.start()
    port = listener.getsockname()[1]
    connection = _create_socks_connection(
        ("example.test", 443), timeout=2,
        proxy_url=f"socks5h://user:secret@127.0.0.1:{port}",
    )
    connection.close()
    worker.join(2)
    listener.close()
    assert greeting == [b"\x05\x01\x02"]
