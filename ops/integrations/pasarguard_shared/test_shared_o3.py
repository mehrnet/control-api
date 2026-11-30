from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path


ROOT = Path(__file__).resolve().parent
MODULE_PATH = ROOT / "shared_o3.py"


class ConfigValue:
    def __init__(self, **values):
        self.__dict__.update(values)


def load_adapter(monkeypatch):
    app = types.ModuleType("app")
    models = types.ModuleType("app.models")
    subscription = types.ModuleType("app.models.subscription")
    subscription.SubscriptionInboundData = ConfigValue
    subscription.TCPTransportConfig = ConfigValue
    subscription.TLSConfig = ConfigValue
    subscription.XHTTPTransportConfig = ConfigValue
    monkeypatch.setitem(sys.modules, "app", app)
    monkeypatch.setitem(sys.modules, "app.models", models)
    monkeypatch.setitem(sys.modules, "app.models.subscription", subscription)
    spec = importlib.util.spec_from_file_location("shared_o3_test_subject", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def render_shared_ss(monkeypatch, listener):
    module = load_adapter(monkeypatch)

    class Config:
        def __init__(self):
            self.entries = []

        def add(self, *args):
            self.entries.append(args)

    config = Config()
    user_uuid = "eb91cf88-2304-4ec2-b9d9-62620f16581d"
    module._add_listeners(config, [listener], user_uuid)
    return config.entries[0], user_uuid


def test_chacha_uses_one_per_user_password(monkeypatch):
    listener = {
        "id": "node/de/ss-8118", "tag": "o3-ss-8118", "protocol": "shadowsocks",
        "method": "chacha20-ietf-poly1305", "address": "192.0.2.10", "port": 8118,
        "remark": "DE4",
    }
    (remark, address, inbound, settings), _ = render_shared_ss(monkeypatch, listener)

    assert remark.startswith("👻 ")
    assert address == "192.0.2.10"
    assert inbound.is_2022 is False
    assert inbound.password == ""
    assert inbound.method == "chacha20-ietf-poly1305"
    assert settings["method"] == "chacha20-ietf-poly1305"
    assert settings["password"]
    assert ":" not in settings["password"]


def test_pilot_user_retains_legacy_shadowsocks_password(monkeypatch):
    listener = {
        "id": "node/de/ss-8118", "tag": "o3-ss-8118", "protocol": "shadowsocks",
        "method": "chacha20-ietf-poly1305", "address": "192.0.2.10", "port": 8118,
        "legacy_user_keys": {"eb91cf88-2304-4ec2-b9d9-62620f16581d": "legacy-password"},
    }
    (_, _, _, settings), _ = render_shared_ss(monkeypatch, listener)
    assert settings["password"] == "legacy-password"


def test_shadowsocks_2022_keeps_server_and_user_key_separate(monkeypatch):
    listener = {
        "id": "node/de/ss-8118", "tag": "o3-ss-8118", "protocol": "shadowsocks",
        "method": "2022-blake3-aes-256-gcm", "server_key": "server-key",
        "address": "192.0.2.10", "port": 8118, "remark": "DE4",
    }
    (_, _, inbound, settings), _ = render_shared_ss(monkeypatch, listener)

    assert inbound.is_2022 is True
    assert inbound.password == "server-key"
    assert settings["method"] == "2022-blake3-aes-256-gcm"
    assert settings["password"]
    assert ":" not in settings["password"]


def test_shadowsocks_2022_requires_a_server_key(monkeypatch):
    listener = {
        "id": "node/de/ss-8118", "tag": "o3-ss-8118", "protocol": "shadowsocks",
        "method": "2022-blake3-aes-256-gcm", "address": "192.0.2.10",
        "port": 8118, "remark": "DE4",
    }
    module = load_adapter(monkeypatch)

    try:
        module._shadowsocks_inbound(listener)
    except ValueError as error:
        assert "server key is missing" in str(error)
    else:
        raise AssertionError("missing Shadowsocks 2022 server key was accepted")


def test_reality_export_keeps_scalar_sni(monkeypatch):
    module = load_adapter(monkeypatch)
    inbound = module._vless_inbound({
        "id": "de4/reality-443", "tag": "shared-vless", "protocol": "vless",
        "address": "192.0.2.10", "port": 443, "sni": "graphs.4cdn.de",
        "public_key": "A" * 43, "short_id": "6ba85179e30d4fc2", "path": "/api/v2/metrics",
    })

    assert inbound.tls_config.sni == "graphs.4cdn.de"


def test_vless_tcp_export_preserves_custom_decryption_and_http_camouflage(monkeypatch):
    module = load_adapter(monkeypatch)

    class Config:
        def __init__(self):
            self.entries = []

        def add(self, *args):
            self.entries.append(args)

    config = Config()
    listener = {
        "id": "de4/tcp-http-80", "tag": "shared-vless-http", "protocol": "vless",
        "network": "tcp", "security": "none", "encryption": "mlkem-test-key",
        "header_type": "http", "address": "192.0.2.10", "port": 80,
        "path": "/api/v1/stream", "prefix": "", "remark": "DE4 · tcp-http-80",
    }
    module._add_listeners(config, [listener], "eb91cf88-2304-4ec2-b9d9-62620f16581d")

    remark, address, inbound, settings = config.entries[0]
    assert remark == "DE4 · tcp-http-80"
    assert address == "192.0.2.10"
    assert inbound.network == "tcp"
    assert inbound.tls_config.tls == "none"
    assert inbound.transport_config.header_type == "http"
    assert inbound.transport_config.request["path"] == ["/api/v1/stream"]
    assert inbound.transport_config.path == "/api/v1/stream"
    assert inbound.encryption == "mlkem-test-key"
    assert settings["id"] == "eb91cf88-2304-4ec2-b9d9-62620f16581d"


def test_custom_tcp_vless_is_filtered_from_non_xray_exporters(monkeypatch):
    module = load_adapter(monkeypatch)
    tcp_listener = {
        "id": "de4/tcp-http-80", "tag": "shared-vless-http", "protocol": "vless",
        "network": "tcp", "encryption": "mlkem-test-key", "header_type": "http",
        "address": "192.0.2.10", "port": 80, "path": "/api/v1/stream",
    }
    ss_listener = {
        "id": "de4/ss-8118", "tag": "shared-ss", "protocol": "shadowsocks",
        "method": "chacha20-ietf-poly1305", "address": "192.0.2.10", "port": 8118,
    }

    class ClashConfiguration:
        pass

    assert module._listeners_for_exporter(
        ClashConfiguration(), [tcp_listener, ss_listener],
    ) == [ss_listener]


def test_reality_link_preserves_requested_concurrent_posts(monkeypatch):
    module = load_adapter(monkeypatch)

    class LinkConfig:
        def __init__(self):
            self.entries = []
            self.transport_handlers = {"xhttp": self.transport_xhttp}

        @staticmethod
        def transport_xhttp(payload, protocol, transport, path):
            payload["path"] = path
            payload["extra"] = json.dumps({
                "scMaxEachPostBytes": transport.sc_max_each_post_bytes,
                "scMinPostsIntervalMs": transport.sc_min_posts_interval_ms,
            })

        def add(self, remark, address, inbound, settings):
            payload = {}
            self.transport_handlers[inbound.network](
                payload, inbound.protocol, inbound.transport_config,
                inbound.transport_config.path,
            )
            self.entries.append((remark, address, payload, settings))

    listener = {
        "id": "de4/reality-443", "tag": "shared-vless", "protocol": "vless",
        "address": "192.0.2.10", "port": 443, "sni": "graphs.4cdn.de",
        "public_key": "A" * 43, "short_id": "6ba85179e30d4fc2",
        "path": "/api/v2/metrics", "extra": {
            "scMaxEachPostBytes": "1000000", "scMaxConcurrentPosts": 100,
            "scMinPostsIntervalMs": "30", "noGRPCHeader": False,
        },
    }
    config = LinkConfig()
    original = config.transport_handlers["xhttp"]
    module._add_listeners(config, [listener], "eb91cf88-2304-4ec2-b9d9-62620f16581d")

    assert json.loads(config.entries[0][2]["extra"]) == {
        "scMaxEachPostBytes": "1000000",
        "scMinPostsIntervalMs": "30",
        "scMaxConcurrentPosts": 100,
        "noGRPCHeader": False,
    }
    assert config.transport_handlers["xhttp"] == original
