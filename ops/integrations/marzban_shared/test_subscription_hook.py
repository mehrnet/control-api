from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent
HOOK_PATH = ROOT.parents[2] / "legacy/o3-agent/shared-node/subscription_links.py"


def load_hook():
    spec = importlib.util.spec_from_file_location("o3_shared_subscription_hook_test", HOOK_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class User:
    def __init__(self, status="active"):
        self.username = "canary"
        self.status = status
        self.is_locked = False
        self.data_limit = 0
        self.used_traffic = 0
        self.expire = 0
        self.proxies = {"vless": {"id": "eb91cf88-2304-4ec2-b9d9-62620f16581d"}}
        self.inbounds = {"vless": ["panel-vless-tag"]}

    def model_dump(self):
        return self.__dict__


class FakeConfig:
    def __init__(self):
        self.entries = []

    def add(self, **values):
        self.entries.append(values)

    def render(self, reverse=False):
        return list(reversed(self.entries)) if reverse else list(self.entries)


class V2rayShareLink(FakeConfig):
    def add(self, remark, address, inbound, settings):
        self.entries.append(f"panel://{address}#{remark}")


class V2rayJsonConfig(FakeConfig):
    def __init__(self):
        super().__init__()
        self.config = []

    def add(self, remark, address, inbound, settings):
        super().add(remark=remark, address=address, inbound=inbound, settings=settings)
        if not inbound:
            outbound = None
        elif inbound["protocol"] == "vless":
            outbound = {
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": address,
                    "port": inbound["port"],
                    "users": [{"id": settings["id"], "encryption": "none"}],
                }]},
            }
        else:
            outbound = {"protocol": "shadowsocks", "settings": settings}
        self.config.append({"outbounds": [outbound] if outbound else []})


def install_test_hook(module, monkeypatch, policy_path):
    monkeypatch.setenv("O3_SHARED_SUBSCRIPTION_CONFIG", str(policy_path))
    namespace = {}

    def process(inbounds, proxies, format_variables, conf, reverse=False):
        conf.add(remark="existing", address="panel.example", inbound={}, settings={})
        return conf.render(reverse=reverse)

    def generate_links(proxies, inbounds, extra_data, reverse):
        conf = V2rayShareLink()
        return namespace["process_inbounds_and_tags"](inbounds, proxies, {}, conf, reverse)

    def generate_subscription(user, config_format="clash", as_base64=False, reverse=False):
        conf = V2rayJsonConfig()
        return namespace["process_inbounds_and_tags"](user.inbounds, user.proxies, {}, conf, reverse)

    namespace.update({
        "process_inbounds_and_tags": process,
        "generate_v2ray_links": generate_links,
        "generate_subscription": generate_subscription,
    })
    module.install_shared_render_hook(namespace)
    module.install_shared_render_hook(namespace)
    return namespace


def policy_file(tmp_path):
    path = tmp_path / "panel.json"
    path.write_text(json.dumps({"listeners": [
        {
            "id": "de4/tcp-http-80", "tag": "shared-vless-http", "protocol": "vless",
            "network": "tcp", "security": "none", "encryption": "mlkem-test-key",
            "header_type": "http", "address": "192.0.2.44", "port": 80,
            "path": "/api/v1/stream", "prefix": "", "source_tags": ["panel-vless-tag"],
            "remark": "DE4 · tcp-http-80",
        },
        {
            "id": "de4/reality-443", "tag": "shared-vless", "protocol": "vless",
            "address": "192.0.2.44", "port": 443, "source_tags": ["panel-vless-tag"],
            "sni": "graphs.4cdn.de", "fingerprint": "firefox", "public_key": "A" * 43,
            "short_id": "6ba85179e30d4fc2", "path": "/api/v2/metrics", "mode": "auto",
            "extra": {"scMaxConcurrentPosts": 100}, "remark": "🌐 DE4",
        },
        {
            "id": "de4/ss-8118", "tag": "shared-ss", "protocol": "shadowsocks",
            "address": "192.0.2.44", "port": 8118, "source_tags": ["panel-vless-tag"],
            "method": "chacha20-ietf-poly1305", "remark": "👻 DE4",
        },
    ]}))
    return path


def test_render_hook_adds_only_permission_matching_shared_entries(tmp_path, monkeypatch):
    module = load_hook()
    namespace = install_test_hook(module, monkeypatch, policy_file(tmp_path))
    result = namespace["generate_subscription"](User())

    assert [entry["remark"] for entry in result] == [
        "existing", "DE4 · tcp-http-80", "🌐 DE4", "👻 DE4",
    ]
    tcp = result[1]["inbound"]
    assert tcp["network"] == "tcp"
    assert tcp["tls"] == "none"
    assert tcp["encryption"] == "mlkem-test-key"
    assert tcp["header_type"] == "http"
    reality = result[2]["inbound"]
    assert reality["network"] == "xhttp"
    assert reality["tls"] == "reality"
    assert reality["scMaxConcurrentPosts"] == 100
    assert result[3]["settings"]["method"] == "chacha20-ietf-poly1305"
    assert ":" not in result[3]["settings"]["password"]


def test_expired_user_does_not_receive_shared_entries(tmp_path, monkeypatch):
    module = load_hook()
    namespace = install_test_hook(module, monkeypatch, policy_file(tmp_path))

    result = namespace["generate_subscription"](User(status="expired"))

    assert len(result) == 1
    assert result[0]["remark"] == "existing"


def test_v2ray_link_render_includes_shared_links_once(tmp_path, monkeypatch):
    module = load_hook()
    namespace = install_test_hook(module, monkeypatch, policy_file(tmp_path))
    user = User()
    context = module._current_user_context(user)
    token = module._CURRENT_SUBSCRIPTION.set(context)
    try:
        links = namespace["generate_v2ray_links"](
            user.proxies, user.inbounds, user.model_dump(), False,
        )
    finally:
        module._CURRENT_SUBSCRIPTION.reset(token)

    assert len(links) == 4
    assert links[1].startswith("vless://")
    tcp_params = parse_qs(urlsplit(links[1]).query)
    assert tcp_params["encryption"] == ["mlkem-test-key"]
    assert tcp_params["security"] == ["none"]
    assert tcp_params["type"] == ["tcp"]
    assert tcp_params["headerType"] == ["http"]
    assert "scMaxConcurrentPosts" in links[2]
    assert links[3].startswith("ss://")


def test_v2ray_json_uses_shared_vless_decryption_value(tmp_path, monkeypatch):
    module = load_hook()
    policy_path = policy_file(tmp_path)
    monkeypatch.setenv("O3_SHARED_SUBSCRIPTION_CONFIG", str(policy_path))

    class V2rayJsonConfig:
        def __init__(self):
            self.config = []

        def add(self, remark, address, inbound, settings):
            if inbound["protocol"] == "vless":
                outbound = {
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": address,
                        "port": inbound["port"],
                        "users": [{"id": settings["id"], "encryption": "none"}],
                    }]},
                }
            else:
                outbound = {"protocol": "shadowsocks", "settings": settings}
            self.config.append({"outbounds": [outbound]})

    config = V2rayJsonConfig()
    module._append_shared_to_config(
        config, "eb91cf88-2304-4ec2-b9d9-62620f16581d", {"panel-vless-tag"},
    )

    outbound = config.config[0]["outbounds"][0]
    assert outbound["settings"]["vnext"][0]["users"][0]["encryption"] == "mlkem-test-key"


def test_non_xray_marzban_exporters_receive_only_shadowsocks(tmp_path, monkeypatch):
    module = load_hook()
    monkeypatch.setenv("O3_SHARED_SUBSCRIPTION_CONFIG", str(policy_file(tmp_path)))
    config = FakeConfig()

    module._append_shared_to_config(
        config, "eb91cf88-2304-4ec2-b9d9-62620f16581d", {"panel-vless-tag"},
    )

    assert len(config.entries) == 1
    assert config.entries[0]["inbound"]["protocol"] == "shadowsocks"
