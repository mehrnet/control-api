from __future__ import annotations

import importlib.util
import json
from pathlib import Path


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
        conf = FakeConfig()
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
        "existing", "🌐 DE4", "👻 DE4",
    ]
    reality = result[1]["inbound"]
    assert reality["network"] == "xhttp"
    assert reality["tls"] == "reality"
    assert reality["scMaxConcurrentPosts"] == 100
    assert result[2]["settings"]["method"] == "chacha20-ietf-poly1305"
    assert ":" not in result[2]["settings"]["password"]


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

    assert len(links) == 3
    assert links[1].startswith("vless://")
    assert "scMaxConcurrentPosts" in links[1]
    assert links[2].startswith("ss://")
