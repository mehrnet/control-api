import base64
import importlib.util
from pathlib import Path

import subscription_links as links


def test_legacy_shadowsocks_credentials_match_for_uri_and_json():
    user = "11111111-2222-4333-8444-555555555555"
    listener = {"id": "de4", "tag": "o3-ss-8118", "method": "chacha20-ietf-poly1305",
                "address": "example.org", "port": 8118,
                "legacy_user_keys": {user: "old-password"}}
    uri = links._shadowsocks_link(listener, user)
    encoded = uri.split("//", 1)[1].split("@", 1)[0]
    assert base64.urlsafe_b64decode(encoded + "==").decode() == "chacha20-ietf-poly1305:old-password"
    assert links._shared_shadowsocks_config(listener, user)[3]["password"] == "old-password"
    assert links._listener_user_key(listener, "00000000-0000-0000-0000-000000000001") != "old-password"


def test_legacy_credentials_are_scoped_to_the_panel():
    path = Path(__file__).parent.parent / "tools" / "shared_node_state.py"
    spec = importlib.util.spec_from_file_location("shared_node_state", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    node = {"node_id": "de4", "address": "example.org"}
    config = {"legacy_ss_user_keys": {"one": {"user-one": "secret-one"},
                                      "two": {"user-two": "secret-two"}},
              "ss_inbounds": [{"tag": "ss", "settings": {"method": "chacha20-ietf-poly1305"}}]}
    declaration = {"id": "ss", "tag": "ss", "protocol": "shadowsocks", "host_port": 8118}
    result = module._shared_public_listener(node, config, declaration, ["tag"], panel_id="one")
    assert result["legacy_user_keys"] == {"user-one": "secret-one"}
