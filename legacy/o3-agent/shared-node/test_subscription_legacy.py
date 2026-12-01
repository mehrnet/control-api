import base64
import importlib.util
from pathlib import Path
import pytest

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


def test_public_address_and_label_follow_panel_scope():
    path = Path(__file__).parent.parent / "tools" / "shared_node_state.py"
    spec = importlib.util.spec_from_file_location("shared_node_state_addresses", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    node = {"node_id": "de4", "address": "192.0.2.1"}
    config = {"panel_public_addresses": {"one": "one.example.org"},
              "panel_subscription_labels": {"one": "Germany 4"},
              "ss_inbounds": [{"tag": "ss", "settings": {"method": "chacha20-ietf-poly1305"}}]}
    declaration = {"id": "ss", "tag": "ss", "protocol": "shadowsocks", "host_port": 8118}
    a = module._shared_public_listener(node, config, declaration, ["tag"], panel_id="one")
    b = module._shared_public_listener(node, config, declaration, ["tag"], panel_id="two")
    assert (a["address"], a["remark"]) == ("one.example.org", "👻 Germany 4")
    assert b["address"] == "192.0.2.1"


def test_shared_listener_order_groups_transports():
    path = Path(__file__).parent.parent / "tools" / "shared_node_state.py"
    spec = importlib.util.spec_from_file_location("shared_node_state_order", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    listeners = [{"protocol": "vless", "network": "xhttp"},
                 {"protocol": "shadowsocks"},
                 {"protocol": "vless", "network": "tcp"}]
    assert sorted(listeners, key=module._shared_listener_order) == listeners[::-1]


def test_shared_listener_order_sorts_location_within_each_transport():
    path = Path(__file__).parent.parent / "tools" / "shared_node_state.py"
    spec = importlib.util.spec_from_file_location("shared_node_state_location_order", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    nodes = {"de1": 0, "de2": 1, "fi1": 4, "ch1": 8}
    listeners = [{"id": f"{node}/{tag}", "protocol": proto, "network": network}
                 for node in ("ch1", "fi1", "de2", "de1")
                 for tag, proto, network in (("reality", "vless", "xhttp"),
                                             ("ss", "shadowsocks", "tcp"),
                                             ("tcp", "vless", "tcp"))]
    actual = sorted(listeners, key=lambda listener: module._shared_listener_order(listener, nodes))
    assert [item["id"] for item in actual] == [
        f"{node}/{tag}" for tag in ("tcp", "ss", "reality")
        for node in ("de1", "de2", "fi1", "ch1")
    ]


def test_subscription_subset_does_not_change_eligible_nodes():
    path = Path(__file__).parent.parent / "tools" / "shared_node_state.py"
    spec = importlib.util.spec_from_file_location("shared_node_state_scope", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    eligible = ["de1", "de2", "fi1"]
    assert module._subscription_nodes({"panel_subscription_nodes": {"p": ["de2", "fi1"]}}, "p", eligible) == ["de2", "fi1"]
    assert eligible == ["de1", "de2", "fi1"]
    with pytest.raises(ValueError):
        module._subscription_nodes({"panel_subscription_nodes": {"p": ["outside"]}}, "p", eligible)
