import pytest

from o3_controller.reality import (
    normalize_reality_name,
    update_reality_host,
    update_reality_stream,
)


def test_reality_stream_uses_one_identity_for_target_and_client_sni():
    original = {
        "network": "tcp", "security": "reality",
        "realitySettings": {
            "dest": "old.example:443", "serverNames": ["old.example"],
            "privateKey": "preserved", "shortIds": ["abcd"],
        },
    }
    updated = update_reality_stream(original, "www3.example.com", "www3.example.com")
    assert updated["realitySettings"]["dest"] == "www3.example.com:443"
    assert updated["realitySettings"]["serverNames"] == ["www3.example.com"]
    assert updated["realitySettings"]["privateKey"] == "preserved"
    assert updated["realitySettings"]["shortIds"] == ["abcd"]
    assert original["realitySettings"]["dest"] == "old.example:443"


def test_host_sni_shape_matches_panel_backend_without_losing_fields():
    host = {"remark": "DE", "address": ["edge.test"], "sni": ["old.test"]}
    assert update_reality_host(host, "www3.test", list_sni=True)["sni"] == ["www3.test"]
    assert update_reality_host(host, "www3.test", list_sni=False)["sni"] == "www3.test"
    assert update_reality_host(host, "www3.test", list_sni=True)["address"] == ["edge.test"]


def test_reality_names_reject_ports():
    with pytest.raises(ValueError):
        normalize_reality_name("www3.example.com:443")
