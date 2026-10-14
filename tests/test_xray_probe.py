import base64
import json
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import o3_xray_probe  # noqa: E402
from o3_xray_probe import (  # noqa: E402
    build_probe_runtime,
    decode_subscription,
    is_monitorable_endpoint,
    parse_share_link,
    probe_configs,
)


def test_decodes_base64_subscription_and_vless_reality():
    uri = (
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443"
        "?encryption=none&security=reality&sni=www.example.com&fp=chrome"
        "&pbk=public-key&sid=01234567&type=tcp#Reality"
    )
    encoded = base64.urlsafe_b64encode(uri.encode()).rstrip(b"=")
    assert decode_subscription(encoded) == [uri]
    parsed = parse_share_link(uri)
    assert parsed["protocol"] == "vless"
    assert parsed["endpoint_host"] == "example.com"
    assert parsed["outbound"]["streamSettings"]["realitySettings"]["serverName"] == "www.example.com"


def test_parses_vmess_and_shadowsocks_links():
    vmess_payload = {
        "v": "2", "ps": "VMess WS", "add": "vm.example.com", "port": "443",
        "id": "11bfc336-a0cc-4fd4-95be-831579465d3d", "aid": "0",
        "net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws",
        "tls": "tls", "sni": "cdn.example.com",
    }
    vmess = "vmess://" + base64.urlsafe_b64encode(
        json.dumps(vmess_payload).encode()
    ).decode().rstrip("=")
    parsed = parse_share_link(vmess)
    assert parsed["protocol"] == "vmess"
    assert parsed["outbound"]["streamSettings"]["wsSettings"]["path"] == "/ws"

    secret = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:secret").decode().rstrip("=")
    parsed = parse_share_link(f"ss://{secret}@ss.example.com:8388#Shadow")
    assert parsed["protocol"] == "ss"
    assert parsed["outbound"]["settings"]["servers"][0]["method"] == "chacha20-ietf-poly1305"


def test_runtime_tags_remain_unique_for_shared_subscription_configs():
    row = parse_share_link(
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443"
        "?encryption=none&type=tcp#Shared"
    )
    runtime = build_probe_runtime([row, row], [21001, 21002])
    inbound_tags = [item["tag"] for item in runtime["inbounds"]]
    outbound_tags = [item["tag"] for item in runtime["outbounds"]]
    assert len(set(inbound_tags)) == 2
    assert len(set(outbound_tags)) == 3


def test_ignores_loopback_and_placeholder_subscription_entries():
    assert not is_monitorable_endpoint("127.0.0.1")
    assert not is_monitorable_endpoint("127.12.34.56")
    assert not is_monitorable_endpoint("::1")
    assert not is_monitorable_endpoint("always.update.please")
    assert not is_monitorable_endpoint("version.always.update.please")
    assert is_monitorable_endpoint("179c.noirex.ir")

    assert parse_share_link(
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@127.0.0.1:1#Update"
    ) is None
    assert parse_share_link(
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@always.update.please:443"
        "?encryption=none&type=tcp#Version"
    ) is None


def test_reports_safe_display_metadata_for_ignored_and_unsupported_entries():
    ignored = parse_share_link(
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@version.always.update.please:443"
        "?encryption=none&type=tcp#Update%20notice",
        include_ignored=True,
    )
    assert ignored == {
        "config_id": ignored["config_id"],
        "connection_id": ignored["connection_id"],
        "remark": "Update notice",
        "protocol": "vless",
        "endpoint_host": "version.always.update.please",
        "endpoint_port": 443,
        "transport": "tcp",
        "security": "none",
        "display_state": "ignored",
        "ignore_reason": "placeholder_endpoint",
        "status": "ignored",
    }
    assert "outbound" not in ignored

    unsupported = parse_share_link(
        "hysteria2://secret@edge.example.com:8443#Experimental",
        include_ignored=True,
    )
    assert unsupported["protocol"] == "hysteria2"
    assert unsupported["endpoint_host"] == "edge.example.com"
    assert unsupported["endpoint_port"] == 8443
    assert unsupported["display_state"] == "ignored"
    assert unsupported["ignore_reason"] == "unsupported_protocol"

    malformed = parse_share_link("vmess://not-valid-base64#Broken", include_ignored=True)
    assert malformed["protocol"] == "vmess"
    assert malformed["remark"] == "Broken"
    assert malformed["display_state"] == "ignored"
    assert malformed["ignore_reason"] == "invalid_configuration"
    assert malformed["status"] == "ignored"


def test_duplicate_connections_probe_once_and_fan_out_in_source_order(monkeypatch):
    base = (
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443"
        "?encryption=none&security=reality&type=tcp"
    )
    rows = []
    for index, remark in enumerate(("Primary", "Backup", "Backup")):
        row = parse_share_link(f"{base}#{remark}")
        row.update({
            "panel_id": "panel-a", "config_id": f"display-{index}",
            "subscription_index": index,
        })
        rows.append(row)
    calls = []

    def fake_probe(configs, targets, xray_bin, *, workers=32):
        calls.append(configs)
        return [{
            **configs[0], "status": "ok", "warm_ttfb_ms": 123,
        }]

    monkeypatch.setattr(o3_xray_probe, "_probe_unique_configs", fake_probe)
    results = probe_configs(rows, ["https://example.com"], "/unused")
    assert len(calls) == 1
    assert len(calls[0]) == 1
    assert [row["config_id"] for row in results] == [
        "display-0", "display-1", "display-2",
    ]
    assert [row["remark"] for row in results] == ["Primary", "Backup", "Backup"]
    assert {row["connection_id"] for row in results} == {rows[0]["connection_id"]}
    assert all(row["warm_ttfb_ms"] == 123 for row in results)


def test_protocol_metadata_is_normalized_for_supported_links():
    reality = parse_share_link(
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443"
        "?encryption=none&security=reality&type=tcp#Reality"
    )
    trojan = parse_share_link(
        "trojan://secret@example.com:443?security=tls&type=grpc#Trojan"
    )
    secret = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:secret").decode().rstrip("=")
    shadow = parse_share_link(f"ss://{secret}@ss.example.com:8388#Shadow")
    assert (reality["transport"], reality["security"]) == ("tcp", "reality")
    assert (trojan["transport"], trojan["security"]) == ("grpc", "tls")
    assert (shadow["transport"], shadow["security"]) == ("", "")


def test_vmess_display_name_is_not_part_of_connection_identity():
    payload = {
        "v": "2", "ps": "Primary", "add": "vm.example.com", "port": "443",
        "id": "11bfc336-a0cc-4fd4-95be-831579465d3d", "aid": "0",
        "net": "ws", "host": "cdn.example.com", "path": "/ws", "tls": "tls",
    }
    links = []
    for name in ("Primary", "Backup"):
        payload["ps"] = name
        links.append("vmess://" + base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip("="))
    parsed = [parse_share_link(link) for link in links]
    assert parsed[0]["config_id"] != parsed[1]["config_id"]
    assert parsed[0]["connection_id"] == parsed[1]["connection_id"]
