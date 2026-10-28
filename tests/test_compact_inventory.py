from ops.scripts.compact_o3_inventory import compact_inbound, compact_panel


def test_historical_inbound_compaction_drops_clients_and_keys():
    compact = compact_inbound({
        "panel_number": 4,
        "inbound_number": "07",
        "tag": "de",
        "port": 8443,
        "protocol": "vless",
        "settings": {"clients": [{"id": "never-store"}]},
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {"privateKey": "never-store"},
        },
    })

    assert compact["streamSettings"] == {"network": "tcp", "security": "reality"}
    assert "settings" not in compact


def test_historical_panel_compaction_preserves_counts_without_resources():
    compact = compact_panel({
        "panel_number": 2,
        "panel": {"username": "admin"},
        "nodes": [{"id": 1}],
        "cores": [{"id": 1}, {"id": 2}],
        "hosts": [{"id": 1}],
    })

    assert compact["counts"] == {"nodes": 1, "cores": 2, "hosts": 1}
    assert "cores" not in compact
