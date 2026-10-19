import pytest

from o3_controller.store import Store


def panel(store: Store) -> None:
    store.upsert_panel({
        "id": "premium",
        "name": "Premium",
        "base_url": "https://panel.example.test",
    })


def test_ratio_profiles_have_one_default_and_disjoint_inbounds(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    panel(store)

    reality = store.upsert_node_profile("premium", {
        "id": "reality", "name": "Reality", "usage_coefficient": 1,
        "inbound_tags": ["Reality DE", "Reality FI"], "is_default": True,
    })
    tunnel = store.upsert_node_profile("premium", {
        "id": "tunnel", "name": "Tunnel", "usage_coefficient": 1.5,
        "inbound_tags": ["SS DE", "SS FI"],
    })

    assert reality["is_default"] is True
    assert tunnel["usage_coefficient"] == 1.5
    assert [item["profile_id"] for item in store.node_profiles("premium")] == [
        "reality", "tunnel",
    ]

    with pytest.raises(ValueError, match="already assigned"):
        store.upsert_node_profile("premium", {
            "id": "duplicate", "name": "Duplicate", "usage_coefficient": 2,
            "inbound_tags": ["Reality DE"],
        })

    with pytest.raises(ValueError, match="another default"):
        store.delete_node_profile("premium", "reality")


def test_promoting_profile_moves_default_atomically(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    panel(store)
    store.upsert_node_profile("premium", {
        "id": "reality", "name": "Reality", "usage_coefficient": 1,
        "inbound_tags": [], "is_default": True,
    })
    store.upsert_node_profile("premium", {
        "id": "tunnel", "name": "Tunnel", "usage_coefficient": 1.5,
        "inbound_tags": ["SS DE"], "is_default": True,
    })

    profiles = {item["profile_id"]: item for item in store.node_profiles("premium")}
    assert profiles["tunnel"]["is_default"] is True
    assert profiles["reality"]["is_default"] is False


def test_overview_annotates_inbounds_with_effective_profile(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    panel(store)
    store.upsert_node_profile("premium", {
        "id": "reality", "name": "Reality", "usage_coefficient": 1,
        "inbound_tags": ["Reality DE"], "is_default": True,
    })
    store.upsert_node_profile("premium", {
        "id": "tunnel", "name": "Tunnel", "usage_coefficient": 1.5,
        "inbound_tags": ["DE Tunnel"],
    })
    scan = store.begin_scan()
    store.save_panel(scan, {"id": "premium", "name": "Premium"}, {
        "panel": {},
        "cores": [{"id": "live", "name": "Live", "config": {"inbounds": [
            {"tag": "Reality DE", "port": 8071, "protocol": "vless"},
            {"tag": "DE Tunnel", "port": 8443, "protocol": "vless"},
            {"tag": "SS DE", "port": 8082, "protocol": "shadowsocks"},
        ]}}],
    })
    store.finish_scan(scan, "ok")

    overview = store.overview()
    rows = {item["tag"]: item for item in overview["inbounds"]}
    assert rows["DE Tunnel"]["profile_name"] == "Tunnel"
    assert rows["DE Tunnel"]["usage_coefficient"] == 1.5
    assert rows["DE Tunnel"]["profile_explicit"] is True
    assert rows["SS DE"]["profile_name"] == "Reality"
    assert rows["SS DE"]["profile_is_default"] is True
    assert rows["SS DE"]["profile_explicit"] is False
    profile = store.operational_profiles()[0]
    assert profile["profile_key"] == "inventory.overview"
    assert profile["sample_count"] == 1
    assert profile["last_payload_bytes"] > 0
    assert profile["details"]["rows"]["inbounds"] == 3
    assert set(profile["details"]["phase_ms"]) == {
        "inventory_load", "enrichment", "hosts", "auxiliary",
    }
