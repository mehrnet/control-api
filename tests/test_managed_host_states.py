from o3_controller.store import Store


def test_panel_managed_host_states_are_compact_and_panel_scoped(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.save_managed_host(
        "premium", "marzban:reality-us:0", 7,
        {"address": "origin.example", "port": 443},
        {"address": "edge.example", "port": 31443},
        [],
    )
    store.save_managed_host(
        "other", "host-2", 7,
        {"address": "other.example", "port": 443},
        {"address": "edge.example", "port": 32443},
        [],
    )

    states = store.panel_managed_host_states("premium")

    assert set(states) == {"marzban:reality-us:0"}
    assert states["marzban:reality-us:0"]["o3_managed"] is True
    assert states["marzban:reality-us:0"]["o3_status"] == "managed"
    assert states["marzban:reality-us:0"]["o3_error"] is None
    assert states["marzban:reality-us:0"]["o3_updated_at"]
    assert "original_payload" not in states["marzban:reality-us:0"]
