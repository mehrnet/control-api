from o3_controller.client import PanelClient
from o3_controller.config import PanelConfig
from o3_controller.store import Store
from o3_controller.store import compact_inbound, compact_panel_snapshot


class PasarGuardClient(PanelClient):
    requested = []

    def authenticate(self) -> None:
        self.token = "test"

    def get(self, path: str):
        self.requested.append(path)
        values = {
            "/api/admin": {"username": "admin"},
            "/api/settings/general": {},
            "/api/nodes": {"nodes": [
                {"id": 1, "name": "legacy 62", "core_config_id": 62},
                {"id": 2, "name": "legacy 63", "core_config_id": 63},
                {"id": 3, "name": "O3 server · core 62", "core_config_id": 62},
            ]},
            "/api/cores/simple?all=true": {"cores": [
                {"id": 62, "name": "Mehr"}, {"id": 63, "name": "Legacy"},
            ]},
            "/api/o3/inventory/cores?ids=62": {"cores": [{"id": 62, "config": {"inbounds": [
                {"tag": "de1", "port": 8448, "protocol": "vless"},
            ]}}]},
            "/api/hosts": [
                {"id": 10, "inbound_tag": "de1", "address": "de.example"},
                {"id": 11, "inbound_tag": "legacy", "address": "old.example"},
            ],
        }
        return values[path]


def test_pasarguard_managed_core_allowlist_keeps_all_hosts_visible():
    PasarGuardClient.requested = []
    client = PasarGuardClient(PanelConfig(
        id="sanly", name="Sanly", base_url="https://panel.test",
        api_token="test", managed_core_ids=("62",),
    ))

    result = client.scan()

    assert [node["id"] for node in result["nodes"]] == [1, 3]
    assert [core["id"] for core in result["cores"]] == [62]
    assert [host["id"] for host in result["hosts"]] == [10, 11]
    assert "/api/cores" not in client.requested
    assert not any(path.startswith("/api/core/") for path in client.requested)
    assert client.requested.count("/api/o3/inventory/cores?ids=62") == 1


def test_explicit_core_scope_survives_after_legacy_nodes_are_removed():
    class O3OnlyClient(PasarGuardClient):
        def get(self, path: str):
            if path == "/api/nodes":
                return {"nodes": [
                    {"id": 3, "name": "O3 server · core 62", "core_config_id": 62},
                ]}
            return super().get(path)

    client = O3OnlyClient(PanelConfig(
        id="sanly", name="Sanly", base_url="https://panel.test",
        api_token="test", managed_core_ids=("62",),
    ))

    result = client.scan()

    assert [node["id"] for node in result["nodes"]] == [3]
    assert [core["id"] for core in result["cores"]] == [62]
    assert [host["id"] for host in result["hosts"]] == [10, 11]


def test_managed_core_allowlist_round_trips_through_registry(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    result = store.upsert_panel({
        "id": "sanly", "name": "Sanly", "base_url": "https://panel.test",
        "managed_core_ids": ["62", 62, " 63 "],
    })

    assert result["managed_core_ids"] == ["62", "63"]
    assert store.panel_config("sanly").managed_core_ids == ("62", "63")

    preserved = store.upsert_panel({"name": "Renamed"}, "sanly")
    assert preserved["managed_core_ids"] == ["62", "63"]


def test_panel_snapshot_does_not_duplicate_resource_payloads():
    result = {
        "panel": {"username": "admin"},
        "nodes": [{"id": 1, "large": "node payload"}],
        "cores": [{"config": {"inbounds": [{"settings": {"clients": [1, 2, 3]}}]}}],
        "hosts": [{"id": 2, "large": "host payload"}],
        "errors": [],
    }

    snapshot = compact_panel_snapshot(result, 6)

    assert snapshot["counts"] == {"nodes": 1, "cores": 1, "hosts": 1}
    assert "cores" not in snapshot
    assert "nodes" not in snapshot
    assert "hosts" not in snapshot


def test_compact_inbound_never_keeps_clients_or_transport_credentials():
    inbound = {
        "tag": "reality", "listen": "0.0.0.0", "port": 8443, "protocol": "vless",
        "settings": {"clients": [{"id": "secret"}]},
        "streamSettings": {
            "network": "tcp", "security": "reality",
            "realitySettings": {"privateKey": "secret"},
        },
    }

    result = compact_inbound(inbound, panel_number=6, inbound_number=4)

    assert result["inbound_number"] == "04"
    assert result["streamSettings"] == {"network": "tcp", "security": "reality"}
    assert "settings" not in result
    assert "realitySettings" not in result["streamSettings"]


def test_compact_shadowsocks_inbound_keeps_only_transport_network():
    inbound = {
        "tag": "ss", "listen": "0.0.0.0", "port": 8397,
        "protocol": "shadowsocks",
        "settings": {
            "network": "TCP,UDP",
            "clients": [{"password": "secret", "method": "chacha20-poly1305"}],
        },
        "streamSettings": {"network": "tcp", "security": "none"},
    }

    result = compact_inbound(inbound, panel_number=6, inbound_number=12)

    assert result["settings"] == {"network": "tcp,udp"}
    assert "clients" not in result["settings"]
