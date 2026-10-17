import pytest

from o3_controller.store import Store
from o3_controller.zone_dns import ZoneDNSError, ZoneDNSManager


class FakeCloudflare:
    def __init__(self):
        self.values = {}
        self.next_id = 1
        self.list_zones_calls = 0
        self.write_calls = 0

    def list_zones(self):
        self.list_zones_calls += 1
        return [{"id": "zone-w4r", "name": "w4r.app"}]

    def records(self, zone_id, name):
        value = self.values.get(name)
        return [dict(value)] if value else []

    def update_or_create_record(self, zone_id, record_id, value):
        self.write_calls += 1
        created = record_id is None
        if created:
            record_id = f"r{self.next_id}"
            self.next_id += 1
        result = {"id": record_id, **value}
        self.values[value["name"]] = result
        return dict(result), created

    def update_record(self, zone_id, record_id, value):
        result = {"id": record_id, **value}
        self.values[value["name"]] = result
        return dict(result)

    def create_record(self, zone_id, value):
        result, _ = self.update_or_create_record(zone_id, None, value)
        return result

    def delete_record(self, zone_id, record_id):
        self.values = {
            name: row for name, row in self.values.items() if row["id"] != record_id
        }


def configured_store(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel({
        "id": "netping", "name": "Netping", "base_url": "https://panel.test",
        "dns_provider": "cloudflare", "dns_account_id": "a" * 32,
        "dns_api_token": "token",
    })
    store.copy_o3_dns_connection("netping")
    return store


def register_zone(store, zone):
    payload = {"name": zone.get("name", zone.get("zone_id", "node")),
               "api_token": zone.get("api_token", "token"), **zone}
    payload["id"] = payload.get("id", payload["zone_id"])
    return store.upsert_zone(payload)


def test_server_dns_is_created_updated_and_deleted(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)
    zone = register_zone(store, {
        "zone_id": "sv1", "node_number": 1, "role": "physical",
        "address": "192.0.2.1", "api_url": "http://192.0.2.1:30000",
    })

    records = manager.sync(zone)
    fqdn = zone["node_fqdn"]
    assert records[0]["fqdn"] == fqdn
    assert cloudflare.values[fqdn]["content"] == "192.0.2.1"

    zone.update(address="192.0.2.2", api_url="http://192.0.2.2:30000")
    manager.sync(zone)
    assert cloudflare.values[fqdn]["content"] == "192.0.2.2"
    assert manager.delete("sv1") == 1
    assert cloudflare.values == {}


def test_server_dns_never_uses_ipv6_as_an_ingress_target(tmp_path):
    store = configured_store(tmp_path)
    manager = ZoneDNSManager(store, client_factory=lambda *_: FakeCloudflare())
    zone = register_zone(store, {
        "zone_id": "v6-only", "node_number": 1, "role": "physical",
        "address": "2001:db8::10", "api_url": "http://[2001:db8::10]:63003",
    })

    with pytest.raises(ZoneDNSError, match="resolvable IPv4"):
        manager.desired_records(zone)


def test_server_dns_can_advertise_an_ip_separate_from_management(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)
    zone = register_zone(store, {
        "zone_id": "floating-edge", "node_number": 1, "role": "physical",
        "address": "192.0.2.10", "advertised_ipv4": "198.51.100.20",
        "api_url": "http://192.0.2.10:63003",
    })

    manager.sync(zone)

    assert cloudflare.values[zone["node_fqdn"]]["content"] == "198.51.100.20"
    assert store.zone_connection(zone["zone_id"])["address"] == "192.0.2.10"


def test_relay_address_and_route_binding_are_owned_independently(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)
    zone = {
        "id": "relay7", "zone_id": "relay7", "node_number": None,
        "name": "Relay 7", "role": "relay",
        "address": "198.51.100.7", "api_url": "http://198.51.100.7:30000",
        "api_token": "token",
    }
    zone = store.upsert_zone(zone)
    manager.sync(zone)

    assert cloudflare.values[zone["node_fqdn"]]["content"] == "198.51.100.7"
    store.set_route_binding(7, "relay7")
    manager.sync_route(7)
    assert cloudflare.values["route7.o3.w4r.app"] == {
        "id": "r2", "type": "CNAME", "name": "route7.o3.w4r.app",
        "content": zone["node_fqdn"], "ttl": 1, "proxied": False,
    }
    assert manager.delete("relay7") == 1
    assert "route7.o3.w4r.app" in cloudflare.values


def test_route_can_target_a_physical_server(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)
    zone = store.upsert_zone({
        "id": "sv6", "node_number": 6, "name": "Direct", "role": "physical",
        "address": "198.51.100.6", "api_url": "http://198.51.100.6:30000",
        "api_token": "token",
    })
    store.set_route_binding(5, "sv6")

    manager.sync_route(5)

    assert cloudflare.values["route5.o3.w4r.app"]["content"] == zone["node_fqdn"]


def test_relay_id_no_longer_needs_a_route_digit(tmp_path):
    store = configured_store(tmp_path)
    manager = ZoneDNSManager(store, client_factory=lambda *_: FakeCloudflare())
    zone = register_zone(store, {
        "zone_id": "edge", "node_number": None, "role": "relay",
        "address": "198.51.100.8", "api_url": "http://198.51.100.8:30000",
    })
    assert manager.sync(zone)[0]["fqdn"] == zone["node_fqdn"]


def test_bulk_sync_reconciles_nodes_and_routes(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)
    first = register_zone(store, {
        "zone_id": "sv1", "node_number": 1, "role": "physical",
        "address": "192.0.2.1", "api_url": "http://192.0.2.1:30000",
    })
    second = register_zone(store, {
        "zone_id": "sv2", "node_number": 2, "role": "physical",
        "address": "192.0.2.2", "api_url": "http://192.0.2.2:30000",
    })
    store.set_route_binding(1, "sv1")
    store.set_route_binding(2, "sv2")

    result = manager.sync_many([first, second], [1, 2])

    assert result["failures"] == []
    assert len(result["records"]) == 4
    assert cloudflare.values["route1.o3.w4r.app"]["content"] == first["node_fqdn"]
    assert cloudflare.values["route2.o3.w4r.app"]["content"] == second["node_fqdn"]


def test_zone_discovery_is_cached_and_exact_records_are_adopted_without_writes(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    zone = register_zone(store, {
        "zone_id": "sv1", "node_number": 1, "role": "physical",
        "address": "192.0.2.1", "api_url": "http://192.0.2.1:30000",
    })
    fqdn = zone["node_fqdn"]
    cloudflare.values[fqdn] = {
        "id": "existing", "type": "A", "name": fqdn,
        "content": "192.0.2.1", "ttl": 1, "proxied": False,
    }
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)

    manager.sync(zone)
    manager.sync(zone)

    assert cloudflare.list_zones_calls == 1
    assert cloudflare.write_calls == 0
    assert store.zone_dns_records("sv1")[0]["record_id"] == "existing"


def test_delete_does_not_remove_an_untracked_replacement(tmp_path):
    store = configured_store(tmp_path)
    cloudflare = FakeCloudflare()
    manager = ZoneDNSManager(store, client_factory=lambda *_: cloudflare)
    zone = register_zone(store, {
        "zone_id": "sv1", "node_number": 1, "role": "physical",
        "address": "192.0.2.1", "api_url": "http://192.0.2.1:30000",
    })
    manager.sync(zone)
    fqdn = zone["node_fqdn"]
    cloudflare.values[fqdn]["id"] = "manual-replacement"

    assert manager.delete("sv1") == 0
    assert cloudflare.values[fqdn]["id"] == "manual-replacement"
