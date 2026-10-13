from o3_controller.client import (
    PanelClient,
    flatten_marzban_hosts,
    marzban_host_id,
    parse_marzban_host_id,
)
from o3_controller.config import PanelConfig


def test_marzban_hosts_are_flattened_with_reversible_ids():
    value = {
        "de-reality": [
            {"remark": "DE 1", "address": "de.example.com", "port": 8443},
            {"remark": "DE 2", "address": "de.example.com", "port": 8444},
        ]
    }
    hosts = flatten_marzban_hosts(value)
    assert len(hosts) == 2
    assert hosts[1]["inbound_tag"] == "de-reality"
    assert parse_marzban_host_id(hosts[1]["id"]) == ("de-reality", 1)


def test_marzban_host_update_preserves_the_complete_host_map():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(PanelConfig(id="p", name="P", base_url="https://p.test"), token="token")
            self.hosts = {
                "de": [
                    {"remark": "DE", "address": "de.example.com", "port": 8443},
                    {"remark": "DE SS", "address": "de.example.com", "port": 8390},
                ],
                "nl": [{"remark": "NL", "address": "nl.example.com", "port": 8445}],
            }

        def get(self, path):
            assert path == "/api/hosts"
            return self.hosts

        def put_json(self, path, value):
            assert path == "/api/hosts"
            self.hosts = value
            return value

    client = Client()
    host_id = marzban_host_id("de", 1)
    value = client.host(host_id)
    value["port"] = 31234
    client.update_host(host_id, value)

    assert client.hosts["de"][1]["port"] == 31234
    assert client.hosts["de"][0]["port"] == 8443
    assert client.hosts["nl"][0]["port"] == 8445


def test_marzban_version_update_changes_only_the_selected_remark():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(PanelConfig(id="p", name="P", base_url="https://p.test"), token="token")
            self.hosts = {"meta": [{"remark": "Version 5.0", "address": "v.test", "port": 443}]}

        def get(self, path):
            return self.hosts

        def put_json(self, path, value):
            self.hosts = value
            return value

    client = Client()
    client.update_version_host(marzban_host_id("meta", 0), "Version 5.1")
    assert client.hosts["meta"][0] == {
        "remark": "Version 5.1", "address": "v.test", "port": 443,
    }


def test_marzban_reconcile_reads_once_and_writes_once_for_many_hosts():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(
                PanelConfig(id="p", name="P", base_url="https://p.test"), token="token"
            )
            self.document = {
                "de": [
                    {"remark": "DE", "address": "de.test", "port": 8443},
                    {"remark": "DE SS", "address": "de.test", "port": 8390},
                ],
                "nl": [{"remark": "NL", "address": "nl.test", "port": 8445}],
            }
            self.gets = 0
            self.puts = 0

        def get(self, path):
            assert path == "/api/hosts"
            self.gets += 1
            return self.document

        def put_json(self, path, value, timeout_seconds=None):
            assert path == "/api/hosts"
            self.puts += 1
            self.document = value
            return value

    client = Client()
    changes = {
        marzban_host_id("de", 0): {"address": "a.test", "port": 31001},
        marzban_host_id("de", 1): {"address": "b.test", "port": 31002},
        marzban_host_id("nl", 0): {"address": "c.test", "port": 31003},
    }
    prior, desired = client.reconcile_hosts(changes)

    assert client.gets == 1
    assert client.puts == 1
    assert set(prior) == set(changes) == set(desired)
    assert client.document["de"][0]["port"] == 31001
    assert client.document["nl"][0]["address"] == "c.test"


def test_pasarguard_reconcile_uses_live_array_shape_after_panel_migration():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(
                PanelConfig(id="p", name="P", base_url="https://p.test"), token="token"
            )
            self.document = {
                "7372": {
                    "id": 7372, "remark": "DE", "priority": 7372,
                    "address": ["old.test"], "sni": ["sni.test"], "host": [],
                    "port": 8443,
                }
            }

        def read_hosts(self, host_ids):
            return {host_id: dict(self.document[host_id]) for host_id in host_ids}

        def update_host(self, host_id, value):
            assert isinstance(value["address"], list)
            self.document[host_id] = value
            return value

    client = Client()
    _, desired = client.reconcile_hosts({
        "7372": {"address": "alias-one.test,alias-two.test", "port": 39231},
    })

    assert desired["7372"]["address"] == ["alias-one.test", "alias-two.test"]
    assert client.document["7372"]["port"] == 39231
