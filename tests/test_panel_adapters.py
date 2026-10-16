import json

import pytest

from o3_controller.client import PanelClient, XUIClient
from o3_controller.config import PanelConfig
from o3_controller.panel_adapters import PanelResourceAdapter


def panel(panel_type="managed"):
    return PanelConfig(id="p", name="Panel", base_url="https://panel.test", panel_type=panel_type)


def test_managed_user_listing_is_one_paginated_safe_read():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(panel(), token="token")
            self.paths = []

        def get(self, path):
            self.paths.append(path)
            return {"users": [{
                "id": 7, "username": "alice", "status": "active",
                "used_traffic": 42, "proxy_settings": {"vless": {"id": "secret"}},
            }], "total": 1}

    client = Client()
    result = PanelResourceAdapter(client, "pasarguard").list_resource(
        "users", {"offset": "0", "limit": "50", "search": "alice", "unsafe": "no"},
    )
    assert client.paths == ["/api/users?offset=0&limit=50&search=alice"]
    assert result["total"] == 1
    assert result["items"] == [{
        "id": 7, "username": "alice", "status": "active", "used_traffic": 42,
    }]


def test_managed_resource_read_authenticates_lazily_once():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(panel())
            self.auth_calls = 0
            self.requests = []

        def authenticate(self):
            self.auth_calls += 1
            self.token = "token"

        def _request(self, path, method="GET", body=None):
            self.requests.append((path, self.token))
            return {"users": [], "total": 0}

    client = Client()
    adapter = PanelResourceAdapter(client, "pasarguard")
    adapter.list_resource("users", {"limit": 1})
    adapter.list_resource("users", {"limit": 1})
    assert client.auth_calls == 1
    assert client.requests == [
        ("/api/users?limit=1&offset=0", "token"),
        ("/api/users?limit=1&offset=0", "token"),
    ]


def test_pasarguard_user_action_uses_one_native_batch_write():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(panel(), token="token")
            self.calls = []

        def request_json(self, path, method="GET", value=None):
            self.calls.append((method, path, value))
            return {"users": ["a", "b"], "count": 2}

    client = Client()
    result = PanelResourceAdapter(client, "pasarguard").batch_action(
        "users", "disable", [2, 2, 4], {},
    )
    assert client.calls == [("POST", "/api/users/bulk/disable", {"ids": [2, 4]})]
    assert result["batch_mode"] == "native"
    assert result["requested"] == result["affected"] == 2


def test_xui_users_are_aggregated_from_one_inventory_and_updates_are_serialized():
    class Client(XUIClient):
        def __init__(self):
            super().__init__(panel("xui"))
            self.inbounds = [
                {"id": 1, "settings": json.dumps({"clients": [
                    {"id": "u1", "email": "alice", "enable": True},
                    {"id": "u2", "email": "bob", "enable": True},
                ]})},
                {"id": 2, "settings": json.dumps({"clients": [
                    {"id": "u1b", "email": "alice", "enable": True},
                ]})},
            ]
            self.posts = []

        def _inventory(self):
            return [dict(row) for row in self.inbounds], []

        def _post(self, path, value):
            self.posts.append(path)
            return {}

    client = Client()
    adapter = PanelResourceAdapter(client, "xui")
    users = adapter.list_resource("users", {"offset": 0, "limit": 100})
    assert users["total"] == 2
    assert next(row for row in users["items"] if row["username"] == "alice")["inbound_ids"] == [1, 2]
    result = adapter.batch_action("users", "disable", ["alice"], {})
    assert client.posts == [
        "/panel/api/inbounds/update/1", "/panel/api/inbounds/update/2",
    ]
    assert result["batch_mode"] == "serialized"
    assert result["result"]["writes"] == 2


def test_xui_inbound_listing_preserves_native_worker_identity():
    class Client(XUIClient):
        def _inventory(self):
            return ([
                {"id": 1, "nodeId": None, "remark": "DE", "port": 443,
                 "protocol": "vless", "excludeFromSub": False},
                {"id": 2, "nodeId": 7, "remark": "DE", "port": 443,
                 "protocol": "vless", "excludeFromSub": True},
            ], [])

    result = PanelResourceAdapter(Client(panel("xui")), "xui").list_resource(
        "inbounds", {"offset": 0, "limit": 100},
    )
    assert result["items"] == [
        {"id": 1, "remark": "DE", "port": 443, "protocol": "vless",
         "nodeId": None, "excludeFromSub": False},
        {"id": 2, "remark": "DE", "port": 443, "protocol": "vless",
         "nodeId": 7, "excludeFromSub": True},
    ]


def test_pasarguard_host_reconcile_is_one_collection_read_and_one_write():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(panel(), token="token")
            self.document = [
                {"id": 1, "remark": "A", "priority": 1, "address": ["a.test"], "port": 443},
                {"id": 2, "remark": "B", "priority": 2, "address": ["b.test"], "port": 443},
            ]
            self.gets = 0
            self.puts = 0

        def get(self, path):
            self.gets += 1
            return json.loads(json.dumps(self.document))

        def put_json(self, path, value, timeout_seconds=None):
            self.puts += 1
            self.document = value
            return value

    client = Client()
    prior, desired = client.reconcile_hosts({
        "1": {"address": "one.test", "port": 31001},
        "2": {"address": "two.test", "port": 31002},
    })
    assert client.gets == client.puts == 1
    assert set(prior) == set(desired) == {"1", "2"}
    assert client.document[0]["address"] == ["one.test"]
    assert client.document[1]["port"] == 31002


def test_marzban_host_delete_is_one_document_read_and_one_write():
    class Client(PanelClient):
        def __init__(self):
            super().__init__(panel(), token="token")
            self.document = {"a": [{"remark": "one"}, {"remark": "two"}], "b": [{"remark": "three"}]}
            self.gets = 0
            self.puts = 0

        def get(self, path):
            self.gets += 1
            return json.loads(json.dumps(self.document))

        def put_json(self, path, value, timeout_seconds=None):
            self.puts += 1
            self.document = value
            return value

    from o3_controller.client import marzban_host_id

    client = Client()
    result = PanelResourceAdapter(client, "marzban").batch_action(
        "hosts", "delete", [marzban_host_id("a", 0), marzban_host_id("b", 0)], {},
    )
    assert client.gets == client.puts == 1
    assert client.document == {"a": [{"remark": "two"}], "b": []}
    assert result["affected"] == 2 and result["batch_mode"] == "document"


def test_xui_partial_batch_rolls_back_applied_writes():
    class Client(XUIClient):
        def __init__(self):
            super().__init__(panel("xui"))
            self.inbounds = [
                {"id": 1, "enable": True, "settings": "{}"},
                {"id": 2, "enable": True, "settings": "{}"},
            ]
            self.calls = []

        def _inventory(self):
            return [dict(row) for row in self.inbounds], []

        def _post(self, path, value):
            self.calls.append((path, value["enable"]))
            if path.endswith("/2"):
                raise RuntimeError("regeneration failed")
            return {}

    client = Client()
    with pytest.raises(RuntimeError, match="regeneration failed"):
        PanelResourceAdapter(client, "xui").batch_action(
            "inbounds", "disable", [1, 2], {},
        )
    assert client.calls == [
        ("/panel/api/inbounds/update/1", False),
        ("/panel/api/inbounds/update/2", False),
        ("/panel/api/inbounds/update/1", True),
    ]
