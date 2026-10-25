import json
from unittest.mock import patch

from o3_controller.radar import RadarClient


class Response:
    def __init__(self, value):
        self.value = value

    def read(self):
        return json.dumps(self.value).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def test_radar_client_uses_service_identity_and_bearer_token():
    with patch("o3_controller.radar.urllib.request.urlopen", return_value=Response({"id": "radar-account"})) as opened:
        value = RadarClient("https://radar-api.example.test/", "account:secret").identity()
    request = opened.call_args.args[0]
    assert value == {"id": "radar-account"}
    assert request.full_url == "https://radar-api.example.test/v1/accounts/me"
    assert request.get_header("User-agent") == "MehrControl/1.0"
    assert request.get_header("Authorization") == "Bearer account:secret"


def test_subscription_probe_is_a_fetch_source_with_radar_materialization_params():
    with patch("o3_controller.radar.urllib.request.urlopen", return_value=Response({"probe_id": "probe-1"})) as opened:
        result = RadarClient("https://radar-api.example.test", "account:secret").create_subscription_probe(
            "group-1", "fardad", "https://subscription.example.test/secret", node_ids=["de-h"]
        )
    request = opened.call_args.args[0]
    payload = json.loads(request.data)
    assert result == {"id": "probe-1"}
    assert payload["prober"] == "fetch"
    assert payload["params"]["subscription_type"] == "base64-xray"
    assert payload["params"]["mehrcontrol"] == {"managed": True, "panel_id": "fardad"}
    assert payload["params"]["fields"] == {"decoded": {"parser": "base64"}}
    assert payload["nodeIds"] == ["de-h"]


def test_nodes_with_prober_uses_batched_module_inventory():
    responses = iter([
        Response({"nodes": [{"id": "node-a", "status": "active"}, {"id": "node-b", "status": "suspended"}]}),
        Response({"nodes": {"node-a": [{"prober_id": "fetch"}]}}),
    ])
    with patch("o3_controller.radar.urllib.request.urlopen", side_effect=responses) as opened:
        assert RadarClient("https://radar-api.example.test", "account:secret").nodes_with_prober("fetch") == ["node-a"]
    assert opened.call_count == 2
    assert opened.call_args_list[1].args[0].full_url.endswith("/v1/nodes/modules?ids=node-a")


def test_group_node_update_replaces_inherited_all_node_policy():
    with patch("o3_controller.radar.urllib.request.urlopen", return_value=Response({"group": {"id": "group-1"}})) as opened:
        result = RadarClient("https://radar-api.example.test", "account:secret").update_group_nodes(
            "group-1", ["de-h"]
        )
    request = opened.call_args.args[0]
    assert result == {"id": "group-1"}
    assert request.method == "PATCH"
    assert request.full_url.endswith("/v1/probe-groups/group-1")
    assert json.loads(request.data) == {"nodeIds": ["de-h"]}


def test_probe_status_transition_is_narrow_and_explicit():
    with patch("o3_controller.radar.urllib.request.urlopen", return_value=Response({"probe": {"id": "probe-1", "status": "deactivated"}})) as opened:
        result = RadarClient("https://radar-api.example.test", "account:secret").set_probe_status(
            "probe-1", "deactivated"
        )
    request = opened.call_args.args[0]
    assert result == {"id": "probe-1", "status": "deactivated"}
    assert request.method == "POST"
    assert request.full_url.endswith("/v1/probes/probe-1/status")
    assert json.loads(request.data) == {"status": "deactivated"}


def test_group_rename_does_not_change_node_policy():
    with patch("o3_controller.radar.urllib.request.urlopen", return_value=Response({"group": {"id": "group-1", "name": "aex"}})) as opened:
        result = RadarClient("https://radar-api.example.test", "account:secret").rename_group("group-1", "aex")
    request = opened.call_args.args[0]
    assert result == {"id": "group-1", "name": "aex"}
    assert request.method == "PATCH"
    assert json.loads(request.data) == {"name": "aex"}
