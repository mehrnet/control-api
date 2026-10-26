import json
import time
from unittest.mock import patch

from o3_controller.radar import (
    RadarClient,
    current_subscription_config_probes,
    skipped_subscription_config,
    subscription_config_metadata,
)
from o3_controller.store import Store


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


def _config_probe(probe_id: str, *, source: str | None, order: int,
                  created_at: int, address: str = "edge.example.com") -> dict:
    return {
        "id": probe_id, "group_id": "group-1", "content_hash": probe_id,
        "subscription_source_probe_id": source, "subscription_order": order,
        "created_at": created_at, "status": "active", "auto_archived_at": None,
        "params": {"config": {"outbounds": [{"settings": {
            "vnext": [{"address": address, "port": 443}],
        }}]}},
    }


def test_current_subscription_configs_keep_newest_materialization_per_position():
    probes = [
        _config_probe("old", source="source-1", order=0, created_at=10),
        _config_probe("new", source="source-1", order=0, created_at=20),
        _config_probe("second", source="source-1", order=1, created_at=15),
        _config_probe("legacy", source=None, order=0, created_at=30),
    ]
    selected = current_subscription_config_probes(
        probes, {"source-1": ("aex", "group-1")},
        {"group-1": [("source-1", "aex")]},
    )
    assert selected == {"new": "aex", "second": "aex"}


def test_current_subscription_configs_allow_legacy_only_group():
    selected = current_subscription_config_probes(
        [_config_probe("legacy", source=None, order=0, created_at=10)],
        {"source-1": ("aex", "group-1")},
        {"group-1": [("source-1", "aex")]},
    )
    assert selected == {"legacy": "aex"}


def test_subscription_decoration_addresses_are_skipped():
    assert skipped_subscription_config(
        _config_probe("loopback", source="source-1", order=0,
                      created_at=10, address="127.0.0.1")
    )
    assert skipped_subscription_config(
        _config_probe("fake", source="source-1", order=0,
                      created_at=10, address="always.update.please")
    )
    assert not skipped_subscription_config(
        _config_probe("real", source="source-1", order=0,
                      created_at=10, address="edge.example.com")
    )


def test_subscription_metadata_uses_stable_source_position_identity():
    first = _config_probe("materialization-a", source="source-1", order=4, created_at=10)
    second = _config_probe("materialization-b", source="source-1", order=4, created_at=20)
    first.update({"name": "France", "params": {"config": {"outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "edge.example.com", "port": 443}]},
        "streamSettings": {"network": "tcp", "security": "reality"},
    }]}}})
    second["params"] = first["params"]
    left = subscription_config_metadata(first)
    right = subscription_config_metadata(second)
    assert left["config_id"] == right["config_id"]
    assert left["remark"] == "France"
    assert (left["protocol"], left["transport"], left["security"]) == (
        "vless", "tcp", "reality",
    )
    assert (left["endpoint_host"], left["endpoint_port"]) == ("edge.example.com", 443)


def test_radar_panel_monitoring_keeps_operators_independent(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    now = int(time.time() * 1000)
    mci = store.create_probe_vantage(name="MCI", vantage_id="radar-mci", color="blue")
    mtn = store.create_probe_vantage(name="MTN", vantage_id="radar-mtn", color="yellow")
    for identity, status, latency in ((mci, "failed", None), (mtn, "ok", 92)):
        store.save_probe_vantage_report(
            vantage_id=identity["vantage_id"], checked_at_ms=now,
            state="healthy", authoritative=True, suppressed_reason=None,
            duration_ms=None, controller_latency_ms=None,
            payload={"source": "radar", "results": [], "xray_results": [{
                "panel_id": "aex", "config_id": "radar-config-1",
                "remark": "Germany", "protocol": "vless", "transport": "tcp",
                "security": "reality", "endpoint_host": "edge.example.com",
                "endpoint_port": 443, "subscription_index": 0,
                "status": status, "warm_ttfb_ms": latency,
                "radar": {"node_id": identity["vantage_id"]},
            }]},
        )
    value = store.radar_panel_monitoring("aex")
    assert [row["code"] for row in value["operators"]] == ["MCI", "MTN"]
    item = value["configurations"][0]
    assert item["operators"]["radar-mci"]["status"] == "failed"
    assert item["operators"]["radar-mtn"]["latency_ms"] == 92
    assert item["summary"] == {"passing": 1, "failing": 1, "pending": 0, "operators": 2}
