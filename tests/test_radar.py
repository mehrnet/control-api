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
    with patch("o3_controller.radar.urllib.request.urlopen", return_value=Response({"probe": {"id": "probe-1"}})) as opened:
        result = RadarClient("https://radar-api.example.test", "account:secret").create_subscription_probe(
            "group-1", "fardad", "https://subscription.example.test/secret"
        )
    request = opened.call_args.args[0]
    payload = json.loads(request.data)
    assert result == {"id": "probe-1"}
    assert payload["prober"] == "fetch"
    assert payload["params"]["subscription_type"] == "base64-xray"
    assert payload["params"]["mehrcontrol"] == {"managed": True, "panel_id": "fardad"}
