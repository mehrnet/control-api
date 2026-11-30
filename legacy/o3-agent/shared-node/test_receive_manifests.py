import pytest
from receive_manifests import PANELS, validate


def test_manifest_receiver_rejects_missing_panels_and_bad_listener():
    listener = {'id': 'node/ss', 'protocol': 'shadowsocks', 'address': 'a.example.org', 'port': 8118}
    data = {panel: {'panel_id': panel, 'listeners': [listener]} for panel in PANELS}
    assert validate(data) is data
    with pytest.raises(ValueError):
        validate({key: value for key, value in data.items() if key != 'sanly'})
    data['sanly'] = {'panel_id': 'aex', 'listeners': [listener]}
    with pytest.raises(ValueError):
        validate(data)
