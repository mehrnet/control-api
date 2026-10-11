from o3_controller.reality import RealityMutationService


def test_core_identity_requires_every_selected_tag():
    core = {"inbounds": [
        {"tag": "de", "streamSettings": {"realitySettings": {
            "dest": "www3.test:443", "serverNames": ["www3.test"],
        }}},
        {"tag": "nl", "streamSettings": {"realitySettings": {
            "dest": "www3.test:443", "serverNames": ["www3.test"],
        }}},
    ]}
    assert RealityMutationService._core_has_identity(
        core, {"de", "nl"}, "www3.test", "www3.test"
    )
    assert not RealityMutationService._core_has_identity(
        core, {"de", "fr"}, "www3.test", "www3.test"
    )


def test_core_identity_rejects_server_name_mismatch():
    core = {"inbounds": [{
        "tag": "de", "streamSettings": {"realitySettings": {
            "target": "www3.test:443", "serverNames": ["play.google.com"],
        }},
    }]}
    assert not RealityMutationService._core_has_identity(
        core, {"de"}, "www3.test", "www3.test"
    )
