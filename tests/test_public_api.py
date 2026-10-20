from o3_controller.public_api import public_health, public_panels, public_plans


def test_public_compatibility_models_are_bounded_and_credential_free():
    health = public_health(version="abc", ready=True)
    assert health["ok"] is True
    assert health["service"] == "o3-controller"
    assert health["version"] == "abc"
    assert public_plans()["plansConfig"] == {}
    assert public_panels() == {"ok": True, "panels": []}
    assert "token" not in str((health, public_panels())).lower()
