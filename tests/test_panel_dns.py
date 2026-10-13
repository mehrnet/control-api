import pytest

from o3_controller.store import Store


def panel_data(**extra):
    return {
        "id": "sanly",
        "name": "Sanly",
        "base_url": "https://panel.example.test",
        **extra,
    }


def test_cloudflare_credentials_are_write_only_and_blank_token_is_preserved(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    token = "cfat_test-secret"
    result = store.upsert_panel(panel_data(
        dns_provider="cloudflare",
        dns_account_id="a" * 32,
        dns_api_token=token,
    ))

    assert result["dns_provider"] == "cloudflare"
    assert result["dns_account_id"] == "a" * 32
    assert result["dns_token_configured"] is True
    assert "dns_api_token" not in result

    store.upsert_panel({"dns_provider": "cloudflare", "dns_account_id": "b" * 32}, "sanly")
    with store.connect() as db:
        row = db.execute(
            "SELECT dns_account_id,dns_api_token FROM panel_registry WHERE panel_id='sanly'"
        ).fetchone()
    assert row["dns_account_id"] == "b" * 32
    assert row["dns_api_token"] == token


def test_cloudflare_credentials_can_be_removed(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel(panel_data(
        dns_provider="cloudflare",
        dns_account_id="a" * 32,
        dns_api_token="cfat_test-secret",
    ))
    result = store.upsert_panel({"clear_dns_credentials": True}, "sanly")

    assert result["dns_provider"] is None
    assert result["dns_account_id"] is None
    assert result["dns_token_configured"] is False


def test_panel_proxy_is_write_only_preserved_and_explicitly_clearable(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    secret = "socks5h://user:secret@proxy.example:1080"
    result = store.upsert_panel(panel_data(proxy_url=secret))
    assert result["proxy_configured"] is True
    assert result["proxy_hint"] == "SOCKS5H · proxy.example:1080"
    assert secret not in str(result)
    assert store.panel_proxy_url("sanly") == secret

    preserved = store.upsert_panel({"name": "Sanly renamed", "proxy_url": ""}, "sanly")
    assert preserved["proxy_configured"] is True
    cleared = store.upsert_panel({"clear_proxy": True}, "sanly")
    assert cleared["proxy_configured"] is False
    assert store.panel_proxy_url("sanly") == ""


@pytest.mark.parametrize("values", [
    {"dns_provider": "route53", "dns_account_id": "a" * 32, "dns_api_token": "token"},
    {"dns_provider": "cloudflare", "dns_account_id": "not-an-account", "dns_api_token": "token"},
    {"dns_provider": "cloudflare", "dns_account_id": "a" * 32},
])
def test_invalid_dns_configuration_is_rejected(tmp_path, values):
    store = Store(tmp_path / "o3.sqlite3")
    with pytest.raises(ValueError):
        store.upsert_panel(panel_data(**values))
