from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_servers_workspace_is_wired_to_provider_api():
    html = (ROOT / "web/index.html").read_text()
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert 'data-page="servers"' in html
    assert 'id="serverWorkspace"' in html
    assert 'id="serverProviderForm"' in html
    assert 'value="hetzner"' in html
    assert 'value="gcore"' in html
    assert 'value="hostkey"' in html
    assert "'/api/v1/server-providers'" in script
    assert "function loadServerProviders" in script
    assert "function syncServerProviderFields" in script
    assert ".server-provider-grid" in styles
    assert "@media(max-width:42rem)" in styles


def test_servers_workspace_does_not_embed_credentials():
    assets = "\n".join((ROOT / path).read_text() for path in (
        "web/index.html", "web/assets/app.js", "web/assets/app.css",
    ))
    assert "eOzJNK" not in assets
