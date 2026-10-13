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
    assert 'value="openstack"' in html
    assert 'id="openstackAuthType"' in html
    assert 'value="application_credential"' in html
    assert 'value="password"' in html
    assert 'id="serverProviderTestResult"' in html
    assert 'id="serverResourceOverlay"' in html
    assert 'id="serverCollectionOverlay"' in html
    assert "'/api/v1/server-providers'" in script
    assert "function loadServerProviders" in script
    assert "function syncServerProviderFields" in script
    assert "function testServerProviderForm" in script
    assert "'/test-connection'" in script
    assert "function loadServerProviderCatalog" in script
    assert "'/catalog'" in script
    assert "'/resources/'" in script
    assert "'/actions/'" in script
    assert "function openServerResourceAction" in script
    assert ".server-provider-grid" in styles
    assert ".server-ledger" in styles
    assert ".server-collection-modal" in styles
    assert ".provider-logo.cloud-openstack" in styles
    assert "@media(max-width:42rem)" in styles


def test_servers_workspace_does_not_embed_credentials():
    assets = "\n".join((ROOT / path).read_text() for path in (
        "web/index.html", "web/assets/app.js", "web/assets/app.css",
    ))
    assert "eOzJNK" not in assets


def test_server_provider_test_is_available_before_save():
    html = (ROOT / "web/index.html").read_text()
    script = (ROOT / "web/assets/app.js").read_text()

    assert '<button id="testServerProvider" class="ghost" type="button">' in html
    assert "$('testServerProvider').classList.remove('hidden')" in script
    assert "body:JSON.stringify(payload)" in script
    assert "serverProviderState.editingId&&runServerProviderAction('test'" not in script
    assert "if(serverProviderState.editingId)payload.provider_id=serverProviderState.editingId" in script
    assert "payload.region_allowlist=" in script


def test_cloud_actions_require_confirmation_when_destructive():
    html = (ROOT / "web/index.html").read_text()
    script = (ROOT / "web/assets/app.js").read_text()

    assert 'id="serverResourceConfirm"' in html
    assert "function cloudActionDestructive" in script
    assert "destructive&&!$('serverResourceConfirm').checked" in script
    assert "O³ will never fabricate provider graphs" in script


def test_server_ledger_is_primary_and_supports_contract_actions():
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert "item.id&&item.id!=='overview'" in script
    assert "categories.find(item=>item.id==='servers')" in script
    assert "function cloudServerLedger" in script
    assert "function cloudLedgerServerRow" in script
    assert "function cloudServerPrice" in script
    assert "data-copy-server-address" in script
    assert "function openServerCollection" in script
    assert "function cloudMetricSparkline" in script
    assert 'class="cloud-metric-sparkline' in script
    assert "function cloudResourceActions" in script
    assert 'data-cloud-action-menu=' in script
    assert "function openCloudActionMenu" in script
    assert "function positionCloudActionMenu" in script
    assert "metricsContract=source.metrics" in script
    assert "payload={provider_id:serverProviderId(current?.provider)}" in script
    assert "payload.resource_id=current.resource.id??current.resource.uuid" in script
    assert ".cloud-metric-sparkline" in styles
    assert ".cloud-row-action-popover" in styles
    assert ".cloud-action-menu-layer" in styles
    assert ".server-ledger-row" in styles


def test_server_locations_use_local_accessible_country_flags():
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert "function cloudCountryCode(row,provider=null)" in script
    assert "function cloudFlagSvg(code)" in script
    assert "data-country=\"${code}\"" in script
    assert 'aria-label="${esc(name)} flag"' in script
    assert 'aria-label="Unknown server country"' in script
    assert "Unknown country" in script
    assert "infomaniak" in script
    for code in ("CH", "DE", "FI", "NL", "FR", "US", "CA", "GB", "SG", "SE", "NO", "DK", "PL", "AU", "TR", "AZ"):
        assert f"{code}:" in script or f"case'{code}'" in script
    assert ".server-location-flag.is-unknown" in styles


def test_hetzner_pricing_uses_api_currency_and_explains_catalog_scope():
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert "function cloudAccountPricing(provider,catalog=null)" in script
    assert "function cloudVatLabel(value)" in script
    assert "function cloudBillingSummary(provider,catalog=null)" in script
    assert "function cloudServerPricingDetails(row,pricing={})" in script
    assert "row.currency||pricing.currency||''" in script
    assert "row.currency||'EUR'" not in script
    assert "Current catalog" in script
    assert "Legacy billed price" in script
    assert "Not exposed by Hetzner Cloud API" in script
    assert "Catalog price" in script
    assert ".server-billing-meta" in styles
    assert ".server-legacy-price-note" in styles
