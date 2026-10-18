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
    assert 'value="gcore_hosting"' in html
    assert 'value="hostkey"' in html
    assert 'value="netlen"' in html
    assert 'value="openstack"' in html
    assert 'id="openstackAuthType"' in html
    assert 'id="gcoreHostingManagerUrl"' in html
    assert 'id="gcoreHostingUsername"' in html
    assert 'id="gcoreHostingPassword"' in html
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
    assert "function cloudContractNode" in script
    assert "function cloudContractFindField" in script
    assert "function syncServerContractForm" in script
    assert "function openInlineServerAction" in script
    assert "data-cloud-inline-action" in script
    assert "'Idempotency-Key':current.idempotencyKey" in script
    assert "function cloudShowProvisionalServer" in script
    assert "function cloudSyncAcceptedMutation" in script
    assert "response?.refresh_warning" in script
    assert 'aria-describedby="${esc(described)}"' in script
    assert 'aria-errormessage="${esc(errorId)}"' in script
    assert 'class="contract-field-label" for=' in script
    assert "function cloudFieldDomId" in script
    assert "node.available===false?'':cloudActionField(node)" in script
    assert "function showServerContractErrors" in script
    assert "function restoreServerInlineFocus" in script
    assert "Create Server</button>" in script
    assert ".server-provider-grid" in styles
    assert ".server-ledger" in styles
    assert ".server-collection-modal" in styles
    assert ".contract-grid-2" in styles
    assert ".contract-action-link" in styles
    assert ".contract-info-copy" in styles
    assert ".contract-field-error" in styles
    assert ".server-create-disabled" in styles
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


def test_saved_server_provider_secrets_are_preloaded_masked_for_editing():
    script = (ROOT / "web/assets/app.js").read_text()

    assert "async function preloadServerProviderSecrets(provider)" in script
    assert "if(provider)preloadServerProviderSecrets(provider)" in script
    assert "Saved credential loaded. Use the eye button to reveal it." in script
    assert "All API requests for this account use this proxy." in script


def test_cloud_actions_require_confirmation_when_destructive():
    html = (ROOT / "web/index.html").read_text()
    script = (ROOT / "web/assets/app.js").read_text()

    assert 'id="serverResourceConfirm"' in html
    assert "function cloudActionDestructive" in script
    assert "destructive&&!$('serverResourceConfirm').checked" in script
    assert "O³ will never fabricate provider graphs" in script


def test_server_creation_is_contract_driven_without_provider_form_branches():
    script = (ROOT / "web/assets/app.js").read_text()

    assert "action.ui&&typeof action.ui==='object'" in script
    assert "cloudContractNode(action.ui)" in script
    assert "catalog?provisioning=true" in script
    assert "action.enabled===false" in script
    assert "serverProviderState.resourceActionStack" in script
    assert "if(serverProviderType(provider)==='hetzner')" not in script
    assert "if(serverProviderType(provider)==='openstack')" not in script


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
    assert "function cloudFlagEmoji(code)" in script
    assert "new Intl.DisplayNames(['en'],{type:'region'})" in script
    assert "data-country=\"${code}\"" in script
    assert 'aria-label="${esc(name)} flag"' in script
    assert 'aria-label="Unknown server country"' in script
    assert "Unknown country" in script
    assert "infomaniak" in script
    for code in ("CH", "DE", "FI", "IS", "NL", "FR", "US", "CA", "GB", "SG", "SE", "NO", "DK", "PL", "AU", "TR", "AZ"):
        assert f"{code}:" in script or f"case'{code}'" in script
    assert ".server-location-flag.is-unknown" in styles


def test_server_ledger_is_account_first_and_visually_quiet():
    html = (ROOT / "web/index.html").read_text()
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert "All providers" not in script
    assert "server-provider-tab-all" not in html
    assert "activeId:null" in script
    assert "serverProviderId(providers[0])||null" in script
    assert '<button class="server-power-state ${cloudStatusTone(status)}"' in script
    assert ".server-ledger-expand" not in script
    assert ".server-ledger-expand" not in styles
    assert "function cloudNetworkTraffic" in script
    assert "function cloudServerTelemetryDetails" in script
    assert "function loadServerTelemetryDetail" in script
    assert "/servers/'+encodeURIComponent(serverId)+'/metrics" in script
    assert "No provider request is being made." in script
    assert "function toggleServerLedgerRow" in script
    assert "Name / hardware</span><span>Status" not in script
    assert "Power state" in script
    assert '<span class="more-glyph" aria-hidden="true">…</span>' in script
    assert "function cloudActionIcon(action)" in script
    assert "return'edit'" in script
    assert ".server-power-state" in styles
    assert 'id="domainNotice"' not in html
    assert 'id="serverNotice"' not in html
    assert '<h1 id="title" class="sr-only">Fleet overview</h1>' in html
    assert '<p id="description" class="sr-only"></p>' in html
    assert '<div class="heading">' not in html


def test_server_account_head_is_replaced_by_compact_ledger_actions():
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert 'class="server-account-head"' not in script
    assert "serverProviderActions(provider,true,true)" in script
    assert 'aria-label="Provider account actions"' in script
    assert 'aria-label="${esc(busy?`${label} in progress`:label)}"' in script
    assert ".server-provider-actions.icon-only" in styles


def test_o3_node_modal_is_scoped_and_uses_existing_icon_contract():
    html = (ROOT / "web/index.html").read_text()
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert 'id="openO3NodeInfrastructure"' in html
    assert '<use href="#nodes" />' in html
    assert '<use href="#network" />' not in html
    assert 'class="o3-node-modal-health ' in script
    assert styles.count(".o3-node-health{") == 1
    assert ".o3-node-modal-health{" in styles
    assert "shell.inert=true" in script
    assert "shell.removeAttribute('aria-hidden')" in script
    assert "o3-node-modal-open" in styles
    assert "server-traffic-columns" in script
    assert ">Live<" in script and ">Retained<" in script
    assert "cloudResourceActions(category,row,catalog,supplemental='')" in script
    assert "cloudResourceActions(category,row,catalog,cloudO3Badge(row))" in script
    assert '${cloudO3Badge(row)}<b>${esc(name)}</b>' not in script
    assert ".cloud-row-actions>.o3-node-badge{width:2rem;height:2rem;border-radius:50%}" in styles


def test_provider_power_states_use_normalized_semantic_tones():
    script = (ROOT / "web/assets/app.js").read_text()

    for state in ("active", "running", "ready", "available", "ok", "healthy", "up", "enabled"):
        assert f"'{state}'" in script
    for state in ("suspended", "locked", "blocked", "degraded", "stopped", "paused",
                  "building", "pending", "provisioning", "installing", "rebooting"):
        assert f"'{state}'" in script
    for state in ("error", "failed", "failure", "deleted", "terminated", "cancelled",
                  "canceled", "expired", "down", "shutoff"):
        assert f"'{state}'" in script
    assert "return''" in script


def test_hetzner_pricing_uses_api_currency_and_explains_catalog_scope():
    script = (ROOT / "web/assets/app.js").read_text()
    styles = (ROOT / "web/assets/app.css").read_text()

    assert "function cloudAccountPricing(provider,catalog=null)" in script
    assert "function cloudVatLabel(value)" in script
    assert "function cloudCurrencySymbol(currency)" in script
    assert "function cloudDecimal(value)" in script
    assert "function cloudBillingSummary(provider,catalog=null)" in script
    assert "function cloudServerPricingDetails(row,pricing={})" in script
    assert "row.currency||pricing.currency||''" in script
    assert "row.currency||'EUR'" not in script
    assert "Current catalog" in script
    assert "Legacy billed price" in script
    assert "Not exposed by Hetzner Cloud API" in script
    assert "Catalog price" in script
    assert "EUR:'€'" in script
    assert "USD:'$'" in script
    assert "GBP:'£'" in script
    assert ".server-billing-meta" in styles
    assert ".server-legacy-price-note" in styles
