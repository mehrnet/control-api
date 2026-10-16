from o3_controller.dashboard import dashboard_html


def test_domains_workspace_uses_provider_apis_and_preserves_panel_hosts() -> None:
    html = dashboard_html()

    assert 'data-page="domains"' in html
    assert 'id="domainWorkspace"' in html
    assert 'id="providerTabs"' in html
    assert 'id="addProvider"' in html
    assert "'/api/v1/domain-providers'" in html
    assert "page==='domains'" in html
    assert "function renderDomainsWorkspace(" in html
    assert "function providerPanelChips(" in html
    assert '/api/v1/hosts/' in html


def test_domain_account_identity_is_not_repeated_and_actions_stay_accessible() -> None:
    html = dashboard_html()

    assert 'class="provider-overview"' not in html
    assert 'class="workspace-action-rail domain-account-actions"' in html
    assert 'aria-label="Domain provider actions"' in html
    assert 'id="discoverProvider" aria-label="Sync domains"' in html
    assert 'id="editProvider" aria-label="Edit domain provider"' in html


def test_provider_credentials_are_explicitly_revealed_and_cleared() -> None:
    html = dashboard_html()

    assert 'id="revealProviderToken"' in html
    assert '/reveal-token' in html
    assert 'function clearProviderSecret()' in html
    assert "input.value=''" in html
    assert "input.type='password'" in html
    assert "credentials:'same-origin'" in html
    assert 'localStorage' not in html.split('function toggleProviderToken', 1)[1].split(
        'async function syncProviderLinks', 1
    )[0]


def test_domains_records_support_crud_with_delete_confirmation() -> None:
    html = dashboard_html()

    assert 'id="recordOverlay"' in html
    assert 'data-record-add=' in html
    assert 'data-record-edit=' in html
    assert 'data-record-delete=' in html
    assert "method:existing?'PATCH':'POST'" in html
    assert "method:'DELETE'" in html
    assert 'This immediately removes the record from Cloudflare' in html
    assert 'id="deleteProvider"' in html
    assert 'Cloudflare zones and records are not deleted' in html
