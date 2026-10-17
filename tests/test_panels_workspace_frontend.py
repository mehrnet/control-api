from pathlib import Path


ROOT = Path(__file__).parents[1]


def test_panels_use_canonical_workspace_instead_of_route_modal():
    html = (ROOT / "web/index.html").read_text()
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert 'id="panelWorkspace"' in html
    assert 'id="panelTabs"' in html
    assert 'id="panelContent"' in html
    route = javascript[javascript.index("function resolvePanelRoute()"):
                       javascript.index("function applyPathState()")]
    assert "openPanelNodes" not in route
    assert "renderPanelWorkspace" in route
    assert "panelLocalSection=parts[2]||'overview'" in javascript


def test_panel_navigation_and_capabilities_are_contract_driven():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert "/contract`" in javascript
    assert "(contract.resources||[]).map" in javascript
    assert "resource.access==='unavailable'" in javascript
    assert "Read-only fallback" in javascript
    assert "panelWorkspaceState" in javascript


def test_panel_workspace_has_mobile_resource_navigation():
    css = (ROOT / "web/assets/app.css").read_text()

    assert ".panel-workspace-shell" in css
    assert ".panel-resource-nav" in css
    assert "overflow-x:auto" in css
    assert "@media(max-width:46rem)" in css


def test_panel_account_tabs_scroll_with_the_document():
    css = (ROOT / "web/assets/app.css").read_text()

    provider_rule = css[css.index(".panel-provider-bar{position:"):
                        css.index(".panel-tabs-frame{")]
    assert "position:static" in provider_rule
    assert "position:sticky" not in provider_rule
    assert "position:fixed" not in provider_rule


def test_contract_resource_icons_exist_in_inline_svg_sprite():
    html = (ROOT / "web/index.html").read_text()
    expected = {
        "overview", "activity", "users", "inbounds", "nodes", "routing",
        "traffic", "access", "logs", "settings",
    }

    for icon in expected:
        assert f'<symbol id="{icon}" viewBox="0 0 24 24">' in html


def test_panel_selector_uses_compact_command_capsules_without_status_chrome():
    javascript = (ROOT / "web/assets/app.js").read_text()
    css = (ROOT / "web/assets/app.css").read_text()

    markup = javascript[javascript.index("function panelTabsMarkup()"):
                        javascript.index("async function loadPanelContract")]
    assert 'class="panel-tab-capsule ${active?' in markup
    assert "provider-health-dot" not in markup
    assert "healthy" not in markup
    assert "degraded" not in markup
    assert "panelAdapterLabel" not in markup
    assert "contract?.adapter" not in markup
    assert 'data-panel-edit-quick="${esc(panel.panel_id)}"' in markup
    assert 'role="presentation"' in markup
    assert 'class="panel-tab-edit"' in markup
    assert "data-panel-info" not in markup
    assert ".panel-tab-capsule{display:inline-flex" in css
    assert "border-radius:999px" in css
    assert ".panel-provider-bar{--panel-tab-height:2.05rem}" in css
    assert "height:var(--panel-tab-height)" in css
    assert "min-height:var(--panel-tab-height)" in css
    assert ".panel-tab-edit{display:grid" in css
    assert "width:1.82rem;min-width:1.82rem;height:100%" in css
    assert "border:0" in css


def test_primary_navigation_has_unboxed_desktop_and_dedicated_mobile_rail():
    html = (ROOT / "web/index.html").read_text()
    javascript = (ROOT / "web/assets/app.js").read_text()
    css = (ROOT / "web/assets/app.css").read_text()

    assert html.count("data-primary-nav") == 2
    assert 'class="bottom-nav" data-primary-nav' in html
    assert "document.querySelectorAll('[data-primary-nav] [data-page]')" in javascript
    assert ".nav-center{padding:0;border-radius:0;background:transparent}" in css
    assert ".nav-center a.active{box-shadow:none}" in css
    assert ".bottom-nav{display:grid;grid-template-columns:repeat(var(--nav-count,5),minmax(0,1fr))" in css
    assert ".bottom-nav .nav-label{display:block;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}" in css
    assert ".page{padding-bottom:0}" in css


def test_panel_capsule_actions_preserve_navigation_and_accessibility():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert 'role="tab" aria-controls="panelContent"' in javascript
    assert 'aria-selected="${active}" tabindex="${active?' in javascript
    assert 'aria-label="Edit ${esc(name)}"' in javascript
    assert "event.stopPropagation();openForm" in javascript
    assert "panelTabKeydown(event,index,tabs)" in javascript
    assert "event.key==='Home'" in javascript
    assert "event.key==='End'" in javascript
    assert "scrollIntoView({block:'nearest',inline:'nearest'})" in javascript


def test_panel_resource_tabs_are_compact_grouped_and_mobile_safe():
    css = (ROOT / "web/assets/app.css").read_text()

    assert ".panel-resource-nav{grid-area:nav;display:flex;align-items:center" in css
    assert "width:100%;max-width:100%;overflow-x:auto" in css
    assert ".panel-resource-tab.active{background:var(--accent)" in css
    assert ".panel-resource-tab.limited" in css
    assert ".panel-resource-warning" in css
    assert ".panel-tabs-scroll.hidden,.panel-tabs-scroll:disabled{display:grid!important;visibility:hidden;opacity:0;pointer-events:none}" in css
    assert ".panel-tabs-frame{position:relative;display:block" in css
    assert ".panel-tabs-scroll{position:absolute" in css
    assert ".panel-tabs-scroll.previous{left:0;grid-column:auto}" in css
    assert ".panel-tabs-scroll.next{right:0;grid-column:auto}" in css
    assert ".panel-provider-bar>.primary{height:var(--panel-tab-height);min-height:var(--panel-tab-height)}" in css
    assert ".panel-provider-bar>.primary span{display:none}" in css
    assert "contain:inline-size" in css
    assert "mask-image:linear-gradient" in css
    assert ".panel-tabs-viewport::-webkit-scrollbar,.panel-resource-nav::-webkit-scrollbar" in css
    assert "scrollbar-width:none" in css


def test_panel_tablist_owns_only_tabs_and_identity_is_not_repeated():
    html = (ROOT / "web/index.html").read_text()
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert 'id="panelTabsViewport" class="panel-tabs-viewport"' in html
    assert 'id="panelTabsPrevious"' in html
    assert 'id="panelTabsNext"' in html
    assert 'id="panelTabs" class="provider-tabs" role="tablist"' in html
    markup = javascript[javascript.index("function panelTabsMarkup()"):
                        javascript.index("async function loadPanelContract")]
    assert 'role="presentation"' in markup
    assert '<div class="panel-tab-capsule' in markup
    assert "function updatePanelTabScrollControls()" in javascript
    assert "viewport.scrollWidth-viewport.clientWidth" in javascript
    assert "new ResizeObserver(updatePanelTabScrollControls)" in javascript
    workspace = javascript[javascript.index("function renderPanelWorkspace()"):
                           javascript.index("function setupPanelWorkspace()")]
    assert "panel-workspace-identity" not in workspace
    assert 'class="panel-command-deck"' not in javascript
    assert 'class="panel-action-rail"' in javascript
    assert 'aria-label="Panel actions"' in javascript
    assert "control room" not in javascript[javascript.index("function panelOverviewMarkup"):
                                             javascript.index("function panelMonitoringMarkup")]


def test_panel_resource_heads_are_compact_icon_led_and_accessible():
    javascript = (ROOT / "web/assets/app.js").read_text()
    css = (ROOT / "web/assets/app.css").read_text()

    assert "function panelSectionHead(icon,label,actions='')" in javascript
    assert 'class="panel-section-title"' in javascript
    assert "<span class=\"panel-eyebrow\">" not in javascript
    assert 'aria-label="${esc(label)}"' in javascript
    assert ".panel-section-title>.icon" in css
    assert ".panel-section-title h2,.panel-section-title h3" in css


def test_panel_monitoring_history_has_grouped_fetch_accessible_cursor_and_mobile_rail():
    javascript = (ROOT / "web/assets/app.js").read_text()
    css = (ROOT / "web/assets/app.css").read_text()

    monitoring = javascript[javascript.index("function panelProbeHistoryKey"):
                            javascript.index("function panelMonitoringMarkup")]
    assert "/probe-observability/subscriptions/history?range=" in monitoring
    assert "&panel_id=${encodeURIComponent(panel.panel_id)}" in monitoring
    assert "&compact=true" in monitoring
    assert "vantage_id=" not in monitoring
    assert "new AbortController" in monitoring
    assert "generation!==panelProbeHistoryGeneration" in monitoring
    assert "data-history-scrubber" in monitoring
    assert "Gaps mean no samples; they are not zero." in monitoring
    assert "showing the last successful history" in monitoring
    assert "panelProbeHistoryRange=range" in javascript
    assert "o3-panel-probe-history-range" in javascript
    assert ".panel-history-plot-scroll" in css
    assert "overflow-x:auto" in css
    assert ".panel-history-series" in css
    assert ".panel-history-tooltip-row" in css


def test_panel_workspace_retires_inventory_modal_and_adds_lazy_parity_resources():
    html = (ROOT / "web/index.html").read_text()
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert 'id="nodeOverlay"' not in html
    assert "openPanelNodes" not in javascript
    assert "panelTrafficMarkup" in javascript
    assert "panelLogsMarkup" in javascript
    assert "loadPanelLazyResource" in javascript
    assert "lazyControllers.get(requestKey)?.abort()" in javascript
    assert "/operations?limit=100" in javascript


def test_panel_adapter_resources_use_paginated_contract_endpoints():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert "/resources/${encodeURIComponent(resourceId)}?${query}" in javascript
    assert "new URLSearchParams({offset:String(filters.offset),limit:String(filters.limit)})" in javascript
    assert "filters.search" in javascript
    assert "filters.status" in javascript
    assert "panelUsersMarkup" in javascript
    assert "panelResourcePager" in javascript


def test_panel_adapter_mutations_are_contract_gated_and_batched():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert "panelResourceOperations" in javascript
    assert "panelActionEnabled(contract" in javascript
    assert "/actions`" in javascript
    assert "JSON.stringify({resource:scope,action,ids,params:{}})" in javascript
    assert "Batch API" in javascript
    assert "Bounded batch" in javascript
    assert "runPanelBatchAction" in javascript


def test_panel_batch_command_surface_is_responsive_and_accessible():
    javascript = (ROOT / "web/assets/app.js").read_text()
    css = (ROOT / "web/assets/app.css").read_text()

    assert 'class="panel-batch-rail" role="region"' in javascript
    assert 'aria-label="Clear selection"' in javascript
    assert 'data-panel-select-page' in javascript
    assert ".panel-batch-rail" in css
    assert ".panel-select-cell input:focus-visible+span" in css
    assert ".panel-resource-toolbar" in css


def test_panel_resource_requests_supersede_stale_queries_and_retain_data():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert "resourceControllers:new Map()" in javascript
    assert "resourceControllers.get(key)?.abort()" in javascript
    assert "error.name!=='AbortError'" in javascript
    assert "resourceLoadedAt.set(key,Date.now())" in javascript
    assert "payload&&age>30000&&!loading&&!error" in javascript
    assert "Showing retained inventory" in javascript


def test_panel_batch_actions_are_locked_across_rerenders():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert "actionPending:new Set()" in javascript
    assert "panelWorkspaceState.actionPending.has(pendingKey)" in javascript
    assert "aria-busy=\"${pending}\"" in javascript
    assert "panelWorkspaceState.actionPending.delete(pendingKey)" in javascript


def test_nodes_and_routes_are_paginated_and_disabled_hosts_are_normalized():
    javascript = (ROOT / "web/assets/app.js").read_text()

    assert "panelResourcePager(panel,'nodes'" in javascript
    assert "panelResourcePager(panel,'routing'" in javascript
    assert "item.is_disabled===true||item.enabled===false?'disabled':'active'" in javascript
