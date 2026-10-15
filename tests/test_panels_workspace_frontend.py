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
    assert "Unknown upstream mutations are disabled." in javascript
    assert "panelWorkspaceState" in javascript


def test_panel_workspace_has_mobile_resource_navigation():
    css = (ROOT / "web/assets/app.css").read_text()

    assert ".panel-workspace-shell" in css
    assert ".panel-resource-nav" in css
    assert "overflow-x:auto" in css
    assert "@media(max-width:46rem)" in css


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
