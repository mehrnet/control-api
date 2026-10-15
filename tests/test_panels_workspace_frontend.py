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
