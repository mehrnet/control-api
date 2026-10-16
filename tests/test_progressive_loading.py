from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def frontend_sources():
    return (
        (ROOT / "web/index.html").read_text(),
        (ROOT / "web/assets/app.js").read_text(),
        (ROOT / "web/assets/app.css").read_text(),
    )


def test_initial_workspaces_use_shape_aware_skeletons_without_visible_loading_copy():
    html, javascript, _ = frontend_sources()

    for shell in ("loading-shell-panel", "loading-shell-domains", "loading-shell-servers"):
        assert shell in html
    assert "skeleton-metric-grid" in html
    assert "skeleton-table" in html
    assert "Loading panel workspace</strong>" not in html
    assert "Loading provider connections</strong>" not in html
    assert "Loading cloud connections</strong>" not in html
    assert "function loadingSkeletonMarkup(" in javascript
    assert "function skeletonRows(" in javascript
    assert "Loading domain provider tabs" in javascript
    assert "Loading server provider tabs" in javascript


def test_atomic_loading_uses_an_icon_only_accessible_spinner():
    html, javascript, _ = frontend_sources()

    visualizer = html[html.index('id="topologyInitialLoading"'):html.index('id="topologyShell"')]
    assert 'class="ui-spinner large"' in visualizer
    assert '<strong>Loading' not in visualizer
    assert 'class="sr-only">Loading O3 edge topology</span>' in visualizer
    assert "function spinnerMarkup(" in javascript
    assert 'aria-hidden="true"' in javascript[javascript.index("function spinnerMarkup("):javascript.index("function skeletonRows(")]


def test_account_workspaces_share_panel_capsules_and_overflow_controls():
    html, javascript, css = frontend_sources()

    for viewport, previous, following in (
        ("providerTabsViewport", "domainTabsPrevious", "domainTabsNext"),
        ("serverProviderTabsViewport", "serverTabsPrevious", "serverTabsNext"),
    ):
        assert f'id="{viewport}" class="panel-tabs-viewport"' in html
        assert f'id="{previous}" class="panel-tabs-scroll previous hidden"' in html
        assert f'id="{following}" class="panel-tabs-scroll next hidden"' in html
    assert javascript.count('class="panel-tab-capsule ${active?') >= 3
    assert 'data-domain-provider-edit="${esc(provider.id)}"' in javascript
    assert 'data-server-provider-edit="${esc(id)}"' in javascript
    assert "function setupAccountTabStrip(" in javascript
    assert ".panel-provider-bar{--panel-tab-height:2.05rem}" in css


def test_unresolved_panel_metrics_and_monitoring_use_spinners_not_fake_values():
    _, javascript, css = frontend_sources()

    assert "totalTrafficState={loading:false,resolved:false,error:null}" in javascript
    assert "retainedTraffic=state.traffic" in javascript
    assert "if(retainedTraffic!==undefined)nextState.traffic=retainedTraffic" in javascript
    assert "function panelTraffic(id){return(state.traffic?.panels||[]).find(x=>x.panel_id===id)||null}" in javascript
    assert "waiting=retained&&!totalTrafficState.resolved&&!totalTrafficState.error" in javascript
    assert "unavailable=retained&&!totalTrafficState.resolved&&Boolean(totalTrafficState.error)" in javascript
    assert "detail=unavailable?'Traffic unavailable':note" in javascript
    assert "display=waiting?spinnerMarkup(`Loading ${label.toLowerCase()}`,'small'):esc(unavailable?'—':value)" in javascript
    assert "traffic?trafficBytes(total):'—'" in javascript
    assert "Loading retained traffic" not in javascript
    assert "Awaiting monitored subscription results for this panel." not in javascript
    assert "Awaiting probe results." not in javascript
    assert "summary=panels.length?esc(" in javascript
    assert "spinnerMarkup('Loading monitored subscription results for this panel','small')" in javascript
    assert ".panel-workspace-metric.metric-loading strong{display:grid;place-items:center" in css
    assert ".panel-workspace-metric.metric-unavailable" in css


def test_account_tab_keyboard_ids_and_reveal_behavior_match_selection_lifecycle():
    _, javascript, _ = frontend_sources()

    keyboard = javascript[javascript.index("function handleTablistKeyboard("):
                          javascript.index("function wireServerWorkspace(")]
    assert "dataset.providerTab" in keyboard
    assert "dataset.serverProviderTab" in keyboard
    assert "activate(tabId(tabs[next]),true)" in keyboard
    strip = javascript[javascript.index("function setupAccountTabStrip("):
                       javascript.index("function setupDomainWorkspace(")]
    assert "new MutationObserver(update)" in strip
    assert "scrollIntoView" not in strip
    domain_select = javascript[javascript.index("async function selectDomainProvider("):
                               javascript.index("async function loadProviderDomains(")]
    assert "focus=false" in domain_select
    assert "requestAnimationFrame(reveal)" in domain_select


def test_retained_data_refreshes_locally_instead_of_being_deleted():
    _, javascript, _ = frontend_sources()

    assert "function retainedLoadingMarkup(" in javascript
    refresh = javascript[javascript.index("function refreshPanelAdapterResource("):
                         javascript.index("function wirePanelAdapterResources(")]
    assert "resources.delete(key)" not in refresh
    assert "loadPanelAdapterResource(panel,resourceId,true)" in refresh
    assert "current?.items||[]" in javascript
    assert "current?.records||[]" in javascript
    assert "resourceState.loading&&resourceState.loaded?retainedLoadingMarkup" in javascript


def test_progressive_components_have_local_first_load_shapes():
    _, javascript, _ = frontend_sources()

    assert "loadingSkeletonMarkup('table','Loading DNS records')" in javascript
    assert "loadingSkeletonMarkup('chart','Loading retained fleet telemetry')" in javascript
    assert "loadingSkeletonMarkup('list','Loading certificate inventory')" in javascript
    assert "loadingSkeletonMarkup('list','Loading announcement destinations')" in javascript
    assert "loadingSkeletonMarkup('detail','Loading exact routing snapshot')" in javascript
    assert "loadingSkeletonMarkup(resource==='traffic'?'chart':'table',titleText)" in javascript


def test_loading_motion_is_safe_and_mobile_geometry_is_bounded():
    _, _, css = frontend_sources()

    assert "@media(prefers-reduced-motion:reduce)" in css
    reduced = css[css.rindex("@media(prefers-reduced-motion:reduce)"):]
    assert ".ui-spinner" in reduced
    assert "animation:none" in reduced
    assert ".skeleton:after" in reduced
    assert "display:none" in reduced
    assert ".loading-shell{width:100%" in css
    assert "overflow:hidden" in css
    assert "@media(max-width:42rem)" in css
