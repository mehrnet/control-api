from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "web/assets/app.css").read_text()
JS = (ROOT / "web/assets/app.js").read_text()


def test_shared_visual_tokens_and_interaction_cursors_are_defined() -> None:
    assert "--shadow:0 1rem 3rem #0006" in CSS
    assert "--warning:var(--warn)" in CSS
    assert "--border-strong:" in CSS
    assert 'button:disabled{cursor:not-allowed}' in CSS
    assert 'button[aria-busy="true"]' in CSS
    assert "textarea.field{resize:vertical" in CSS


def test_modal_and_mobile_toast_geometry_are_bounded() -> None:
    assert ".modal{display:flex;flex-direction:column" in CSS
    assert ".modal>.form,.modal>form" in CSS
    assert "min-height:0;overflow-y:auto;overscroll-behavior:contain" in CSS
    assert ".modal>form>.modal-actions{position:sticky;bottom:0" in CSS
    assert ".toast{left:max(var(--s4),env(safe-area-inset-left))" in CSS
    assert "bottom:calc(4.2rem + env(safe-area-inset-bottom))" in CSS


def test_tabs_topology_and_server_ledger_have_one_authoritative_geometry_layer() -> None:
    assert ".panel-tabs-scroll.hidden,.panel-tabs-scroll:disabled{display:grid!important;visibility:hidden" in CSS
    assert "--topology-height:clamp(34rem,calc(100dvh - 9rem),52rem)" in CSS
    assert ".topology-node:hover{outline:0;border-color:var(--border-strong)" in CSS
    assert ".topology-node:focus-visible{outline:2px solid var(--accent)" in CSS
    assert ".topology-node.selected{outline:0;border-color:var(--accent)" in CSS
    assert ".server-ledger{--server-ledger-columns:" in CSS
    assert ".server-ledger.has-price{--server-ledger-columns:" in CSS
    assert ".server-ledger-row>.server-ledger-details{grid-column:1/-1}" in CSS


def test_initial_capability_loads_use_shape_aware_skeletons() -> None:
    assert "return rail+loadingSkeletonMarkup('servers','Loading servers')" in JS
    assert "header+loadingSkeletonMarkup('servers','Loading servers')" not in JS
    assert "loadingSkeletonMarkup('panel','Loading panel capabilities')" in JS
    assert "content.innerHTML=loadingSkeletonMarkup('servers','Loading cloud connections')" in JS


def test_shared_state_view_has_one_markup_contract() -> None:
    assert "function stateViewMarkup(" in JS
    assert "state-view state-view-${esc(kind)}" in JS
    assert "return stateViewMarkup(kind,title,copy,action,{legacy:'domain-state'})" in JS
    assert "return stateViewMarkup(kind,title,copy,actions,{legacy:'panel-section-state'" in JS
    assert ".state-view{" in CSS
    assert ".state-view-copy{" in CSS
    assert ".state-view-actions{" in CSS


def test_topology_reserves_the_customer_summary_lane() -> None:
    assert "function reserveCustomerSummaryLane(graph)" in JS
    assert "placeCompactPrimaryLabels(reserveCustomerSummaryLane(" in JS
    assert "calc(var(--bottom-nav-height) + env(safe-area-inset-bottom))" in CSS
    assert ".topology-shell .inspector-body{flex:1 1 auto;min-height:0;overflow-y:auto" in CSS
