from o3_controller.dashboard import dashboard_html


def test_panel_credentials_require_explicit_replacement() -> None:
    html = dashboard_html()

    assert 'id="changePanelCredentials"' in html
    assert "field.disabled=!replace" in html
    assert "if(!replace)field.value=''" in html
    assert 'autocomplete="new-password"' in html
    assert "$('changePanelCredentials').checked=!editingPanel" in html


def test_nodes_table_and_inspector_include_host_telemetry() -> None:
    html = dashboard_html()

    for label in ("CPU", "Memory", "Net in", "Net out"):
        assert f"'{label}'" in html
    assert "observability?.host?.cpu_percent" in html
    assert "rx_bytes_per_second" in html
    assert "tx_bytes_per_second" in html
    assert "['Interface',n?.interface||'—']" in html
    assert "['Telemetry sample',freshness(h?.sampled_at)]" in html


def test_node_cards_and_inspector_surface_stable_identity_and_hardware() -> None:
    html = dashboard_html()

    assert "function zoneAlias(zone)" in html
    assert "`n-${alias}.o3.w4r.app`" in html
    assert "zone?.observed_ipv4||zone?.address" in html
    assert 'class="node-identity-rail"' in html
    assert "memoryPercent(h)" in html
    for label in (
        "Stable alias", "Public IPv4", "Public IPv6", "Internal zone ID",
        "Logical CPUs", "CPU model", "Memory used / total",
        "Memory utilization", "Operating system", "Kernel", "Architecture",
        "Host uptime",
    ):
        assert f"['{label}'" in html
    assert "hardware.cpu_logical_count" in html
    assert "hardware.cpu_model" in html
    assert "host.uptime_seconds" in html


def test_unavailable_host_metrics_render_as_dash() -> None:
    html = dashboard_html()

    assert "value==null||!Number.isFinite(n)?'—'" in html
    assert "host.memory_used_bytes==null||host.memory_total_bytes==null" in html
    assert "value==null||!Number.isFinite(n)||n<0?'—'" in html


def test_nodes_history_has_four_svg_charts_and_shared_controls() -> None:
    html = dashboard_html()

    for label in ("Fleet history", "CPU", "Memory", "Network in", "Network out"):
        assert label in html
    for range_name in ("1h", "6h", "24h", "7d"):
        assert f'data-history-range="{range_name}"' in html
    assert "seriesColor" in html
    assert "hiddenSeries" in html
    assert "chartSegments" in html
    assert "online_count" in html
    assert "/api/v1/admin/telemetry?range=" in html


def test_fleet_history_tooltip_uses_server_identity_metadata() -> None:
    html = dashboard_html()

    assert html.count("function showSharedCursor(") == 1
    assert "function telemetrySeriesIdentity(series)" in html
    assert "series?.alias||fallback" in html
    assert "series?.address||''" in html
    assert "series?.label||''" in html
    assert "label!==alias&&label!==address" in html
    assert "secondary=address?address+(showLabel?` (${label})`:''):showLabel?label:''" in html
    assert 'class="chart-tooltip-identity"' in html
    assert 'class="chart-tooltip-value"' in html
    assert "grid-template-columns:auto minmax(0,1fr) minmax(4.75rem,auto)" in html
    assert "width:max-content" in html
    assert "max-width:min(20rem,calc(100vw - 1rem))" in html


def test_host_pressure_warnings_are_accessible_and_inspectable() -> None:
    html = dashboard_html()

    assert 'id="warning"' in html
    assert "function hostWarningSignal(" in html
    assert 'class="host-warning-signal ${esc(level)}" role="img"' in html
    assert 'title="${esc(label)}" aria-label="${esc(label)}"' in html
    assert "function hostDiagnosticRows(" in html
    for label in (
        "Load / core", "CPU PSI · avg10", "TCP retransmits", "NIC drops",
        "Softnet drops", "Softnet time squeeze", "Listen drops / overflows",
        "Backlog drops", "Conntrack",
    ):
        assert label in html
    assert "Host pressure diagnostics" in html
    assert "Active host warnings" in html
    assert "hostWarningSignal(h)" in html
    assert 'class="sr-only">${severityLabel}: ' in html
    assert "conntrack.count==null||conntrack.max==null?'—'" in html
    assert "(Number(b.value)||0)-(Number(a.value)||0)" in html


def test_fleet_history_can_switch_to_diagnostic_metrics() -> None:
    html = dashboard_html()

    assert 'data-history-metric="usage"' in html
    assert 'data-history-metric="diagnostics"' in html
    assert 'aria-pressed="true" data-history-metric="usage"' in html
    assert "setAttribute('aria-pressed',String(active))" in html
    assert "historyMetricGroup='usage'" in html
    assert "historyMetricGroup=b.dataset.historyMetric" in html
    for key in (
        "cpu_pressure_avg10", "retransmits_per_second",
        "network_drops_per_second", "conntrack_percent",
    ):
        assert key in html


def test_primary_navigation_and_workspace_subsections_are_consolidated() -> None:
    html = dashboard_html()

    for page in ("overview", "panels", "domains", "servers", "operations", "admin"):
        assert f'data-page="{page}"' in html
    assert '<a data-page="infrastructure"' not in html
    for section in ("System", "Telemetry", "Inbounds", "Routing & hosts", "Routing & DNS", "Logs"):
        assert section in html
    assert "if(page==='admin')return[['system','System'],['runs','Runs'],['telemetry','Telemetry']]" in html
    assert "if(page==='overview')return[['visualizer','Visualizer'],['graphs','Graphs']]" not in html
    assert "function setWorkspace(" in html
    assert "data-workspace-section" in html


def test_root_operator_can_inspect_and_queue_verified_plan_rollbacks() -> None:
    html = dashboard_html()

    for element_id in (
        "planArchive", "planOverlay", "rollbackOverlay", "requestPlanRollback",
        "rollbackConfirmInput", "confirmPlanRollback",
    ):
        assert f'id="{element_id}"' in html
    assert "/api/v1/routing/plans?limit=" in html
    assert "/rollback`" in html
    assert "subscription_endpoint_changes" in html
    assert "current permanent hostname and public-port leases" in html
    assert "PLAN ${id}" in html


def test_domain_management_is_first_class_and_reversible() -> None:
    html = dashboard_html()

    for label in (
        "Original endpoint", "Active endpoint", "Public route", "DNS",
        "Status / O³",
    ):
        assert repr(label) in html or f"'{label}'" in html
    assert 'id="hostPanelFilter"' in html
    assert 'id="hostManagedFilter"' in html
    assert 'id="hostHealthFilter"' in html
    assert "original_address" in html
    assert "original_port" in html
    assert "O³ managed · revert" in html
    assert "function panelRoutingMarkup(" in html
    assert "/api/v1/hosts/" in html


def test_complete_zone_lifecycle_actions_remain_wired() -> None:
    html = dashboard_html()

    for action in (
        "Apply desired state", "Copy bootstrap command", "Edit O3 edge",
        "Delete O³ edge permanently",
    ):
        assert action in html
    assert "/agent/reconcile/" in html
    assert "/api/v1/zones/" in html
    assert "Safe upgrade" in html
    assert "Reinstall" in html
    assert "Customer endpoints stay fixed" in html
    assert "Start drain" in html
    assert "Retire zone" in html
    assert "Delete permanently" in html


def test_overview_visualizer_graphs_and_panel_health_have_stable_ownership() -> None:
    html = dashboard_html()

    assert 'id="topologyInitialLoading"' in html
    assert 'class="topology-initial-loading"' in html
    assert "if(!visualizerReady())return" in html
    assert "await loadFlowTraffic();if(generation!==visualizerLoadGeneration||!workspaceRequestCurrent(request))return" in html
    assert "function workspaceRequestCurrent(request)" in html
    assert "request?.epoch===workspaceDataEpoch&&request.scope===workspaceRequestScope()" in html
    assert "if(generation!==loadGeneration||!workspaceRequestCurrent(request))return null" in html
    assert "if(detailRequested)visualizerDetailEpoch=request.epoch" in html
    assert 'id="routeHealth"' in html
    assert 'id="infraHistoryToggle"' not in html
    assert 'id="infraFilter"' in html
    assert 'id="infraFilterDialog"' in html
    assert 'id="containersMode"' not in html
    assert 'data-obs-mode=' not in html
    assert 'data-infra-panel=' not in html
    assert 'id="trafficWorkspace"' not in html
    assert 'id="graphsWorkspace"' in html
    assert "function renderRouteHealth(" in html
    assert 'body[data-page="overview"][data-section="visualizer"] #topologyMode' in html
    assert "isGraphs=()=>page==='admin'&&adminSection==='telemetry'" in html
    assert 'id="adminWorkspace"' in html
    assert 'id="adminSystemWorkspace"' in html
    assert 'body[data-page="admin"][data-section="telemetry"] #graphsWorkspace' in html
    assert 'body[data-page="panels"] #probeObservability' in html
    assert "setupOverviewComposition(){/* Components now have stable page ownership" in html
    assert "if(first==='infrastructure')return'/overview/visualizer/'" in html
    assert "navigatePath('/overview/visualizer/',{replace:true})" in html
    assert "Open in Visualizer" in html
    assert "setWorkspace('overview','visualizer')" in html


def test_admin_telemetry_owns_detailed_fleet_history_and_usage_rings() -> None:
    html = dashboard_html()

    assert 'data-mode="graphs"' in html
    assert "function renderFleetRings()" in html
    assert "function ringSegments(items)" in html
    assert 'data-history-metric="usage"' in html
    assert 'data-history-metric="diagnostics"' in html
    assert "if(!isGraphs()||historyLoading" in html
    for label in ("Fleet CPU", "Fleet memory", "Panel traffic", "Zone traffic"):
        assert label in html
    assert 'class="fleet-ring-track"' in html
    assert 'aria-label="${esc(aria)}"' in html


def test_zone_state_is_synchronized_across_cards_charts_and_flow() -> None:
    html = dashboard_html()

    assert "function setHoverZone(" in html
    assert "function applyZoneInteractionState(" in html
    assert 'data-chart-zone=' in html
    assert 'data-flow-zones=' in html
    assert 'data-chart-cursor' in html
    assert 'id="chartTooltip"' in html
    assert "setPinnedZone(hoveredZone)" in html


def test_zone_cards_and_mobile_hosts_surface_primary_actions() -> None:
    html = dashboard_html()

    for label in ("Reconcile", "Bootstrap", "Safe upgrade", "Edit"):
        assert f">{label}<" in html
    assert "label:'Drain'" in html
    assert "label:'Retire'" in html
    assert 'body[data-section="hosts"] #standardTable' in html
    assert 'content:attr(data-label)' in html
    assert "scrollPositions.set(currentKey" in html


def test_topology_cards_are_the_primary_live_operational_surface() -> None:
    html = dashboard_html()

    assert '#zoneCardGrid,#zoneAttribution{display:none!important}' in html
    for label in (
        "Ingress", "Forwarding", "Physical server", "Backends",
        "NIC in", "NIC out", 'id="download"', 'id="upload"',
    ):
        assert label in html
    assert "function buildCompositeTopology(" in html
    assert "composite-zone" in html
    assert "function flowAggregate(" in html
    assert "/api/v1/traffic/live" in html
    assert "row.sample_interval_ms" in html
    assert "row.rx_bytes_per_second" in html
    assert "Delayed sample excluded" in html
    assert "NIC ≠ route traffic" in html
    assert "egress-inspector-reference" in html
    assert "function workflowCardHeight(node,singlePanel=false)" in html
    assert "function workflowNodeSignature(node,singlePanel=false)" in html
    assert "function reconcileWorkflowMeasurements(graph)" in html
    assert "workflowHeightCache.get(workflowHeightKey(node,singlePanel))" in html
    assert "min-height:var(--node-layout-height,0)" not in html
    assert "--node-layout-height:" not in html
    assert "visibleRefs=refs.slice(0,3)" not in html
    assert 'class="customer-panel-id"' not in html
    assert "replaceAll('Open Internet','Configured egress')" in html


def test_topology_edges_render_measured_direction_and_no_sample_state() -> None:
    html = dashboard_html()

    assert "Route RX = client → backend upload" in html
    assert "Route TX = backend → client download" in html
    assert "No traffic sample" in html
    assert "topology-edge-hit" in html
    assert "--flow-width:" in html
    assert "--flow-speed:" in html
    assert "probeFor(relayId,physicalId)" in html
    assert "Packet loss" in html


def test_flow_cards_use_compact_accessible_svg_rate_strips() -> None:
    html = dashboard_html()

    assert 'function trafficRateMarkup(direction,value)' in html
    assert 'function flowTrafficMarkup(t,empty=' in html
    assert 'flow-rate-download' in html
    assert 'flow-rate-upload' in html
    assert '<use href="#${direction}"/>' in html


def test_access_activity_supports_sorting_and_user_facing_inbound_hosts() -> None:
    html = dashboard_html()

    for key in (
        "identity", "source", "destination", "inbound", "network",
        "connection_count", "last_seen_ms",
    ):
        assert f"['{key}'" in html
    assert "function sortedAccessRows(" in html
    assert "function panelAccessSortControls(" in html
    assert "function workspaceAccessMarkup(" in html
    assert "host.managed_address??host.address??host.original_address" in html
    assert "Mapped inbound endpoint" in html
    assert "download=sampled?compactRate(t.tx_rate):empty" in html
    assert "upload=sampled?compactRate(t.rx_rate):empty" in html
    assert html.index("trafficRateMarkup('download',download)") < html.index("trafficRateMarkup('upload',upload)")
    assert 'aria-label="${label} ${esc(value)}"' in html


def test_panels_table_uses_canonical_live_edge_rates() -> None:
    html = dashboard_html()

    assert "['panel_net_in','Net in']" in html
    assert "['panel_net_out','Net out']" in html
    assert "function panelLiveTraffic(id)" in html
    assert "Boolean(sample.edge_accounted)&&sample.panel_id===id" in html
    assert "download?traffic.tx_rate:traffic.rx_rate" in html
    assert "Net in · download · backend to client" in html
    assert "Net out · upload · client to backend" in html
    assert 'href="#${kind}"' in html
    assert "if(view==='panels')loadFlowTraffic()" in html
    assert "flowTrafficMisses>=telemetryMissLimit" in html


def test_header_traffic_uses_canonical_account_directions() -> None:
    html = dashboard_html()

    assert 'id="headerTrafficRetained"' in html
    assert 'id="headerTrafficDownload"' in html
    assert 'id="headerTrafficUpload"' in html
    assert "function renderHeaderTraffic()" in html
    assert "flowAggregate(sample=>Boolean(sample.edge_accounted))" in html
    assert "compactRate(live.tx_rate)" in html
    assert "compactRate(live.rx_rate)" in html
    assert "retainedRows.reduce((sum,panel)=>sum+Number(panel.rx_bytes||0)+Number(panel.tx_bytes||0),0)" in html


def test_flow_cards_use_accessible_icon_metrics_and_status_lamps() -> None:
    html = dashboard_html()

    for symbol in ("route", "target", "port", "container", "relay", "server", "panel", "external"):
        assert f'id="{symbol}"' in html
    assert "function statusDot(status,label=status)" in html
    assert "function metricChip(icon,label,value,tone=icon)" in html
    assert "function metricStrip(items)" in html
    assert 'class="flow-status-dot ${esc(normalized)}"' in html
    assert 'role="img" title="${esc(label)}" aria-label="${esc(label)}"' in html
    assert 'title="${esc(label)}: ${esc(value)}" aria-label="${esc(label)}: ${esc(value)}"' in html
    assert 'title="Controller connected" aria-label="Controller connected"' in html
    assert "connection.textContent=''" in html
    assert "metricChip('route','Managed routes',d.routes,'route')" in html
    assert "metricChip('target','Destinations',d.destinations.length,'target')" in html
    assert "metricChip('panel','Panels',summary.panels,'panel')" in html
    assert "metricChip('route','Paths',summary.paths,'route')" in html
    assert "function edgeLabel(e){let t=e.traffic||{has_sample:false}" in html
    assert "${statusDot(status,label)}${flowTrafficMarkup(t,'0 B/s')}" in html
    assert "<small>${esc(quality)} · ${esc(sample)}</small>" not in html


def test_flow_cards_surface_retained_traffic_and_resource_totals() -> None:
    html = dashboard_html()

    for symbol in ("meter", "cpu", "memory"):
        assert f'id="{symbol}"' in html
    for helper in (
        "function panelRetained(", "function zoneRetained(",
        "function routeRetained(", "function panelResources(",
        "function retainedMarkup(", "function retainedInspector(",
    ):
        assert helper in html
    assert "Canonical panel total · imported history plus edge-metered traffic" in html
    assert "Operational zone traffic · hop counters observed on this zone" in html
    assert "Route-attributed metered traffic only · imported history has no route attribution" in html
    assert "metricChip('meter','Retained traffic'" in html
    assert "metricChip('cpu',panelScope?'Container CPU':'Host CPU'" in html
    assert 'class="flow-metric-chip memory"' in html
    assert "memoryTitle=panelScope" in html
    assert "has_data:rows.length>0" in html
    assert "function retainedValue(" in html
    assert "function panelResourceInspector(" in html
    assert "stale_containers:" in html
    assert 'role="group" tabindex="0" class="topology-node composite-zone' in html
    assert "if(view==='panels')render()" in html
    assert "else if(isGraphs())renderFleetRings()" in html
    assert "visualizerInitialized=true;topologyReady=false;render()" in html
    assert "else if(isVisualizer()&&visualizerReady())renderTopology()" in html


def test_redundant_exact_counter_and_zone_registry_surfaces_are_removed() -> None:
    html = dashboard_html()

    assert 'id="trafficWorkspace"' not in html
    assert "Traffic history &amp; exact counters" not in html
    assert 'id="zoneTechnical"' not in html
    assert "Technical details · exact zone registry" not in html
    assert "setupTrafficWorkspace" not in html
    assert "loadTraffic(" not in html
    assert "/api/v1/traffic?range=total&compact=true" in html
    assert 'id="infraHistoryToggle"' not in html


def test_three_miss_telemetry_continuity_and_panel_vcpu_are_wired() -> None:
    html = dashboard_html()

    for helper in (
        "function hasZoneTelemetry(", "function applyObservabilityContinuity(",
        "function telemetryState(", "function telemetryLabel(",
        "function visibleTelemetryZones(", "function renderPollStatus(",
        "function vcpu(",
    ):
        assert helper in html
    assert "const telemetryMissLimit=3,zoneTelemetryCache=new Map" in html
    assert "misses<telemetryMissLimit" in html
    assert "let nextState=applyObservabilityContinuity(overview)" in html
    assert "cpu_vcpu:cpuPercent==null?null:cpuPercent/100" in html
    assert "one fully used core = 1 vCPU" in html
    assert 'id="pollStatus"' in html
    assert "Delayed · ${maxMiss}/${telemetryMissLimit}" in html


def test_zone_lifecycle_actions_live_in_flow_inspector() -> None:
    html = dashboard_html()

    assert "function zoneLifecycle(" in html
    for action in (
        "Apply desired state", "Copy bootstrap command", "Safe upgrade",
        "Reinstall", "Edit O3 edge", "Delete O³ edge permanently",
    ):
        assert action in html
    assert "wireInspectorActions" in html
