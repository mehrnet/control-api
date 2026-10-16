from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from o3_controller.dashboard import dashboard_html


selenium = pytest.importorskip("selenium")
if not shutil.which("chromium") or not shutil.which("chromedriver"):
    pytest.skip("Chromium geometry checks require chromium and chromedriver", allow_module_level=True)

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select, WebDriverWait
from selenium.webdriver.chrome.options import Options


def topology_fixture() -> dict[str, object]:
    panels = [
        {"panel_id": f"panel-{index}", "short_id": f"p{index:05d}", "name": f"Panel {index}", "status": "ok", "panel_number": index}
        for index in range(8)
    ]
    zones: list[dict[str, object]] = []
    assignments: list[dict[str, object]] = []
    live_samples: list[dict[str, object]] = []
    inbounds: list[dict[str, object]] = []
    for relay in range(1, 6):
        zones.append({
            "id": f"relay{relay}", "zone_id": f"relay{relay}", "name": f"Relay {relay}",
            "role": "relay", "status": "connected", "address": f"relay{relay}.example.test",
            "node_alias": f"r{relay:03}", "observed_ipv4": f"198.51.100.{relay}",
            "observability": {
                "host": {"sampled_at": "2099-01-01T00:00:00Z", "cpu_percent": relay * 3,
                         "memory_used_bytes": 512_000_000, "memory_total_bytes": 4_000_000_000,
                         "uptime_seconds": 172_800 + relay * 3_600,
                         "hardware": {"cpu_model": "Test Relay CPU", "cpu_logical_count": 2,
                                      "architecture": "amd64", "os_name": "Ubuntu",
                                      "os_version": "24.04", "kernel": "6.8.0-test",
                                      "public_ipv6": f"2001:db8:1::{relay}"},
                         "network": {"interface": "eth0", "rx_bytes_per_second": relay * 100_000,
                                     "tx_bytes_per_second": relay * 120_000}},
                "summary": {"routes": 48, "running": 0, "containers": 0},
                "containers": [], "routes": [],
            },
        })
    for server in range(1, 7):
        containers = []
        routes = []
        for panel in range(8):
            panel_id = f"panel-{panel}"
            container = f"o3-p{panel}-core"
            port = 30_000 + server * 1_000 + panel * 100 + 1
            ip = f"172.{server}.{panel}.2"
            containers.append({
                "name": container, "panel_id": panel_id, "state": "running", "status": "running",
                "health": "healthy", "running": True, "restart_count": 0, "cpu_percent": panel + 1,
                "memory_usage_bytes": 100_000_000, "memory_limit_bytes": 500_000_000,
                "ipv4": ip, "image": "o3/test", "started_at": "2099-01-01T00:00:00Z",
            })
            routes.append({"public_port": port, "protocol": "tcp", "container_name": container,
                           "destination_ip": ip, "panel_id": panel_id, "inbound_id": "01"})
            relay = 1 + (server + panel) % 5
            assignments.append({
                "panel_id": panel_id, "public_port": port, "inbound_number": 1,
                "inbound_tag": "reality", "core_id": "main", "route_host": f"route-{server}-{panel}.example.test",
                "relay_zone": f"relay{relay}", "physical_zone": f"sv{server}",
            })
            inbounds.append({"panel_id": panel_id, "inbound_number": 1, "tag": "reality",
                             "core_name": "Main", "protocol": "vless", "port": 8443})
            common = {"panel_id": panel_id, "backend_id": container, "backend_ip": ip,
                      "public_port": port, "inbound_id": "01", "protocol": "tcp",
                      "collected_at_ms": 4_000_000_000_000,
                      "rx_bytes": 0 if panel == 1 else 300_000 + panel * 1_000,
                      "tx_bytes": 0 if panel == 1 else 500_000 + server * 1_000,
                      "rx_packets": 0 if panel == 1 else 300,
                      "tx_packets": 0 if panel == 1 else 500}
            if panel != 0:
                live_samples.append({**common, "zone_id": f"relay{relay}", "edge_accounted": 1})
                live_samples.append({**common, "zone_id": f"sv{server}", "edge_accounted": 0})
        zones.append({
            "id": f"sv{server}", "zone_id": f"sv{server}", "node_number": server,
            "name": f"Server {server}", "role": "physical", "status": "connected",
            "address": f"sv{server}.example.test",
            "node_alias": f"s{server:03}", "observed_ipv4": f"203.0.113.{server}",
            "observability": {
                "host": {"sampled_at": "2099-01-01T00:00:00Z", "cpu_percent": 20 + server,
                         "memory_used_bytes": 2_000_000_000, "memory_total_bytes": 8_000_000_000,
                         "uptime_seconds": 259_200 + server * 3_600,
                         "hardware": {"cpu_model": "AMD EPYC Test", "cpu_logical_count": 8,
                                      "architecture": "amd64", "os_name": "Ubuntu",
                                      "os_version": "24.04", "kernel": "6.8.0-test",
                                      "public_ipv6": f"2001:db8:2::{server}"},
                         "network": {"interface": "eth0", "rx_bytes_per_second": server * 1_000_000,
                                     "tx_bytes_per_second": server * 1_100_000}},
                "summary": {"routes": len(routes), "running": len(containers), "containers": len(containers)},
                "containers": containers, "routes": routes,
            },
        })
    probes = [
        {"source_zone": f"relay{relay}", "target_zone": f"sv{server}", "median_ms": 15,
         "p95_ms": 20, "loss_pct": 0, "received": 5, "sent": 5}
        for relay in range(1, 6) for server in range(1, 7)
    ]
    overview = {"last_scan": None, "panels": panels, "nodes": [], "zones": zones,
                "inbounds": inbounds, "hosts": [], "changes": [], "scan_history": []}
    destination_rows = []
    endpoint_map: dict[str, dict[str, object]] = {}
    for assignment in assignments:
        route_key = f'{assignment["panel_id"]}|{assignment["public_port"]}'
        if int(str(assignment["physical_zone"])[2:]) <= 3:
            endpoint_id, title, kind, outbound = (
                "network:179.61.227.187:60327", "179.61.227.187:60327", "network", "DE-OUT"
            )
        else:
            endpoint_id = f'freedom:{assignment["physical_zone"]}'
            title, kind, outbound = f'Freedom · {assignment["physical_zone"]}', "freedom", "Freedom"
        destination_rows.append({"route_key": route_key, "endpoint_id": endpoint_id,
                                 "panel_id": assignment["panel_id"], "core_id": "main",
                                 "inbound_tag": "reality", "physical_zone": assignment["physical_zone"],
                                 "resolution": "deterministic"})
        endpoint = endpoint_map.setdefault(endpoint_id, {
            "endpoint_id": endpoint_id, "kind": kind, "title": title,
            "references": [], "route_keys": [],
        })
        endpoint["route_keys"].append(route_key)
        reference = next((row for row in endpoint["references"]
                          if row["panel_id"] == assignment["panel_id"]), None)
        if reference is None:
            reference = {"reference_key": f'{assignment["panel_id"]}|main|{outbound}',
                         "panel_id": assignment["panel_id"], "panel_name": assignment["panel_id"],
                         "core_id": "main", "core_name": "Main", "outbound_tag": outbound,
                         "protocol": "socks" if kind == "network" else "freedom",
                         "resolution": "deterministic", "reason": "", "route_keys": []}
            endpoint["references"].append(reference)
        reference["route_keys"].append(route_key)
    sparse = endpoint_map.get("freedom:sv6")
    if sparse:
        sparse["references"] = sparse["references"][:2]
    return {
        "overview": overview,
        "panels": {"panels": panels},
        "routing": {"plan": {"id": 1, "summary": {}}, "assignments": assignments,
                    "probe_runs": [], "probe_results": probes},
        "telemetry": {"series": [], "summaries": [], "bucket_seconds": 30},
        "traffic": {"panels": [], "totals": [], "routes": [], "series": [],
                    "coverage": {"online": 11, "total": 11}},
        "live": {"samples": live_samples, "sample_seconds": 30,
                 "generated_at_ms": 4_000_000_000_000},
        "egress": {"plan_id": 1, "scan_id": 1,
                   "coverage": {"routes": len(assignments), "resolved_routes": len(assignments),
                                "unknown_routes": 0, "inventory_available": True},
                   "endpoints": list(endpoint_map.values()),
                   "route_destinations": destination_rows,
                   "attribution": "configured_route"},
    }


@pytest.fixture(scope="module")
def dashboard_url(tmp_path_factory: pytest.TempPathFactory) -> str:
    payload = json.dumps(topology_fixture()).replace("</", "<\\/")
    mock = f"""<script>
    const __fixture={payload};
    window.fetch=async function(input){{
      const url=String(input);
      let value=url.includes('/auth/session')?{{authenticated:true,account_id:'root',role:'root',capabilities:['admin']}}:
        url.includes('/contract')?{{version:1,panel_id:'panel-0',adapter:'pasarguard',permissions:{{mode:'scoped',authoritative:true,granted:['*'],source:'upstream_admin'}},resources:[{{id:'overview',label:'Overview',icon:'panel',access:'read',operations:['read']}},{{id:'users',label:'Users',icon:'panel',access:'unavailable',operations:[],reason:'Not registered'}},{{id:'inbounds',label:'Inbounds',icon:'inbounds',access:'write',operations:['read','o3.toggle']}},{{id:'nodes',label:'Nodes / O3',icon:'nodes',access:'write',operations:['read','o3.toggle']}},{{id:'routing',label:'Routing & hosts',icon:'route',access:'write',operations:['read']}},{{id:'access',label:'Access activity',icon:'meter',access:'read',operations:['read']}},{{id:'settings',label:'Settings',icon:'edit',access:'write',operations:['panel.edit']}}],actions:[]}}:
        url.includes('/traffic/live')?__fixture.live:
        url.includes('/telemetry')?__fixture.telemetry:
        url.includes('/traffic')?__fixture.traffic:
        url.includes('/egress')?__fixture.egress:
        url.includes('/routing')?__fixture.routing:
        url.includes('/panels')?__fixture.panels:__fixture.overview;
      return {{ok:true,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    html = dashboard_html().replace("<script>", mock + "<script>", 1)
    path = tmp_path_factory.mktemp("o3-browser") / "index.html"
    path.write_text(html)
    return path.as_uri() + "#overview/visualizer"


@pytest.fixture(scope="module")
def delayed_visualizer_url(tmp_path_factory: pytest.TempPathFactory) -> str:
    payload = json.dumps(topology_fixture()).replace("</", "<\\/")
    mock = f"""<script>
    const __fixture={payload};
    window.__holdVisualizerTraffic=true;
    window.__visualizerTrafficWaiters=[];
    window.__releaseVisualizerTraffic=function(){{
      window.__holdVisualizerTraffic=false;
      window.__visualizerTrafficWaiters.splice(0).forEach(resolve=>resolve());
    }};
    window.fetch=async function(input){{
      const url=String(input);
      if((url.includes('/traffic/live')||url.includes('/traffic?range=total'))&&window.__holdVisualizerTraffic)
        await new Promise(resolve=>window.__visualizerTrafficWaiters.push(resolve));
      let value=url.includes('/traffic/live')?__fixture.live:
        url.includes('/telemetry')?__fixture.telemetry:
        url.includes('/traffic')?__fixture.traffic:
        url.includes('/egress')?__fixture.egress:
        url.includes('/routing')?__fixture.routing:
        url.includes('/panels')?__fixture.panels:__fixture.overview;
      return {{ok:true,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    html = dashboard_html().replace("<script>", mock + "<script>", 1)
    path = tmp_path_factory.mktemp("o3-delayed-visualizer") / "index.html"
    path.write_text(html)
    return path.as_uri() + "#overview/visualizer"


@pytest.fixture()
def browser():
    options = Options()
    options.binary_location = shutil.which("chromium")
    options.add_argument("--headless")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-gpu")
    options.set_capability("goog:loggingPrefs", {"browser": "ALL"})
    driver = webdriver.Chrome(options=options)
    yield driver
    driver.quit()


def wait_for_graph(driver) -> None:
    WebDriverWait(driver, 15).until(
        lambda page: page.execute_script("""
          const cards=[...document.querySelectorAll('.topology-node[data-resource]')];
          return cards.length>=10&&cards.every(card=>{
            const node=topologyGraph?.nodes.find(item=>item.id===card.dataset.resource);
            return node&&Math.abs(card.offsetHeight-node.h)<=2;
          });
        """)
    )


def test_visualizer_reveals_atomically_and_stays_visible_during_refresh(
    browser, delayed_visualizer_url: str
) -> None:
    browser.get(delayed_visualizer_url)
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "topologyInitialLoading").is_displayed()
    )
    mode = browser.find_element(By.ID, "topologyMode")
    assert mode.get_attribute("aria-busy") == "true"
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node[data-resource]") == []
    assert browser.execute_script(
        "return getComputedStyle(document.getElementById('topologyShell')).visibility"
    ) == "hidden"

    browser.execute_script("window.__releaseVisualizerTraffic()")
    wait_for_graph(browser)
    assert not browser.find_element(By.ID, "topologyInitialLoading").is_displayed()
    assert mode.get_attribute("aria-busy") == "false"
    initial_nodes = len(browser.find_elements(By.CSS_SELECTOR, ".topology-node[data-resource]"))

    browser.execute_script(
        "window.__holdVisualizerTraffic=true; window.__visualizerTrafficWaiters=[]; pollController()"
    )
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return window.__visualizerTrafficWaiters.length===1")
    )
    assert not browser.find_element(By.ID, "topologyInitialLoading").is_displayed()
    assert mode.get_attribute("aria-busy") == "false"
    assert len(browser.find_elements(By.CSS_SELECTOR, ".topology-node[data-resource]")) == initial_nodes
    browser.execute_script("window.__releaseVisualizerTraffic()")


def test_concurrent_api_401s_show_one_session_expired_dialog(browser, dashboard_url: str) -> None:
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_async_script("""
      const done=arguments[0];
      nativeFetch=async()=>({status:401,ok:false,text:async()=> 'expired'});
      Promise.all([
        fetch(root+'/api/v1/overview'),
        fetch(root+'/api/v1/panels'),
        fetch(root+'/api/v1/routing')
      ]).then(()=>done());
    """)
    dialogs = browser.find_elements(By.ID, "sessionExpired")
    assert len(dialogs) == 1
    assert dialogs[0].find_element(By.TAG_NAME, "h2").text == "Your session has expired."
    assert dialogs[0].find_element(By.TAG_NAME, "a").get_attribute("href").endswith("/")
    assert browser.execute_script("""
      const login=document.querySelector('#sessionExpired a');
      login.focus();
      for(let index=0;index<4;index++) document.dispatchEvent(new KeyboardEvent('keydown',{key:'Tab',bubbles:true}));
      return sessionExpired && pollTimer === null && document.querySelector('.page').inert && document.activeElement===login;
    """)


def test_panel_clean_route_tracks_back_forward_and_unknown_state(browser, dashboard_url: str) -> None:
    browser.get(dashboard_url.split("#", 1)[0] + "#panels")
    WebDriverWait(browser, 15).until(lambda page: page.execute_script("return state.registry.length===8"))
    WebDriverWait(browser, 5).until(lambda page: "panels/p00000" in page.current_url)
    WebDriverWait(browser, 5).until(lambda page: page.find_elements(By.CSS_SELECTOR, ".panel-workspace-shell"))
    assert not browser.find_elements(By.ID, "nodeOverlay")
    browser.find_element(By.CSS_SELECTOR, '[data-panel-resource="inbounds"]').click()
    WebDriverWait(browser, 5).until(lambda page: "panels/p00000/inbounds" in page.current_url)
    assert browser.find_element(By.CSS_SELECTOR, ".panel-resource-content h2").text == "Inbounds"
    browser.back()
    WebDriverWait(browser, 5).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-action-rail [aria-label='Test panel']")) == 1)
    browser.forward()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.CSS_SELECTOR, ".panel-resource-content h2").text == "Inbounds")

    browser.get(dashboard_url.split("#", 1)[0] + "#panels/missing")
    WebDriverWait(browser, 15).until(lambda page: "Panel not found" in page.find_element(By.ID, "panelContent").text)
    assert "No panel uses public ID missing." in browser.find_element(By.ID, "panelContent").text


def test_panels_table_loads_and_retains_edge_accounted_live_rates(
    browser, dashboard_url: str
) -> None:
    browser.get(dashboard_url.replace("#overview/visualizer", "#panels"))
    WebDriverWait(browser, 15).until(
        lambda page: page.execute_script(
            "return flowTrafficData?.samples?.length > 0 && document.querySelectorAll('.panel-workspace-metric').length > 0"
        )
    )

    initial = browser.execute_script("""
      const metrics=[...document.querySelectorAll('.panel-workspace-metric')];
      const value=label=>metrics.find(card=>card.querySelector('span')?.textContent.trim()===label)?.querySelector('strong')?.textContent.trim();
      return {
        ingress:value('Live ingress'),
        egress:value('Live egress'),
        retained:value('Retained traffic'),
      };
    """)
    assert initial == {
        "ingress": "—",
        "egress": "—",
        "retained": "—",
    }
    assert not [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]


def test_host_mapping_uses_safe_external_links_without_linking_ips(
    browser, dashboard_url: str
) -> None:
    browser.get(dashboard_url)

    rendered = browser.execute_script("""
      const inspect=(value)=>{
        const root=document.createElement('div');
        root.innerHTML=hostnameLink(value,'active host for Fardad');
        const link=root.querySelector('a');
        return {html:root.innerHTML,text:root.textContent,links:root.querySelectorAll('a').length,
          href:link?.href||'',target:link?.target||'',rel:link?.rel||'',label:link?.getAttribute('aria-label')||''};
      };
      return {
        valid:inspect('xyz.velqixa.ir'),
        trailing:inspect('xyz.velqixa.ir.'),
        ip:inspect('203.0.113.7'),
        blank:inspect(''),
        invalid:inspect('bad host.example'),
      };
    """)

    assert rendered["valid"]["href"] == "https://xyz.velqixa.ir/"
    assert rendered["valid"]["target"] == "_blank"
    assert set(rendered["valid"]["rel"].split()) == {"noopener", "noreferrer"}
    assert rendered["valid"]["label"] == "Open xyz.velqixa.ir in a new tab · active host for Fardad"
    assert rendered["trailing"]["href"] == "https://xyz.velqixa.ir/"
    for key in ("ip", "blank", "invalid"):
        assert rendered[key]["links"] == 0

    host_cell = browser.execute_script("""
      const root=document.createElement('div');
      root.innerHTML=cell('host_mapping',{
        panel_id:'fardad',remark:'Premium FR',address:'xyz.velqixa.ir',port:3350,
        managed_address:'route4.o3.w4r.app',managed_port:31450,
        original_address:'xyz.velqixa.ir',original_port:3350
      });
      return {links:[...root.querySelectorAll('a')].map(a=>a.hostname),text:root.textContent};
    """)
    assert host_cell["links"] == ["route4.o3.w4r.app", "xyz.velqixa.ir"]
    assert ":31450" in host_cell["text"]
    assert "original · xyz.velqixa.ir:3350" in host_cell["text"]

    workspace = browser.execute_script("""
      state.hosts=[{panel_id:'fardad',host_id:'host-1',remark:'Premium FR',
        address:'xyz.velqixa.ir',port:3350,managed_address:'route4.o3.w4r.app',managed_port:31450,
        original_address:'xyz.velqixa.ir',original_port:3350,o3_managed:true,o3_manageable:true}];
      state.registry=[{panel_id:'fardad',dns_token_configured:true}];
      const root=document.createElement('div');
      root.innerHTML=panelRoutingMarkup({panel_id:'fardad',dns_token_configured:true},{
        adapter:'pasarguard',permissions:{authoritative:true},resources:[{id:'routing',operations:['read']}],
        actions:[{id:'hosts.manage',authority:'upstream',enabled:true}]
      });
      return {links:[...root.querySelectorAll('.host-link')].map(a=>a.hostname),
        toggles:root.querySelectorAll('.manage-toggle').length};
    """)
    assert workspace == {
        "links": ["xyz.velqixa.ir", "route4.o3.w4r.app", "route4.o3.w4r.app"],
        "toggles": 1,
    }


def test_panel_traffic_renders_real_shared_public_hosts(browser, dashboard_url: str) -> None:
    browser.get(dashboard_url)
    rendered = browser.execute_script("""
      const root=document.createElement('div');
      root.innerHTML=trafficWorkspaceMarkup({
        panels:[{panel_id:'fardad',rx_bytes:1024,tx_bytes:2048}],
        routes:[{panel_id:'fardad',public_port:33118,inbound_tag:'fr-shadow',
          protocol:'shadowsocks',rx_bytes:1024,tx_bytes:2048,rx_packets:3,tx_packets:4,
          hosts:[
            {host_id:'h1',remark:'France',route_host:'3b59.donyumvps.tr'},
            {host_id:'h2',remark:'Backup France',route_host:'7aa1.donyumvps.tr'},
            {host_id:'h3',remark:'Duplicate',route_host:'3b59.donyumvps.tr'}
          ]}],coverage:{online:1,total:1}
      },{panel_id:'fardad'});
      return {hosts:[...root.querySelectorAll('.panel-route-hosts .host-link')].map(link=>link.hostname),
        text:root.textContent};
    """)
    assert rendered["hosts"] == ["3b59.donyumvps.tr", "7aa1.donyumvps.tr"]
    assert "France" in rendered["text"]
    assert "Backup France" in rendered["text"]
    assert "33118" in rendered["text"]


def test_panel_routing_distinguishes_all_dns_readiness_states(browser, dashboard_url: str) -> None:
    browser.get(dashboard_url)
    states = browser.execute_script("""
      const render=(dns_status,token,last_error='')=>{
        state.route_assignments=[];
        state.hosts=[{panel_id:'fardad',host_id:'host-1',remark:'FR',address:'fr.example.test',
          port:443,o3_managed:true,o3_manageable:true,dns_status,last_error}];
        const root=document.createElement('div');
        root.innerHTML=panelRoutingMarkup({panel_id:'fardad',dns_token_configured:token},{
          adapter:'pasarguard',permissions:{authoritative:true},resources:[{id:'routing',operations:['read']}],
          actions:[{id:'hosts.manage',authority:'upstream',enabled:true}]
        });
        const cell=root.querySelector('tbody tr td:nth-child(7)');
        return {label:cell.querySelector('.badge').textContent.trim(),detail:cell.querySelector('small').textContent.trim()};
      };
      return {
        ready:render('verified',true),
        failed:render('failed',true),
        configured:render('',true),
        unconfigured:render('',false)
      };
    """)
    assert states["ready"]["label"] == "ready"
    assert states["failed"] == {"label": "error", "detail": "failed"}
    assert states["configured"]["label"] == "configured / unverified"
    assert states["unconfigured"]["label"] == "unconfigured"


def geometry(driver, selector: str):
    return driver.execute_script(
        "return [...document.querySelectorAll(arguments[0])].filter(e=>getComputedStyle(e).opacity!=='0').map(e=>{let r=e.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}})",
        selector,
    )


def overlap_count(left: list[dict], right: list[dict], *, same: bool = False) -> int:
    count = 0
    for index, a in enumerate(left):
        for other, b in enumerate(right):
            if same and other <= index:
                continue
            if a["x"] < b["x"] + b["w"] and a["x"] + a["w"] > b["x"] and a["y"] < b["y"] + b["h"] and a["y"] + a["h"] > b["y"]:
                count += 1
    return count


def test_desktop_readable_fit_and_collision_free_progressive_labels(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    scale = int(browser.find_element(By.ID, "topologyScale").text.rstrip("%"))
    cards = geometry(browser, ".topology-node")
    labels = geometry(browser, ".topology-edge-label.primary")

    assert scale >= 82
    assert overlap_count(cards, cards, same=True) == 0
    assert overlap_count(labels, cards) == 0
    assert labels == []

    browser.execute_script("infraFilters.panel='panel-0';renderObservability()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script(
            "return topologyGraph.nodes.filter(n=>n.data.role!=='relay'&&n.type==='zone').every(n=>n.data._backends.every(b=>b.panel_id==='panel-0'))"
        )
    )
    cards = geometry(browser, ".topology-node")
    labels = geometry(browser, ".topology-edge-label.primary")
    assert overlap_count(cards, cards, same=True) == 0
    assert overlap_count(labels, cards) == 0
    assert labels == []
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node.node-ingress") == []
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node.node-container") == []


def test_fresh_mobile_and_resize_keep_operational_nodes_visible(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script(r"""
      const v=document.querySelector('#topologyViewport').getBoundingClientRect();
      const nodes=[...document.querySelectorAll('.topology-node')].map(e=>e.getBoundingClientRect());
      const controls=document.querySelector('.topology-controls').getBoundingClientRect();
      const intersects=r=>r.right>v.left&&r.left<v.right&&r.bottom>v.top&&r.top<v.bottom;
      const visibleHeight=r=>Math.max(0,Math.min(r.bottom,innerHeight)-Math.max(r.top,0));
      return {visible:nodes.filter(intersects).length,maxVisibleHeight:Math.max(...nodes.map(visibleHeight)),controls:intersects(controls),scale:Number(document.querySelector('#topologyScale').textContent.replace('%',''))};
    """)
    assert result["visible"] >= 1
    assert result["maxVisibleHeight"] >= 100
    assert result["controls"] is True
    assert result["scale"] >= 86

    browser.set_window_size(1440, 1000)
    WebDriverWait(browser, 10).until(lambda page: int(page.find_element(By.ID, "topologyScale").text.rstrip("%")) >= 82)
    browser.set_window_size(390, 844)
    WebDriverWait(browser, 10).until(lambda page: int(page.find_element(By.ID, "topologyScale").text.rstrip("%")) >= 86)
    assert browser.execute_script("""
      const v=document.querySelector('#topologyViewport').getBoundingClientRect();
      return [...document.querySelectorAll('.topology-node')].some(e=>{const r=e.getBoundingClientRect();return r.right>v.left&&r.left<v.right&&r.bottom>v.top&&r.top<v.bottom&&r.bottom>0&&r.top<innerHeight});
    """)


def test_mobile_inspector_preserves_topology_width_and_visible_operational_node(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    before = browser.execute_script("""
      const shell=document.querySelector('#topologyShell').getBoundingClientRect();
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      return {shellWidth:shell.width,viewportWidth:viewport.width};
    """)
    browser.execute_script("""
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      const intersects=r=>r.right>viewport.left&&r.left<viewport.right&&r.bottom>viewport.top&&r.top<viewport.bottom;
      const node=[...document.querySelectorAll('.topology-node.node-zone')]
        .find(item=>intersects(item.getBoundingClientRect()));
      if(!node)throw new Error('No visible operational topology node');
      node.click();
    """)
    WebDriverWait(browser, 10).until(
        lambda page: "inspecting" in page.find_element(By.ID, "topologyShell").get_attribute("class")
    )

    after = browser.execute_script("""
      const shell=document.querySelector('#topologyShell').getBoundingClientRect();
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      const inspector=document.querySelector('#topologyInspector').getBoundingClientRect();
      const visibleTop=viewport.top;
      const visibleBottom=Math.min(viewport.bottom,inspector.top,innerHeight);
      const operational=[...document.querySelectorAll('.topology-node.node-zone')]
        .map(item=>item.getBoundingClientRect())
        .some(rect=>rect.right>viewport.left&&rect.left<viewport.right&&rect.bottom>visibleTop&&rect.top<visibleBottom);
      return {
        shellWidth:shell.width,
        viewportWidth:viewport.width,
        inspectorWidth:inspector.width,
        operationalVisible:operational,
      };
    """)

    assert before["viewportWidth"] >= before["shellWidth"] - 4
    assert after["viewportWidth"] >= after["shellWidth"] - 4
    assert after["viewportWidth"] >= before["viewportWidth"] * 0.95
    assert after["inspectorWidth"] >= after["shellWidth"] - 4
    assert after["operationalVisible"] is True


def test_selection_and_viewport_survive_live_rerender(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    node = browser.find_element(By.CSS_SELECTOR, ".topology-node.node-zone")
    browser.execute_script("arguments[0].click()", node)
    selected = node.get_attribute("data-resource")
    browser.execute_async_script(
        "const done=arguments[0];requestAnimationFrame(()=>requestAnimationFrame(done));"
    )
    before = browser.execute_script("return {...topologyView}")
    browser.execute_script("renderTopology()")
    after = browser.execute_script("return {...topologyView}")
    assert before == after
    assert browser.find_element(By.CSS_SELECTOR, f'[data-resource="{selected}"].topology-node').get_attribute("class").find("selected") >= 0
    assert browser.find_element(By.ID, "topologyShell").get_attribute("class").find("inspecting") >= 0


def test_zone_card_identity_rail_and_hardware_inspector(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script(r"""
      const card=document.querySelector('[data-resource="zone:sv1"]');
      const rail=card.querySelector('.node-identity-rail');
      const visible=rail.textContent.replace(/\s+/g,' ').trim();
      card.click();
      return {
        visible,
        aria:rail.getAttribute('aria-label'),
        memory:[...card.querySelectorAll('.flow-metric-chip.memory b')].map(x=>x.textContent),
        inspector:document.querySelector('#inspectorBody').textContent,
      };
    """)

    assert "203.0.113.1" in result["visible"]
    assert "2001:db8:2::1" in result["visible"]
    assert "n-s001.o3.w4r.app" in result["visible"]
    assert "internal sv1" in result["aria"]
    assert "25.0%" in result["memory"]
    for value in (
        "Machine identity & hardware", "Stable alias", "Public IPv4", "Public IPv6",
        "Logical CPUs", "AMD EPYC Test", "Ubuntu 24.04", "6.8.0-test", "amd64",
    ):
        assert value in result["inspector"]


def test_visualizer_filter_dialog_and_zone_management(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("setWorkspace('overview','visualizer')")

    assert browser.find_elements(By.CSS_SELECTOR, "[data-infra-panel]") == []
    assert browser.find_elements(By.ID, "containersMode") == []
    assert browser.find_elements(By.ID, "infraHistoryToggle") == []
    browser.find_element(By.ID, "infraFilter").click()
    assert browser.find_element(By.ID, "infraFilterDialog").get_attribute("open") == "true"
    panel_filter = browser.find_element(By.ID, "panelFilter")
    assert panel_filter.is_displayed()
    assert panel_filter.rect["width"] > 0
    assert panel_filter.rect["height"] > 0
    Select(panel_filter).select_by_value("panel-0")
    browser.find_element(By.ID, "applyInfraFilters").click()
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return infraFilters.panel") == "panel-0"
    )
    assert "active" in browser.find_element(By.ID, "infraFilter").get_attribute("class")
    assert browser.find_element(By.ID, "infraFilterCount").text == "1"
    expanded = browser.execute_script("""
      return topologyGraph.nodes.filter(node=>node.type==='zone'&&node.data.role!=='relay').map(node=>({
        zone:node.data._zoneId, panels:[...new Set(node.data._backends.map(item=>item.panel_id))]
      }));
    """)
    assert len(expanded) == 6
    assert all(item["panels"] == ["panel-0"] for item in expanded)

    browser.find_element(By.ID, "infraFilter").click()
    Select(browser.find_element(By.ID, "panelFilter")).select_by_value("panel-1")
    browser.find_elements(By.CSS_SELECTOR, '#infraFilterDialog button[value="cancel"]')[-1].click()
    assert browser.execute_script("return infraFilters.panel") == "panel-0"

    browser.find_element(By.ID, "infraFilter").click()
    browser.find_element(By.ID, "clearInfraFilters").click()
    browser.find_element(By.ID, "applyInfraFilters").click()
    assert browser.execute_script("return infraFilters") == {
        "panel": "", "zone": "", "health": ""
    }

    browser.find_element(By.ID, "infraAddZone").click()
    assert "open" in browser.find_element(By.ID, "zoneOverlay").get_attribute("class")
    browser.find_element(By.ID, "cancelZone").click()

    assert browser.execute_script(
        "return getComputedStyle(document.querySelector('.content-header')).display"
    ) == "none"


def test_external_panel_remains_visible_and_terminates_outside_o3_fleet(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("""
      const panel={panel_id:'kovira',panel_number:9,name:'Kovira 3x-ui',status:'ok',
        panel_type:'xui',external_target:'198.51.100.9',external_slot:4};
      state.panels.push(panel);
      state.registry.push({...panel,active:true});
      state.route_assignments.push(
        {panel_id:'kovira',public_port:34807,inbound_number:7,inbound_tag:'reality',
         route_host:'movies.kovira.test',relay_zone:'relay1',physical_zone:'external:kovira',
         destination_type:'external',destination_address:'198.51.100.9',destination_port:8443,
         destination_slot:4},
        {panel_id:'kovira',public_port:34808,inbound_number:8,inbound_tag:'shadowsocks',
         route_host:'media.kovira.test',relay_zone:'relay1',physical_zone:'external:kovira',
         destination_type:'external',destination_address:'198.51.100.9',destination_port:8444,
         destination_slot:4}
      );
      flowTrafficData.samples.push(
        {zone_id:'relay1',panel_id:'kovira',backend_id:'external:kovira',backend_ip:'198.51.100.9',
         public_port:34807,protocol:'tcp',edge_accounted:1,collected_at_ms:4000000000000,
         rx_bytes:120000,tx_bytes:240000,rx_packets:120,tx_packets:240},
        {zone_id:'relay1',panel_id:'kovira',backend_id:'external:kovira',backend_ip:'198.51.100.9',
         public_port:34808,protocol:'tcp',edge_accounted:1,collected_at_ms:4000000000000,
         rx_bytes:80000,tx_bytes:160000,rx_packets:80,tx_packets:160}
      );
      renderTopology(true);
    """)

    assert len(browser.find_elements(By.CSS_SELECTOR, '.topology-node.node-external')) == 1
    assert browser.find_elements(By.CSS_SELECTOR, '[data-id="zone:external:kovira"]') == []
    assert browser.execute_script("""
      const external=topologyGraph.nodes.find(node=>node.type==='external');
      const customer=topologyGraph.nodes.find(node=>node.type==='customer'&&node.data.panel_id==='kovira');
      return {
        target:external.data.target,
        destinationPorts:[...external.data.ports],
        routeCount:external.data.routes,
        path:[
          topologyGraph.edges.some(edge=>edge.source===customer.id&&edge.target==='zone:relay1'),
          topologyGraph.edges.some(edge=>edge.source==='zone:relay1'&&edge.target===external.id),
          topologyGraph.edges.some(edge=>edge.source===external.id&&topologyGraph.nodes.find(node=>node.id===edge.target)?.data.kind==='external'),
        ],
      };
    """) == {
        "target": "198.51.100.9",
        "destinationPorts": [8443, 8444],
        "routeCount": 2,
        "path": [True, True, True],
    }

    browser.execute_script("infraFilters.panel='kovira';renderObservability()")
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-customer")) == 1
    )
    assert "Kovira 3x-ui" in browser.find_element(By.CSS_SELECTOR, ".panel-customer").text
    assert len(browser.find_elements(By.CSS_SELECTOR, '.topology-node.node-external')) == 1

    browser.execute_script("infraFilters={panel:'',zone:'relay1',health:''};renderTopology(true)")
    assert len(browser.find_elements(By.CSS_SELECTOR, '.topology-node.node-external')) == 1
    browser.find_element(By.CSS_SELECTOR, '.topology-node.node-external').click()
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "inspectorKind").get_attribute("textContent") == "External target"
    )
    details = browser.find_element(By.ID, "inspectorBody").text
    for expected in ("Target address", "198.51.100.9", "Destination ports", "8443, 8444", "Route count", "2"):
        assert expected in details


def test_topology_has_panel_customer_rail_and_configured_egress_cards(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    customers = browser.find_elements(By.CSS_SELECTOR, '.panel-customer')
    endpoints = browser.find_elements(By.CSS_SELECTOR, '.topology-node.egress-card')
    assert len(customers) == 8
    assert len(endpoints) == 4
    assert {f"Panel {index}" for index in range(8)} == {
        node.find_element(By.CSS_SELECTOR, ".customer-identity strong").get_attribute("textContent")
        for node in customers
    }
    assert all("Panel customers" not in node.get_attribute("textContent") for node in customers)
    assert all(len(node.find_elements(By.CSS_SELECTOR, ".flow-status-dot")) == 1 for node in customers)
    assert all(len(node.find_elements(By.CSS_SELECTOR, ".flow-metric-chip")) == 6 for node in customers)
    assert all(len(node.find_elements(By.CSS_SELECTOR, ".flow-observability")) == 1 for node in customers)
    assert "All customers" in browser.find_element(By.CSS_SELECTOR, ".customer-summary").text
    body_text = browser.find_element(By.TAG_NAME, "body").text
    assert "179.61.227.187:60327" in body_text
    assert "DE-OUT (panel-0)" in browser.execute_script(
        "return [...document.querySelectorAll('.egress-reference-name b')].map(x=>x.textContent).join(' | ')"
    )
    assert "Freedom · sv4" in body_text
    assert browser.find_elements(By.CSS_SELECTOR, '[data-resource="endpoint:customers"]') == []
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node.node-panel") == []
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-edge.panel-edge") == []
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node.node-ingress") == []
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node.node-container") == []
    assert len(browser.find_elements(By.CSS_SELECTOR, ".node-relay .composite-section")) == 10
    assert len(browser.find_elements(By.CSS_SELECTOR, ".node-server .composite-section")) == 6
    visible = browser.execute_script("""
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      const intersects=element=>{const rect=element.getBoundingClientRect();return rect.right>viewport.left&&rect.left<viewport.right&&rect.bottom>viewport.top&&rect.top<viewport.bottom};
      return {
        customers:[...document.querySelectorAll('.panel-customer')].filter(intersects).length,
        customerTotal:document.querySelectorAll('.panel-customer').length,
        endpoint:[...document.querySelectorAll('.egress-card')].some(intersects),
        scale:Number(document.querySelector('#topologyScale').textContent.replace('%','')),
      };
    """)
    assert 4 <= visible["customers"] < visible["customerTotal"]
    assert visible["endpoint"] is True
    assert visible["scale"] >= 94
    assert "pan to explore" in browser.find_element(By.ID, "topologyFocusHint").text.lower()

    browser.execute_script("arguments[0].focus();arguments[0].click()", customers[0])
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "inspectorTitle").text.startswith("Panel ")
    )
    body = browser.find_element(By.ID, "inspectorBody").text
    assert "Panel ID" in body
    assert "Managed routes" in body
    assert "Public ports" in body
    assert "Destinations" in body
    assert "Sample window" in body
    assert "Panel customers → relay/server" in body
    assert "Open Internet" not in body
    assert "Configured egress" in body

    shared_endpoint = browser.find_element(
        By.XPATH,
        "//button[contains(@class,'egress-card')][contains(.,'179.61.227.187:60327')]",
    )
    browser.execute_script("selectTopologyResource(arguments[0].dataset.resource)", shared_endpoint)
    kind = browser.find_element(By.ID, "inspectorKind").get_attribute("textContent")
    assert kind == "Configured egress"
    inspector = browser.find_element(By.ID, "inspectorBody")
    assert "DE-OUT (panel-0)" in inspector.text
    assert browser.execute_script(
        "return getComputedStyle(document.querySelector('.egress-inspector-reference strong')).whiteSpace"
    ) == "normal"


def test_flow_cards_follow_dynamic_content_height_without_internal_scroll(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const cards=[...document.querySelectorAll('.egress-card')].map(card=>{
        const node=topologyGraph.nodes.find(item=>item.id===card.dataset.resource);
        const references=card.querySelector('.egress-references');
        return {
          id:card.dataset.resource,
          rows:card.querySelectorAll('.egress-reference').length,
          domHeight:card.getBoundingClientRect().height,
          layoutHeight:node.h,
          scrollHeight:references.scrollHeight,
          clientHeight:references.clientHeight,
          overflowY:getComputedStyle(references).overflowY,
        };
      }).sort((left,right)=>left.rows-right.rows);
      const customers=[...document.querySelectorAll('.panel-customer')];
      const scale=topologyView.scale;
      return {
        cards,
        scale,
        nodes:[...document.querySelectorAll('.topology-node')].map(card=>{
          const node=topologyGraph.nodes.find(item=>item.id===card.dataset.resource);
          return {id:card.dataset.resource,domHeight:card.getBoundingClientRect().height/scale,layoutHeight:node.h};
        }),
        customerIds:customers.map(card=>card.querySelector('.customer-panel-id')?.textContent||null),
        customerDots:customers.map(card=>card.querySelector('.customer-identity .flow-status-dot')?.getAttribute('aria-label')||null),
        relayTails:[...document.querySelectorAll('.node-relay')].map(card=>{
          const cardBox=card.getBoundingClientRect(),trafficBox=card.querySelector('.topology-traffic').getBoundingClientRect();
          return (cardBox.bottom-trafficBox.bottom)/scale;
        }),
        overlaps:topologyGraph.layout.columns.flatMap(column=>column.slice(1).map((id,index)=>{
          const previous=topologyGraph.nodes.find(node=>node.id===column[index]);
          const current=topologyGraph.nodes.find(node=>node.id===id);
          return previous.y+previous.h>current.y;
        })).filter(Boolean).length,
      };
    """)

    assert result["cards"][0]["rows"] < result["cards"][-1]["rows"]
    assert result["cards"][0]["layoutHeight"] < result["cards"][-1]["layoutHeight"]
    assert result["cards"][0]["domHeight"] < result["cards"][-1]["domHeight"]
    assert all(abs(card["domHeight"] / result["scale"] - card["layoutHeight"]) <= 2 for card in result["cards"]), result["cards"]
    assert all(abs(node["domHeight"] - node["layoutHeight"]) <= 2 for node in result["nodes"]), result["nodes"]
    assert all(card["scrollHeight"] <= card["clientHeight"] + 1 for card in result["cards"])
    assert all(card["overflowY"] == "visible" for card in result["cards"])
    assert result["relayTails"]
    assert all(0 <= tail <= 14 for tail in result["relayTails"]), result["relayTails"]
    assert result["customerIds"] == [None] * len(result["customerIds"])
    assert all(result["customerDots"])
    assert result["overlaps"] == 0


def test_flow_cards_declutter_status_and_counts_into_icons(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    state = browser.find_element(By.ID, "state")
    assert state.text == ""
    assert state.get_attribute("aria-label") == "Controller connected"

    customer = browser.find_element(By.CSS_SELECTOR, ".panel-customer")
    assert "routes" not in customer.text.lower()
    assert "destinations" not in customer.text.lower()
    assert "live" not in customer.text.lower()
    customer_metrics = customer.find_elements(By.CSS_SELECTOR, ".flow-metric-chip")
    assert [item.get_attribute("aria-label").split(":")[0] for item in customer_metrics] == [
        "Retained traffic", "Container CPU", "Memory", "Containers", "Managed routes", "Destinations"
    ]

    relay = browser.find_element(By.CSS_SELECTOR, ".node-relay")
    relay_text = relay.text.lower()
    for prose in ("ingress", "forwarding", "hosts", "ports", "servers", "route assignments"):
        assert prose not in relay_text
    assert relay.find_elements(By.CSS_SELECTOR, ".composite-section .flow-metric-chip")
    assert [item.get_attribute("aria-label").split(":")[0] for item in relay.find_elements(By.CSS_SELECTOR, ".flow-observability .flow-metric-chip")] == [
        "Retained traffic", "Host CPU", "Memory"
    ]
    assert relay.find_element(By.CSS_SELECTOR, ".flow-status-dot").get_attribute("aria-label")

    summary = browser.find_element(By.CSS_SELECTOR, ".customer-summary")
    assert "panels" not in summary.text.lower()
    assert "paths" not in summary.text.lower()
    assert "live" not in summary.text.lower()
    assert len(summary.find_elements(By.CSS_SELECTOR, ".flow-metric-chip")) == 2

    edge_label = browser.find_element(By.CSS_SELECTOR, ".topology-edge-label")
    assert edge_label.find_elements(By.CSS_SELECTOR, "small") == []
    assert edge_label.find_element(By.CSS_SELECTOR, ".flow-status-dot").get_attribute("aria-label")
    assert len(edge_label.find_elements(By.CSS_SELECTOR, ".traffic-direction-icon")) == 2


def test_customer_summary_does_not_cover_topology_cards(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 900)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    geometry = browser.execute_script("""
      const summary=document.querySelector('.customer-summary').getBoundingClientRect();
      const overlaps=[...document.querySelectorAll('.topology-node')].filter(node=>{
        const card=node.getBoundingClientRect();
        return summary.left < card.right && summary.right > card.left &&
          summary.top < card.bottom && summary.bottom > card.top;
      }).map(node=>node.dataset.id);
      const first=document.querySelector('.topology-node').getBoundingClientRect();
      return {overlaps,summary:{top:summary.top,bottom:summary.bottom,left:summary.left,right:summary.right},
        first:{top:first.top,bottom:first.bottom,left:first.left,right:first.right}};
    """)
    assert geometry["overlaps"] == [], geometry


def test_mobile_topology_inspector_clears_bottom_navigation(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("document.querySelector('.topology-node').click()")
    WebDriverWait(browser, 10).until(
        lambda page: "inspecting" in page.find_element(By.ID, "topologyShell").get_attribute("class")
    )

    geometry = browser.execute_script("""
      const inspector=document.getElementById('topologyInspector').getBoundingClientRect();
      const body=document.getElementById('inspectorBody');
      const nav=document.querySelector('.bottom-nav').getBoundingClientRect();
      return {inspectorBottom:inspector.bottom,navTop:nav.top,
        bodyOverflow:getComputedStyle(body).overflowY,bodyClient:body.clientHeight,
        bodyScroll:body.scrollHeight};
    """)
    assert geometry["inspectorBottom"] <= geometry["navTop"] + 1
    assert geometry["bodyOverflow"] == "auto"
    assert geometry["bodyClient"] > 0


def test_workflow_layout_has_four_ordered_stages_and_orthogonal_rails(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const stages=topologyGraph.stages.map(stage=>({
        name:stage.name,
        count:stage.count,
        x:stage.x,
      }));
      return {
        kind:topologyGraph.layout.kind,
        columns:topologyGraph.layout.columns,
        stages,
        visibleStageCards:document.querySelectorAll('.topology-stage').length,
        paths:topologyGraph.edges.map(edge=>edge.path),
      };
    """)

    assert result["kind"] == "workflow-dag"
    assert [stage["name"] for stage in result["stages"]] == [
        "Panel customers", "Relay edge", "Server / origin", "Configured egress"
    ]
    assert [stage["x"] for stage in result["stages"]] == sorted(
        stage["x"] for stage in result["stages"]
    )
    assert result["stages"][0]["count"] == 8
    assert result["stages"][1]["count"] == 5
    assert result["stages"][2]["count"] == 6
    assert result["stages"][3]["count"] == 4
    assert result["visibleStageCards"] == 0
    assert all(path.startswith("M ") and " H " in path and " V " in path for path in result["paths"])
    assert all(" C " not in path and " Q " not in path for path in result["paths"])


def test_workflow_rails_do_not_cross_unrelated_node_boxes(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    intersections = browser.execute_script(r"""
      const byId=new Map(topologyGraph.nodes.map(node=>[node.id,node]));
      const parse=path=>{
        const tokens=path.trim().split(/\s+/),segments=[];
        let index=0,x=0,y=0;
        while(index<tokens.length){
          const command=tokens[index++];
          if(command==='M'){x=Number(tokens[index++]);y=Number(tokens[index++]);continue}
          if(command==='H'){const next=Number(tokens[index++]);segments.push({x1:x,y1:y,x2:next,y2:y});x=next;continue}
          if(command==='V'){const next=Number(tokens[index++]);segments.push({x1:x,y1:y,x2:x,y2:next});y=next;continue}
          throw new Error('Unexpected path command '+command);
        }
        return segments;
      };
      const cuts=(segment,node)=>{
        const left=node.x+2,right=node.x+node.w-2,top=node.y+2,bottom=node.y+node.h-2;
        if(segment.y1===segment.y2)return segment.y1>top&&segment.y1<bottom&&Math.max(segment.x1,segment.x2)>left&&Math.min(segment.x1,segment.x2)<right;
        return segment.x1>left&&segment.x1<right&&Math.max(segment.y1,segment.y2)>top&&Math.min(segment.y1,segment.y2)<bottom;
      };
      return topologyGraph.edges.flatMap(edge=>parse(edge.path).flatMap((segment,segmentIndex)=>
        topologyGraph.nodes.filter(node=>node.id!==edge.source&&node.id!==edge.target&&cuts(segment,node))
          .map(node=>({edge:edge.id,node:node.id,segment:segmentIndex}))
      ));
    """)
    assert intersections == []


def test_all_panel_and_single_panel_labels_are_progressive(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    assert browser.execute_script(
        "return topologyGraph.edges.filter(edge=>edge.primary).length"
    ) == 0
    browser.execute_script("infraFilters.panel='panel-3';renderObservability()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script(
            "return topologyGraph.nodes.filter(node=>node.type==='customer').length===1"
        )
    )
    assert browser.execute_script(
        "return topologyGraph.edges.filter(edge=>edge.primary).length"
    ) == 0


def test_all_panel_bundles_stay_within_crossing_budget(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const bundles=topologyGraph.visual_edges;
      const horizontal=segment=>segment[1]===segment[3];
      const crosses=(left,right)=>{
        if(horizontal(left)===horizontal(right))return false;
        const h=horizontal(left)?left:right,v=horizontal(left)?right:left;
        const hx1=Math.min(h[0],h[2]),hx2=Math.max(h[0],h[2]);
        const vy1=Math.min(v[1],v[3]),vy2=Math.max(v[1],v[3]);
        return v[0]>hx1&&v[0]<hx2&&h[1]>vy1&&h[1]<vy2;
      };
      let crossings=0;
      for(let left=0;left<bundles.length;left++)for(let right=left+1;right<bundles.length;right++)
        for(const a of bundles[left].segments||[])for(const b of bundles[right].segments||[])
          if(crosses(a,b))crossings++;
      return {visible:bundles.length,logical:topologyGraph.edges.length,crossings};
    """)
    assert result["logical"] == 76
    assert result["visible"] <= 16
    assert result["crossings"] <= 80


def test_customer_focus_reveals_only_owned_route_details(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const customer=document.querySelector('[data-resource="customer:panel-7"]');
      customer.click();
      const emphasized=[...new Set([...document.querySelectorAll('.topology-edge.route-detail.path-emphasis')]
        .map(item=>item.dataset.resource))];
      const details=emphasized.map(id=>topologyGraph.detail_edges.find(edge=>edge.id===id));
      return {
        emphasized,
        panels:[...new Set(details.flatMap(edge=>(edge.assignments||[]).map(item=>item.panel_id)))],
        foreignOnly:details.filter(edge=>(edge.assignments||[]).length&&
          !(edge.assignments||[]).some(item=>item.panel_id==='panel-7')).map(edge=>edge.id),
        bundleCount:new Set([...document.querySelectorAll('.topology-edge.edge-bundle.path-emphasis')]
          .map(item=>item.dataset.resource)).size,
      };
    """)
    assert result["emphasized"]
    assert result["panels"] == ["panel-7"]
    assert result["foreignOnly"] == []
    assert result["bundleCount"] >= 3


def test_topology_path_focus_is_click_driven_and_persistent(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    neutral = browser.execute_script("""
      const card=document.querySelector('[data-resource="customer:panel-7"]');
      card.dispatchEvent(new MouseEvent('mouseenter',{bubbles:true}));
      card.focus();
      return {
        emphasized:document.querySelectorAll('.path-emphasis').length,
        dimmed:document.querySelectorAll('.path-dimmed').length,
        zoneEmphasized:document.querySelectorAll('.zone-emphasis').length,
        zoneDimmed:document.querySelectorAll('.zone-dimmed').length,
        selected:selectedResource,
        inspecting:document.querySelector('#topologyShell').classList.contains('inspecting'),
      };
    """)
    assert neutral == {
        "emphasized": 0,
        "dimmed": 0,
        "zoneEmphasized": 0,
        "zoneDimmed": 0,
        "selected": None,
        "inspecting": False,
    }

    clicked = browser.execute_script("""
      document.querySelector('[data-resource="customer:panel-7"]').click();
      return {
        selected:selectedResource,
        emphasized:document.querySelectorAll('.path-emphasis').length,
        dimmed:document.querySelectorAll('.path-dimmed').length,
        title:document.querySelector('#inspectorTitle').textContent,
        inspecting:document.querySelector('#topologyShell').classList.contains('inspecting'),
      };
    """)
    assert clicked["selected"] == "customer:panel-7"
    assert clicked["emphasized"] > 0
    assert clicked["dimmed"] > 0
    assert clicked["title"] == "Panel 7"
    assert clicked["inspecting"] is True

    transferred = browser.execute_script("""
      document.querySelector('[data-resource="zone:relay1"]').click();
      return {
        selected:selectedResource,
        selectedCards:[...document.querySelectorAll('.topology-node.selected')].map(x=>x.dataset.resource),
        emphasized:document.querySelectorAll('.path-emphasis').length,
      };
    """)
    assert transferred["selected"] == "zone:relay1"
    assert transferred["selectedCards"] == ["zone:relay1"]
    assert transferred["emphasized"] > 0

    cleared = browser.execute_script("""
      closeInspector();
      return {
        selected:selectedResource,
        selectedCards:document.querySelectorAll('.topology-node.selected').length,
        emphasized:document.querySelectorAll('.path-emphasis').length,
        dimmed:document.querySelectorAll('.path-dimmed').length,
        inspecting:document.querySelector('#topologyShell').classList.contains('inspecting'),
      };
    """)
    assert cleared == {
        "selected": None,
        "selectedCards": 0,
        "emphasized": 0,
        "dimmed": 0,
        "inspecting": False,
    }


@pytest.mark.parametrize("key", ["Enter", " "])
def test_topology_keyboard_activation_applies_click_selection(
    browser, dashboard_url: str, key: str
) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const card=document.querySelector('[data-resource="customer:panel-6"]');
      card.focus();
      card.dispatchEvent(new KeyboardEvent('keydown',{key:arguments[0],bubbles:true}));
      return {
        selected:selectedResource,
        emphasized:document.querySelectorAll('.path-emphasis').length,
        inspecting:document.querySelector('#topologyShell').classList.contains('inspecting'),
      };
    """, key)
    assert result["selected"] == "customer:panel-6"
    assert result["emphasized"] > 0
    assert result["inspecting"] is True


@pytest.mark.parametrize("key", ["Enter", " "])
def test_visible_dependency_rail_supports_click_style_keyboard_selection(
    browser, dashboard_url: str, key: str
) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const rail=document.querySelector('.topology-edge-hit:not(.route-detail)[tabindex="0"]');
      rail.focus();
      const neutral={
        selected:selectedResource,
        emphasized:document.querySelectorAll('.path-emphasis').length,
        dimmed:document.querySelectorAll('.path-dimmed').length,
      };
      rail.dispatchEvent(new KeyboardEvent('keydown',{key:arguments[0],bubbles:true}));
      return {
        neutral,
        selected:selectedResource,
        resource:rail.dataset.resource,
        emphasized:document.querySelectorAll('.path-emphasis').length,
        dimmed:document.querySelectorAll('.path-dimmed').length,
        inspecting:document.querySelector('#topologyShell').classList.contains('inspecting'),
        kind:document.querySelector('#inspectorKind').textContent,
      };
    """, key)
    assert result["neutral"] == {"selected": None, "emphasized": 0, "dimmed": 0}
    assert result["selected"] == result["resource"]
    assert result["emphasized"] > 0
    assert result["dimmed"] > 0
    assert result["inspecting"] is True
    assert result["kind"] == "traffic path"


def test_panel_customer_sources_are_traffic_sorted_and_destination_filtered(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    result = browser.execute_script("""
      const sources=topologyGraph.nodes.filter(node=>node.type==='customer');
      return {
        ids:sources.map(node=>node.data.panel_id),
        rates:sources.map(node=>node.data.traffic.total_rate),
        edges:sources.map(node=>({
          panel:node.data.panel_id,
          targets:topologyGraph.edges.filter(edge=>edge.type==='customer'&&edge.source===node.id).map(edge=>edge.target),
          edgePanels:[...new Set(topologyGraph.edges.filter(edge=>edge.type==='customer'&&edge.source===node.id).flatMap(edge=>edge.assignments.map(item=>item.panel_id)))],
        })),
      };
    """)
    assert result["ids"] == [
        *(f"panel-{index}" for index in range(7, 1, -1)),
        "panel-0", "panel-1",
    ]
    assert result["rates"][:6] == sorted(result["rates"][:6], reverse=True)
    assert result["rates"][-2:] == [0, 0]
    for source in result["edges"]:
        assert source["edgePanels"] == [source["panel"]]
        assert source["targets"]

    inactive = browser.find_elements(By.CSS_SELECTOR, ".panel-customer.is-muted")
    assert [node.get_attribute("data-resource") for node in inactive] == [
        "customer:panel-0", "customer:panel-1"
    ]
    assert "Waiting for sample" in inactive[0].get_attribute("aria-label")
    assert inactive[0].find_element(By.CSS_SELECTOR, ".flow-status-dot").get_attribute("aria-label") == "Waiting for sample"
    assert "No recent traffic" in inactive[1].get_attribute("aria-label")
    assert inactive[1].find_element(By.CSS_SELECTOR, ".flow-status-dot").get_attribute("aria-label") == "No recent traffic"

    browser.execute_script("infraFilters.panel='panel-3';renderObservability()")
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-customer")) == 1
    )
    selected = browser.find_element(By.CSS_SELECTOR, ".panel-customer")
    assert "Panel 3" in selected.text
    assert "is-focused" in selected.get_attribute("class")
    assert browser.execute_script(
        "return topologyGraph.edges.filter(edge=>edge.type==='customer').every(edge=>edge.panel_id==='panel-3')"
    )


def test_overview_visualizer_owns_full_topology_and_controls(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    assert browser.find_elements(By.CSS_SELECTOR, '[data-page="infrastructure"]') == []
    assert browser.find_elements(By.CSS_SELECTOR, '[data-workspace-section="visualizer"]') == []
    assert browser.find_element(By.ID, "topologyMode").is_displayed()
    assert browser.find_element(By.ID, "infraFilter").is_displayed()
    assert browser.find_element(By.ID, "infraAddZone").is_displayed()
    assert browser.find_element(By.ID, "scan").is_displayed()
    assert browser.find_element(By.ID, "topologyInspector") is not None
    assert not browser.find_element(By.ID, "graphsWorkspace").is_displayed()
    assert not browser.find_element(By.ID, "probeObservability").is_displayed()
    assert browser.execute_script("return usesCompactTopology()") is False


def test_graphs_and_visualizer_switch_without_layout_leakage(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("infraFilters.panel='panel-0';updateFilterButton()")

    browser.find_element(By.CSS_SELECTOR, '.nav-center [data-page="admin"]').click()
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "adminSystemWorkspace").is_displayed())
    browser.find_element(By.CSS_SELECTOR, '[data-workspace-section="telemetry"]').click()
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "graphsWorkspace").is_displayed())
    assert not browser.find_element(By.ID, "topologyMode").is_displayed()
    assert browser.find_element(By.ID, "fleetRings").is_displayed()
    assert browser.find_element(By.ID, "historyWorkspace").get_attribute("data-mode") == "graphs"
    assert [node.get_attribute("data-history-metric") for node in browser.find_elements(By.CSS_SELECTOR, "[data-history-metric]")] == ["usage", "diagnostics"]

    browser.find_element(By.CSS_SELECTOR, '.nav-center [data-page="overview"]').click()
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "topologyMode").is_displayed())
    WebDriverWait(browser, 10).until(lambda page: page.execute_script("return topologyView.scale > 0"))
    assert browser.execute_script("return infraFilters.panel") == "panel-0"
    assert browser.find_element(By.ID, "infraFilterCount").text == "1"
    assert not browser.find_element(By.ID, "graphsWorkspace").is_displayed()


def test_admin_navigation_is_capability_driven_and_mobile_safe(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    admin = browser.find_element(By.CSS_SELECTOR, '.bottom-nav [data-page="admin"]')
    assert admin.is_displayed()
    nav = browser.execute_script("""
      const rail=document.querySelector('.bottom-nav');
      const links=[...rail.querySelectorAll('[data-page]:not(.hidden)')];
      return {count:links.length,width:rail.scrollWidth,client:rail.clientWidth,
        labels:links.map(link=>link.querySelector('.nav-label').textContent.trim())};
    """)
    assert nav["count"] == 6
    assert nav["width"] <= nav["client"] + 1
    assert nav["labels"][-1] == "Admin"

    admin.click()
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "adminSystemWorkspace").is_displayed()
    )
    assert browser.find_element(By.CSS_SELECTOR, '[data-workspace-section="system"]').is_displayed()
    assert browser.find_element(By.CSS_SELECTOR, '[data-workspace-section="telemetry"]').is_displayed()

    browser.execute_script("sessionPrincipal={authenticated:true,role:'operator',capabilities:[]};renderCapabilityNavigation();setWorkspace('admin','system')")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return page==='overview'"))
    assert not browser.find_element(By.CSS_SELECTOR, '.bottom-nav [data-page="admin"]').is_displayed()


def test_legacy_infrastructure_hash_canonicalizes_to_visualizer(browser, dashboard_url: str) -> None:
    browser.set_window_size(1200, 900)
    browser.get(dashboard_url.replace("#overview/visualizer", "#infrastructure"))
    wait_for_graph(browser)
    WebDriverWait(browser, 10).until(lambda page: "#overview/visualizer" in page.current_url)
    assert browser.find_element(By.ID, "topologyMode").is_displayed()
    assert browser.find_elements(By.CSS_SELECTOR, '[data-workspace-section="visualizer"]') == []
    assert "active" in browser.find_element(By.CSS_SELECTOR, '.nav-center [data-page="overview"]').get_attribute("class")


def test_legacy_overview_graphs_hash_canonicalizes_to_root_admin(browser, dashboard_url: str) -> None:
    browser.set_window_size(1200, 900)
    browser.get(dashboard_url.replace("#overview/visualizer", "#overview/graphs"))
    WebDriverWait(browser, 10).until(lambda page: "#admin/telemetry" in page.current_url)
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "graphsWorkspace").is_displayed())
    assert "active" in browser.find_element(By.CSS_SELECTOR, '[data-workspace-section="telemetry"]').get_attribute("class")


def test_visualizer_is_bounded_on_mobile(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    result = browser.execute_script("""
      const shell=document.getElementById('topologyShell').getBoundingClientRect();
      return {shellHeight:shell.height,viewport:document.documentElement.clientWidth,scrollWidth:document.documentElement.scrollWidth};
    """)
    assert 500 <= result["shellHeight"] <= 710
    assert result["scrollWidth"] <= result["viewport"] + 1


def test_outbound_accounting_conserves_in_all_and_selected_panel_views(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    def accounting() -> dict[str, object]:
        return browser.execute_script("""
          const outbound=topologyGraph.edges.filter(edge=>edge.type==='outbound');
          const endpoints=topologyGraph.nodes.filter(node=>node.type==='endpoint');
          const customers=topologyGraph.nodes.filter(node=>node.type==='customer');
          const routeKeys=outbound.flatMap(edge=>edge.route_keys||[]);
          return {
            endpointRx:endpoints.reduce((sum,node)=>sum+node.data.traffic.rx_bytes,0),
            endpointTx:endpoints.reduce((sum,node)=>sum+node.data.traffic.tx_bytes,0),
            customerRx:customers.reduce((sum,node)=>sum+node.data.traffic.rx_bytes,0),
            customerTx:customers.reduce((sum,node)=>sum+node.data.traffic.tx_bytes,0),
            outboundRx:outbound.reduce((sum,edge)=>sum+edge.traffic.rx_bytes,0),
            outboundTx:outbound.reduce((sum,edge)=>sum+edge.traffic.tx_bytes,0),
            routeKeys,
            uniqueRouteKeys:[...new Set(routeKeys)],
            accounting:topologyGraph.accounting,
          };
        """)

    fleet = accounting()
    assert fleet["endpointRx"] > 0
    assert fleet["endpointRx"] == fleet["outboundRx"]
    assert fleet["endpointTx"] == fleet["outboundTx"]
    assert fleet["endpointRx"] == fleet["customerRx"]
    assert fleet["endpointTx"] == fleet["customerTx"]
    assert fleet["routeKeys"] == fleet["uniqueRouteKeys"]
    assert fleet["accounting"]["endpoint_rx_bytes"] == fleet["accounting"]["outbound_rx_bytes"]
    assert fleet["accounting"]["endpoint_tx_bytes"] == fleet["accounting"]["outbound_tx_bytes"]
    assert fleet["accounting"]["endpoint_rx_bytes"] == fleet["accounting"]["customer_rx_bytes"]
    assert fleet["accounting"]["endpoint_tx_bytes"] == fleet["accounting"]["customer_tx_bytes"]

    browser.execute_script("infraFilters.panel='panel-3';renderObservability()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script(
            "return topologyGraph.nodes.filter(node=>node.type==='customer').length===1&&topologyGraph.nodes.find(node=>node.type==='customer').data.panel_id==='panel-3'"
        )
    )
    panel = accounting()
    assert panel["endpointRx"] > 0
    assert panel["endpointRx"] == panel["outboundRx"]
    assert panel["endpointTx"] == panel["outboundTx"]
    assert panel["endpointRx"] == panel["customerRx"]
    assert panel["endpointTx"] == panel["customerTx"]
    assert panel["routeKeys"] == panel["uniqueRouteKeys"]
    assert panel["accounting"]["endpoint_rx_bytes"] == panel["accounting"]["outbound_rx_bytes"]
    assert panel["accounting"]["endpoint_tx_bytes"] == panel["accounting"]["outbound_tx_bytes"]


def test_mobile_customer_source_inspector_preserves_viewport(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    result = browser.execute_script("""
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      const sources=[...document.querySelectorAll('.panel-customer')];
      const visible=sources.find(item=>{const r=item.getBoundingClientRect();return r.right>viewport.left&&r.left<viewport.right&&r.bottom>viewport.top&&r.top<viewport.bottom});
      if(!visible) return {visible:false};
      visible.click();
      return {visible:true,before:viewport.width};
    """)
    assert result["visible"] is True
    WebDriverWait(browser, 10).until(
        lambda page: "inspecting" in page.find_element(By.ID, "topologyShell").get_attribute("class")
    )
    after = browser.execute_script("""
      const shell=document.querySelector('#topologyShell').getBoundingClientRect();
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      const inspector=document.querySelector('#topologyInspector').getBoundingClientRect();
      return {shell:shell.width,viewport:viewport.width,inspector:inspector.width};
    """)
    assert after["viewport"] >= result["before"] * 0.95
    assert after["inspector"] >= after["shell"] - 4


def test_mobile_stage_navigator_orients_and_pans_the_workflow(browser, dashboard_url: str) -> None:
    browser.set_window_size(390, 844)
    browser.get(dashboard_url)
    wait_for_graph(browser)

    navigator = browser.find_element(By.ID, "topologyStageNav")
    assert navigator.is_displayed()
    buttons = navigator.find_elements(By.TAG_NAME, "button")
    assert len(buttons) == 4
    before = browser.execute_script("return topologyView.x")
    browser.execute_script("arguments[0].click()", buttons[3])
    WebDriverWait(browser, 10).until(
        lambda page: "active" in page.find_elements(
            By.CSS_SELECTOR, "#topologyStageNav button"
        )[3].get_attribute("class")
    )
    after = browser.execute_script("return topologyView.x")
    assert after < before
    visible = browser.execute_script("""
      const viewport=document.querySelector('#topologyViewport').getBoundingClientRect();
      const endpoints=[...document.querySelectorAll('.egress-card')]
        .map(node=>node.getBoundingClientRect());
      return endpoints.some(rect=>
        rect.left>=viewport.left&&rect.right<=viewport.right&&
        rect.top>=viewport.top&&rect.bottom<=viewport.bottom
      );
    """)
    assert visible is True


def test_dashboard_interactions_leave_browser_console_clean(browser, dashboard_url: str) -> None:
    browser.set_window_size(1280, 900)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("setWorkspace('overview','visualizer')")
    browser.execute_script("infraFilters.panel='panel-2';renderObservability()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return infraFilters.panel") == "panel-2"
    )
    browser.execute_script("document.querySelector('.panel-customer').click()")
    severe = [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]
    assert severe == []


def test_panel_inspector_handles_missing_container_telemetry(browser, dashboard_url: str) -> None:
    browser.set_window_size(1280, 900)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("""
      infraFilters.panel='panel-0';renderObservability();
      for(const zone of state.zones||[]) for(const container of zone.observability?.containers||[]){
        if(container.panel_id==='panel-0'){
          container.cpu_percent=null;
          container.memory_usage_bytes=null;
          container.memory_limit_bytes=null;
        }
      }
      renderTopology();
    """)
    wait_for_graph(browser)
    browser.execute_script("document.querySelector('.panel-customer').click()")
    WebDriverWait(browser, 10).until(
        lambda page: "Awaiting telemetry" in page.find_element(By.ID, "inspectorBody").text
    )
    assert "Container CPU\nAwaiting telemetry" in browser.find_element(By.ID, "inspectorBody").text
    severe = [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]
    assert severe == []


def test_panel_cpu_is_rendered_as_vcpu_and_explained(browser, dashboard_url: str) -> None:
    browser.set_window_size(1280, 900)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    browser.execute_script("infraFilters.panel='panel-7';renderObservability()")
    wait_for_graph(browser)

    cpu_metric = browser.find_element(
        By.CSS_SELECTOR, '.panel-customer .flow-metric-chip.cpu'
    )
    assert "vCPU" in cpu_metric.text
    assert "%" not in cpu_metric.text
    browser.execute_script("document.querySelector('.panel-customer').click()")
    WebDriverWait(browser, 10).until(
        lambda page: "Container CPU" in page.find_element(By.ID, "inspectorBody").text
    )
    inspector = browser.find_element(By.ID, "inspectorBody").text
    assert "Container CPU" in inspector
    assert "one fully used core = 1 vCPU" in inspector
    assert "% Docker" in inspector


def test_zone_telemetry_retains_two_misses_then_expires_on_third(browser, dashboard_url: str) -> None:
    browser.set_window_size(1440, 1000)
    browser.get(dashboard_url)
    wait_for_graph(browser)
    original = browser.execute_script("""
      const zone=state.zones.find(item=>zoneId(item)==='relay1');
      const host=zone.observability.host;
      window.__relayFresh=structuredClone(zone);
      return {cpu:host.cpu_percent,memory:host.memory_used_bytes,network:host.network.rx_bytes_per_second};
    """)

    def miss() -> dict[str, object]:
        return browser.execute_script("""
          const missing={...structuredClone(window.__relayFresh),observability:null};
          const next=applyObservabilityContinuity({zones:[missing]}).zones[0];
          state.zones=state.zones.map(item=>zoneId(item)==='relay1'?next:item);
          renderTopology();renderPollStatus();
          const card=document.querySelector('[data-resource="zone:relay1"]');
          const host=next.observability?.host||{};
          return {telemetry:next._telemetry_state,misses:next._telemetry_misses,
            cpu:host.cpu_percent??null,memory:host.memory_used_bytes??null,
            network:host.network?.rx_bytes_per_second??null,
            poll:document.querySelector('#pollStatus').textContent,
            pollClass:document.querySelector('#pollStatus').className,
            status:card?.querySelector('.flow-status-dot')?.getAttribute('title')||''};
        """)

    first = miss()
    assert first["telemetry"] == "delayed"
    assert first["misses"] == 1
    assert first["cpu"] == original["cpu"]
    assert first["memory"] == original["memory"]
    assert first["network"] == original["network"]
    assert first["poll"] == "Delayed · 1/3"
    assert "delayed" in first["pollClass"]
    assert "Delayed · 1/3" in first["status"]

    second = miss()
    assert second["telemetry"] == "delayed"
    assert second["misses"] == 2
    assert second["cpu"] == original["cpu"]
    assert second["poll"] == "Delayed · 2/3"

    third = miss()
    assert third["telemetry"] == "unavailable"
    assert third["misses"] == 3
    assert third["cpu"] is None
    assert third["memory"] is None
    assert third["network"] is None
    assert third["poll"].startswith("Unavailable")
    assert "unavailable" in third["pollClass"]

    restored = browser.execute_script("""
      const fresh=applyObservabilityContinuity({zones:[structuredClone(window.__relayFresh)]}).zones[0];
      state.zones=state.zones.map(item=>zoneId(item)==='relay1'?fresh:item);
      renderTopology();renderPollStatus();
      return {telemetry:fresh._telemetry_state,misses:fresh._telemetry_misses,
        poll:document.querySelector('#pollStatus').textContent};
    """)
    assert restored == {"telemetry": "fresh", "misses": 0, "poll": "Polled · 30 s"}
