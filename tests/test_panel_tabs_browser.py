from __future__ import annotations

import json
import shutil

import pytest

from o3_controller.dashboard import dashboard_html


selenium = pytest.importorskip("selenium")
if not shutil.which("chromium") or not shutil.which("chromedriver"):
    pytest.skip("Chromium panel-tab checks require chromium and chromedriver", allow_module_level=True)

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.chrome.options import Options


def _panel_dashboard(tmp_path) -> str:
    names = [
        "Primary PasarGuard",
        "Tehran Edge",
        "Marzban Production West",
        "Customer Relay 04",
        "External 3x-ui Helsinki",
        "Operations Reserve",
        "Mashhad Long-haul Gateway",
        "Final Disaster Recovery Panel",
    ]
    panels = [{
        "panel_id": f"panel-{index + 1}",
        "short_id": f"p{index:03d}",
        "name": name,
        "panel_type": "pasarguard" if index % 2 == 0 else "marzban",
        "base_url": f"https://panel-{index + 1}.example.test",
    } for index, name in enumerate(names)]
    payload = json.dumps({"panels": panels}).replace("</", "<\\/")
    mock = f"""<script>
    const __panelFixture={payload};
    window.fetch=async function(input){{
      const url=String(input); let value={{}};
      if(url.endsWith('/panels')) value={{panels:__panelFixture.panels}};
      else if(url.includes('/panels/')&&url.endsWith('/contract')) value={{
        adapter:'pasarguard',
        permissions:{{authoritative:true,mode:'admin',granted:[]}},
        resources:[
          {{id:'overview',label:'Overview',icon:'overview',access:'read'}},
          {{id:'monitoring',label:'Monitoring',icon:'activity',access:'read'}},
          {{id:'users',label:'Users',icon:'users',access:'read'}},
          {{id:'inbounds',label:'Inbounds',icon:'inbounds',access:'read'}},
          {{id:'nodes',label:'Nodes / O3',icon:'nodes',access:'read'}},
          {{id:'routing',label:'Routing & hosts',icon:'routing',access:'read'}},
          {{id:'traffic',label:'Traffic / Usage',icon:'traffic',access:'read'}},
          {{id:'access',label:'Access activity',icon:'access',access:'unavailable',reason:'Not supported'}},
          {{id:'logs',label:'Logs',icon:'logs',access:'read'}},
          {{id:'settings',label:'Settings',icon:'settings',access:'read'}}
        ],
        actions:[]
      }};
      else if(url.includes('/traffic')) value={{panels:[],routes:[],zones:[],samples:[]}};
      else if(url.includes('/routing')) value={{plan:null,assignments:[],probe_runs:[],probe_results:[]}};
      else if(url.includes('/egress')) value={{endpoints:[],route_destinations:[],coverage:{{}}}};
      else if(url.includes('/releases/current')) value={{zones:[]}};
      else value={{last_scan:null,panels:__panelFixture.panels.map(panel=>({{...panel,status:'ok'}})),nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]}};
      return {{ok:true,status:200,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    path = tmp_path / "panel-tabs.html"
    path.write_text(dashboard_html().replace("<script>", mock + "<script>", 1))
    return path.as_uri()


def _probe_history_dashboard(tmp_path) -> str:
    mock = """<script>
    const __probePanel={panel_id:'probe-panel',short_id:'probe01',name:'Probe panel',panel_type:'pasarguard',base_url:'https://panel.example.test',status:'ok',monitored_subscription_configured:true};
    window.__historyRequests=0; window.__historyFail=false;
    function __historyResponse(value,ok=true,status=200){return {ok,status,json:async()=>structuredClone(value),text:async()=>ok?JSON.stringify(value):'history temporarily unavailable'}}
    function __historyPayload(){
      const hour=3600000,now=Date.now(),bucket=Math.floor(now/hour)*hour;
      const point=(at,success,passing,failing,ignored,latency,state='passing')=>({bucket_ms:at,samples:passing+failing+ignored,passing,failing,ignored,success_percent:success,warm_ttfb_average_ms:latency,last_checked_at_ms:at+120000,data_state:state});
      return {start_ms:bucket-6*hour,end_ms:now,bucket_ms:hour,granularity:'hour',vantages:[
        {vantage_id:'m15',name:'m15',primary:true,enabled:true},
        {vantage_id:'hamrah-aval',name:'Hamrah Aval',primary:false,enabled:true}
      ],vantage_series:[
        {vantage_id:'m15',name:'m15',primary:true,enabled:true,points:[point(bucket-5*hour,100,4,0,0,125),point(bucket-hour,50,2,2,0,740,'partial'),point(bucket,100,4,0,0,160)]},
        {vantage_id:'hamrah-aval',name:'Hamrah Aval',primary:false,enabled:true,points:[point(bucket-5*hour,100,4,0,0,180),point(bucket-4*hour,75,3,1,0,480,'partial'),point(bucket,25,1,3,0,980,'partial')]}
      ],series:[]};
    }
    window.fetch=async function(input){
      const url=String(input);
      if(url.includes('/probe-observability/subscriptions/history')){window.__historyRequests+=1;return window.__historyFail?__historyResponse({},false,503):__historyResponse(__historyPayload())}
      if(url.includes('/probe-observability?range='))return __historyResponse({subscription_panels:[{panel_id:'probe-panel',panel_name:'Probe panel',monitoring_state:'healthy',passing:1,total:1,ignored:0,warm_ttfb_p50_ms:160,warm_ttfb_p95_ms:190,subscription_endpoint_ok:true,results:[]} ]});
      if(url.endsWith('/panels'))return __historyResponse({panels:[__probePanel]});
      if(url.includes('/panels/')&&url.endsWith('/contract'))return __historyResponse({adapter:'pasarguard',permissions:{authoritative:true,mode:'admin',granted:[]},resources:[{id:'overview',label:'Overview',icon:'overview',access:'read'},{id:'monitoring',label:'Monitoring',icon:'activity',access:'read'}],actions:[]});
      if(url.includes('/routing'))return __historyResponse({plan:null,assignments:[],probe_runs:[],probe_results:[]});
      if(url.includes('/egress'))return __historyResponse({endpoints:[],route_destinations:[],coverage:{}});
      if(url.includes('/releases/current'))return __historyResponse({zones:[]});
      return __historyResponse({last_scan:null,panels:[__probePanel],nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]});
    };
    </script>"""
    path = tmp_path / "probe-history.html"
    path.write_text(dashboard_html().replace("<script>", mock + "<script>", 1))
    return path.as_uri() + "#panels/probe01/monitoring/"


def _failed_traffic_dashboard(tmp_path) -> str:
    panel = {
        "panel_id": "traffic-failure-panel",
        "short_id": "fail01",
        "name": "Traffic failure panel",
        "panel_type": "pasarguard",
        "base_url": "https://panel.example.test",
        "status": "ok",
    }
    payload = json.dumps({"panel": panel}).replace("</", "<\\/")
    mock = f"""<script>
    const __trafficFailureFixture={payload};
    function __response(value,ok=true,status=200){{return {{ok,status,json:async()=>structuredClone(value),text:async()=>ok?JSON.stringify(value):'telemetry unavailable'}}}}
    window.fetch=async function(input){{
      const url=String(input),panel=__trafficFailureFixture.panel;
      if(url.endsWith('/panels')) return __response({{panels:[panel]}});
      if(url.includes('/panels/')&&url.endsWith('/contract')) return __response({{
        adapter:'pasarguard',permissions:{{authoritative:true,mode:'admin',granted:[]}},
        resources:[{{id:'overview',label:'Overview',icon:'overview',access:'read'}}],actions:[]
      }});
      if(url.includes('/traffic/live')) return __response({{samples:[],sample_seconds:30}});
      if(url.includes('/traffic?range=total')) return __response({{}},false,503);
      if(url.includes('/routing')) return __response({{plan:null,assignments:[],probe_runs:[],probe_results:[]}});
      if(url.includes('/egress')) return __response({{endpoints:[],route_destinations:[],coverage:{{}}}});
      if(url.includes('/releases/current')) return __response({{zones:[]}});
      return __response({{last_scan:null,panels:[panel],nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]}});
    }};
    </script>"""
    path = tmp_path / "failed-traffic.html"
    path.write_text(dashboard_html().replace("<script>", mock + "<script>", 1))
    return path.as_uri() + "#panels/fail01/"


def _retained_traffic_dashboard(tmp_path) -> str:
    panel = {
        "panel_id": "retained-traffic-panel",
        "short_id": "keep01",
        "name": "Retained traffic panel",
        "panel_type": "pasarguard",
        "base_url": "https://panel.example.test",
        "status": "ok",
    }
    payload = json.dumps({"panel": panel}).replace("</", "<\\/")
    mock = f"""<script>
    const __retainedTrafficFixture={payload};
    window.__trafficRequestCount=0;
    window.__resolveTrafficRefresh=null;
    function __response(value,ok=true,status=200){{return {{ok,status,json:async()=>structuredClone(value),text:async()=>ok?JSON.stringify(value):'telemetry unavailable'}}}}
    window.fetch=async function(input){{
      const url=String(input),panel=__retainedTrafficFixture.panel;
      if(url.endsWith('/panels')) return __response({{panels:[panel]}});
      if(url.includes('/panels/')&&url.endsWith('/contract')) return __response({{
        adapter:'pasarguard',permissions:{{authoritative:true,mode:'admin',granted:[]}},
        resources:[{{id:'overview',label:'Overview',icon:'overview',access:'read'}}],actions:[]
      }});
      if(url.includes('/traffic/live')) return __response({{samples:[],sample_seconds:30}});
      if(url.includes('/traffic?range=total')) {{
        window.__trafficRequestCount+=1;
        if(window.__trafficRequestCount===1) return __response({{panels:[{{panel_id:panel.panel_id,rx_bytes:4194304,tx_bytes:2097152}}]}});
        if(window.__trafficRequestCount===2) return new Promise(resolve=>{{window.__resolveTrafficRefresh=()=>resolve(__response({{}},false,503))}});
        return __response({{panels:[]}});
      }}
      if(url.includes('/routing')) return __response({{plan:null,assignments:[],probe_runs:[],probe_results:[]}});
      if(url.includes('/egress')) return __response({{endpoints:[],route_destinations:[],coverage:{{}}}});
      if(url.includes('/releases/current')) return __response({{zones:[]}});
      return __response({{last_scan:null,panels:[panel],nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]}});
    }};
    </script>"""
    path = tmp_path / "retained-traffic.html"
    path.write_text(dashboard_html().replace("<script>", mock + "<script>", 1))
    return path.as_uri() + "#panels/keep01/"


@pytest.fixture()
def browser():
    options = Options()
    options.binary_location = shutil.which("chromium")
    options.add_argument("--headless")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-gpu")
    driver = webdriver.Chrome(options=options)
    yield driver
    driver.quit()


def test_probe_history_fetches_all_vantages_once_and_preserves_range(browser, tmp_path) -> None:
    browser.get(_probe_history_dashboard(tmp_path))
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-history-series")) == 2
    )
    assert browser.execute_script("return window.__historyRequests") == 1
    legend = browser.find_elements(By.CSS_SELECTOR, ".panel-history-legend-item")
    assert [(item.find_element(By.TAG_NAME, "b").text,
             item.find_element(By.TAG_NAME, "small").text) for item in legend] == [
        ("m15", "PRIMARY"), ("Hamrah Aval", "SECONDARY"),
    ]

    browser.find_element(By.CSS_SELECTOR, '[data-history-range="30d"]').click()
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return window.__historyRequests") == 2
    )
    browser.find_element(By.CSS_SELECTOR, '[data-panel-resource="overview"]').click()
    browser.find_element(By.CSS_SELECTOR, '[data-panel-resource="monitoring"]').click()
    WebDriverWait(browser, 5).until(
        lambda page: "active" in page.find_element(
            By.CSS_SELECTOR, '[data-history-range="30d"]'
        ).get_attribute("class")
    )
    assert browser.execute_script("return window.__historyRequests") == 2

    browser.find_element(By.CSS_SELECTOR, '[data-history-vantage="hamrah-aval"]').click()
    WebDriverWait(browser, 5).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-history-series")) == 1
    )
    assert browser.execute_script("return window.__historyRequests") == 2

    scrubber = browser.find_element(By.CSS_SELECTOR, "[data-history-scrubber]")
    scrubber.send_keys(Keys.ARROW_LEFT)
    tooltip = browser.find_element(By.CSS_SELECTOR, ".panel-history-tooltip")
    WebDriverWait(browser, 5).until(lambda page: tooltip.is_displayed())
    assert "samples" in tooltip.text
    assert "m15" in tooltip.text


def test_probe_history_retains_last_success_after_refresh_failure(browser, tmp_path) -> None:
    browser.get(_probe_history_dashboard(tmp_path))
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-history-series")) == 2
    )
    browser.execute_script(
        "window.__historyFail=true;window.__historyRefresh=loadPanelProbeHistory(selectedPanel(),true)"
    )
    WebDriverWait(browser, 10).until(
        lambda page: page.find_elements(By.CSS_SELECTOR, ".panel-history-stale-banner")
    )
    assert len(browser.find_elements(By.CSS_SELECTOR, ".panel-history-series")) == 2
    assert "last successful history" in browser.find_element(
        By.CSS_SELECTOR, ".panel-history-stale-banner"
    ).text
    assert browser.execute_script("return window.__historyRequests") == 2


def test_probe_history_mobile_plot_scrolls_inside_workspace(browser, tmp_path) -> None:
    browser.set_window_size(390, 800)
    browser.get(_probe_history_dashboard(tmp_path))
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-history-series")) == 2
    )
    geometry = browser.execute_script("""
      const rail=document.querySelector('.panel-history-plot-scroll');
      const head=document.querySelector('.panel-history-head');
      const legend=document.querySelector('.panel-history-legend');
      return {
        documentWidth:document.documentElement.scrollWidth,
        viewport:window.innerWidth,
        railClient:rail.clientWidth,
        railScroll:rail.scrollWidth,
        headDirection:getComputedStyle(head).flexDirection,
        legendVisible:legend.getBoundingClientRect().height>0
      };
    """)
    assert geometry["documentWidth"] <= geometry["viewport"] + 1
    assert geometry["railScroll"] > geometry["railClient"]
    assert geometry["headDirection"] == "column"
    assert geometry["legendVisible"] is True


def test_panel_edit_preserves_exact_resource_route(browser, tmp_path) -> None:
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/settings/")
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.CSS_SELECTOR, '[data-panel-edit-quick="panel-1"]'))
    original_url = browser.current_url

    browser.execute_script("document.querySelector('[data-panel-edit-quick=\"panel-1\"]').click()")
    WebDriverWait(browser, 5).until(lambda page: "open" in page.find_element(By.ID, "overlay").get_attribute("class"))

    assert browser.current_url == original_url
    assert browser.find_element(By.CSS_SELECTOR, '[data-panel-workspace-tab="p000"]').get_attribute("aria-selected") == "true"
    assert not browser.find_elements(By.CSS_SELECTOR, "[data-panel-info], #nodeOverlay")


def test_failed_first_traffic_request_never_renders_a_genuine_zero(browser, tmp_path) -> None:
    browser.get(_failed_traffic_dashboard(tmp_path))
    metric = WebDriverWait(browser, 10).until(
        lambda page: next(
            (
                item for item in page.find_elements(By.CSS_SELECTOR, ".panel-workspace-metric")
                if "Retained traffic" in item.text and "Traffic unavailable" in item.text
            ),
            None,
        )
    )

    assert "0 B" not in metric.text
    assert metric.find_element(By.TAG_NAME, "strong").text == "—"
    assert "metric-unavailable" in metric.get_attribute("class")


def test_retained_traffic_survives_inventory_refresh_and_failure_then_missing_row_is_dash(browser, tmp_path) -> None:
    browser.get(_retained_traffic_dashboard(tmp_path))

    def retained_metric(page):
        return next(
            item for item in page.find_elements(By.CSS_SELECTOR, ".panel-workspace-metric")
            if "Retained traffic" in item.text
        )

    WebDriverWait(browser, 10).until(
        lambda page: retained_metric(page).find_element(By.TAG_NAME, "strong").text == "6.0 MiB"
    )

    browser.execute_script("window.__refreshPromise=load()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return window.__trafficRequestCount") == 2
    )
    assert retained_metric(browser).find_element(By.TAG_NAME, "strong").text == "6.0 MiB"

    browser.execute_script("window.__resolveTrafficRefresh()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return totalTrafficState.error") == "telemetry unavailable"
    )
    assert retained_metric(browser).find_element(By.TAG_NAME, "strong").text == "6.0 MiB"

    browser.execute_script("window.__refreshPromise=load()")
    WebDriverWait(browser, 10).until(
        lambda page: page.execute_script("return window.__trafficRequestCount") == 3
        and retained_metric(page).find_element(By.TAG_NAME, "strong").text == "—"
    )
    assert "0 B" not in retained_metric(browser).text


def test_panel_bar_scrolls_with_document_and_resource_icons_render(browser, tmp_path) -> None:
    browser.set_window_size(1280, 720)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-resource-tab > .icon > use")) == 10
    )

    icons = browser.execute_script("""
      return [...document.querySelectorAll('.panel-resource-tab > .icon')].map(icon=>({
        href:icon.querySelector('use').getAttribute('href'),
        width:icon.getBoundingClientRect().width,
        height:icon.getBoundingClientRect().height
      }));
    """)
    assert [icon["href"] for icon in icons] == [
        "#overview", "#activity", "#users", "#inbounds", "#nodes",
        "#routing", "#traffic", "#access", "#logs", "#settings",
    ]
    assert all(icon["width"] > 0 and icon["height"] > 0 for icon in icons)

    start = browser.execute_script(
        "return document.querySelector('.panel-provider-bar').getBoundingClientRect().top"
    )
    browser.execute_script(
        "const spacer=document.createElement('div');spacer.style.height='1400px';document.querySelector('.panel-workspace').append(spacer)"
    )
    browser.execute_script("const content=document.querySelector('.content');content.scrollTop=content.scrollHeight")
    WebDriverWait(browser, 5).until(
        lambda page: page.execute_script("return document.querySelector('.content').scrollTop") > 0
    )
    end = browser.execute_script(
        "return document.querySelector('.panel-provider-bar').getBoundingClientRect().top"
    )
    assert end < start


def test_mobile_panel_workspace_contains_horizontal_rails(browser, tmp_path) -> None:
    browser.set_window_size(375, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, "#panelTabs [role=tab]")) == 8)

    def dimensions():
        return browser.execute_script("return {scroll:document.documentElement.scrollWidth,viewport:window.innerWidth}")

    assert dimensions()["scroll"] <= dimensions()["viewport"]
    browser.execute_script("document.querySelector('[data-panel-workspace-tab=\"p007\"]').click()")
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.CSS_SELECTOR, '[data-panel-workspace-tab="p007"]').get_attribute("aria-selected") == "true")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("""
      const active=document.querySelector('#panelTabs>.active').getBoundingClientRect();
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      return active.right<=viewport.right+1;
    """))
    assert dimensions()["scroll"] <= dimensions()["viewport"]
    late_geometry = browser.execute_script("""
      const active=document.querySelector('#panelTabs>.active').getBoundingClientRect();
      const edit=document.querySelector('#panelTabs>.active .panel-tab-edit').getBoundingClientRect();
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      return {activeRight:active.right,editRight:edit.right,viewportRight:viewport.right};
    """)
    assert abs(late_geometry["activeRight"] - late_geometry["editRight"]) <= 2
    assert late_geometry["editRight"] <= late_geometry["viewportRight"] + 1
    assert browser.execute_script("return [...document.querySelectorAll('#panelTabs > *')].every(node => node.getAttribute('role') === 'presentation')")
    assert not browser.find_elements(By.CSS_SELECTOR, "#panelTabs button button, #panelTabs [role=toolbar]")
    assert browser.find_element(By.CSS_SELECTOR, ".panel-tab-edit").rect["width"] >= 44


def test_short_mobile_modal_keeps_header_and_actions_visible(browser, tmp_path) -> None:
    browser.set_window_size(390, 560)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/settings/")
    WebDriverWait(browser, 10).until(
        lambda page: page.find_elements(By.CSS_SELECTOR, '[data-panel-edit-quick="panel-1"]')
    )
    browser.execute_script("document.querySelector('[data-panel-edit-quick=\"panel-1\"]').click()")
    WebDriverWait(browser, 5).until(
        lambda page: "open" in page.find_element(By.ID, "overlay").get_attribute("class")
    )

    geometry = browser.execute_script("""
      const modal=document.querySelector('#overlay .modal').getBoundingClientRect();
      const head=document.querySelector('#overlay .modal-head').getBoundingClientRect();
      const body=document.querySelector('#overlay .form').getBoundingClientRect();
      const actions=document.querySelector('#overlay .modal-actions').getBoundingClientRect();
      const style=getComputedStyle(document.querySelector('#overlay .form'));
      return {modalTop:modal.top,modalBottom:modal.bottom,headTop:head.top,
        actionsBottom:actions.bottom,bodyClient:body.height,
        bodyScroll:document.querySelector('#overlay .form').scrollHeight,
        bodyOverflow:style.overflowY,viewport:innerHeight};
    """)
    assert geometry["modalTop"] >= 0
    assert geometry["modalBottom"] <= geometry["viewport"] + 1
    assert geometry["headTop"] >= geometry["modalTop"]
    assert geometry["actionsBottom"] <= geometry["modalBottom"] + 1
    assert geometry["bodyOverflow"] == "auto"
    assert geometry["bodyScroll"] > geometry["bodyClient"]


def test_mobile_toast_clears_bottom_navigation(browser, tmp_path) -> None:
    browser.set_window_size(390, 700)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.CSS_SELECTOR, ".bottom-nav").is_displayed()
    )
    geometry = browser.execute_script("""
      const toast=document.getElementById('toast');
      toast.textContent='A long operational error that must wrap without covering navigation controls.';
      toast.classList.remove('hidden');
      const toastBox=toast.getBoundingClientRect();
      const navBox=document.querySelector('.bottom-nav').getBoundingClientRect();
      return {toastBottom:toastBox.bottom,toastLeft:toastBox.left,toastRight:toastBox.right,
        navTop:navBox.top,viewport:innerWidth};
    """)
    assert geometry["toastBottom"] <= geometry["navTop"] + 1
    assert geometry["toastLeft"] >= 0
    assert geometry["toastRight"] <= geometry["viewport"] + 1


@pytest.mark.parametrize("width", [1440, 768, 375])
def test_every_panel_has_permanent_edit_action(browser, tmp_path, width) -> None:
    browser.set_window_size(width, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p003/")
    WebDriverWait(browser, 10).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-tab-edit")) == 8)

    geometry = browser.execute_script("""
      return [...document.querySelectorAll('#panelTabs>.panel-tab-capsule')].map(capsule=>({
        tabs:capsule.querySelectorAll('[role=tab]').length,
        edits:capsule.querySelectorAll('.panel-tab-edit').length,
        nested:!!capsule.querySelector('button button')
      }));
    """)
    assert all(item == {"tabs": 1, "edits": 1, "nested": False} for item in geometry)


def test_desktop_panel_capsules_are_short_and_tightly_joined(browser, tmp_path) -> None:
    browser.set_window_size(1440, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p003/")
    WebDriverWait(browser, 10).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-tab-edit")) == 8)

    geometry = browser.execute_script("""
      const capsule=document.querySelector('#panelTabs>.panel-tab-capsule');
      const tab=capsule.querySelector('[role=tab]').getBoundingClientRect();
      const label=capsule.querySelector('b').getBoundingClientRect();
      const edit=capsule.querySelector('.panel-tab-edit').getBoundingClientRect();
      return {height:capsule.getBoundingClientRect().height,gap:edit.left-label.right,
        tabRight:tab.right,editLeft:edit.left,editWidth:edit.width,
        divider:getComputedStyle(capsule.querySelector('.panel-tab-edit')).borderLeftWidth};
    """)
    assert geometry["height"] <= 34
    assert geometry["gap"] <= 4
    assert abs(geometry["tabRight"] - geometry["editLeft"]) <= 1
    assert 27 <= geometry["editWidth"] <= 31
    assert geometry["divider"] == "0px"


def test_initial_mobile_route_reveal_never_exposes_an_edit_only_fragment(browser, tmp_path) -> None:
    browser.set_window_size(390, 844)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p003/")
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.CSS_SELECTOR, "#panelTabs>.panel-tab-capsule.active").is_displayed()
    )
    fragments = browser.execute_script("""
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      return [...document.querySelectorAll('#panelTabs>.panel-tab-capsule')].map(capsule=>{
        const box=capsule.getBoundingClientRect();
        const edit=capsule.querySelector('.panel-tab-edit').getBoundingClientRect();
        const visible=Math.max(0,Math.min(box.right,viewport.right)-Math.max(box.left,viewport.left));
        return {visible,editWidth:edit.width,width:box.width,active:capsule.classList.contains('active')};
      }).filter(item=>item.visible>0&&item.visible<item.width-1);
    """)
    assert all(item["visible"] > item["editWidth"] + 4 for item in fragments)


def test_panel_scroll_controls_follow_directional_overflow(browser, tmp_path) -> None:
    browser.set_window_size(480, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "panelTabsNext").is_displayed())
    assert not browser.find_element(By.ID, "panelTabsPrevious").is_displayed()
    start = browser.execute_script("""
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      const active=document.querySelector('#panelTabs>.active').getBoundingClientRect();
      const edit=document.querySelector('#panelTabs>.active .panel-tab-edit').getBoundingClientRect();
      const previous=document.getElementById('panelTabsPrevious').getBoundingClientRect();
      const next=document.getElementById('panelTabsNext').getBoundingClientRect();
      const add=document.getElementById('addPanelWorkspace').getBoundingClientRect();
      return {width:viewport.width,activeLeft:active.left,activeRight:active.right,
        editRight:edit.right,viewportLeft:viewport.left,viewportRight:viewport.right,
        previousWidth:previous.width,nextWidth:next.width,previousHeight:previous.height,
        nextHeight:next.height,addHeight:add.height,tabHeight:active.height};
    """)
    assert start["width"] > 0
    assert abs(start["activeLeft"] - start["viewportLeft"]) <= 3
    assert start["activeLeft"] >= start["viewportLeft"] - 1
    assert start["activeRight"] <= start["viewportRight"] + 1
    assert start["editRight"] <= start["viewportRight"] + 1
    assert start["previousWidth"] == start["nextWidth"] > 0
    assert max(start["previousHeight"], start["nextHeight"], start["addHeight"], start["tabHeight"]) - min(
        start["previousHeight"], start["nextHeight"], start["addHeight"], start["tabHeight"]
    ) <= 1

    browser.execute_script("const v=document.getElementById('panelTabsViewport');v.scrollLeft=(v.scrollWidth-v.clientWidth)/2;v.dispatchEvent(new Event('scroll'))")
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "panelTabsPrevious").is_displayed())
    assert browser.find_element(By.ID, "panelTabsNext").is_displayed()

    browser.execute_script("const v=document.getElementById('panelTabsViewport');v.scrollLeft=v.scrollWidth;v.dispatchEvent(new Event('scroll'))")
    WebDriverWait(browser, 5).until(lambda page: not page.find_element(By.ID, "panelTabsNext").is_displayed())
    assert browser.find_element(By.ID, "panelTabsPrevious").is_displayed()
    end = browser.execute_script("""
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      const last=document.querySelector('#panelTabs>.panel-tab-capsule:last-child').getBoundingClientRect();
      const edit=document.querySelector('#panelTabs>.panel-tab-capsule:last-child .panel-tab-edit').getBoundingClientRect();
      return {width:viewport.width,lastLeft:last.left,lastRight:last.right,
        editRight:edit.right,viewportLeft:viewport.left,viewportRight:viewport.right};
    """)
    assert end["width"] > 0
    assert end["lastLeft"] >= end["viewportLeft"] - 1
    assert end["lastRight"] <= end["viewportRight"] + 1
    assert end["editRight"] <= end["viewportRight"] + 1
    assert abs(end["lastRight"] - end["viewportRight"]) <= 3
    assert abs(end["width"] - start["width"]) <= 1


def test_panel_tabs_keep_nonzero_viewport_without_overflow(browser, tmp_path) -> None:
    browser.set_window_size(1440, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, "#panelTabs [role=tab]")) == 8
    )
    browser.execute_script("""
      document.querySelectorAll('#panelTabs>.panel-tab-capsule:not(:first-child)').forEach(node=>node.remove());
      updatePanelTabScrollControls();
    """)
    result = browser.execute_script("""
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      const first=document.querySelector('#panelTabs>.panel-tab-capsule').getBoundingClientRect();
      return {width:viewport.width,firstLeft:first.left,firstRight:first.right,
        viewportLeft:viewport.left,viewportRight:viewport.right,
        previousDisplay:getComputedStyle(document.getElementById('panelTabsPrevious')).display,
        nextDisplay:getComputedStyle(document.getElementById('panelTabsNext')).display,
        previousVisibility:getComputedStyle(document.getElementById('panelTabsPrevious')).visibility,
        nextVisibility:getComputedStyle(document.getElementById('panelTabsNext')).visibility,
        previousWidth:document.getElementById('panelTabsPrevious').getBoundingClientRect().width,
        nextWidth:document.getElementById('panelTabsNext').getBoundingClientRect().width};
    """)
    assert result["width"] > 0
    assert result["firstLeft"] >= result["viewportLeft"] - 1
    assert result["firstRight"] <= result["viewportRight"] + 1
    assert result["previousDisplay"] == "grid"
    assert result["nextDisplay"] == "grid"
    assert result["previousVisibility"] == "hidden"
    assert result["nextVisibility"] == "hidden"
    assert result["previousWidth"] == result["nextWidth"] > 0


def _visualizer_race_dashboard(tmp_path) -> str:
    panels = [{"panel_id": "panel-1", "short_id": "2ljigh", "name": "Panel one", "panel_type": "pasarguard"}]
    complete = {
        "last_scan": None,
        "panels": [{**panels[0], "status": "ok", "panel_number": 1}],
        "nodes": [],
        "inbounds": [{"panel_id": "panel-1", "inbound_number": 1, "tag": "main", "protocol": "vless"}],
        "hosts": [], "changes": [], "scan_history": [],
        "zones": [{
            "id": "sv1", "zone_id": "sv1", "name": "Server one", "role": "physical",
            "node_number": 1, "status": "connected", "address": "203.0.113.10",
            "observability": {"host": {"sampled_at": "2099-01-01T00:00:00Z"}, "summary": {"routes": 1, "running": 1},
                "containers": [{"name": "o3-panel-1", "panel_id": "panel-1", "state": "running", "health": "healthy", "running": True, "ipv4": "172.20.0.2"}],
                "routes": [{"public_port": 31101, "protocol": "tcp", "container_name": "o3-panel-1", "destination_ip": "172.20.0.2", "panel_id": "panel-1", "inbound_id": "01"}]},
        }],
    }
    script = f"""<script>
    const __panels={json.dumps({'panels': panels})};
    const __complete={json.dumps(complete)};
    const __compact={{last_scan:null,panels:[{{...__complete.panels[0],name:'Compact panel'}}],nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]}};
    const __waiters={{detail:[],compact:[]}},__holds={{detail:true,compact:false}};
    window.__overviewRequests=[];
    window.__setOverviewHold=(scope,value)=>{{__holds[scope]=Boolean(value)}};
    window.__overviewWaiters=scope=>__waiters[scope].length;
    window.__releaseOverview=(scope)=>{{let release=__waiters[scope].shift();if(release)release();return Boolean(release)}};
    function __response(value){{return {{ok:true,status:200,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}}}}
    function __overview(scope,value){{
      window.__overviewRequests.push(scope);
      if(!__holds[scope]) return Promise.resolve(__response(value));
      return new Promise(resolve=>__waiters[scope].push(()=>resolve(__response(value))));
    }}
    window.fetch=async function(input){{
      const url=String(input);
      if(url.includes('/overview?detail=true')) return __overview('detail',__complete);
      if(url.endsWith('/overview')) return __overview('compact',__compact);
      if(url.endsWith('/panels')) return __response(__panels);
      if(url.includes('/panels/')&&url.endsWith('/contract')) return __response({{adapter:'pasarguard',permissions:{{authoritative:true,mode:'admin',granted:[]}},resources:[{{id:'overview',label:'Overview',icon:'overview',access:'read'}}],actions:[]}});
      if(url.includes('/routing')) return __response({{assignments:[{{panel_id:'panel-1',public_port:31101,inbound_number:1,inbound_tag:'main',core_id:'main',route_host:'edge.example.test',physical_zone:'sv1'}}],probe_runs:[],probe_results:[]}});
      if(url.includes('/traffic/live')) return __response({{samples:[],sample_seconds:30}});
      if(url.includes('/traffic')) return __response({{panels:[],routes:[],zones:[]}});
      if(url.includes('/egress')) return __response({{endpoints:[],route_destinations:[],coverage:{{}}}});
      if(url.includes('/releases/current')) return __response({{zones:[]}});
      return __response({{}});
    }};
    </script>"""
    path = tmp_path / "panel-visualizer-generation.html"
    path.write_text(dashboard_html().replace("<script>", script + "<script>", 1))
    return path.as_uri() + "#panels/2ljigh/"


def _open_panel_race_dashboard(browser, tmp_path) -> None:
    browser.get(_visualizer_race_dashboard(tmp_path))
    WebDriverWait(browser, 10).until(lambda page: page.find_elements(By.CSS_SELECTOR, '[data-panel-workspace-tab="2ljigh"]'))


def _release_detail_and_wait(browser) -> None:
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return window.__overviewWaiters('detail')") > 0)
    browser.execute_script("window.__releaseOverview('detail')")
    WebDriverWait(browser, 10).until(lambda page: page.execute_script("return visualizerReady()"))
    WebDriverWait(browser, 10).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".topology-node")) >= 3)


def test_panel_to_visualizer_waits_for_canonical_detail_generation(browser, tmp_path) -> None:
    _open_panel_race_dashboard(browser, tmp_path)

    browser.execute_script("setWorkspace('overview','visualizer')")
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "topologyInitialLoading").is_displayed())
    assert browser.find_elements(By.CSS_SELECTOR, ".topology-node") == []
    assert browser.execute_script("return visualizerInitialized") is False

    _release_detail_and_wait(browser)
    assert not browser.find_element(By.ID, "topologyInitialLoading").is_displayed()


def test_detail_response_cannot_commit_after_leaving_visualizer(browser, tmp_path) -> None:
    _open_panel_race_dashboard(browser, tmp_path)
    browser.execute_script("setWorkspace('overview','visualizer')")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return window.__overviewWaiters('detail')") == 1)
    detail_epoch = browser.execute_script("return workspaceDataEpoch")

    browser.execute_script("setWorkspace('panels','panels')")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return page") == "panels")
    assert browser.execute_script("return workspaceDataEpoch") > detail_epoch
    browser.execute_script("window.__releaseOverview('detail')")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return window.__overviewWaiters('detail')") == 0)
    browser.execute_async_script("const done=arguments[0];setTimeout(done,50)")
    assert browser.execute_script("return visualizerDetailEpoch===workspaceDataEpoch") is False
    assert browser.execute_script("return state.zones.length") == 0

    browser.execute_script("setWorkspace('overview','visualizer')")
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "topologyInitialLoading").is_displayed())
    _release_detail_and_wait(browser)


def test_late_compact_poll_cannot_overwrite_returned_visualizer(browser, tmp_path) -> None:
    _open_panel_race_dashboard(browser, tmp_path)
    browser.execute_script("setWorkspace('overview','visualizer')")
    _release_detail_and_wait(browser)

    browser.execute_script("setWorkspace('panels','panels');window.__setOverviewHold('compact',true);void load()")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return window.__overviewWaiters('compact')") == 1)
    browser.execute_script("setWorkspace('overview','visualizer')")
    _release_detail_and_wait(browser)
    committed_epoch = browser.execute_script("return workspaceDataEpoch")

    browser.execute_script("window.__releaseOverview('compact')")
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return window.__overviewWaiters('compact')") == 0)
    browser.execute_async_script("const done=arguments[0];setTimeout(done,50)")
    assert browser.execute_script("return visualizerReady()") is True
    assert browser.execute_script("return workspaceDataEpoch") == committed_epoch
    assert browser.execute_script("return state.zones.map(zone=>zone.zone_id)") == ["sv1"]
    assert len(browser.find_elements(By.CSS_SELECTOR, ".topology-node")) >= 3


def test_history_back_forward_reloads_matching_visualizer_epoch(browser, tmp_path) -> None:
    _open_panel_race_dashboard(browser, tmp_path)
    browser.execute_script("setWorkspace('overview','visualizer')")
    _release_detail_and_wait(browser)

    browser.back()
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return page") == "panels")
    assert "#panels/2ljigh" in browser.current_url

    browser.forward()
    WebDriverWait(browser, 5).until(lambda page: page.execute_script("return page==='overview' && overviewSection==='visualizer'"))
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "topologyInitialLoading").is_displayed())
    _release_detail_and_wait(browser)
    assert "#overview/visualizer" in browser.current_url
