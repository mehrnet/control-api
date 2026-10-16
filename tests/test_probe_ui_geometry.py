from __future__ import annotations

import json
import shutil

import pytest

from o3_controller.dashboard import dashboard_html


selenium = pytest.importorskip("selenium")
if not shutil.which("chromium") or not shutil.which("chromedriver"):
    pytest.skip("Chromium geometry checks require chromium and chromedriver", allow_module_level=True)

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.chrome.options import Options


def probe_fixture() -> dict[str, object]:
    summary = {
        "state": "healthy", "authoritative": True, "checked_at_ms": 4_000_000_000_000,
        "duration_ms": 812, "controller_latency_ms": 46,
        "domestic": {"passing": 4, "total": 4},
        "global": {"passing": 2, "total": 2},
        "fleet": {"reachable": 4, "tested": 4},
        "subscriptions": {
            "passing": 5, "total": 7, "panels_passing": 1, "panels_total": 2,
            "warm_ttfb_p50_ms": 342, "warm_ttfb_p95_ms": 1240,
        },
        "circuit_breaker": {"open": False, "required_vantages": 2, "confirming_vantages": 2},
    }
    sanly_results = [
        {"config_id": "subscription-fetch", "protocol": "subscription", "status": "ok"},
        {"config_id": "a", "subscription_index": 0, "protocol": "vless",
         "transport": "tcp", "security": "reality", "relay_zone": "relay-a",
         "remark": "DE · Frankfurt Reality", "endpoint_host": "edge-de.example.test",
         "endpoint_port": 443, "status": "ok", "warm_ttfb_ms": 182},
        {"config_id": "b", "subscription_index": 1, "protocol": "trojan",
         "remark": "FI · Helsinki primary", "endpoint_host": "fi-long-edge.example.test",
         "endpoint_port": 8443, "status": "ok", "warm_ttfb_ms": 612},
        {"config_id": "c", "subscription_index": 2, "protocol": "vmess",
         "remark": "NL · Amsterdam fallback", "endpoint_host": "nl.example.test",
         "endpoint_port": 443, "status": "failed", "error": "TLS handshake timed out"},
        {"config_id": "d", "subscription_index": 3, "protocol": "vless",
         "remark": "Subscription update notice", "endpoint_host": "always.update.please",
         "endpoint_port": 443, "status": "ignored", "display_state": "ignored",
         "ignore_reason": "placeholder_endpoint"},
        {"config_id": "e", "subscription_index": 4, "protocol": "ss",
         "remark": "DE · Shadowsocks", "endpoint_host": "ss.example.test",
         "endpoint_port": 8388, "status": "ok", "warm_ttfb_ms": 1040},
        {"config_id": "f", "subscription_index": 5, "protocol": "hysteria2",
         "remark": "Experimental mobile profile", "endpoint_host": "hy2.example.test",
         "endpoint_port": 8443, "status": "ignored", "display_state": "ignored",
         "ignore_reason": "unsupported_protocol"},
    ]
    second_results = [
        {"config_id": "subscription-fetch", "protocol": "subscription", "status": "ok"},
        {"config_id": "g", "subscription_index": 0, "protocol": "vless",
         "remark": "Direct · Berlin", "endpoint_host": "berlin.example.test",
         "endpoint_port": 443, "status": "ok", "warm_ttfb_ms": 221},
        {"config_id": "h", "subscription_index": 1, "protocol": "trojan",
         "remark": "Direct · Nuremberg", "endpoint_host": "nue.example.test",
         "endpoint_port": 443, "status": "failed", "error": "connection refused"},
    ]
    panels = [
        {"panel_id": "sanly", "panel_name": "Sanly", "monitoring_state": "partial",
         "subscription_endpoint_ok": True, "passing": 3, "total": 4, "ignored": 2,
         "warm_ttfb_p50_ms": 612, "warm_ttfb_p95_ms": 1040, "results": sanly_results},
        {"panel_id": "mehr", "panel_name": "Mehr Core", "monitoring_state": "partial",
         "subscription_endpoint_ok": True, "passing": 1, "total": 2, "ignored": 0,
         "warm_ttfb_p50_ms": 221, "warm_ttfb_p95_ms": 221, "results": second_results},
    ]
    registry = {"panel_id": "sanly", "short_id": "sanly", "name": "Sanly",
                "panel_type": "managed", "base_url": "https://panel.example",
                "monitored_subscription_configured": True}
    overview = {
        "last_scan": None, "panels": [{"panel_id": "sanly", "status": "ok"}], "nodes": [], "zones": [{
            "zone_id": "relay-a", "node_alias": "ce1g",
            "observed_ipv4": "37.27.253.60", "role": "relay",
        }], "inbounds": [],
        "hosts": [], "changes": [], "scan_history": [], "operation_history": [],
        "reconciliation_jobs": [], "probe_health": summary,
    }
    return {
        "overview": overview, "panels": {"panels": [registry]},
        "routing": {"plan": None, "assignments": [], "probe_runs": [], "probe_results": []},
        "egress": {"endpoints": [], "route_destinations": [], "coverage": {}},
        "traffic": {"panels": [], "routes": [], "zones": []},
        "live": {"samples": [], "sample_seconds": 30},
        "release": {"zones": []},
        "detail": {"summary": summary, "history": [], "controls": {}, "zones": [],
                   "subscriptions": sanly_results + second_results,
                   "subscription_panels": panels},
    }


@pytest.fixture(scope="module")
def probe_url(tmp_path_factory: pytest.TempPathFactory) -> str:
    payload = json.dumps(probe_fixture()).replace("</", "<\\/")
    mock = f"""<script>
    const __probeFixture={payload};
    window.fetch=async function(input){{
      const url=String(input); let value;
      if(url.includes('/auth/session')) value={{authenticated:true,account_id:'root',role:'root',capabilities:['admin']}};
      else if(url.includes('/panels/sanly/contract')) value={{version:1,panel_id:'sanly',adapter:'pasarguard',permissions:{{mode:'scoped',authoritative:true,granted:[],scopes:{{}},role_name:'monitor',source:'upstream_admin'}},resources:[{{id:'overview',label:'Overview',icon:'panel',access:'read',operations:['read'],reason:null}},{{id:'monitoring',label:'Monitoring / Health',icon:'meter',access:'read',operations:['read'],reason:null}}],actions:[]}};
      else if(url.includes('/probe-observability')) value=__probeFixture.detail;
      else if(url.includes('/traffic/live')) value=__probeFixture.live;
      else if(url.includes('/traffic')) value=__probeFixture.traffic;
      else if(url.includes('/releases/current')) value=__probeFixture.release;
      else if(url.includes('/egress')) value=__probeFixture.egress;
      else if(url.includes('/routing')) value=__probeFixture.routing;
      else if(url.includes('/panels')) value=__probeFixture.panels;
      else value=__probeFixture.overview;
      return {{ok:true,status:200,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    html = dashboard_html().replace("<script>", mock + "<script>", 1)
    path = tmp_path_factory.mktemp("o3-probe-ui") / "index.html"
    path.write_text(html)
    return path.as_uri() + "#panels"


@pytest.fixture(scope="module")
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


def test_subscription_matrix_is_dense_stable_and_responsive(browser, probe_url: str) -> None:
    browser.set_window_size(1280, 900)
    browser.get(probe_url)
    browser.execute_script("localStorage.clear()")
    browser.refresh()
    WebDriverWait(browser, 15).until(
        lambda page: bool(page.find_elements(By.CSS_SELECTOR, '[data-panel-resource="monitoring"]'))
    )
    browser.find_element(By.CSS_SELECTOR, '[data-panel-resource="monitoring"]').click()
    WebDriverWait(browser, 15).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-monitoring-detail .probe-config-row")) == 6
    )
    measured = browser.execute_script("""
      const panel=document.querySelector('.probe-panel');
      const list=document.querySelector('.probe-panel-list');
      const rows=[...panel.querySelectorAll('.probe-config-row')];
      const rects=rows.map(row=>row.getBoundingClientRect());
      return {
        panelWidth:panel.getBoundingClientRect().width,
        listWidth:list.getBoundingClientRect().width,
        rowCount:rows.length,
        columns:new Set(rects.map(rect=>Math.round(rect.left))).size,
        order:rows.map(row=>row.querySelector('.probe-config-copy b').textContent.trim()),
        states:rows.map(row=>row.className),
        latency:rows.map(row=>row.querySelector('.probe-config-latency').className),
        clipped:rows.some(row=>row.scrollWidth>row.clientWidth+1),
        sourceRows:[...document.querySelectorAll('.panel-monitoring-detail .probe-config-row')]
          .filter(row=>row.textContent.includes('Subscription endpoint')).length,
      };
    """)
    assert measured["panelWidth"] <= 672
    assert measured["panelWidth"] < measured["listWidth"]
    assert measured["rowCount"] == 6
    assert measured["columns"] == 2
    assert measured["order"][:3] == [
        "DE · Frankfurt Reality", "FI · Helsinki primary", "NL · Amsterdam fallback",
    ]
    assert sum("ignored" in state for state in measured["states"]) == 2
    assert sum("failed" in state for state in measured["states"]) == 1
    assert any(" good" in latency for latency in measured["latency"])
    assert any(" warn" in latency for latency in measured["latency"])
    assert any(" fail" in latency for latency in measured["latency"])
    assert not measured["clipped"]
    assert measured["sourceRows"] == 0

    first_panel = browser.find_element(By.CSS_SELECTOR, ".probe-panel")
    delay_help = first_panel.find_element(By.CSS_SELECTOR, ".probe-real-delay-help")
    assert delay_help.is_displayed()
    assert delay_help.text == (
        "HTTPS real delay · v2rayNG-compatible lower of two complete responses "
        "through an isolated Xray core."
    )
    delay_help_id = delay_help.get_attribute("id")
    assert delay_help_id
    described_metrics = first_panel.find_elements(
        By.CSS_SELECTOR, ".probe-panel-metric[aria-describedby]"
    )
    assert len(described_metrics) == 2
    assert all(
        metric.get_attribute("aria-describedby") == delay_help_id
        for metric in described_metrics
    )
    described_latencies = first_panel.find_elements(By.CSS_SELECTOR, ".probe-config-latency")
    assert described_latencies
    assert all(
        latency.get_attribute("aria-describedby") == delay_help_id
        and not latency.get_attribute("title")
        for latency in described_latencies
    )

    selected = browser.find_element(By.CSS_SELECTOR, ".probe-address-option.selected")
    assert selected.text == "Censored Address"
    assert selected.get_attribute("tabindex") == "0"
    assert [
        option.get_attribute("tabindex")
        for option in browser.find_elements(By.CSS_SELECTOR, ".probe-address-option")
    ] == ["0", "-1", "-1"]
    censored = browser.find_element(
        By.CSS_SELECTOR, '.probe-config-row[title*="Frankfurt"] .probe-config-endpoint'
    )
    assert censored.text == "****-**.*******.****:443"
    assert "edge-de.example.test" not in censored.find_element(
        By.XPATH, "ancestor::article"
    ).get_attribute("title")
    placeholder = browser.find_element(
        By.CSS_SELECTOR, '.probe-config-row[title*="Subscription update"] .probe-config-endpoint'
    )
    assert placeholder.text == "always.update.please:443"
    unsupported = browser.find_element(
        By.CSS_SELECTOR, '.probe-config-row[title*="Experimental mobile"] .probe-config-endpoint'
    )
    assert unsupported.text == "***.*******.****:8443"

    selected.send_keys(Keys.ARROW_RIGHT)
    original = browser.find_element(
        By.CSS_SELECTOR, '.probe-config-row[title*="Frankfurt"] .probe-config-endpoint'
    )
    assert original.text == "edge-de.example.test:443"
    assert browser.execute_script(
        "return document.activeElement.dataset.probeAddressMode"
    ) == "original"
    assert browser.execute_script(
        "return localStorage.getItem('o3-probe-address-mode')"
    ) == "original"

    browser.switch_to.active_element.send_keys(Keys.ARROW_DOWN)
    backend = browser.find_element(
        By.CSS_SELECTOR, '.probe-config-row[title*="Frankfurt"] .probe-config-endpoint'
    )
    assert backend.text == "ce1g 37.27.253.60:443"
    assert browser.execute_script(
        "return document.activeElement.dataset.probeAddressMode"
    ) == "edge"
    assert [
        option.get_attribute("tabindex")
        for option in browser.find_elements(By.CSS_SELECTOR, ".probe-address-option")
    ] == ["-1", "-1", "0"]
    assert browser.execute_script(
        "return localStorage.getItem('o3-probe-address-mode')"
    ) == "edge"

    browser.switch_to.active_element.send_keys(Keys.ARROW_RIGHT)
    assert browser.execute_script(
        "return document.activeElement.dataset.probeAddressMode"
    ) == "censored"
    browser.switch_to.active_element.send_keys(Keys.ARROW_LEFT)
    assert browser.execute_script(
        "return document.activeElement.dataset.probeAddressMode"
    ) == "edge"
    browser.refresh()
    WebDriverWait(browser, 15).until(
        lambda page: page.find_element(
            By.CSS_SELECTOR, '[data-probe-address-mode="edge"]'
        ).get_attribute("aria-checked") == "true"
    )

    browser.execute_script("""
      localStorage.removeItem('o3-probe-address-mode');
      localStorage.setItem('o3-probe-display-backends','0');
    """)
    browser.refresh()
    WebDriverWait(browser, 15).until(
        lambda page: page.find_element(
            By.CSS_SELECTOR, '[data-probe-address-mode="original"]'
        ).get_attribute("aria-checked") == "true"
    )
    assert browser.execute_script(
        "return localStorage.getItem('o3-probe-address-mode')"
    ) == "original"

    browser.execute_script("""
      localStorage.removeItem('o3-probe-address-mode');
      localStorage.setItem('o3-probe-display-backends','1');
    """)
    browser.refresh()
    WebDriverWait(browser, 15).until(
        lambda page: page.find_element(
            By.CSS_SELECTOR, '[data-probe-address-mode="edge"]'
        ).get_attribute("aria-checked") == "true"
    )

    browser.set_window_size(390, 844)
    mobile = browser.execute_script("""
      const rows=[...document.querySelectorAll('.probe-config-row')];
      const toolbar=document.querySelector('.probe-subscription-toolbar');
      return {
        documentWidth:document.documentElement.scrollWidth,
        viewportWidth:innerWidth,
        columns:new Set(rows.map(row=>Math.round(row.getBoundingClientRect().left))).size,
        minHeight:Math.min(...rows.map(row=>row.getBoundingClientRect().height)),
        toolbarClipped:toolbar.scrollWidth>toolbar.clientWidth+1,
      };
    """)
    assert mobile["documentWidth"] <= mobile["viewportWidth"] + 1
    assert mobile["columns"] == 1
    assert mobile["minHeight"] >= 53
    assert not mobile["toolbarClipped"]
    assert not [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]


def test_configuration_health_is_owned_by_panels_registry(browser, probe_url: str) -> None:
    browser.set_window_size(1280, 900)
    browser.get(probe_url)
    WebDriverWait(browser, 15).until(
        lambda page: bool(page.find_elements(By.CSS_SELECTOR, '[data-panel-resource="monitoring"]'))
    )
    browser.find_element(By.CSS_SELECTOR, '[data-panel-resource="monitoring"]').click()
    WebDriverWait(browser, 15).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".panel-monitoring-detail .probe-config-row")) == 6
    )
    assert not browser.find_element(By.ID, "probeObservability").is_displayed()
    assert browser.find_element(By.CSS_SELECTOR, ".panel-monitoring-detail").is_displayed()

    browser.execute_script("setWorkspace('overview','visualizer')")
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "topologyMode").is_displayed()
    )
    assert not browser.find_element(By.ID, "probeObservability").is_displayed()

    browser.execute_script("setWorkspace('admin','telemetry')")
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "graphsWorkspace").is_displayed()
    )
    assert not browser.find_element(By.ID, "probeObservability").is_displayed()

    browser.execute_script("setWorkspace('panels','panels')")
    WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.ID, "panelWorkspace").is_displayed()
    )
    assert not browser.find_element(By.ID, "probeObservability").is_displayed()
