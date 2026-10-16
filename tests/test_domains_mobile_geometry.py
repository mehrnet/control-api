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
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.chrome.options import Options


@pytest.fixture(scope="module")
def domains_url(tmp_path_factory: pytest.TempPathFactory) -> str:
    fixture = {
        "overview": {
            "last_scan": None, "panels": [], "nodes": [], "zones": [], "inbounds": [],
            "hosts": [], "changes": [], "scan_history": [],
        },
        "panels": {"panels": [{"panel_id": "sanly", "name": "Sanly"}]},
        "routing": {"plan": None, "assignments": [], "probe_runs": [], "probe_results": []},
        "egress": {"endpoints": [], "route_destinations": [], "coverage": {}},
        "traffic": {"panels": [], "routes": [], "zones": []},
        "providers": {"providers": [{
            "id": "provider-1", "name": "Cloudflare · Main", "type": "cloudflare",
            "account_id": "account-123", "token_configured": True,
            "panel_ids": ["sanly"], "last_synced_at": "2026-10-10T10:00:00Z",
        }], "routing_integration": "legacy"},
        "domains": {"domains": [{
            "zone_id": "zone-1", "name": "noirex.ir", "status": "active", "present": 1,
            "discovered_at": "2026-10-10T10:00:00Z",
        }]},
        "records": {"records": [
            {"id": "record-1", "type": "TXT", "name": "_long.noirex.ir",
             "content": "verification=" + "abcdefghij" * 18, "proxied": False, "ttl": 1},
            {"id": "record-2", "type": "CNAME", "name": "edge.noirex.ir",
             "content": "an-intentionally-long-routing-target.example.test", "proxied": True, "ttl": 300},
        ]},
    }
    payload = json.dumps(fixture).replace("</", "<\\/")
    mock = f"""<script>
    const __domainsFixture={payload};
    window.fetch=async function(input){{
      const url=String(input); let value;
      if(url.includes('/domain-providers/provider-1/domains/zone-1/records')) value=__domainsFixture.records;
      else if(url.includes('/domain-providers/provider-1/domains')) value=__domainsFixture.domains;
      else if(url.endsWith('/domain-providers')) value=__domainsFixture.providers;
      else if(url.includes('/traffic')) value=__domainsFixture.traffic;
      else if(url.includes('/egress')) value=__domainsFixture.egress;
      else if(url.includes('/routing')) value=__domainsFixture.routing;
      else if(url.includes('/panels')) value=__domainsFixture.panels;
      else value=__domainsFixture.overview;
      return {{ok:true,status:200,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    html = dashboard_html().replace("<script>", mock + "<script>", 1)
    path = tmp_path_factory.mktemp("o3-domains-mobile") / "index.html"
    path.write_text(html)
    return path.as_uri() + "#domains"


@pytest.fixture(scope="module")
def mobile_browser():
    options = Options()
    options.binary_location = shutil.which("chromium")
    options.add_argument("--headless")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-gpu")
    options.set_capability("goog:loggingPrefs", {"browser": "ALL"})
    driver = webdriver.Chrome(options=options)
    driver.set_window_size(375, 812)
    yield driver
    driver.quit()


@pytest.mark.parametrize("viewport_width", [768, 375])
def test_responsive_navigation_and_expanded_records_are_viewport_contained(
    mobile_browser, domains_url: str, viewport_width: int
) -> None:
    mobile_browser.set_window_size(viewport_width, 812)
    mobile_browser.get(domains_url)
    WebDriverWait(mobile_browser, 15).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".domain-card")) == 1
    )
    if len(mobile_browser.find_elements(By.CSS_SELECTOR, ".record-table tbody tr")) != 2:
        mobile_browser.find_element(By.CSS_SELECTOR, ".domain-summary").click()
        WebDriverWait(mobile_browser, 15).until(
            lambda page: len(page.find_elements(By.CSS_SELECTOR, ".record-table tbody tr")) == 2
        )

    measured = mobile_browser.execute_script("""
      const desktopNav=document.querySelector('.nav-center');
      const nav=document.querySelector('.bottom-nav').getBoundingClientRect();
      const links=[...document.querySelectorAll('.bottom-nav [data-page]:not(.hidden)')].map(item=>{
        const rect=item.getBoundingClientRect();
        const labelElement=item.querySelector('.nav-label');
        const labelRect=labelElement.getBoundingClientRect();
        return {left:rect.left,right:rect.right,top:rect.top,bottom:rect.bottom,
          label:labelElement?.textContent.trim(),labelClipped:labelElement.scrollWidth>labelElement.clientWidth+1,
          labelDisplay:getComputedStyle(labelElement).display,labelWidth:labelRect.width,labelHeight:labelRect.height,
          display:getComputedStyle(item).display};
      });
      const wrap=document.querySelector('.record-table-wrap');
      const wrapRect=wrap.getBoundingClientRect();
      const boxes={};
      for(const selector of ['.page','.content','.domain-workspace','.domain-content','.domain-list',
        '.domain-card','.domain-records','.record-table-wrap','.record-table']){
        const element=document.querySelector(selector),rect=element.getBoundingClientRect();
        boxes[selector]={left:rect.left,right:rect.right,width:rect.width,clientWidth:element.clientWidth,
          scrollWidth:element.scrollWidth,overflowX:getComputedStyle(element).overflowX};
      }
      return {innerWidth,innerHeight,documentWidth:document.documentElement.scrollWidth,
        bodyWidth:document.body.scrollWidth,desktopDisplay:getComputedStyle(desktopNav).display,
        activeStates:[...document.querySelectorAll('[data-primary-nav] [data-page="domains"]')].map(item=>({active:item.classList.contains('active'),current:item.getAttribute('aria-current')})),
        nav:{top:nav.top,bottom:nav.bottom,left:nav.left,right:nav.right,
          position:getComputedStyle(document.querySelector('.bottom-nav')).position},
        links,wrap:{left:wrapRect.left,right:wrapRect.right,clientWidth:wrap.clientWidth,
          scrollWidth:wrap.scrollWidth},boxes};
    """)
    assert len(measured["links"]) == 5
    assert [item["label"] for item in measured["links"]] == [
        "Overview", "Panels", "Domains", "Servers", "Operations",
    ]
    assert measured["desktopDisplay"] == "none"
    assert measured["nav"]["position"] == "static"
    assert measured["activeStates"] == [
        {"active": True, "current": "page"},
        {"active": True, "current": "page"},
    ]
    assert measured["nav"]["top"] > measured["innerHeight"] / 2
    assert measured["nav"]["bottom"] <= measured["innerHeight"] + 1
    assert measured["nav"]["left"] >= 0
    assert measured["nav"]["right"] <= measured["innerWidth"] + 1
    assert all(
        item["display"] != "none"
        and item["labelDisplay"] != "none"
        and item["labelWidth"] > 0
        and item["labelHeight"] > 0
        and item["labelClipped"] is False
        and item["left"] >= 0
        and item["right"] <= measured["innerWidth"] + 1
        and item["bottom"] <= measured["innerHeight"] + 1
        for item in measured["links"]
    )
    assert measured["documentWidth"] <= measured["innerWidth"], measured["boxes"]
    assert measured["bodyWidth"] <= measured["innerWidth"]
    assert measured["wrap"]["left"] >= 0
    assert measured["wrap"]["right"] <= measured["innerWidth"] + 1
    assert measured["wrap"]["scrollWidth"] > measured["wrap"]["clientWidth"]
    assert not [entry for entry in mobile_browser.get_log("browser") if entry["level"] == "SEVERE"]
