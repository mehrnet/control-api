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
          {{id:'overview',label:'Overview',icon:'panel',access:'read'}},
          {{id:'monitoring',label:'Monitoring',icon:'meter',access:'read'}},
          {{id:'users',label:'Users',icon:'users',access:'read'}},
          {{id:'inbounds',label:'Inbounds',icon:'inbounds',access:'read'}},
          {{id:'nodes',label:'Nodes / O3',icon:'container',access:'read'}},
          {{id:'routing',label:'Routing & hosts',icon:'route',access:'read'}},
          {{id:'access',label:'Access activity',icon:'key',access:'unavailable',reason:'Not supported'}},
          {{id:'settings',label:'Settings',icon:'edit',access:'read'}}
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


def test_panel_info_open_and_close_preserves_exact_resource_route(browser, tmp_path) -> None:
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/settings/")
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.CSS_SELECTOR, '[data-panel-info="panel-1"]'))
    original_url = browser.current_url

    browser.find_element(By.CSS_SELECTOR, '[data-panel-info="panel-1"]').click()
    WebDriverWait(browser, 5).until(lambda page: "open" in page.find_element(By.ID, "nodeOverlay").get_attribute("class"))
    browser.find_element(By.ID, "closeNodes").click()
    WebDriverWait(browser, 5).until(lambda page: "open" not in page.find_element(By.ID, "nodeOverlay").get_attribute("class"))

    assert browser.current_url == original_url
    browser.refresh()
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.CSS_SELECTOR, '[data-panel-workspace-tab="p000"]').get_attribute("aria-selected") == "true")
    assert browser.current_url == original_url


def test_mobile_panel_workspace_contains_horizontal_rails(browser, tmp_path) -> None:
    browser.set_window_size(375, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, "#panelTabs>[role=tab]")) == 8)

    def dimensions():
        return browser.execute_script("return {scroll:document.documentElement.scrollWidth,viewport:window.innerWidth}")

    assert dimensions()["scroll"] <= dimensions()["viewport"]
    browser.find_element(By.CSS_SELECTOR, '[data-panel-workspace-tab="p007"]').click()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.CSS_SELECTOR, '[data-panel-workspace-tab="p007"]').get_attribute("aria-selected") == "true")
    assert dimensions()["scroll"] <= dimensions()["viewport"]
    late_geometry = browser.execute_script("""
      const active=document.querySelector('#panelTabs>.active').getBoundingClientRect();
      const actions=document.getElementById('panelTabActions').getBoundingClientRect();
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      return {activeRight:active.right,actionRight:actions.right,viewportRight:viewport.right};
    """)
    assert abs(late_geometry["activeRight"] - late_geometry["actionRight"]) <= 2
    assert late_geometry["actionRight"] <= late_geometry["viewportRight"] + 1
    assert browser.execute_script("return [...document.querySelectorAll('#panelTabs > *')].every(node => node.getAttribute('role') === 'tab')")
    assert not browser.find_elements(By.CSS_SELECTOR, "#panelTabs [role=toolbar], #panelTabs [role=group]")
    assert browser.find_element(By.CSS_SELECTOR, ".panel-tab-action").rect["width"] >= 44


@pytest.mark.parametrize("width", [1440, 768, 375])
def test_management_toolbar_is_visually_bound_to_active_tab(browser, tmp_path, width) -> None:
    browser.set_window_size(width, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p003/")
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "panelTabActions").get_attribute("style"))

    geometry = browser.execute_script("""
      const active=document.querySelector('#panelTabs>.active');
      const actions=document.getElementById('panelTabActions');
      const a=active.getBoundingClientRect(), b=actions.getBoundingClientRect();
      return {activeLeft:a.left, activeRight:a.right, actionLeft:b.left, actionRight:b.right,
              nested:active.contains(actions), parent:actions.parentElement.id};
    """)
    assert abs(geometry["activeRight"] - geometry["actionRight"]) <= 2
    assert geometry["actionLeft"] > geometry["activeLeft"]
    assert not geometry["nested"]
    assert geometry["parent"] == "panelTabsViewport"
