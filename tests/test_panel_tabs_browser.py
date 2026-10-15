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


def test_panel_edit_preserves_exact_resource_route(browser, tmp_path) -> None:
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/settings/")
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.CSS_SELECTOR, '[data-panel-edit-quick="panel-1"]'))
    original_url = browser.current_url

    browser.execute_script("document.querySelector('[data-panel-edit-quick=\"panel-1\"]').click()")
    WebDriverWait(browser, 5).until(lambda page: "open" in page.find_element(By.ID, "overlay").get_attribute("class"))

    assert browser.current_url == original_url
    assert browser.find_element(By.CSS_SELECTOR, '[data-panel-workspace-tab="p000"]').get_attribute("aria-selected") == "true"
    assert not browser.find_elements(By.CSS_SELECTOR, "[data-panel-info], #nodeOverlay")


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


def test_panel_scroll_controls_follow_directional_overflow(browser, tmp_path) -> None:
    browser.set_window_size(480, 800)
    browser.get(_panel_dashboard(tmp_path) + "#panels/p000/")
    WebDriverWait(browser, 10).until(lambda page: page.find_element(By.ID, "panelTabsNext").is_displayed())
    assert not browser.find_element(By.ID, "panelTabsPrevious").is_displayed()
    start = browser.execute_script("""
      const viewport=document.getElementById('panelTabsViewport').getBoundingClientRect();
      const active=document.querySelector('#panelTabs>.active').getBoundingClientRect();
      const edit=document.querySelector('#panelTabs>.active .panel-tab-edit').getBoundingClientRect();
      return {width:viewport.width,activeLeft:active.left,activeRight:active.right,
        editRight:edit.right,viewportLeft:viewport.left,viewportRight:viewport.right};
    """)
    assert start["width"] > 0
    assert start["activeLeft"] >= start["viewportLeft"] - 1
    assert start["activeRight"] <= start["viewportRight"] + 1
    assert start["editRight"] <= start["viewportRight"] + 1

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
        previous:getComputedStyle(document.getElementById('panelTabsPrevious')).display,
        next:getComputedStyle(document.getElementById('panelTabsNext')).display};
    """)
    assert result["width"] > 0
    assert result["firstLeft"] >= result["viewportLeft"] - 1
    assert result["firstRight"] <= result["viewportRight"] + 1
    assert result["previous"] == "none"
    assert result["next"] == "none"
