from __future__ import annotations

import json
import shutil

import pytest

from o3_controller.dashboard import dashboard_html


selenium = pytest.importorskip("selenium")
if not shutil.which("chromium") or not shutil.which("chromedriver"):
    pytest.skip("Chromium routing checks require chromium and chromedriver", allow_module_level=True)

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.chrome.options import Options


def _dashboard(tmp_path, *, populated: bool) -> str:
    domains = [
        {"id": "domain-1", "short_id": "d0a001", "name": "Primary DNS", "account_id": "a" * 32},
        {"id": "domain-2", "short_id": "d0a002", "name": "Backup DNS", "account_id": "b" * 32},
    ] if populated else []
    servers = [
        {"id": "server-1", "short_id": "s0a001", "name": "Primary Cloud", "type": "hetzner"},
        {"id": "server-2", "short_id": "s0a002", "name": "Backup Cloud", "type": "openstack"},
    ] if populated else []
    payload = json.dumps({"domains": domains, "servers": servers}).replace("</", "<\\/")
    mock = f"""<script>
    const __canonicalFixture={payload};
    window.fetch=async function(input){{
      const url=String(input); let value={{}};
      if(url.endsWith('/domain-providers')) value={{providers:__canonicalFixture.domains}};
      else if(url.includes('/domain-providers/')&&url.endsWith('/domains')) value={{domains:[]}};
      else if(url.endsWith('/server-providers')) value={{providers:__canonicalFixture.servers}};
      else if(url.includes('/server-providers/')&&url.endsWith('/catalog')) value={{provider:{{}},categories:[]}};
      else if(url.endsWith('/panels')) value={{panels:[]}};
      else if(url.includes('/traffic')) value={{panels:[],routes:[],zones:[],samples:[]}};
      else if(url.includes('/routing')) value={{plan:null,assignments:[],probe_runs:[],probe_results:[]}};
      else if(url.includes('/egress')) value={{endpoints:[],route_destinations:[],coverage:{{}}}};
      else if(url.includes('/releases/current')) value={{zones:[]}};
      else value={{last_scan:null,panels:[],nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]}};
      return {{ok:true,status:200,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    path = tmp_path / ("populated.html" if populated else "empty.html")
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


def _click_primary_nav(browser, page: str) -> None:
    browser.execute_script(
        "[...document.querySelectorAll('[data-primary-nav] [data-page]')]"
        ".find(item=>item.dataset.page===arguments[0]&&item.offsetParent!==null).click()",
        page,
    )


def test_provider_collection_routes_canonicalize_and_preserve_history(browser, tmp_path) -> None:
    url = _dashboard(tmp_path, populated=True)
    browser.get(url + "#overview/visualizer")

    _click_primary_nav(browser, "domains")
    WebDriverWait(browser, 10).until(lambda page: page.current_url.endswith("#domains/d0a001"))
    assert browser.find_element(By.CSS_SELECTOR, '[data-provider-tab="domain-1"]').get_attribute("aria-selected") == "true"

    browser.find_element(By.CSS_SELECTOR, '[data-provider-tab="domain-2"]').click()
    WebDriverWait(browser, 5).until(lambda page: page.current_url.endswith("#domains/d0a002"))
    browser.back()
    WebDriverWait(browser, 5).until(lambda page: page.current_url.endswith("#domains/d0a001"))
    browser.forward()
    WebDriverWait(browser, 5).until(lambda page: page.current_url.endswith("#domains/d0a002"))

    _click_primary_nav(browser, "servers")
    WebDriverWait(browser, 10).until(lambda page: page.current_url.endswith("#servers/s0a001"))
    assert browser.find_element(By.CSS_SELECTOR, '[data-server-provider-tab="server-1"]').get_attribute("aria-selected") == "true"


def test_domain_and_server_provider_tabs_support_keyboard_selection(browser, tmp_path) -> None:
    browser.get(_dashboard(tmp_path, populated=True) + "#domains/d0a001")
    domain_first = WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.CSS_SELECTOR, '[data-provider-tab="domain-1"]')
    )
    domain_first.send_keys(Keys.ARROW_RIGHT)
    WebDriverWait(browser, 5).until(lambda page: page.current_url.endswith("#domains/d0a002"))
    domain_second = browser.find_element(By.CSS_SELECTOR, '[data-provider-tab="domain-2"]')
    assert domain_second.get_attribute("aria-selected") == "true"
    WebDriverWait(browser, 5).until(
        lambda page: page.switch_to.active_element.get_attribute("data-provider-tab") == "domain-2"
    )

    _click_primary_nav(browser, "servers")
    server_first = WebDriverWait(browser, 10).until(
        lambda page: page.find_element(By.CSS_SELECTOR, '[data-server-provider-tab="server-1"]')
    )
    server_first.send_keys(Keys.END)
    WebDriverWait(browser, 5).until(lambda page: page.current_url.endswith("#servers/s0a002"))
    server_second = browser.find_element(By.CSS_SELECTOR, '[data-server-provider-tab="server-2"]')
    assert server_second.get_attribute("aria-selected") == "true"
    WebDriverWait(browser, 5).until(
        lambda page: page.switch_to.active_element.get_attribute("data-server-provider-tab") == "server-2"
    )


def test_explicit_new_is_reserved_and_empty_collections_use_new(browser, tmp_path) -> None:
    populated = _dashboard(tmp_path, populated=True)
    browser.get(populated + "#domains/new")
    WebDriverWait(browser, 10).until(lambda page: "Add another domain provider" in page.find_element(By.ID, "domainContent").text)
    assert "not found" not in browser.find_element(By.ID, "domainContent").text.lower()

    empty = _dashboard(tmp_path, populated=False)
    browser.get(empty + "#domains")
    WebDriverWait(browser, 10).until(lambda page: page.current_url.endswith("#domains/new"))
    assert "Connect your first domain provider" in browser.find_element(By.ID, "domainContent").text

    _click_primary_nav(browser, "servers")
    WebDriverWait(browser, 10).until(lambda page: page.current_url.endswith("#servers/new"))
    assert "Connect your first cloud provider" in browser.find_element(By.ID, "serverContent").text

    _click_primary_nav(browser, "panels")
    WebDriverWait(browser, 10).until(lambda page: page.current_url.endswith("#panels/new"))
    assert not browser.find_element(By.ID, "panelRouteNotice").is_displayed()
