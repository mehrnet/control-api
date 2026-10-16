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
from selenium.webdriver.support.ui import Select, WebDriverWait
from selenium.webdriver.chrome.options import Options


@pytest.fixture(scope="module")
def servers_url(tmp_path_factory: pytest.TempPathFactory) -> str:
    provider = {
        "providers": [{
            "id": "cloud-1", "name": "OpenStack · EU", "type": "openstack",
            "token_configured": True, "last_test_status": "ok",
            "last_test_at": "2026-10-13T08:00:00Z", "last_synced_at": "2026-10-13T08:01:00Z",
            "auth_url": "https://identity.example.test/v3", "auth_type": "application_credential",
            "application_credential_id": "application-id", "interface": "public", "region_allowlist": ["RegionOne"],
            "inventory": {"projects": [{"id": "p1", "name": "Production", "servers": []}]},
        }, {
            "id": "cloud-2", "name": "Hetzner · Production", "type": "hetzner",
            "token_configured": True, "last_test_status": "ok",
            "last_test_at": "2026-10-13T08:00:00Z", "last_synced_at": "2026-10-13T08:01:00Z",
            "inventory": {"projects": [{"id": "project", "name": "Token project", "servers": []}],
                          "pricing": {"currency": "USD", "vat_rate": "20.000000",
                                      "source": "hetzner_pricing_api", "price_scope": "current_catalog",
                                      "legacy_price_available": False, "available": True}},
        }]
    }
    catalog = {
        "provider": {"regions_count": 2, "projects_count": 1, "servers_count": 8, "capabilities": {"metrics": True}},
        "categories": [
            {"id": "servers", "label": "Servers", "icon": "server", "count": 1,
             "columns": [{"key": "name", "label": "Name"}, {"key": "status", "label": "Status", "format": "status"}],
             "actions": [{"id": "server.create", "label": "Create server", "scope": "collection", "tone": "primary", "fields": []},
                         {"id": "server.rename", "label": "Rename", "scope": "resource", "fields": []},
                         {"id": "server.start", "label": "Start", "scope": "resource", "fields": []},
                         {"id": "server.stop", "label": "Stop", "scope": "resource", "fields": []},
                         {"id": "server.reboot", "label": "Reboot", "scope": "resource", "fields": []},
                         {"id": "server.rebuild", "label": "Rebuild", "scope": "resource", "tone": "danger", "fields": []},
                         {"id": "server.delete", "label": "Delete", "scope": "resource", "tone": "danger", "fields": []}]},
            {"id": "ssh_keys", "label": "SSH keys", "icon": "key"},
        ], "metrics": {"supported": True, "reason": "Requires a Keystone-advertised metric service"},
    }
    resources = {"resources": [{"id": f"vm-{index}", "name": f"edge-{index:02d}", "status": "ACTIVE", "region": "RegionOne", "location": "dc4-a" if index == 1 else "fsn1", "country": "CH" if index == 1 else "DE", "type": "ccx23", "cpu": 4, "memory_gb": 16, "disk_gb": 160, "addresses": [f"192.0.2.{index}", f"2001:db8::{index}"], "network_metrics": {"rx_bytes_per_second": 1048576 * index, "tx_bytes_per_second": 262144 * index, "rx_bytes_total": 1073741824 * index, "tx_bytes_total": 268435456 * index, "sampled_at": "2026-10-13T08:01:00Z", "source": "openstack", "stale": index == 2}} for index in range(1, 9)], "pagination": {"total": 8}}
    resources["resources"][0]["o3_node"] = {
        "zone_id": "zone-edge-01", "name": "Swiss ingress", "alias": "edge-ch-1",
        "role": "physical", "public_address": "192.0.2.1", "status": "connected",
        "telemetry_state": "fresh", "lifecycle_state": "active",
        "identity_state": "verified", "agent_version": "agent-v42",
        "last_heartbeat_at": "2026-10-13T08:01:02Z",
        "last_sample_at": "2026-10-13T08:01:00Z", "cpu_percent": 17.5,
        "memory_used_bytes": 4294967296, "memory_total_bytes": 17179869184,
        "disk_used_bytes": 53687091200, "disk_total_bytes": 171798691840,
        "uptime_seconds": 172800, "rx_bytes_per_second": 1048576,
        "tx_bytes_per_second": 262144,
    }
    hetzner_catalog = {"provider": {"projects_count": 1, "servers_count": 1, "capabilities": {"metrics": True},
        "inventory": {"pricing": {"currency": "USD", "vat_rate": "20.000000",
        "source": "hetzner_pricing_api", "price_scope": "current_catalog",
        "legacy_price_available": False, "available": True}}}, "categories": [
        {"id": "servers", "label": "Servers", "icon": "server", "actions": [
            {"id": "server.create", "label": "Create Server", "scope": "collection", "tone": "primary", "enabled": True},
        ]},
        {"id": "locations", "label": "Locations", "icon": "globe"},
        {"id": "server_types", "label": "Server types", "icon": "cpu"},
        {"id": "images", "label": "Images", "icon": "box"},
        {"id": "networks", "label": "Networks", "icon": "network"},
        {"id": "ssh_keys", "label": "SSH keys", "icon": "key"},
        {"id": "metrics", "label": "Metrics", "icon": "activity", "resource": "server"},
    ], "metrics": {"supported": True, "resource": "server"}}
    hetzner_provisioning = json.loads(json.dumps(hetzner_catalog))
    hetzner_provisioning["categories"][0]["actions"][0].update({
        "description": "Provision from current availability.", "submit_label": "Create Server",
        "ui": {"kind": "form", "children": [
            {"kind": "section", "title": "Server identity", "children": [
                {"kind": "grid", "columns": 2, "children": [
                    {"kind": "field", "key": "name", "label": "Server name", "type": "text",
                     "required": True, "hint": "Use a stable infrastructure name."},
                    {"kind": "field", "key": "location", "label": "Location", "type": "select",
                     "required": True, "info": "Controls latency and available products.",
                     "options": [{"value": "fsn1", "label": "Falkenstein · fsn1"}]},
                ]},
            ]},
            {"kind": "section", "title": "Access", "children": [
                {"kind": "field", "key": "ssh_keys", "label": "SSH keys", "type": "multiselect",
                 "required": False, "hint": "Select one or more keys.",
                 "options": [{"value": "key-1", "label": "Operator"},
                             {"value": "key-2", "label": "Automation"}],
                 "actions": [{"action": "ssh_key.import", "source": "ssh_keys", "select": "id",
                              "label": "Import SSH key"}]},
            ]},
        ]},
    })
    hetzner_provisioning["actions"] = [{
        "id": "ssh_key.import", "label": "Import SSH key", "submit_label": "Import key",
        "enabled": True, "description": "Add a public SSH key.",
        "ui": {"kind": "form", "children": [{"kind": "grid", "columns": 2, "children": [
            {"kind": "field", "key": "name", "label": "Key name", "type": "text", "required": True},
            {"kind": "field", "key": "public_key", "label": "Public key", "type": "textarea",
             "required": True, "hint": "Paste an OpenSSH public key."},
        ]}]},
    }]
    hetzner_resources = {"resources": [{
        "id": "111779400", "name": "legacy-edge", "status": "running", "location": "fsn1", "country": "DE",
        "type": "cx23", "cpu": 2, "memory_gb": 4, "disk_gb": 40, "addresses": ["138.199.236.120"],
        "price_monthly": "7.788", "price_hourly": "0.0125", "price_net_monthly": "6.49",
        "price_gross_monthly": "7.788", "price_net_hourly": "0.0104", "price_gross_hourly": "0.0125",
        "currency": "USD", "vat_rate": "20.000000", "price_source": "current_catalog",
        "legacy_price_available": False,
        "provider_traffic": {"ingress_bytes": 13743895347200,
            "egress_bytes": 3435973836800, "included_egress_bytes": 21990232555520,
            "source": "hetzner_inventory", "scope": "provider_billing_counter"},
        "network_metrics": {"rx_bytes_per_second": 2097152, "tx_bytes_per_second": 524288,
            "rx_bytes_total": 2147483648, "tx_bytes_total": 536870912,
            "sampled_at": "2026-10-13T08:01:00Z", "source": "hetzner", "stale": False},
    }], "pagination": {"total": 1}}
    metric_resources = {"resources": [{"id": "h-1", "name": "core-01", "status": "running", "series": {
        "cpu": {"points": [10, 18, 14, 27]}, "network.0.pps.in": {"points": [1024, 4096, 2048, 8192], "format": "bytes"},
    }}]}
    metric_detail = {"metrics": {"sampled_at": "2026-10-13T08:01:00Z", "source": "hetzner", "stale": False,
        "series": {"network.0.bandwidth.in": {"points": [{"timestamp": 1, "value": 1048576}, {"timestamp": 2, "value": 2097152}], "format": "bytes"}}}}
    payload = json.dumps({"provider": provider, "catalog": catalog, "resources": resources, "hetzner_catalog": hetzner_catalog, "hetzner_provisioning": hetzner_provisioning, "hetzner_resources": hetzner_resources, "metric_resources": metric_resources, "metric_detail": metric_detail}).replace("</", "<\\/")
    mock = f"""<script>
    const __serversFixture={payload};
    window.__mutationKeys=[]; window.__sshImportCalls=0; window.__failProvisioningRefresh=false;
    window.fetch=async function(input,options={{}}){{
      const url=String(input); let value={{last_scan:null,panels:[],nodes:[],zones:[],inbounds:[],hosts:[],changes:[],scan_history:[]}};
      if(url.endsWith('/server-providers')) value=__serversFixture.provider;
      else if(url.endsWith('/server-providers/cloud-1/catalog')) value=__serversFixture.catalog;
      else if(url.includes('/server-providers/cloud-1/resources/servers')) value=__serversFixture.resources;
      else if(url.includes('/server-providers/cloud-1/resources/ssh_keys')) value={{resources:[{{id:'key-1',name:'operator'}}]}};
      else if(url.includes('/server-providers/cloud-2/actions/ssh_key.import')){{
        window.__sshImportCalls+=1;
        window.__mutationKeys.push(options.headers?.['Idempotency-Key']||'');
        const created={{value:'key-3',label:'Release key'}};
        const create=__serversFixture.hetzner_provisioning.categories[0].actions[0];
        const ssh=create.ui.children[1].children[0];
        if(!ssh.options.some(item=>item.value===created.value)) ssh.options.push(created);
        return {{ok:true,status:200,json:async()=>({{status:'accepted',result:{{ssh_key:{{id:'key-3',name:'Release key'}}}}}}),text:async()=>''}};
      }}
      else if(url.includes('/server-providers/cloud-2/catalog?provisioning=true')){{
        if(window.__failProvisioningRefresh){{window.__failProvisioningRefresh=false;return {{ok:false,status:503,text:async()=>JSON.stringify({{detail:'refresh unavailable'}})}}}}
        value=__serversFixture.hetzner_provisioning;
      }}
      else if(url.endsWith('/server-providers/cloud-2/catalog')) value=__serversFixture.hetzner_catalog;
      else if(url.includes('/server-providers/cloud-2/servers/111779400/metrics')) value=__serversFixture.metric_detail;
      else if(url.includes('/server-providers/cloud-2/resources/servers')) value=__serversFixture.hetzner_resources;
      else if(url.includes('/server-providers/cloud-2/resources/metrics')) value=__serversFixture.metric_resources;
      else if(url.includes('/server-providers/cloud-2/resources/')) value={{resources:[]}};
      else if(url.endsWith('/server-providers/test-connection')) value={{summary:{{regions:2,projects:1,servers:1}}}};
      else if(url.includes('/traffic')) value={{panels:[],routes:[],zones:[]}};
      else if(url.includes('/egress')) value={{endpoints:[],route_destinations:[],coverage:{{}}}};
      else if(url.includes('/routing')) value={{plan:null,assignments:[],probe_runs:[],probe_results:[]}};
      else if(url.includes('/panels')) value={{panels:[]}};
      return {{ok:true,status:200,json:async()=>structuredClone(value),text:async()=>JSON.stringify(value)}};
    }};
    </script>"""
    html = dashboard_html().replace("<script>", mock + "<script>", 1)
    path = tmp_path_factory.mktemp("o3-servers-browser") / "index.html"
    path.write_text(html)
    return path.as_uri() + "#servers"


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


def test_cloud_catalog_and_openstack_modal_are_responsive(browser, servers_url: str) -> None:
    browser.set_window_size(1280, 800)
    browser.get(servers_url)
    title = browser.find_element(By.ID, "title")
    description = browser.find_element(By.ID, "description")
    assert "sr-only" in title.get_attribute("class")
    assert "sr-only" in description.get_attribute("class")
    assert title.rect["width"] <= 1 and title.rect["height"] <= 1
    assert description.rect["width"] <= 1 and description.rect["height"] <= 1
    assert title.get_attribute("textContent") == "Servers"
    WebDriverWait(browser, 15).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, "#serverProviderTabs [role=tab]")) == 2)
    assert not browser.find_elements(By.CSS_SELECTOR, '[data-server-provider-tab="all"]')
    assert browser.find_element(By.CSS_SELECTOR, '[data-server-provider-tab="cloud-1"]').get_attribute("aria-selected") == "true"
    WebDriverWait(browser, 15).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".server-ledger-row")) == 8)
    assert not browser.find_elements(By.CSS_SELECTOR, ".cloud-category-rail")
    assert "Overview" not in browser.find_element(By.ID, "serverContent").text
    assert browser.find_element(By.CSS_SELECTOR, '[data-cloud-action="server.create"]').text == "Create Server"
    assert len(browser.find_elements(By.CSS_SELECTOR, "[data-copy-server-address]")) == 16
    assert len(browser.find_elements(By.CSS_SELECTOR, ".cloud-row-actions > .cloud-row-action")) == 8
    assert len(browser.find_elements(By.CSS_SELECTOR, ".cloud-row-action-menu-trigger")) == 8
    first_location = browser.find_element(By.CSS_SELECTOR, ".server-ledger-row .server-location")
    assert "dc4-a" in first_location.text
    assert "CH" not in first_location.text
    assert first_location.find_element(By.CSS_SELECTOR, '[data-country="CH"]').get_attribute("aria-label") == "Switzerland flag"
    assert browser.execute_script("return [cloudCountryCode({country:'FR',country_code:'CH'}),cloudCountryCode({country:'IS'}),cloudCountryCode({country:'ZA'}),cloudCountryCode({location:'dc3-a'}),cloudCountryCode({location:'unmapped'}),cloudCountryCode({location:'RegionOne'},{name:'Infomaniak Cloud'})]") == ["FR", "IS", "ZA", "", "", "CH"]
    assert "🇮🇸" in browser.execute_script("return cloudFlag({country:'IS'})")
    first_row = browser.find_element(By.CSS_SELECTOR, ".server-ledger-row")
    status_control = first_row.find_element(By.CSS_SELECTOR, ".server-power-state")
    assert "power state ACTIVE" in status_control.get_attribute("aria-label")
    assert not browser.find_elements(By.CSS_SELECTOR, ".server-ledger-expand")
    assert not browser.find_elements(By.XPATH, "//section[contains(@class,'server-ledger')]/header/span[normalize-space()='Status']")
    assert browser.find_element(By.CSS_SELECTOR, ".cloud-row-actions > .cloud-row-action svg use").get_attribute("href").endswith("#edit")
    assert browser.find_element(By.CSS_SELECTOR, ".cloud-row-action-menu-trigger .more-glyph").text == "…"
    assert browser.execute_script("return ['suspended','locked','blocked','degraded','stopped','paused','building','pending','provisioning','installing','rebooting'].map(cloudStatusTone)") == ["warn"] * 11
    assert browser.execute_script("return ['error','failed','failure','deleted','terminated','cancelled','canceled','expired','down','shutoff'].map(cloudStatusTone)") == ["bad"] * 10
    assert browser.execute_script("return ['active','running','ready','available','ok','healthy','up','enabled'].map(cloudStatusTone)") == ["ok"] * 8
    assert browser.execute_script("return cloudStatusTone('mystery')") == ""

    status_control.click()
    assert status_control.get_attribute("aria-expanded") == "true"
    assert first_row.find_element(By.CSS_SELECTOR, ".server-ledger-details").is_displayed()
    status_control.click()
    first_row.find_element(By.CSS_SELECTOR, "[data-copy-server-address]").click()
    assert first_row.get_attribute("aria-expanded") == "false"
    browser.execute_script("arguments[0].focus()", first_row)
    first_row.send_keys(Keys.ENTER)
    assert first_row.get_attribute("aria-expanded") == "true"
    first_row.send_keys(Keys.SPACE)
    assert first_row.get_attribute("aria-expanded") == "false"
    traffic = first_row.find_element(By.CSS_SELECTOR, ".server-traffic")
    assert "Ingress\n1.0 MiB/s\n1.0 GiB" in traffic.text
    assert "Egress\n256 KiB/s\n256 MiB" in traffic.text
    assert traffic.find_element(By.CSS_SELECTOR, ".server-traffic-columns").text == "DIRECTION\nLIVE\nRETAINED"
    directions = traffic.find_elements(By.CSS_SELECTOR, ".server-traffic-lane")
    assert directions[0].get_attribute("aria-label") == "Ingress traffic: 1.0 MiB/s; retained total 1.0 GiB"
    assert directions[1].get_attribute("aria-label") == "Egress traffic: 256 KiB/s; retained total 256 MiB"
    assert directions[0].find_element(By.CSS_SELECTOR, "svg use").get_attribute("href").endswith("#download")
    assert directions[1].find_element(By.CSS_SELECTOR, "svg use").get_attribute("href").endswith("#upload")

    badge = first_row.find_element(By.CSS_SELECTOR, ".o3-node-badge")
    assert len(browser.find_elements(By.CSS_SELECTOR, ".o3-node-badge")) == 1
    assert badge.get_attribute("aria-label") == "Open O³ node details for edge-ch-1"
    actions = first_row.find_element(By.CSS_SELECTOR, ".cloud-row-actions")
    assert badge.find_element(By.XPATH, "..") == actions
    assert not first_row.find_elements(By.CSS_SELECTOR, ".server-ledger-name .o3-node-badge")
    action_controls = actions.find_elements(By.CSS_SELECTOR, ":scope > button")
    assert action_controls[0].get_attribute("data-cloud-action") == "server.rename"
    assert action_controls[1].get_attribute("data-o3-node-zone") == "zone-edge-01"
    assert "cloud-row-action-menu-trigger" in action_controls[2].get_attribute("class")
    assert badge.size["width"] >= 32 and badge.size["height"] >= 32
    assert abs(badge.size["width"] - action_controls[2].size["width"]) <= 1
    assert abs(badge.size["height"] - action_controls[2].size["height"]) <= 1
    assert first_row.get_attribute("aria-expanded") == "false"
    badge.click()
    WebDriverWait(browser, 5).until(
        lambda page: "open" in page.find_element(By.ID, "o3NodeOverlay").get_attribute("class")
    )
    assert first_row.get_attribute("aria-expanded") == "false"
    assert browser.switch_to.active_element.get_attribute("id") == "closeO3Node"
    assert browser.execute_script("return document.querySelector('.page').inert") is True
    assert browser.find_element(By.CSS_SELECTOR, ".page").get_attribute("aria-hidden") == "true"
    assert browser.execute_script("return document.body.classList.contains('o3-node-modal-open')") is True
    modal = browser.find_element(By.ID, "o3NodeOverlay")
    assert "edge-ch-1" in modal.text
    assert "192.0.2.1 · zone-edge-01" in modal.text
    assert "17.5%" in modal.text
    assert "4.0 GiB / 16 GiB · 25.0%" in modal.text
    assert "50 GiB / 160 GiB · 31.3%" in modal.text
    assert "2d" in modal.text
    assert "INGRESS\n1.0 MiB/s" in modal.text
    assert "EGRESS\n256 KiB/s" in modal.text
    infrastructure = browser.find_element(By.ID, "openO3NodeInfrastructure")
    assert infrastructure.find_element(By.CSS_SELECTOR, "svg use").get_attribute("href").endswith("#nodes")
    browser.set_window_size(375, 812)
    action_geometry = browser.execute_script("""
      const row=document.querySelector('.server-ledger-row');
      const actions=row.querySelector('.cloud-row-actions');
      const o3=actions.querySelector('.o3-node-badge').getBoundingClientRect();
      const more=actions.querySelector('.cloud-row-action-menu-trigger').getBoundingClientRect();
      const box=actions.getBoundingClientRect(), rowBox=row.getBoundingClientRect();
      return {documentWidth:document.documentElement.scrollWidth,innerWidth,
        actions:{left:box.left,right:box.right,width:box.width},row:{left:rowBox.left,right:rowBox.right},
        o3:{width:o3.width,height:o3.height},more:{width:more.width,height:more.height}};
    """)
    assert action_geometry["documentWidth"] <= action_geometry["innerWidth"] + 1
    assert action_geometry["actions"]["left"] >= action_geometry["row"]["left"]
    assert action_geometry["actions"]["right"] <= action_geometry["row"]["right"] + 1
    assert action_geometry["o3"]["width"] >= 32 and action_geometry["o3"]["height"] >= 32
    assert abs(action_geometry["o3"]["width"] - action_geometry["more"]["width"]) <= 1
    assert abs(action_geometry["o3"]["height"] - action_geometry["more"]["height"]) <= 1
    mobile_modal = browser.execute_script("""
      const overlay=document.getElementById('o3NodeOverlay');
      const modal=overlay.querySelector('.o3-node-modal');
      const action=document.getElementById('openO3NodeInfrastructure');
      const done=document.getElementById('cancelO3Node');
      const actionBox=action.getBoundingClientRect(), doneBox=done.getBoundingClientRect();
      return {documentWidth:document.documentElement.scrollWidth,innerWidth,modalBottom:modal.getBoundingClientRect().bottom,
        action:{top:actionBox.top,bottom:actionBox.bottom,visible:action.getClientRects().length>0},
        done:{top:doneBox.top,bottom:doneBox.bottom,visible:done.getClientRects().length>0}};
    """)
    assert mobile_modal["documentWidth"] <= mobile_modal["innerWidth"] + 1
    assert mobile_modal["modalBottom"] <= 812
    assert mobile_modal["action"]["visible"] and mobile_modal["action"]["top"] >= 0
    assert mobile_modal["action"]["bottom"] <= 812
    assert mobile_modal["done"]["visible"] and mobile_modal["done"]["bottom"] <= 812
    browser.set_window_size(1280, 800)
    browser.switch_to.active_element.send_keys(Keys.ESCAPE)
    WebDriverWait(browser, 5).until(
        lambda page: "open" not in page.find_element(By.ID, "o3NodeOverlay").get_attribute("class")
    )
    assert browser.switch_to.active_element == badge
    assert browser.execute_script("return document.querySelector('.page').inert") is False
    assert browser.find_element(By.CSS_SELECTOR, ".page").get_attribute("aria-hidden") is None
    assert browser.execute_script("return document.body.classList.contains('o3-node-modal-open')") is False
    stale = browser.find_elements(By.CSS_SELECTOR, ".server-traffic.is-stale")
    assert stale and "warning" in stale[0].find_element(By.CSS_SELECTOR, ".server-traffic-foot svg use").get_attribute("href")

    triggers = browser.find_elements(By.CSS_SELECTOR, ".cloud-row-action-menu-trigger")
    triggers[0].click()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "cloudActionMenu").is_displayed())
    first_menu = browser.execute_script("""
      const menu=document.getElementById('cloudActionMenu'), box=menu.getBoundingClientRect();
      return {parent:menu.parentElement.id,top:box.top,left:box.left,right:box.right,bottom:box.bottom,
        items:menu.querySelectorAll('[role=menuitem]').length,visible:[...menu.querySelectorAll('[role=menuitem]')].every(item=>item.getClientRects().length)};
    """)
    assert first_menu["parent"] == "cloudActionMenuLayer"
    assert first_menu["top"] >= 0 and first_menu["left"] >= 0
    assert first_menu["right"] <= 1280 and first_menu["bottom"] <= 800
    assert first_menu["right"] - first_menu["left"] <= 320
    assert first_menu["items"] == 4 and first_menu["visible"]
    browser.switch_to.active_element.send_keys(Keys.END)
    assert browser.switch_to.active_element.text == "Delete"
    browser.switch_to.active_element.send_keys(Keys.ESCAPE)
    assert browser.switch_to.active_element == triggers[0]

    triggers[-1].click()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "cloudActionMenu").is_displayed())
    last_menu = browser.execute_script("""
      const menu=document.getElementById('cloudActionMenu'), box=menu.getBoundingClientRect();
      return {top:box.top,left:box.left,right:box.right,bottom:box.bottom,placement:menu.dataset.placement};
    """)
    assert last_menu["top"] >= 0 and last_menu["left"] >= 0
    assert last_menu["right"] <= 1280 and last_menu["bottom"] <= 800
    browser.switch_to.active_element.send_keys(Keys.ESCAPE)

    browser.find_element(By.CSS_SELECTOR, ".server-secondary-menu summary").click()
    browser.find_element(By.CSS_SELECTOR, '[data-server-collection="ssh_keys"]').click()
    WebDriverWait(browser, 5).until(lambda page: "open" in page.find_element(By.ID, "serverCollectionOverlay").get_attribute("class"))
    assert browser.find_element(By.ID, "serverCollectionTitle").text == "SSH keys"
    WebDriverWait(browser, 5).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, "#serverCollectionBody tbody tr")) == 1)
    browser.switch_to.active_element.send_keys(Keys.ESCAPE)

    browser.find_element(By.ID, "addServerProvider").click()
    browser.find_element(By.ID, "serverProviderType").send_keys("OpenStack")
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "openstackFields").is_displayed())
    assert browser.find_element(By.ID, "testServerProvider").is_displayed()

    browser.find_element(By.ID, "serverProviderName").send_keys("Draft OpenStack")
    browser.find_element(By.ID, "openstackAuthUrl").send_keys("https://identity.example.test/v3")
    browser.find_element(By.ID, "openstackApplicationId").send_keys("draft-id")
    browser.find_element(By.ID, "openstackApplicationSecret").send_keys("draft-secret")
    browser.find_element(By.ID, "testServerProvider").click()
    WebDriverWait(browser, 5).until(lambda page: "2 regions, 1 project, 1 server" in page.find_element(By.ID, "serverProviderTestResult").text)

    modal_geometry = browser.execute_script("""
      const modal=document.querySelector('.server-provider-modal');
      const bounds=modal.getBoundingClientRect();
      return {clientWidth:modal.clientWidth,scrollWidth:modal.scrollWidth,
        buttons:[...document.querySelectorAll('.server-provider-modal-actions button:not(.hidden)')].map(button=>{
          const box=button.getBoundingClientRect(); return {left:box.left,right:box.right};
        }),left:bounds.left,right:bounds.right};
    """)
    assert modal_geometry["scrollWidth"] <= modal_geometry["clientWidth"] + 1
    assert all(item["left"] >= modal_geometry["left"] - 1 and item["right"] <= modal_geometry["right"] + 1 for item in modal_geometry["buttons"])

    browser.find_element(By.ID, "closeServerProvider").click()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "addServerProvider") == page.switch_to.active_element)

    browser.find_element(By.CSS_SELECTOR, '[data-server-action="edit"]').click()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "deleteServerProvider").is_displayed())
    edit_geometry = browser.execute_script("""
      const modal=document.querySelector('.server-provider-modal');
      const bounds=modal.getBoundingClientRect();
      return {clientWidth:modal.clientWidth,scrollWidth:modal.scrollWidth,
        buttons:[...document.querySelectorAll('.server-provider-modal-actions button:not(.hidden)')].map(button=>{
          const box=button.getBoundingClientRect(); return {left:box.left,right:box.right};
        }),left:bounds.left,right:bounds.right};
    """)
    assert edit_geometry["scrollWidth"] <= edit_geometry["clientWidth"] + 1
    assert all(item["left"] >= edit_geometry["left"] - 1 and item["right"] <= edit_geometry["right"] + 1 for item in edit_geometry["buttons"])
    browser.find_element(By.ID, "closeServerProvider").click()

    WebDriverWait(browser, 5).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".cloud-row-actions > .cloud-row-action")) == 8)
    primary_action = browser.find_element(By.CSS_SELECTOR, ".cloud-row-actions > .cloud-row-action")
    primary_action.click()
    WebDriverWait(browser, 5).until(lambda page: "open" in page.find_element(By.ID, "serverResourceOverlay").get_attribute("class"))
    action_payload = browser.execute_script("return cloudActionPayload()")
    assert action_payload["provider_id"] == "cloud-1"
    assert action_payload["resource_id"] == "vm-1"
    assert action_payload["region"] == "RegionOne"
    browser.switch_to.active_element.send_keys(Keys.ESCAPE)
    WebDriverWait(browser, 5).until(lambda page: "open" not in page.find_element(By.ID, "serverResourceOverlay").get_attribute("class"))
    assert browser.switch_to.active_element.get_attribute("data-cloud-resource") == "vm-1"

    browser.set_window_size(375, 812)
    WebDriverWait(browser, 5).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".cloud-row-action-menu-trigger")) == 8)
    mobile_trigger = browser.find_elements(By.CSS_SELECTOR, ".cloud-row-action-menu-trigger")[-1]
    browser.execute_script("arguments[0].scrollIntoView({block:'center'})", mobile_trigger)
    mobile_trigger.click()
    WebDriverWait(browser, 5).until(lambda page: page.find_element(By.ID, "cloudActionMenu").is_displayed())
    mobile_menu = browser.execute_script("""
      const box=document.getElementById('cloudActionMenu').getBoundingClientRect();
      return {top:box.top,left:box.left,right:box.right,bottom:box.bottom,items:document.querySelectorAll('#cloudActionMenu [role=menuitem]').length};
    """)
    assert mobile_menu["top"] >= 0 and mobile_menu["left"] >= 0
    assert mobile_menu["right"] <= 375 and mobile_menu["bottom"] <= 812
    assert mobile_menu["items"] == 4
    browser.switch_to.active_element.send_keys(Keys.ESCAPE)
    metrics = browser.execute_script("""
      const workspace=document.querySelector('.server-workspace').getBoundingClientRect();
      return {innerWidth,documentWidth:document.documentElement.scrollWidth,
        workspace:{left:workspace.left,right:workspace.right}};
    """)
    assert metrics["documentWidth"] <= metrics["innerWidth"]
    assert metrics["workspace"]["left"] >= 0
    assert metrics["workspace"]["right"] <= metrics["innerWidth"] + 1
    assert not [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]


def test_hetzner_billing_context_and_catalog_price_are_unambiguous(browser, servers_url: str) -> None:
    browser.set_window_size(1280, 800)
    browser.get(servers_url.replace("#servers", "?pricing=1#servers"))
    WebDriverWait(browser, 15).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, "#serverProviderTabs [role=tab]")) == 2)
    browser.find_element(By.CSS_SELECTOR, '[data-server-provider-tab="cloud-2"]').click()
    WebDriverWait(browser, 15).until(lambda page: len(page.find_elements(By.CSS_SELECTOR, ".server-ledger-row")) == 1)
    account = browser.find_element(By.CSS_SELECTOR, ".server-ledger-toolbar .server-billing-meta")
    assert account.text == "$\nVAT 20%\nCurrent catalog"
    assert "USD account" in account.get_attribute("title")
    assert "Legacy billed prices are not exposed" in account.get_attribute("title")

    row = browser.find_element(By.CSS_SELECTOR, '[data-server-ledger-id="111779400"]')
    price = row.find_element(By.CSS_SELECTOR, ".server-price")
    assert "$7.788/mo" in price.text
    assert "Current catalog" in price.text
    assert "EUR" not in price.text
    assert browser.execute_script("return [cloudMoney('5.4900000000000000','EUR'),cloudMoney('5.4900000000000000','USD'),cloudMoney('5.4900000000000000','GBP')]") == ["€5.49", "$5.49", "£5.49"]

    row.find_element(By.CSS_SELECTOR, ".server-power-state").click()
    details = row.find_element(By.CSS_SELECTOR, ".server-ledger-details")
    WebDriverWait(browser, 5).until(lambda page: len(row.find_elements(By.CSS_SELECTOR, ".server-telemetry-series article")) == 1)
    assert "NET CATALOG PRICE\n$6.49 / month" in details.text
    assert "GROSS CATALOG PRICE\n$7.788 / month" in details.text
    assert "VAT\n20%" in details.text
    assert "CURRENCY\n$ · USD" in details.text
    assert "PRICE SOURCE\nCurrent catalog" in details.text
    assert "LEGACY BILLED PRICE\nNot exposed by Hetzner Cloud API" in details.text
    assert "PROVIDER INGRESS\n13 TiB" in details.text
    assert "PROVIDER EGRESS\n3.1 TiB" in details.text
    assert "INCLUDED EGRESS\n20 TiB" in details.text
    traffic = row.find_element(By.CSS_SELECTOR, ".server-traffic")
    assert "Ingress\n2.0 MiB/s\n2.0 GiB" in traffic.text
    assert "Egress\n512 KiB/s\n512 MiB" in traffic.text

    browser.set_window_size(375, 812)
    geometry = browser.execute_script("""
      const head=document.querySelector('.server-ledger-toolbar').getBoundingClientRect();
      const detail=document.querySelector('.server-ledger-details').getBoundingClientRect();
      return {documentWidth:document.documentElement.scrollWidth,innerWidth,
        head:{left:head.left,right:head.right},detail:{left:detail.left,right:detail.right}};
    """)
    assert geometry["documentWidth"] <= geometry["innerWidth"]
    assert geometry["head"]["left"] >= 0 and geometry["head"]["right"] <= geometry["innerWidth"] + 1
    assert geometry["detail"]["left"] >= 0 and geometry["detail"]["right"] <= geometry["innerWidth"] + 1
    assert not [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]


def test_contract_create_modal_accessibility_inline_action_and_responsive_layout(
        browser, servers_url: str) -> None:
    browser.set_window_size(1280, 800)
    browser.get(servers_url.replace("#servers", "?contract=1#servers"))
    WebDriverWait(browser, 15).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, "#serverProviderTabs [role=tab]")) == 2
    )
    browser.find_element(By.CSS_SELECTOR, '[data-server-provider-tab="cloud-2"]').click()
    WebDriverWait(browser, 15).until(
        lambda page: len(page.find_elements(By.CSS_SELECTOR, ".server-ledger-row")) == 1
    )
    browser.find_element(By.CSS_SELECTOR, '[data-cloud-action="server.create"]').click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Create Server"
    )

    name = browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="name"]')
    location = browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="location"]')
    keys = browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="ssh_keys"]')
    assert browser.find_element(By.CSS_SELECTOR, f'label[for="{name.get_attribute("id")}"]').text == "Server name"
    assert browser.find_element(By.CSS_SELECTOR, f'label[for="{location.get_attribute("id")}"]').text == "Location"
    described_ids = name.get_attribute("aria-describedby").split()
    assert described_ids and all(browser.find_element(By.ID, value) for value in described_ids)
    assert "Use a stable infrastructure name." in browser.find_element(By.ID, described_ids[0]).text
    info = location.find_element(By.XPATH, "../div[contains(@class,'contract-field-heading')]/button")
    assert info.get_attribute("aria-controls") in location.get_attribute("aria-describedby")
    info.click()
    assert info.get_attribute("aria-expanded") == "true"
    assert browser.find_element(By.ID, info.get_attribute("aria-controls")).get_attribute("role") == "tooltip"

    name.send_keys("edge-release")
    Select(location).select_by_value("fsn1")
    key_select = Select(keys)
    key_select.select_by_value("key-1")
    key_select.select_by_value("key-2")
    inline = browser.find_element(By.CSS_SELECTOR, '[data-cloud-inline-action="ssh_key.import"]')
    focus_key = inline.get_attribute("data-cloud-inline-key")
    inline.click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Import SSH key"
    )
    browser.find_element(By.ID, "cancelServerResource").click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Create Server"
    )
    assert browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="name"]').get_attribute("value") == "edge-release"
    assert {option.get_attribute("value") for option in Select(
        browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="ssh_keys"]')
    ).all_selected_options} == {"key-1", "key-2"}
    assert browser.switch_to.active_element.get_attribute("data-cloud-inline-key") == focus_key

    browser.switch_to.active_element.click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Import SSH key"
    )
    browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="name"]').send_keys("release-key")
    browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="public_key"]').send_keys("ssh-ed25519 AAAA release")
    browser.find_element(By.ID, "submitServerResource").click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Create Server"
    )
    selected = Select(browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="ssh_keys"]'))
    assert {option.get_attribute("value") for option in selected.all_selected_options} == {
        "key-1", "key-2", "key-3",
    }
    assert browser.switch_to.active_element.get_attribute("data-cloud-inline-key") == focus_key
    assert browser.execute_script("return window.__sshImportCalls") == 1
    assert browser.execute_script("return Boolean(window.__mutationKeys[0])") is True

    browser.execute_script("window.__failProvisioningRefresh=true")
    browser.switch_to.active_element.click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Import SSH key"
    )
    browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="name"]').send_keys("refresh-failure-key")
    browser.find_element(By.CSS_SELECTOR, '[data-cloud-field="public_key"]').send_keys("ssh-ed25519 AAAA refresh")
    browser.find_element(By.ID, "submitServerResource").click()
    WebDriverWait(browser, 5).until(
        lambda page: page.find_element(By.ID, "serverResourceTitle").text == "Create Server"
    )
    assert browser.execute_script("return window.__sshImportCalls") == 2
    assert all(browser.execute_script("return window.__mutationKeys"))
    assert browser.switch_to.active_element.get_attribute("data-cloud-inline-key") == focus_key

    desktop = browser.execute_script("""
      const grid=document.querySelector('.contract-grid-2');
      const modal=document.querySelector('.server-resource-modal').getBoundingClientRect();
      return {columns:getComputedStyle(grid).gridTemplateColumns.split(' ').length,
        documentWidth:document.documentElement.scrollWidth,innerWidth,
        modal:{left:modal.left,right:modal.right,bottom:modal.bottom}};
    """)
    assert desktop["columns"] == 2
    assert desktop["documentWidth"] <= desktop["innerWidth"] + 1
    assert desktop["modal"]["left"] >= 0 and desktop["modal"]["right"] <= 1281

    browser.set_window_size(375, 812)
    mobile = browser.execute_script("""
      const grid=document.querySelector('.contract-grid-2');
      const modal=document.querySelector('.server-resource-modal').getBoundingClientRect();
      return {columns:getComputedStyle(grid).gridTemplateColumns.split(' ').length,
        documentWidth:document.documentElement.scrollWidth,innerWidth,
        modal:{left:modal.left,right:modal.right,bottom:modal.bottom}};
    """)
    assert mobile["columns"] == 1
    assert mobile["documentWidth"] <= mobile["innerWidth"] + 1
    assert mobile["modal"]["left"] >= 0 and mobile["modal"]["right"] <= 376
    browser.find_element(By.ID, "closeServerResource").click()
    assert not [entry for entry in browser.get_log("browser") if entry["level"] == "SEVERE"]
