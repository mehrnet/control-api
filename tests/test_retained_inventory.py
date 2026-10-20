import json

from o3_controller.retained_inventory import RetainedPanelInventory
from o3_controller.store import Store


def _published_store(tmp_path):
    store = Store(tmp_path / "o3.sqlite3")
    store.upsert_panel({
        "id": "panel", "name": "Panel", "base_url": "https://panel.test",
        "panel_type": "managed",
    })
    scan_id = store.begin_scan()
    store.save_panel(scan_id, {"id": "panel", "name": "Panel"}, {
        "panel": {}, "nodes": [{"id": "n1", "name": "Node", "status": "connected"}],
        "cores": [{"id": "c1", "name": "Core", "config": {"inbounds": [{
            "tag": "vless", "port": 443, "protocol": "vless",
            "streamSettings": {"network": "tcp", "security": "reality"},
        }]}}],
        "hosts": [{
            "id": "h1", "remark": "Germany", "address": "de.example",
            "port": 443, "inbound_tag": "vless", "secret": "must-not-leak",
        }],
    })
    store.finish_scan(scan_id, "ok")
    store.request_panel_inventory("panel")
    store.start_panel_inventory("panel")
    store.complete_panel_inventory(
        "panel", scan_id, content_hash="content", routing_hash="routing",
        next_due_seconds=900,
    )
    return store, scan_id


def test_retained_routing_uses_published_head_and_overlays_lifecycle(tmp_path):
    store, scan_id = _published_store(tmp_path)
    result = RetainedPanelInventory(store).list_resource(
        "panel", "routing", {"offset": 0, "limit": 50},
    )
    assert result["source"] == "controller_inventory"
    assert result["scan_id"] == scan_id
    assert result["freshness"]["state"] == "fresh"
    assert result["total"] == 1
    assert result["items"][0]["host_id"] == "h1"
    assert result["items"][0]["lifecycle_state"] == "unmanaged"
    assert "secret" not in json.dumps(result)


def test_retained_resources_filter_and_page_without_upstream_io(tmp_path):
    store, _ = _published_store(tmp_path)
    reader = RetainedPanelInventory(store)
    nodes = reader.list_resource("panel", "nodes", {"search": "node", "limit": 1})
    inbounds = reader.list_resource("panel", "inbounds", {"search": "vless"})
    assert nodes["total"] == 1 and nodes["items"][0]["node_id"] == "n1"
    assert inbounds["total"] == 1 and inbounds["items"][0]["tag"] == "vless"


def test_missing_published_inventory_has_explicit_freshness(tmp_path):
    result = RetainedPanelInventory(Store(tmp_path / "o3.sqlite3")).list_resource(
        "missing", "routing", {},
    )
    assert result["items"] == []
    assert result["freshness"]["state"] == "missing"
    assert result["scan_id"] is None
