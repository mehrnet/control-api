from pathlib import Path

import pytest

from o3_controller.store import Store


def store(tmp_path: Path) -> Store:
    value = Store(tmp_path / "o3.db")
    value.upsert_panel({
        "id": "p1", "name": "Panel", "base_url": "https://panel.test",
    })
    return value


def publish(db: Store, address: str = "one.example") -> dict:
    db.start_panel_inventory("p1")
    return db.publish_panel_inventory(
        {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
        {"hosts": [{"id": "h1", "remark": "one", "address": address,
                    "port": 443}], "inbounds": [], "nodes": [], "errors": []},
        content_hash="content-" + address, routing_hash="routing-" + address,
        next_due_seconds=60,
    )


def head(db: Store) -> dict:
    with db.connect() as connection:
        return dict(connection.execute(
            "SELECT * FROM panel_inventory_heads WHERE panel_id='p1'"
        ).fetchone())


def test_publication_advances_head_only_after_complete_snapshot(tmp_path):
    db = store(tmp_path)
    first = publish(db)
    current = head(db)
    assert current["source_scan_id"] == first["scan_id"]
    assert db.published_panel_host("p1", "h1")["address"] == "one.example"


def test_publication_failure_retains_previous_authoritative_generation(tmp_path, monkeypatch):
    db = store(tmp_path)
    first = publish(db)
    original = db.save_panel

    def fail(scan_id, panel, result, *, _db=None):
        original(scan_id, panel, result, _db=_db)
        raise RuntimeError("injected publication failure")

    monkeypatch.setattr(db, "save_panel", fail)
    db.start_panel_inventory("p1")
    with pytest.raises(RuntimeError, match="injected"):
        db.publish_panel_inventory(
            {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
            {"hosts": [{"id": "h1", "address": "two.example", "port": 443}],
             "inbounds": [], "nodes": [], "errors": []},
            content_hash="content-two", routing_hash="routing-two",
            next_due_seconds=60,
        )
    current = head(db)
    assert current["source_scan_id"] == first["scan_id"]
    assert db.published_panel_host("p1", "h1")["address"] == "one.example"


def test_unchanged_routing_hash_does_not_signal_route_rebuild(tmp_path):
    db = store(tmp_path)
    first = publish(db)
    db.start_panel_inventory("p1")
    second = db.publish_panel_inventory(
        {"id": "p1", "name": "Panel renamed", "base_url": "https://panel.test"},
        {"hosts": [{"id": "h1", "address": "one.example", "port": 443}],
         "inbounds": [], "nodes": [], "errors": []},
        content_hash="different-content", routing_hash="routing-one.example",
        next_due_seconds=60,
    )
    assert second["scan_id"] > first["scan_id"]
    assert second["content_changed"] is True
    assert second["routing_changed"] is False


def test_degraded_publication_preserves_last_good_normalized_generation(tmp_path):
    db = store(tmp_path)
    first = publish(db)
    first_head = head(db)

    db.start_panel_inventory("p1")
    degraded = db.publish_panel_inventory(
        {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
        {"hosts": [{"id": "h1", "address": "partial.example", "port": 443}],
         "inbounds": [], "nodes": [], "errors": ["core inventory unavailable"]},
        content_hash="partial-content", routing_hash="partial-routing",
        next_due_seconds=60,
    )

    current = head(db)
    assert degraded["degraded"] is True
    assert degraded["content_changed"] is False
    assert degraded["routing_changed"] is False
    assert current["state"] == "failed"
    assert current["source_scan_id"] == first["scan_id"]
    assert current["content_hash"] == first_head["content_hash"]
    assert current["routing_hash"] == first_head["routing_hash"]
    assert current["last_good_at"] == first_head["last_good_at"]
    assert current["consecutive_failures"] == 1
    assert db.published_panel_host("p1", "h1")["address"] == "one.example"

    with db.connect() as connection:
        latest_host = connection.execute(
            "SELECT address FROM hosts WHERE scan_id=? AND panel_id='p1' AND host_id='h1'",
            (degraded["scan_id"],),
        ).fetchone()
        latest_snapshot = connection.execute(
            "SELECT status,error FROM panel_snapshots WHERE scan_id=? AND panel_id='p1'",
            (degraded["scan_id"],),
        ).fetchone()
    assert latest_host["address"] == "one.example"
    assert latest_snapshot["status"] == "degraded"
    assert latest_snapshot["error"] == "core inventory unavailable"


def test_single_missing_host_is_held_until_repeated_authoritative_evidence(tmp_path):
    db = store(tmp_path)
    first = publish(db)

    db.start_panel_inventory("p1")
    observed = db.publish_panel_inventory(
        {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
        {"hosts": [], "inbounds": [], "nodes": [], "errors": []},
        content_hash="empty", routing_hash="empty", next_due_seconds=60,
    )

    assert observed["held"] is True
    assert observed["content_changed"] is False
    assert head(db)["source_scan_id"] == first["scan_id"]
    assert db.published_panel_host("p1", "h1")["address"] == "one.example"
    evidence = db.panel_evidence(panel_id="p1", active_only=True)
    removal = next(row for row in evidence["incidents"]
                   if row["event_type"] == "host.removed")
    assert removal["state"] == "observing"
    assert removal["consecutive_observations"] == 1
    assert removal["required_observations"] == 2

    db.start_panel_inventory("p1")
    confirmed = db.publish_panel_inventory(
        {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
        {"hosts": [], "inbounds": [], "nodes": [], "errors": []},
        content_hash="empty", routing_hash="empty", next_due_seconds=60,
    )

    assert confirmed["held"] is False
    assert confirmed["routing_changed"] is True
    assert head(db)["source_scan_id"] == confirmed["scan_id"]
    assert db.published_panel_host("p1", "h1") is None
    evidence = db.panel_evidence(panel_id="p1", active_only=True)
    removal = next(row for row in evidence["incidents"]
                   if row["event_type"] == "host.removed")
    assert removal["state"] == "confirmed"
    assert removal["consecutive_observations"] == 2


def test_inventory_collapse_requires_three_matching_clean_scans(tmp_path):
    db = store(tmp_path)
    initial = {
        "hosts": [{"id": f"h{number}", "address": f"{number}.example", "port": 443}
                  for number in range(4)],
        "inbounds": [], "nodes": [], "errors": [],
    }
    db.start_panel_inventory("p1")
    db.publish_panel_inventory(
        {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
        initial, content_hash="full", routing_hash="full", next_due_seconds=60,
    )

    publications = []
    for _ in range(3):
        db.start_panel_inventory("p1")
        publications.append(db.publish_panel_inventory(
            {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
            {"hosts": [], "inbounds": [], "nodes": [], "errors": []},
            content_hash="empty", routing_hash="empty", next_due_seconds=60,
        ))

    assert [row["held"] for row in publications] == [True, True, False]
    evidence = db.panel_evidence(panel_id="p1", active_only=True)
    collapse = next(row for row in evidence["incidents"]
                    if row["event_type"] == "host.inventory.collapse")
    assert collapse["state"] == "confirmed"
    assert collapse["required_observations"] == 3


def test_resource_reappearance_resolves_removal_incident(tmp_path):
    db = store(tmp_path)
    publish(db)
    for _ in range(2):
        db.start_panel_inventory("p1")
        db.publish_panel_inventory(
            {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
            {"hosts": [], "inbounds": [], "nodes": [], "errors": []},
            content_hash="empty", routing_hash="empty", next_due_seconds=60,
        )

    publish(db, "returned.example")
    evidence = db.panel_evidence(panel_id="p1")
    removal = next(row for row in evidence["incidents"]
                   if row["event_type"] == "host.removed")
    assert removal["state"] == "resolved"
    assert any(row["decision"] == "resolved" and row["event_type"] == "host.removed"
               for row in evidence["events"])


def test_failed_scan_is_audited_without_becoming_authoritative(tmp_path):
    db = store(tmp_path)
    first = publish(db)
    db.record_panel_scan_failure_evidence("p1", "upstream timeout", duration_ms=10_001)

    evidence = db.panel_evidence(panel_id="p1", active_only=True)
    failure = next(row for row in evidence["incidents"]
                   if row["event_type"] == "panel.scan.failed")
    assert failure["state"] == "observing"
    assert failure["consecutive_observations"] == 0
    assert failure["evidence"]["error"] == "upstream timeout"
    assert head(db)["source_scan_id"] == first["scan_id"]

    publish(db)
    evidence = db.panel_evidence(panel_id="p1")
    failure = next(row for row in evidence["incidents"]
                   if row["event_type"] == "panel.scan.failed")
    assert failure["state"] == "resolved"


def test_omitted_inventory_section_is_never_interpreted_as_deletion(tmp_path):
    db = store(tmp_path)
    first = publish(db)

    for _ in range(3):
        db.start_panel_inventory("p1")
        result = db.publish_panel_inventory(
            {"id": "p1", "name": "Panel", "base_url": "https://panel.test"},
            {"inbounds": [], "nodes": [], "errors": []},
            content_hash="omitted-hosts", routing_hash="omitted-hosts",
            next_due_seconds=60,
        )
        assert result["held"] is True

    assert head(db)["source_scan_id"] == first["scan_id"]
    assert db.published_panel_host("p1", "h1")["address"] == "one.example"
    evidence = db.panel_evidence(panel_id="p1", active_only=True)
    missing = next(row for row in evidence["incidents"]
                   if row["event_type"] == "host.inventory.section_missing")
    assert missing["state"] == "observing"
    assert missing["consecutive_observations"] == 0


def test_explicit_inbound_disablement_requires_confirmation_only_once(tmp_path):
    db = store(tmp_path)
    panel = {"id": "p1", "name": "Panel", "base_url": "https://panel.test"}

    def candidate(disabled):
        return {
            "nodes": [], "hosts": [], "errors": [],
            "cores": [{"id": "c1", "name": "Core", "config": {"inbounds": [{
                "tag": "vless", "port": 443, "protocol": "vless",
                "isDisabled": disabled,
                "streamSettings": {"network": "tcp", "security": "reality"},
            }]}}],
        }

    db.start_panel_inventory("p1")
    db.publish_panel_inventory(
        panel, candidate(False), content_hash="enabled", routing_hash="enabled",
        next_due_seconds=60,
    )
    publications = []
    for _ in range(2):
        db.start_panel_inventory("p1")
        publications.append(db.publish_panel_inventory(
            panel, candidate(True), content_hash="disabled", routing_hash="disabled",
            next_due_seconds=60,
        ))
    assert [row["held"] for row in publications] == [True, False]

    db.start_panel_inventory("p1")
    stable = db.publish_panel_inventory(
        panel, candidate(True), content_hash="disabled", routing_hash="disabled",
        next_due_seconds=60,
    )
    assert stable["held"] is False
