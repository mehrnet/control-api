import re

from o3_controller.config import PanelConfig
from o3_controller.management import ManagedHostService


class FakeCloudflare:
    def __init__(self):
        self.records_by_name = {"edge.example.com": {
            "id": "record-1", "name": "edge.example.com", "type": "A",
            "content": "192.0.2.10", "ttl": 300, "proxied": False,
        }}
        self.updates = []

    @property
    def record(self):
        return self.records_by_name.get("edge.example.com")

    def list_zones(self):
        return [{"id": "zone-1", "name": "example.com"}]

    def records(self, zone_id, name):
        value = self.records_by_name.get(name)
        return [dict(value)] if value else []

    def list_records(self, zone_id):
        return [dict(value) for value in self.records_by_name.values()]

    def batch_records(self, zone_id, *, deletes=None, patches=None, puts=None, posts=None):
        result = {"deletes": [], "patches": [], "puts": [], "posts": []}
        for value in patches or []:
            record_id = value["id"]
            payload = {key: item for key, item in value.items() if key != "id"}
            result["patches"].append(self.update_record(zone_id, record_id, payload))
        for value in posts or []:
            result["posts"].append(self.create_record(zone_id, value))
        return result

    def update_record(self, zone_id, record_id, value):
        self.updates.append(dict(value))
        current = next(row for row in self.records_by_name.values() if row["id"] == record_id)
        current.update(value)
        return dict(current)

    def update_or_create_record(self, zone_id, record_id, value):
        if record_id:
            return self.update_record(zone_id, record_id, value), False
        created = {"id": f"created-{len(self.records_by_name)}", **value}
        self.records_by_name[value["name"]] = created
        self.updates.append(dict(value))
        return dict(created), True

    def create_record(self, zone_id, value):
        created, _ = self.update_or_create_record(zone_id, None, value)
        return created

    def delete_record(self, zone_id, record_id):
        self.records_by_name = {
            name: row for name, row in self.records_by_name.items() if row["id"] != record_id
        }


class FakePanel:
    def __init__(self):
        self.values = {"9": {
            "id": 9, "remark": "NL", "address": ["edge.example.com"],
            "port": 8397, "inbound_tag": "nl-ss", "is_disabled": False,
        }}
        self.updates = []

    def host(self, host_id):
        return dict(self.values[str(host_id)])

    def update_host(self, host_id, value):
        self.values[str(host_id)] = dict(value)
        self.updates.append(dict(value))
        return dict(value)


class FakeStore:
    def __init__(self):
        self.saved = {}
        self.assignment = {
            "panel_id": "panel", "host_id": "9", "remark": "NL",
            "addresses": ["edge.example.com"], "route_host": "route7.o3.w4r.app",
            "public_port": 31612, "inbound_number": 12,
        }

    def routing_overview(self, plan_id=None):
        return {"plan": {"id": 6}, "assignments": self.assignments}

    @property
    def assignments(self):
        return [self.assignment]

    def route_assignment(self, panel_id, host_id):
        return next((row for row in self.assignments if row["panel_id"] == panel_id
                     and str(row["host_id"]) == str(host_id)), None)

    def panel_dns_connection(self, panel_id):
        return {"dns_provider": "cloudflare", "dns_account_id": "a" * 32,
                "dns_api_token": "token"}

    def panel_config(self, panel_id):
        return PanelConfig(id="panel", name="Panel", base_url="https://panel.test",
                           username="admin", password="secret")

    def managed_host(self, panel_id, host_id):
        return self.saved.get((panel_id, str(host_id)))

    def managed_hosts(self):
        return list(self.saved.values())

    def dns_record_owners(self, zone_id, record_id, exclude=None):
        owners = []
        for key, managed in self.saved.items():
            if exclude and key == exclude:
                continue
            for snapshot in managed["dns_snapshots"]:
                if snapshot.get("managed_zone_id") == zone_id and snapshot.get("managed_record_id") == record_id:
                    owners.append({"managed": managed, "snapshot": snapshot})
        return owners

    def save_managed_host(self, panel_id, host_id, plan_id, original, managed, snapshots):
        self.saved[(panel_id, str(host_id))] = {
            "panel_id": panel_id, "host_id": host_id, "plan_id": plan_id,
            "original_payload": original, "managed_payload": managed,
            "dns_snapshots": snapshots, "status": "managed",
        }

    def delete_managed_host(self, panel_id, host_id):
        self.saved.pop((panel_id, str(host_id)), None)


def test_enable_and_disable_preserve_and_restore_panel_and_dns():
    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare, panel_factory=lambda *_: panel
    )

    enabled = service.enable("panel", "9")
    assert enabled["managed"] is True
    assert enabled["original_port"] == 8397
    assert enabled["managed_port"] == 31612
    assert re.fullmatch(r"[0-9a-f]{4}\.example\.com", panel.values["9"]["address"][0])
    assert panel.values["9"]["port"] == 31612
    assert cloudflare.record["type"] == "A"
    alias = cloudflare.records_by_name[panel.values["9"]["address"][0]]
    assert alias["content"] == "route7.o3.w4r.app"

    disabled = service.disable("panel", "9")
    assert disabled["managed"] is False
    assert panel.values["9"]["address"] == ["edge.example.com"]
    assert panel.values["9"]["port"] == 8397
    assert cloudflare.record["type"] == "A"
    assert cloudflare.record["content"] == "192.0.2.10"
    assert len(cloudflare.records_by_name) == 1
    assert not store.saved


def test_shared_source_dns_hosts_are_managed_as_one_diverse_cluster():
    class ClusterStore(FakeStore):
        @property
        def assignments(self):
            return [self.assignment, {
                **self.assignment, "host_id": "10", "remark": "DE",
                "public_port": 32613,
            }]

    store = ClusterStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    prepared = []
    panel.values["10"] = {
        "id": 10, "remark": "DE", "address": ["edge.example.com"],
        "port": 8443, "inbound_tag": "de", "is_disabled": False,
    }
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare, panel_factory=lambda *_: panel,
        prepare_routes=lambda assignments: prepared.extend(assignments),
    )

    enabled = service.enable("panel", "9")
    assert enabled["cluster_size"] == 2
    assert panel.values["9"]["port"] == 31612
    assert panel.values["10"]["port"] == 32613
    assert len(store.saved) == 2
    assert {row["host_id"] for row in prepared} == {"9", "10"}
    assert sum(update["type"] == "CNAME" for update in cloudflare.updates) == 2
    assert panel.values["9"]["address"] != panel.values["10"]["address"]

    disabled = service.disable("panel", "9")
    assert disabled["cluster_size"] == 2
    assert panel.values["9"]["port"] == 8397
    assert panel.values["10"]["port"] == 8443
    assert not store.saved
    assert cloudflare.record["type"] == "A"


def test_reconcile_diversity_retargets_managed_dns_and_port_reversibly():
    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    prepared = []
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
        prepare_routes=lambda assignments: prepared.extend(assignments),
    )
    service.enable("panel", "9")
    store.assignment = {
        **store.assignment, "route_host": "route2.o3.w4r.app",
        "public_port": 32612,
    }

    result = service.reconcile_diversity()
    assert result["status"] == "reconciled"
    assert result["hosts"] == 1
    assert panel.values["9"]["port"] == 32612
    alias_name = panel.values["9"]["address"][0]
    assert cloudflare.records_by_name[alias_name]["content"] == "route2.o3.w4r.app"
    assert store.saved[("panel", "9")]["dns_snapshots"][0]["additive_alias"] is True
    assert prepared[-1]["route_host"] == "route2.o3.w4r.app"

    service.disable("panel", "9")
    assert panel.values["9"]["port"] == 8397
    assert cloudflare.record["type"] == "A"
    assert cloudflare.record["content"] == "192.0.2.10"


def test_live_reconciliation_bulk_reads_each_panel_once():
    class BulkPanel(FakePanel):
        def __init__(self):
            super().__init__()
            self.bulk_reads = 0

        def read_hosts(self, host_ids):
            self.bulk_reads += 1
            return {str(host_id): dict(self.values[str(host_id)]) for host_id in host_ids}

        def host(self, host_id):
            raise AssertionError("bulk host read should be used")

    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = BulkPanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
    )
    # Enable with the base fake first because enable intentionally performs an
    # isolated read; routine drift verification must use the bulk API.
    bootstrap = FakePanel()
    ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: bootstrap,
    ).enable("panel", "9")
    panel.values = {key: dict(value) for key, value in bootstrap.values.items()}

    result = service.reconcile_diversity(verify_live=True)

    assert result["status"] == "unchanged"
    assert panel.bulk_reads == 1
    assert "live_verification" in result["timings_ms"]


def test_reconcile_preserves_an_existing_legacy_alias():
    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
    )
    service.enable("panel", "9")
    current_alias = panel.values["9"]["address"][0]
    legacy_alias = "o3-i12-2465e12c.example.com"
    alias_record = cloudflare.records_by_name.pop(current_alias)
    alias_record["name"] = legacy_alias
    cloudflare.records_by_name[legacy_alias] = alias_record
    panel.values["9"]["address"] = [legacy_alias]
    managed = store.saved[("panel", "9")]
    managed["managed_payload"]["address"] = [legacy_alias]
    managed["dns_snapshots"][0]["public_name"] = legacy_alias
    managed["dns_snapshots"][0]["managed_name"] = legacy_alias
    store.assignment = {
        **store.assignment, "route_host": "route2.o3.w4r.app",
        "public_port": 32612,
    }

    result = service.reconcile_diversity()

    assert result["status"] == "reconciled"
    assert panel.values["9"]["address"] == [legacy_alias]
    assert cloudflare.records_by_name[legacy_alias]["content"] == "route2.o3.w4r.app"
    assert current_alias not in cloudflare.records_by_name


def test_dns_only_retarget_does_not_schedule_subscription_revision():
    class VersionStore(FakeStore):
        def __init__(self):
            super().__init__()
            self.version_bumps = []

        def schedule_version_bump(self, panel_id, reason):
            self.version_bumps.append((panel_id, reason))

    store = VersionStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
    )
    service.enable("panel", "9")
    store.version_bumps.clear()
    original_payload = dict(panel.values["9"])
    store.assignment = {
        **store.assignment, "route_host": "route2.o3.w4r.app",
        # The immutable customer endpoint remains unchanged.
        "public_port": original_payload["port"],
    }

    result = service.reconcile_diversity()

    assert result["status"] == "reconciled"
    assert panel.values["9"] == original_payload
    assert cloudflare.records_by_name[original_payload["address"][0]]["content"] == (
        "route2.o3.w4r.app"
    )
    assert result["subscription_changed_panels"] == []
    assert store.version_bumps == []


def test_legacy_alias_migration_keeps_old_dns_and_updates_panel():
    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
    )
    service.enable("panel", "9")
    short_alias = panel.values["9"]["address"][0]
    legacy_alias = "o3-i12-2465e12c.example.com"
    alias_record = cloudflare.records_by_name.pop(short_alias)
    alias_record["name"] = legacy_alias
    cloudflare.records_by_name[legacy_alias] = alias_record
    panel.values["9"]["address"] = [legacy_alias]
    managed = store.saved[("panel", "9")]
    managed["managed_payload"]["address"] = [legacy_alias]
    managed["dns_snapshots"][0]["public_name"] = legacy_alias
    managed["dns_snapshots"][0]["managed_name"] = legacy_alias

    result = service.migrate_legacy_aliases()

    assert result == {
        "status": "ok", "candidates": 1, "migrated_hosts": 1,
        "new_aliases": 1, "preserved_legacy_aliases": 1, "failures": [],
    }
    assert panel.values["9"]["address"] == [short_alias]
    assert legacy_alias in cloudflare.records_by_name
    assert short_alias in cloudflare.records_by_name
    assert store.saved[("panel", "9")]["dns_snapshots"][0]["public_name"] == short_alias


def test_alias_rotation_keeps_previous_alias_and_moves_panel_to_a_fresh_name():
    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
    )
    service.enable("panel", "9")
    previous = panel.values["9"]["address"][0]

    result = service.rotate_additive_aliases("panel")

    current = panel.values["9"]["address"][0]
    assert result["status"] == "ok"
    assert result["rotated_hosts"] == 1
    assert current != previous
    assert previous in cloudflare.records_by_name
    assert current in cloudflare.records_by_name
    assert cloudflare.records_by_name[current]["content"] == "route7.o3.w4r.app"


def test_alias_rotation_can_replace_the_previous_o3_owned_record():
    store = FakeStore()
    cloudflare = FakeCloudflare()
    panel = FakePanel()
    service = ManagedHostService(
        store, cloudflare_factory=lambda *_: cloudflare,
        panel_factory=lambda *_: panel,
    )
    service.enable("panel", "9")
    previous = panel.values["9"]["address"][0]

    result = service.rotate_additive_aliases(
        "panel", host_ids={"9"}, retain_previous=False,
    )

    current = panel.values["9"]["address"][0]
    assert result["status"] == "ok"
    assert result["removed_previous_aliases"] == 1
    assert current in cloudflare.records_by_name
    assert previous not in cloudflare.records_by_name
