from o3_controller.dns import CloudflareResolver, mark_conflicts


class FakeCloudflare:
    def __init__(self, records):
        self.data = records

    def list_zones(self):
        return [
            {"id": "zone-example", "name": "example.com"},
            {"id": "zone-origin", "name": "origin.net"},
        ]

    def records(self, zone_id, name):
        return self.data.get(name, [])

    def list_records(self, zone_id):
        return [row for rows in self.data.values() for row in rows]


def record(record_id, name, record_type, content, proxied=False):
    return {"id": record_id, "name": name, "type": record_type, "content": content,
            "proxied": proxied, "ttl": 1}


def test_direct_record_is_managed_in_place():
    resolver = CloudflareResolver(FakeCloudflare({
        "edge.example.com": [record("public", "edge.example.com", "A", "192.0.2.1")],
    }))
    result = resolver.resolve("edge.example.com", "route1.o3.w4r.app")
    assert result["status"] == "ready"
    assert result["resolution"] == "direct"
    assert result["managed_record_id"] == "public"


def test_cname_manages_internal_target_without_touching_public_record():
    resolver = CloudflareResolver(FakeCloudflare({
        "video.example.com": [record("public", "video.example.com", "CNAME", "edge.origin.net")],
        "edge.origin.net": [record("target", "edge.origin.net", "A", "192.0.2.2")],
    }))
    result = resolver.resolve("video.example.com", "route7.o3.w4r.app")
    assert result["status"] == "ready"
    assert result["resolution"] == "behind_cname"
    assert result["public_name"] == "video.example.com"
    assert result["managed_name"] == "edge.origin.net"
    assert result["managed_record_id"] == "target"


def test_missing_internal_cname_target_is_created_without_touching_public_record():
    resolver = CloudflareResolver(FakeCloudflare({
        "video.example.com": [record("public", "video.example.com", "CNAME", "edge.origin.net")],
    }))
    result = resolver.resolve("video.example.com", "route7.o3.w4r.app")
    assert result["status"] == "ready"
    assert result["resolution"] == "behind_cname_create"
    assert result["managed_name"] == "edge.origin.net"
    assert result["managed_record_id"] is None
    assert result["create_record"] is True


def test_missing_public_record_is_created_inside_managed_zone():
    resolver = CloudflareResolver(FakeCloudflare({}))
    result = resolver.resolve("new.example.com", "route1.o3.w4r.app")
    assert result["status"] == "ready"
    assert result["resolution"] == "direct_create"
    assert result["managed_name"] == "new.example.com"


def test_external_cname_target_is_blocked():
    resolver = CloudflareResolver(FakeCloudflare({
        "video.example.com": [record("public", "video.example.com", "CNAME", "external.invalid")],
    }))
    result = resolver.resolve("video.example.com", "route7.o3.w4r.app")
    assert result["status"] == "blocked"
    assert "outside this Cloudflare account" in result["reason"]


def test_shared_target_with_different_routes_is_blocked():
    items = [
        {"status": "ready", "managed_zone_id": "z", "managed_record_id": "r", "desired_target": "route1.o3.w4r.app"},
        {"status": "ready", "managed_zone_id": "z", "managed_record_id": "r", "desired_target": "route2.o3.w4r.app"},
    ]
    mark_conflicts(items)
    assert {item["status"] for item in items} == {"blocked"}


def test_shared_cname_target_is_detached_per_public_alias_for_diversity():
    items = [
        {"status": "ready", "public_name": "a.example.com",
         "public_zone_id": "z", "public_record_id": "pa", "public_record_type": "CNAME",
         "managed_zone_id": "z", "managed_record_id": "shared", "desired_target": "route1.o3.w4r.app"},
        {"status": "ready", "public_name": "b.example.com",
         "public_zone_id": "z", "public_record_id": "pb", "public_record_type": "CNAME",
         "managed_zone_id": "z", "managed_record_id": "shared", "desired_target": "route2.o3.w4r.app"},
    ]
    mark_conflicts(items)
    assert {item["status"] for item in items} == {"ready"}
    assert {item["resolution"] for item in items} == {"public_cname_detach"}
    assert {item["managed_record_id"] for item in items} == {"pa", "pb"}


def test_resolver_can_detach_public_cname_directly():
    resolver = CloudflareResolver(FakeCloudflare({
        "a.example.com": [record("public", "a.example.com", "CNAME", "edge.origin.net")],
        "edge.origin.net": [record("target", "edge.origin.net", "A", "192.0.2.2")],
    }))
    result = resolver.resolve("a.example.com", "route2.o3.w4r.app", detach_public=True)
    assert result["resolution"] == "public_cname_detach"
    assert result["managed_name"] == "a.example.com"
    assert result["managed_record_id"] == "public"
    assert result["_record"]["content"] == "edge.origin.net"


def test_resolver_can_retarget_an_existing_o3_public_cname():
    resolver = CloudflareResolver(FakeCloudflare({
        "a.example.com": [record("public", "a.example.com", "CNAME", "route1.o3.w4r.app")],
    }))
    result = resolver.resolve("a.example.com", "route2.o3.w4r.app")
    assert result["status"] == "ready"
    assert result["resolution"] == "o3_retarget"
    assert result["managed_record_id"] == "public"


def test_short_additive_alias_starts_at_four_and_expands_on_collision():
    resolver = CloudflareResolver(FakeCloudflare({
        "abcd.example.com": [
            record("occupied", "abcd.example.com", "CNAME", "unrelated.example.net")
        ],
    }))

    result = resolver.resolve_short_additive(
        "edge.example.com", "abcdef0123456789", "route2.o3.w4r.app"
    )

    assert result["status"] == "ready"
    assert result["public_name"] == "abcde.example.com"
    assert result["resolution"] == "additive_create"


def test_preloaded_zone_serves_alias_collision_checks_without_name_queries():
    class CountingCloudflare(FakeCloudflare):
        def __init__(self, records):
            super().__init__(records)
            self.name_queries = 0
            self.zone_queries = 0

        def records(self, zone_id, name):
            self.name_queries += 1
            return super().records(zone_id, name)

        def list_records(self, zone_id):
            self.zone_queries += 1
            return super().list_records(zone_id)

    client = CountingCloudflare({
        "abcd.example.com": [
            record("occupied", "abcd.example.com", "CNAME", "unrelated.example.net")
        ],
    })
    resolver = CloudflareResolver(client)
    resolver.preload_zones({"edge.example.com"})
    result = resolver.resolve_short_additive(
        "edge.example.com", "abcdef0123456789", "route2.o3.w4r.app"
    )

    assert result["public_name"] == "abcde.example.com"
    assert client.zone_queries == 1
    assert client.name_queries == 0
