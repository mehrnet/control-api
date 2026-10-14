from o3_controller.app import resolve_probe_endpoint


def test_probe_endpoint_attribution_is_list_aware_and_never_guesses():
    shared = {
        "backend_alias": "abcd", "relay_zone": "relay-a",
        "physical_zone": "server-a", "path_mode": "relay",
    }
    route, state, candidates = resolve_probe_endpoint([shared, {**shared, "remark": "Other"}])
    assert state == "matched"
    assert route["backend_alias"] == "abcd"
    assert len(candidates) == 1

    route, state, candidates = resolve_probe_endpoint([
        shared, {**shared, "relay_zone": "relay-b"},
    ])
    assert state == "ambiguous"
    assert route == {}
    assert len(candidates) == 2

    assert resolve_probe_endpoint([]) == ({}, "unmatched", [])
