from o3_controller.probes import (
    advance_notice_state, classify_vantage, confirming_vantages, correlated_path_failure,
    partition_reachability_transitions, path_evidence, report_age_error,
)


def healthy_report():
    return {
        "address_family": "ipv4",
        "network": {
            "duration_ms": 2100,
            "controller": {"ok": True, "latency_ms": 180},
            "dns": [
                {"scope": "iran", "ok": True},
                {"scope": "global", "ok": True},
            ],
            "websites": [
                {"scope": "iran", "ok": True},
                {"scope": "iran", "ok": True},
            ],
        }
    }


def test_vantage_requires_independent_domestic_and_global_controls():
    classification = classify_vantage(healthy_report())
    assert classification["state"] == "healthy"
    assert classification["authoritative"] is True

    value = healthy_report()
    value["network"]["controller"]["latency_ms"] = 7000
    classification = classify_vantage(value)
    assert classification["state"] == "degraded"
    assert classification["authoritative"] is False


def test_non_ipv4_probe_can_never_authorize_route_changes():
    for family in (None, "ipv6", "dual-stack"):
        value = healthy_report()
        value["address_family"] = family
        classification = classify_vantage(value)
        assert classification["state"] == "degraded"
        assert classification["authoritative"] is False
        assert "probe did not confirm IPv4-only execution" in classification["reasons"]


def test_operator_notice_requires_three_stable_reports():
    state, publish = advance_notice_state(None, "healthy")
    assert publish is False

    state, publish = advance_notice_state(state, "vantage_network_degraded")
    assert publish is False
    assert state["count"] == 1
    state, publish = advance_notice_state(state, "vantage_network_degraded")
    assert publish is False
    assert state["count"] == 2
    state, publish = advance_notice_state(state, "vantage_network_degraded")
    assert publish is True
    assert state["announced"] == "vantage_network_degraded"

    state, publish = advance_notice_state(state, "healthy")
    assert publish is False
    state, publish = advance_notice_state(state, "vantage_network_degraded")
    assert publish is False
    assert state == {
        "announced": "vantage_network_degraded", "pending": "", "count": 0,
    }


def test_degraded_vantage_cannot_authorize_path_failure():
    evidence = path_evidence({
        "ssh_ok": False, "agent_ok": False, "icmp_ok": False,
        "icmp_authoritative": True, "data_plane_ok": False,
    }, vantage_authoritative=False)
    assert evidence == {"path_ok": None, "path_authoritative": False}


def test_o3_path_ignores_administrative_and_raw_socket_failures():
    evidence = path_evidence({
        "ssh_ok": False, "agent_ok": False, "icmp_ok": False,
        "icmp_authoritative": True, "data_plane_ok": False,
    }, vantage_authoritative=True)
    assert evidence == {"path_ok": None, "path_authoritative": False}


def test_two_failed_xray_controls_can_authorize_customer_path_failure():
    evidence = path_evidence({
        "xray_ok": False, "xray_failure_authoritative": True,
    }, vantage_authoritative=True)
    assert evidence == {"path_ok": False, "path_authoritative": True}


def test_successful_xray_check_vetoes_failed_representative_tcp_probe():
    evidence = path_evidence({
        "ssh_ok": False, "agent_ok": False, "icmp_ok": False,
        "icmp_authoritative": True, "data_plane_ok": False,
        "xray_ok": True,
    }, vantage_authoritative=True)
    assert evidence == {"path_ok": True, "path_authoritative": True}


def test_failed_xray_check_is_not_authoritative_without_path_evidence():
    evidence = path_evidence({
        "ssh_ok": True, "agent_ok": True, "icmp_ok": True,
        "icmp_authoritative": True, "data_plane_ok": None,
        "xray_ok": False,
    }, vantage_authoritative=True)
    assert evidence == {"path_ok": None, "path_authoritative": False}


def test_mass_failure_opens_circuit_and_needs_another_vantage():
    results = [{
        "zone_id": f"sv{number}", "path_ok": False,
        "path_authoritative": True,
    } for number in range(1, 4)]
    circuit = correlated_path_failure(results, {"sv1", "sv2", "sv3"})
    assert circuit["open"] is True
    reports = [{
        "vantage_id": "iran-secondary", "state": "healthy",
        "checked_at_ms": 1_000_000,
        "payload": {"results": [{
            **row, "path_observed_ok": False,
            "path_observed_authoritative": True,
        } for row in results]},
    }]
    assert confirming_vantages(
        reports, {"sv1", "sv2", "sv3"}, exclude_vantage="cellular-primary",
        checked_at_ms=1_020_000,
    ) == ["iran-secondary"]


def test_late_and_future_reports_are_rejected():
    assert report_age_error(900_001, now_ms=1_000_000) is not None
    assert report_age_error(1_015_001, now_ms=1_000_000) is not None
    assert report_age_error(950_000, now_ms=1_000_000) is None


def test_candidate_transition_does_not_enter_active_remediation():
    transitions = [
        {"zone_id": "live", "state": "blocked"},
        {"zone_id": "standby", "state": "blocked"},
    ]
    active, candidates = partition_reachability_transitions(transitions, {"live"})
    assert [row["zone_id"] for row in active] == ["live"]
    assert [row["zone_id"] for row in candidates] == ["standby"]
