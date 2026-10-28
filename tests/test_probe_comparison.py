import importlib.util
from pathlib import Path


PATH = Path(__file__).resolve().parents[1] / "ops/scripts" / "compare_xray_probers.py"
SPEC = importlib.util.spec_from_file_location("compare_xray_probers", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_comparison_summary_reports_panel_breakdown_and_percentiles():
    rows = [
        {"panel_id": "a", "status": "ok", "warm_ttfb_ms": 100},
        {"panel_id": "a", "status": "ok", "warm_ttfb_ms": 200},
        {"panel_id": "b", "status": "failed"},
    ]
    summary = MODULE.summarize(rows, 1.234)
    assert summary == {
        "total": 3, "ok": 2, "failed": 1, "success_pct": 66.67,
        "median_ms": 150.0, "p95_ms": 200.0, "elapsed_seconds": 1.23,
        "panels": {
            "a": {"total": 2, "ok": 2, "failed": 0,
                  "median_ms": 150.0, "p95_ms": 200.0},
            "b": {"total": 1, "ok": 0, "failed": 1,
                  "median_ms": None, "p95_ms": None},
        },
    }


def test_clean_never_persists_outbound_credentials():
    assert MODULE.clean({"panel_id": "a", "outbound": {"password": "secret"}}) == {
        "panel_id": "a",
    }


def test_default_xray_binary_returns_a_string():
    assert isinstance(MODULE.default_xray_binary(), str)


def test_dns_pinning_only_replaces_network_endpoint():
    rows = [{
        "panel_id": "a", "config_id": "1", "connection_id": "1",
        "endpoint_host": "edge.example.com",
        "outbound": {
            "settings": {"vnext": [{"address": "edge.example.com", "port": 443}]},
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {"serverName": "sni.example.com"},
                "wsSettings": {"headers": {"Host": "host.example.com"}},
            },
        },
    }]
    pinned, failures = MODULE.pin_config_endpoints(rows, {
        "edge.example.com": {"selected": "192.0.2.10"},
    })
    assert failures == []
    assert pinned[0]["outbound"]["settings"]["vnext"][0]["address"] == "192.0.2.10"
    stream = pinned[0]["outbound"]["streamSettings"]
    assert stream["tlsSettings"]["serverName"] == "sni.example.com"
    assert stream["wsSettings"]["headers"]["Host"] == "host.example.com"
    assert rows[0]["outbound"]["settings"]["vnext"][0]["address"] == "edge.example.com"


def test_canonical_configs_are_stable_and_deduplicated():
    rows = [
        {"panel_id": "b", "connection_id": "2", "subscription_index": 2},
        {"panel_id": "a", "connection_id": "1", "subscription_index": 3},
        {"panel_id": "a", "connection_id": "1", "subscription_index": 1},
    ]
    selected = MODULE.canonical_configs(rows)
    assert [(row["panel_id"], row["subscription_index"]) for row in selected] == [
        ("a", 1), ("b", 2),
    ]
