from __future__ import annotations

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops/scripts"))

import o3_cellular_probe  # noqa: E402


class _Response:
    def __init__(self, payload: bytes):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit: int) -> bytes:
        return self.payload[:limit]


def test_subscription_rows_keep_labels_and_exact_duplicates(monkeypatch):
    canonical = (
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443"
        "?encryption=none&security=reality&type=tcp"
    )
    payload = "\n".join((
        canonical + "#Primary",
        canonical + "#Backup",
        canonical + "#Backup",
        "vmess://not-valid-base64#Broken",
    )).encode()

    class _Opener:
        def open(self, request, timeout=0):
            return _Response(payload)

    monkeypatch.setattr(o3_cellular_probe, "DIRECT_OPENER", _Opener())
    configs, controls = o3_cellular_probe.subscription_configs({
        "panels": [{"panel_id": "panel-a", "subscription_url": "https://example.test/sub"}],
    })

    assert [row["remark"] for row in configs] == ["Primary", "Backup", "Backup"]
    assert [row["subscription_index"] for row in configs] == [0, 1, 2]
    assert len({row["config_id"] for row in configs}) == 3
    assert len({row["connection_id"] for row in configs}) == 1

    fetch = next(row for row in controls if row["config_id"] == "subscription-fetch")
    malformed = next(row for row in controls if row.get("ignore_reason") == "invalid_configuration")
    assert fetch["status"] == "ok"
    assert malformed["subscription_index"] == 3
    assert malformed["display_state"] == "ignored"


def test_unavailable_probe_preserves_protocol_metadata():
    canonical = (
        "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443"
        "?encryption=none&security=reality&type=tcp#Primary"
    )
    row = o3_cellular_probe.parse_share_link(canonical)
    row.update({"panel_id": "panel-a", "subscription_index": 0})
    result = o3_cellular_probe.probe_configs(
        [row], ["https://example.test/generate_204"], "/missing/xray",
    )[0]
    assert result["status"] == "unavailable"
    assert result["transport"] == "tcp"
    assert result["security"] == "reality"
