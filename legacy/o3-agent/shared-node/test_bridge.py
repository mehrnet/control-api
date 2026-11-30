"""Regression tests for the controller-to-shared-node snapshot contract."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bridge
from state import normalize


class SharedNodeBridgeTests(unittest.TestCase):
    def test_canonical_snapshot_serializes_users_as_an_array(self):
        normalized = normalize({
            "revision": 7,
            "users": [{
                "user_id": "netping-1001",
                "uuid": "00000000-0000-4000-8000-000000000001",
                "inbounds": ["o3-443"],
            }],
        }, {"o3-443"})

        payload = bridge.snapshot_payload(normalized)

        self.assertEqual(payload["revision"], 7)
        self.assertIsInstance(payload["users"], list)
        self.assertEqual(payload["users"], [{
            "user_id": "netping-1001",
            "uuid": "00000000-0000-4000-8000-000000000001",
            "inbounds": ["o3-443"],
        }])

    def test_sync_sends_api_snapshot_with_array_users(self):
        users = [{
            "user_id": "netping-1001",
            "uuid": "00000000-0000-4000-8000-000000000001",
            "inbounds": ["o3-443"],
        }]
        settings = {"token": "test-panel-token", "inbounds": ["o3-443"]}
        targets = [{"node_id": "de3", "panels": {"netping": ["o3-443"]}}]
        sent = []

        def request(target, panel, token, resource, payload=None):
            sent.append((panel, resource, payload))
            return 200, {"users": len(payload["users"]), "applied": True}

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(bridge, "DESIRED", Path(directory) / "bridge.json"):
                with patch.object(bridge, "request", side_effect=request):
                    result = bridge.sync("netping", settings, users, {}, targets)

        self.assertEqual(result["de3"]["users"], 1)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0:2], ("netping", "users"))
        self.assertIsInstance(sent[0][2]["users"], list)
        self.assertEqual(sent[0][2]["users"], users)


if __name__ == "__main__":
    unittest.main()
