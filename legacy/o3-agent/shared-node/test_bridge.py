"""Regression tests for the controller-to-shared-node snapshot contract."""

import tempfile
import unittest
from urllib.error import HTTPError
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

    def test_stale_revision_is_recovered_above_all_remote_revisions(self):
        users = [{"user_id": "api-netping-1",
                  "uuid": "00000000-0000-4000-8000-000000000001",
                  "inbounds": ["o3-443"]}]
        settings = {"token": "token", "inbounds": ["o3-443"]}
        targets = [{"node_id": "de3", "panels": {"netping": ["o3-443"]}}]
        state = {"netping": {"revision": 5, "users": users}}
        attempts = []

        def send(target, panel, token, resource, payload=None):
            attempts.append(payload["revision"])
            if len(attempts) == 1:
                raise HTTPError("http://localhost", 409, "conflict", None, None)
            return 200, {"users": 1, "applied": True}

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(bridge, "DESIRED", Path(directory) / "bridge.json"), \
                    patch.object(bridge, "request", side_effect=send), \
                    patch.object(bridge, "remote_revision", return_value=8 * 10**15):
                bridge.sync("netping", settings, users, state, targets)
        self.assertEqual(attempts, [5, 8 * 10**15 + 1])
        self.assertEqual(state["netping"]["revision"], 8 * 10**15 + 1)


if __name__ == "__main__":
    unittest.main()
