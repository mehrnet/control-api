"""Stable identity checks for bulk Marzyar enrollment."""

import unittest

from export_live import project_user


class BulkIdentityTests(unittest.TestCase):
    def setUp(self):
        self.uuid = "00000000-0000-4000-8000-000000000001"
        self.row = {"username": "alice", "status": "active", "used_traffic": 0,
                    "proxies": {"vless": {"id": self.uuid}}, "inbounds": {"vless": []}}
        self.config = {"bulk_all_users": True, "inbounds": ["o3-443"],
                       "source_tags": {"o3-443": ["vless-in"]},
                       "marzyar_identities": {"alice": {"db_user_id": 123, "uuid": self.uuid}}}

    def test_database_identity_is_used_for_api_rows_without_id(self):
        users = project_user(self.row, "panel", "alice", "marzyar", self.config)
        self.assertEqual(users[0]["user_id"], "api-panel-123")

    def test_missing_or_mismatched_database_identity_fails_closed(self):
        self.config["marzyar_identities"]["alice"]["uuid"] = "00000000-0000-4000-8000-000000000002"
        with self.assertRaises(ValueError):
            project_user(self.row, "panel", "alice", "marzyar", self.config)

    def test_non_vless_user_is_skipped(self):
        self.row["proxies"] = {}
        self.assertEqual(project_user(self.row, "panel", "alice", "marzyar", self.config), [])


if __name__ == "__main__":
    unittest.main()
