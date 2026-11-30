"""SSH identity selection for a fleet with multiple provisioning accounts."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ssh_tunnel


class IdentitySelectionTests(unittest.TestCase):
    def test_node_override_and_default(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            default = root / "default"
            override = root / "override"
            hosts = root / "known_hosts"
            for path in (default, override, hosts):
                path.touch()
            (root / "ssh-identities.json").write_text(json.dumps({"ch1": str(override)}))
            env = {"O3_SHARED_NODE_CONFIG_DIR": raw,
                   "O3_SHARED_NODE_SSH_IDENTITY_FILE": str(default),
                   "O3_SHARED_NODE_SSH_KNOWN_HOSTS": str(hosts)}
            with patch.dict("os.environ", env):
                self.assertEqual(ssh_tunnel._settings("ch1"), (override, hosts))
                self.assertEqual(ssh_tunnel._settings("de3"), (default, hosts))

    def test_reject_relative_override(self):
        with tempfile.TemporaryDirectory() as raw:
            (Path(raw) / "ssh-identities.json").write_text('{"ch1":"relative"}')
            with patch.dict("os.environ", {"O3_SHARED_NODE_CONFIG_DIR": raw}):
                with self.assertRaises(ValueError):
                    ssh_tunnel._settings("ch1")


if __name__ == "__main__":
    unittest.main()
