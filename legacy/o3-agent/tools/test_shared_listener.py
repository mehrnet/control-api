"""Never publish a server-side VLESS private key to a client."""

import unittest

from shared_node_state import _shared_public_listener


class SharedListenerTests(unittest.TestCase):
    def test_encryption_uses_distinct_client_value(self):
        node = {"node_id": "n1", "address": "192.0.2.1"}
        config = {"public_address": "192.0.2.1",
                  "client_encryption": "mlkem768x25519plus.native.0rtt.public-key",
                  "core": {"inbounds": [{"tag": "tcp", "settings": {
                      "decryption": "mlkem768x25519plus.native.600s.private-key"},
                      "streamSettings": {"network": "tcp", "security": "none",
                                         "tcpSettings": {"header": {"type": "http",
                                             "request": {"path": ["/api"]}}}}}]}}
        declaration = {"id": "tcp-80", "tag": "tcp", "protocol": "vless", "host_port": 80}
        listener = _shared_public_listener(node, config, declaration, ["source"])
        self.assertEqual(listener["encryption"], config["client_encryption"])
        config["client_encryption"] = config["core"]["inbounds"][0]["settings"]["decryption"]
        with self.assertRaises(ValueError):
            _shared_public_listener(node, config, declaration, ["source"])


if __name__ == "__main__":
    unittest.main()
